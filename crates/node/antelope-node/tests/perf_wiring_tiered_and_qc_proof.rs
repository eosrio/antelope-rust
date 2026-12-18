//! End-to-end integration tests for:
//! 1. `ExecutionTier::Tiered` (`ConfigEngine::Tiered` / `--engine tiered`) end-to-end config
//!    resolution, automatic `<data_dir>/cranelift-cache` `.aclr` disk cache wiring, WASM contract
//!    execution, block production + apply cycle, and byte-exact parity against `Wasmi`.
//! 2. `VerifiedQcProof` fast-path wiring across `SavannaForkTree`, `SavannaChainController`,
//!    `produce_block_in_writer`, and `apply_block_in_writer` on real multi-finalizer BLS12-381
//!    QCs — including adversarial fail-closed rejection when a tampered QC is submitted even
//!    while a valid local `VerifiedQcProof` exists for the same ancestor block.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    ProduceBlockRequest, ProtocolFeature, SavannaChainController, put_chain_permission,
    well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_to_str, bls_secret_key_to_str,
    format_ecdsa_public_key,
};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    SavannaBootstrapState, VoteMessage, bls_sign_vote,
};
use antelope_node::config::{ConfigEngine, NodeConfigFile, RunCliOverrides, resolve_run_options};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::{
    ForkVoteOutcome, ProducerNodeConfig, extract_qc_from_signed_block, finality_vote_to_wire,
};
use antelope_node::replay::{ReplayBackendKind, read_blocks_file};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedBlock, SignedTransaction, TimingSpec, Transaction,
    TransactionHeader, VarUint32, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, SnapshotInput, StateStore, StorageSlot,
};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

/// Minimal valid Antelope WASM contract exporting linear memory + `apply(i64, i64, i64)`.
const MINIMAL_APPLY_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, // magic "\0asm"
    0x01, 0x00, 0x00, 0x00, // version 1
    0x01, 0x07, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type 0: (i64, i64, i64) -> ()
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x03, 0x01, 0x00, 0x01, // memory 0: min 1 page
    0x07, 0x12, 0x02, // 2 exports
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // export "memory" -> mem 0
    0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00, // export "apply" -> func 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code 0: 0 locals, end
];

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(23)
            .wrapping_add((i as u8).wrapping_mul(41))
            .wrapping_add(7);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-perf-wire-integration-{tag:0<32}");
    BlsSecretKey::from_seed(seed.as_bytes()).expect("valid deterministic BLS secret key")
}

fn format_ecdsa_provider(sk: &PrivateKey) -> String {
    let pk = sk.public_key();
    let pub_str = format_ecdsa_public_key(&pk).expect("format ECDSA pubkey");
    let pvt_str = sk.to_pvt_string();
    format!("{pub_str}=KEY:{pvt_str}")
}

fn format_bls_provider(sk: &BlsSecretKey) -> String {
    let pub_str = bls_public_key_to_str(&sk.public_key());
    let pvt_str = bls_secret_key_to_str(sk.as_bytes());
    format!("{pub_str}=KEY:{pvt_str}")
}

fn make_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "perf-wire-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn single_key_auth(key: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn make_producer_auth(name: Name, key: WirePublicKey) -> ProducerAuthority {
    ProducerAuthority {
        producer_name: name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight { key, weight: 1 }],
        }),
    }
}

fn encode_v8_block_state(
    bootstrap: &SavannaBootstrapState,
    tree: &IncrementalMerkleTree,
    mroots: &[Checksum256],
) -> Vec<u8> {
    let mut w = FcWriter::new();
    false.fc_encode(&mut w).unwrap(); // has legacy_v3
    true.fc_encode(&mut w).unwrap(); // has savanna_v8
    bootstrap.block_id.fc_encode(&mut w).unwrap();
    bootstrap.header.fc_encode(&mut w).unwrap();
    let feats: Vec<Checksum256> = bootstrap
        .activated_protocol_features
        .iter()
        .copied()
        .collect();
    Some(feats).fc_encode(&mut w).unwrap();
    bootstrap.core.fc_encode(&mut w).unwrap();
    Some(bootstrap.active_finalizer_policy.clone())
        .fc_encode(&mut w)
        .unwrap();
    Some(bootstrap.active_proposer_policy.clone())
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .latest_pending_proposer_policy
        .fc_encode(&mut w)
        .unwrap();
    let prop_fin: Vec<(u32, Option<FinalizerPolicy>)> = bootstrap
        .proposed_finalizer_policies
        .iter()
        .map(|(bn, p)| (*bn, Some(p.clone())))
        .collect();
    prop_fin.fc_encode(&mut w).unwrap();
    let pend_fin: Option<(u32, Option<FinalizerPolicy>)> = bootstrap
        .pending_finalizer_policy
        .as_ref()
        .map(|(bn, p)| (*bn, Some(p.clone())));
    pend_fin.fc_encode(&mut w).unwrap();
    bootstrap
        .latest_qc_claim_block_active_finalizer_policy
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .finalizer_policy_generation
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .unwrap();
    true.fc_encode(&mut w).unwrap(); // has valid_t
    tree.mask.fc_encode(&mut w).unwrap();
    tree.trees.fc_encode(&mut w).unwrap();
    mroots.to_vec().fc_encode(&mut w).unwrap();
    w.into_bytes()
}

struct TestnetFixture {
    spec: ChainSpec,
    snapshot_path: PathBuf,
    genesis_block_num: u32,
    genesis_slot: BlockSlot,
    genesis_id: Checksum256,
    prod_sk: PrivateKey,
    user_sk: PrivateKey,
    fin_sks: Vec<BlsSecretKey>,
    fin_policy: FinalizerPolicy,
}

fn build_testnet_fixture(tmp_dir: &Path, chain_tag: u8) -> TestnetFixture {
    let spec = make_spec(chain_tag);
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(1_000);
    let prod_name = n("proda");
    let user_name = n("alice");

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
    let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(22)).unwrap();
    let fin_sks: Vec<BlsSecretKey> = (1..=3)
        .map(|i| deterministic_bls(&format!("fin{i}")))
        .collect();

    let fin_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("fin-{i}"),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };
    let producer_schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![make_producer_auth(prod_name, prod_sk.public_key())],
    };
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: producer_schedule,
    };

    let mut prev_bytes = [0u8; 32];
    prev_bytes[..4].copy_from_slice(&(genesis_block_num - 1).to_be_bytes());
    prev_bytes[4..].fill(0x5A);
    let fin_ext = HeaderExtension::Finality(FinalityExtension {
        qc_claim: QcClaim {
            block_num: genesis_block_num,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: None,
        new_proposer_policy_diff: None,
    })
    .to_extension()
    .unwrap();
    let header = BlockHeader {
        timestamp: genesis_slot,
        producer: prod_name,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_bytes),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![fin_ext],
    };
    let genesis_id = header.block_id().unwrap();

    let activated: BTreeSet<Checksum256> = ProtocolFeature::ALL
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header,
        activated_protocol_features: activated.clone(),
        core,
        active_finalizer_policy: fin_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: fin_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy.digest().unwrap(),
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };
    let hs = antelope_finality::SavannaBlockHeaderState::from_bootstrap(bootstrap.clone()).unwrap();
    let leaf = FinalityLeafNode {
        major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
        minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
        block_num: genesis_block_num,
        timestamp: genesis_slot,
        parent_timestamp: BlockSlot::ZERO,
        finality_digest: hs.strong_digest(),
        action_mroot: Checksum256::ZERO,
    };
    let mut val_tree = IncrementalMerkleTree::default();
    val_tree.append(leaf.digest().unwrap());
    let bs_bytes = encode_v8_block_state(&bootstrap, &val_tree, &[val_tree.root()]);

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut blk = state.open_block_session().unwrap();
    blk.put_global_property(&GlobalPropertyRow {
        proposed_schedule_block_num: None,
        configuration: ChainConfig {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1_000,
            max_transaction_net_usage: 524_288,
            base_per_transaction_net_usage: 12,
            net_usage_leeway: 500,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
            max_block_cpu_usage: 200_000,
            target_block_cpu_usage_pct: 1_000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            max_transaction_lifetime: 3_600,
            deferred_trx_expiration_window: 600,
            max_transaction_delay: 3_888_000,
            max_inline_action_size: 524_288,
            max_inline_action_depth: 6,
            max_authority_depth: 6,
            max_action_return_value_size: 256,
        },
        chain_id: *spec.network.chain_id.as_bytes(),
        wasm_configuration: StateWasmConfig {
            max_mutable_global_bytes: 1024,
            max_table_elements: 1024,
            max_section_elements: 8192,
            max_linear_memory_init: 65536,
            max_func_local_bytes: 8192,
            max_nested_structures: 1024,
            max_symbol_bytes: 8192,
            max_module_bytes: 20 * 1024 * 1024,
            max_code_bytes: 20 * 1024 * 1024,
            max_pages: 528,
            max_call_depth: 251,
        },
        ..GlobalPropertyRow::default()
    })
    .unwrap();
    blk.put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
        .unwrap();
    blk.put_protocol_state(&ProtocolStateRow {
        activated_protocol_features: activated
            .iter()
            .map(|d| ActivatedProtocolFeature {
                feature_digest: *d.as_bytes(),
                activation_block_num: 1,
            })
            .collect(),
        preactivated_protocol_features: vec![],
        whitelisted_intrinsics: vec![],
        num_supported_key_types: 3,
    })
    .unwrap();
    blk.put_resource_limits_config(&ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: 20_000,
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        net_limit_parameters: ElasticLimitParameters {
            target: 104_857,
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        account_cpu_usage_average_window: 172_800,
        account_net_usage_average_window: 172_800,
    })
    .unwrap();
    blk.put_resource_limits_state(&ResourceLimitsStateRow {
        average_block_net_usage: UsageAccumulator::default(),
        average_block_cpu_usage: UsageAccumulator::default(),
        pending_net_usage: 0,
        pending_cpu_usage: 0,
        total_net_weight: 0,
        total_cpu_weight: 0,
        total_ram_bytes: 0,
        virtual_net_limit: 1_048_576,
        virtual_cpu_limit: 200_000,
    })
    .unwrap();
    blk.record_block_summary(genesis_block_num, *genesis_id.as_bytes())
        .unwrap();

    for (acct, pk, priv_flag) in [
        (EOSIO_ACCOUNT, prod_sk.public_key(), ACCOUNT_FLAG_PRIVILEGED),
        (well_known_name("eosio.prods"), prod_sk.public_key(), 0),
        (prod_name, prod_sk.public_key(), 0),
        (user_name, user_sk.public_key(), 0),
    ] {
        blk.put_account(&AccountRow {
            name: acct.as_u64(),
            creation_date: genesis_slot.as_u32(),
            abi: vec![],
        })
        .unwrap();
        blk.put_account_metadata(&AccountMetadataRow {
            name: acct.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: priv_flag,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
        blk.put_resource_limits(&ResourceLimitsRow {
            owner: acct.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
        blk.put_resource_usage(&ResourceUsageRow {
            owner: acct.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();
        let auth = single_key_auth(pk);
        put_chain_permission(
            &mut blk,
            &ChainPermissionRow {
                parent: 0,
                owner: acct.as_u64(),
                name: well_known_name("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut blk,
            &ChainPermissionRow {
                parent: well_known_name("owner").as_u64(),
                owner: acct.as_u64(),
                name: well_known_name("active").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth,
            },
        )
        .unwrap();
    }

    blk.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bs_bytes)
        .unwrap();
    blk.commit_block(genesis_block_num, genesis_id).unwrap();
    state.commit_irreversible(genesis_block_num).unwrap();

    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state)
        .expect("init fixture controller");
    let raw_bs = ctrl.encode_v8_block_state_bytes().unwrap();
    ctrl.state_mut().set_block_state_raw(raw_bs).unwrap();
    let snapshot_path = tmp_dir.join("fixture-savanna-v8.bin");
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    TestnetFixture {
        spec,
        snapshot_path,
        genesis_block_num,
        genesis_slot,
        genesis_id,
        prod_sk,
        user_sk,
        fin_sks,
        fin_policy,
    }
}

fn build_setcode_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    account: Name,
    wasm: &[u8],
    signer: &PrivateKey,
) -> PackedTransaction {
    let head_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();
    let mut header = TransactionHeader {
        expiration: head_sec + 300,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&ref_block_id);

    let mut data = FcWriter::new();
    account.fc_encode(&mut data).unwrap();
    0u8.fc_encode(&mut data).unwrap(); // vmtype
    0u8.fc_encode(&mut data).unwrap(); // vmversion
    wasm.to_vec().fc_encode(&mut data).unwrap();

    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("setcode"),
            authorization: vec![PermissionLevel {
                actor: account,
                permission: well_known_name("active"),
            }],
            data: data.into_bytes(),
        }],
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = signer.sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn build_ping_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    contract: Name,
    actor: Name,
    payload: &[u8],
    signer: &PrivateKey,
) -> PackedTransaction {
    let head_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();
    let mut header = TransactionHeader {
        expiration: head_sec + 300,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&ref_block_id);

    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions: vec![Action {
            account: contract,
            name: well_known_name("ping"),
            authorization: vec![PermissionLevel {
                actor,
                permission: well_known_name("active"),
            }],
            data: payload.to_vec(),
        }],
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = signer.sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn node_runtime_cfg(
    spec: &ChainSpec,
    snapshot_path: &Path,
    data_dir: PathBuf,
    engine: ExecutionTier,
) -> NodeRuntimeConfig {
    NodeRuntimeConfig {
        spec: spec.clone(),
        chain_id: spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(snapshot_path.display().to_string()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        data_dir,
        redb_path: None,
        mdbx_path: None,
        engine,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: None,
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: false,
        ship_retain_blocks: 64,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(10),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 32,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
    }
}

fn load_controller_from_snapshot(
    spec: &ChainSpec,
    snapshot_path: &Path,
    tier: ExecutionTier,
    cache_dir: Option<PathBuf>,
) -> SavannaChainController<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(snapshot_path))
        .expect("load fixture snapshot");
    SavannaChainController::from_chain_state_with_tier_and_cache_dir(
        spec.clone(),
        state,
        tier,
        cache_dir,
    )
    .expect("construct controller")
}

#[tokio::test]
async fn tiered_engine_config_parses_and_runs_full_production_and_apply_with_aclr_cache_dir() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Verify TOML config parsing + option resolution for `engine = "tiered"`.
    let toml_doc = r#"
[chain]
spec = "specs/telos-testnet.toml"

[node]
engine = "tiered"
"#;
    let parsed_cfg = NodeConfigFile::from_toml_str(toml_doc).expect("parse tiered TOML");
    let resolved = resolve_run_options(Some(parsed_cfg), RunCliOverrides::default())
        .expect("resolve tiered options");
    assert_eq!(resolved.engine, ConfigEngine::Tiered);
    let tier: ExecutionTier = resolved.engine.into();
    assert_eq!(tier, ExecutionTier::Tiered);
    assert_eq!(tier.as_str(), "tiered");

    // 2. Boot Producer + Peer NodeRuntimes under `ExecutionTier::Tiered`, verify automatic
    //    `<data_dir>/cranelift-cache` creation, deploy & execute a WASM contract across produced
    //    and applied blocks, and confirm byte-exact parity against a `Wasmi` oracle.
    let fx = build_testnet_fixture(tmp.path(), 0x41);
    let prod_data_dir = tmp.path().join("producer-tiered");
    let peer_data_dir = tmp.path().join("peer-tiered");

    let producer = NodeRuntime::start_with_producer(
        node_runtime_cfg(&fx.spec, &fx.snapshot_path, prod_data_dir.clone(), tier),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![format_ecdsa_provider(&fx.prod_sk)],
            allow_non_durable_safety_store: true,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start tiered producer");

    let peer = NodeRuntime::start(node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        peer_data_dir.clone(),
        tier,
    ))
    .await
    .expect("start tiered peer");

    // Automatic `<data_dir>/cranelift-cache` `.aclr` disk cache directory MUST be wired on startup.
    assert!(
        prod_data_dir.join("cranelift-cache").is_dir(),
        "producer NodeRuntime with Tiered engine must initialize <data_dir>/cranelift-cache"
    );
    assert!(
        peer_data_dir.join("cranelift-cache").is_dir(),
        "peer NodeRuntime with Tiered engine must initialize <data_dir>/cranelift-cache"
    );

    // Block #101: deploy minimal WASM contract to `alice`.
    let deploy_tx = build_setcode_tx(
        &fx.spec,
        fx.genesis_id,
        fx.genesis_slot,
        n("alice"),
        MINIMAL_APPLY_WASM,
        &fx.user_sk,
    );
    producer
        .push_transaction(deploy_tx, false)
        .await
        .expect("queue setcode tx");
    let blk101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("block #101 produced");
    assert_eq!(blk101.detailed.outcome.block_num, fx.genesis_block_num + 1);
    assert_eq!(blk101.included_trx_ids.len(), 1);

    let peer_out_101 = peer
        .apply_raw_block(blk101.raw_signed_block.clone())
        .await
        .expect("peer apply #101");
    assert_eq!(peer_out_101.block_id, blk101.detailed.outcome.block_id);
    assert_eq!(
        peer_out_101.action_mroot,
        blk101.detailed.outcome.action_mroot
    );

    // Block #102: execute WASM contract action `alice::ping` under Tiered engine!
    let ping_tx = build_ping_tx(
        &fx.spec,
        blk101.detailed.outcome.block_id,
        blk101.detailed.outcome.slot,
        n("alice"),
        n("alice"),
        b"tiered-exec-payload",
        &fx.user_sk,
    );
    producer
        .push_transaction(ping_tx, false)
        .await
        .expect("queue ping tx");
    let blk102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("block #102 produced");
    assert_eq!(blk102.detailed.outcome.block_num, fx.genesis_block_num + 2);
    assert_eq!(blk102.included_trx_ids.len(), 1);

    let peer_out_102 = peer
        .apply_raw_block(blk102.raw_signed_block.clone())
        .await
        .expect("peer apply #102");
    assert_eq!(peer_out_102.block_id, blk102.detailed.outcome.block_id);
    assert_eq!(
        peer_out_102.action_mroot,
        blk102.detailed.outcome.action_mroot
    );

    // Cross-check both produced blocks against an independent `Wasmi` oracle controller!
    let mut wasmi_oracle =
        load_controller_from_snapshot(&fx.spec, &fx.snapshot_path, ExecutionTier::Wasmi, None);
    let w101 = wasmi_oracle
        .apply_block_detailed(&blk101.raw_signed_block)
        .expect("wasmi apply #101");
    let w102 = wasmi_oracle
        .apply_block_detailed(&blk102.raw_signed_block)
        .expect("wasmi apply #102");
    assert_eq!(
        w101.outcome.action_mroot,
        blk101.detailed.outcome.action_mroot
    );
    assert_eq!(
        w102.outcome.action_mroot,
        blk102.detailed.outcome.action_mroot
    );
    assert_eq!(w102.strong_digest, blk102.detailed.strong_digest);

    // If the out-of-process `antelope-cranelift-compiler` binary is built alongside test binaries,
    // verify the background tiered worker actually persists a verified `.aclr` artifact inside
    // `<data_dir>/cranelift-cache`.
    let oop_bin_name = format!(
        "antelope-cranelift-compiler{}",
        std::env::consts::EXE_SUFFIX
    );
    let has_oop_compiler = std::env::current_exe().ok().is_some_and(|exe| {
        exe.ancestors()
            .skip(1)
            .take(6)
            .any(|dir| dir.join(&oop_bin_name).is_file())
    });
    if has_oop_compiler {
        let cache_dir = prod_data_dir.join("cranelift-cache");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut found_aclr = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(entries) = std::fs::read_dir(&cache_dir)
                && entries.flatten().any(|e| {
                    e.path()
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("aclr"))
                })
            {
                found_aclr = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            found_aclr,
            "expected at least one verified `.aclr` artifact in {} when {oop_bin_name} is present",
            cache_dir.display()
        );
    }

    producer.wait_stopped().await.expect("stop producer");
    peer.wait_stopped().await.expect("stop peer");

    // 3. Also run real Telos Testnet golden blocks (#458,494,129 & #458,494,130, executing live
    //    `eosio` + `eosio.token` contracts) through NodeRuntime under `ExecutionTier::Tiered`.
    let root = workspace_root();
    let telos_spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
        .expect("load telos-testnet spec");
    let snap_path = root
        .join("crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz");
    let blocks_path = root.join(
        "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
    );
    let raw_blocks = read_blocks_file(&blocks_path).expect("read golden Telos blocks");
    let telos_data_dir = tmp.path().join("telos-tiered");
    let telos_node = NodeRuntime::start(node_runtime_cfg(
        &telos_spec,
        &snap_path,
        telos_data_dir.clone(),
        ExecutionTier::Tiered,
    ))
    .await
    .expect("start tiered Telos node");
    assert!(telos_data_dir.join("cranelift-cache").is_dir());
    for raw in &raw_blocks {
        telos_node
            .apply_raw_block(raw.clone())
            .await
            .expect("apply real Telos block under Tiered");
    }
    let head = telos_node.head_state().await.expect("telos head");
    assert_eq!(head.block_num, 458_494_130);
    telos_node.wait_stopped().await.expect("stop telos node");
}

#[tokio::test]
async fn node_runtime_verified_qc_proof_fast_path_and_fail_closed_tamper_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x52);

    // Producer holds block signing key + finalizer 0 key (votes locally on produced blocks);
    // Peer has no local finalizer keys so we deterministically feed identical BLS votes to both.
    let producer = NodeRuntime::start_with_producer(
        node_runtime_cfg(
            &fx.spec,
            &fx.snapshot_path,
            tmp.path().join("qc-producer"),
            ExecutionTier::Tiered,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![
                format_ecdsa_provider(&fx.prod_sk),
                format_bls_provider(&fx.fin_sks[0]),
            ],
            allow_non_durable_safety_store: true,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start qc producer");

    let peer = NodeRuntime::start(node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("qc-peer"),
        ExecutionTier::Tiered,
    ))
    .await
    .expect("start qc peer");

    // 1. Produce block #101 on Producer (finalizer 0 votes automatically locally) and apply on Peer.
    let blk101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("block #101 produced");
    let id101 = blk101.detailed.outcome.block_id;
    let strong_digest_101 = blk101.detailed.strong_digest;

    let peer101 = peer
        .apply_raw_block(blk101.raw_signed_block.clone())
        .await
        .expect("peer apply #101");
    assert_eq!(peer101.block_id, id101);

    // 2. Feed real multi-finalizer BLS12-381 strong votes (finalizers 0 & 1, meeting threshold 2/3)
    //    so BOTH Producer and Peer form an identical local Strong QC + VerifiedQcProof for #101!
    let vote0 = VoteMessage {
        block_id: id101,
        strong: true,
        finalizer_key: fx.fin_sks[0].public_key(),
        sig: bls_sign_vote(&fx.fin_sks[0], &strong_digest_101, true).unwrap(),
    };
    let vote1 = VoteMessage {
        block_id: id101,
        strong: true,
        finalizer_key: fx.fin_sks[1].public_key(),
        sig: bls_sign_vote(&fx.fin_sks[1], &strong_digest_101, true).unwrap(),
    };

    // Producer already cast vote0 locally when producing #101 (on its finalizer worker, like
    // Spring `async_voting`); vote1 completes Strong QC quorum!
    assert!(
        producer
            .wait_local_finalizer_idle(Duration::from_secs(10))
            .await
    );
    assert_eq!(
        producer
            .ingest_vote(finality_vote_to_wire(&vote1))
            .await
            .expect("producer ingest vote1"),
        ForkVoteOutcome::Accepted {
            block_num: 101,
            quorum_newly_met: true,
            strong_newly_met: true,
        }
    );

    // Peer ingests both vote0 and vote1 so Peer's SavannaForkTree holds the matching local proof!
    assert_eq!(
        peer.ingest_vote(finality_vote_to_wire(&vote0))
            .await
            .expect("peer ingest vote0"),
        ForkVoteOutcome::Accepted {
            block_num: 101,
            quorum_newly_met: false,
            strong_newly_met: false,
        }
    );
    assert_eq!(
        peer.ingest_vote(finality_vote_to_wire(&vote1))
            .await
            .expect("peer ingest vote1"),
        ForkVoteOutcome::Accepted {
            block_num: 101,
            quorum_newly_met: true,
            strong_newly_met: true,
        }
    );

    // 3. Producer produces block #102 — exercises `produce_block_in_writer` ->
    //    `best_qc_for_parent_with_proof` -> `ProduceBlockRequest { qc, qc_proof: Some(...) }` ->
    //    `verify_qc_with_proof` fast path!
    let blk102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102 with VerifiedQcProof")
        .expect("block #102 produced");
    assert!(blk102.detailed.qc_verified);
    let qc101 = extract_qc_from_signed_block(&blk102.signed_block)
        .expect("block #102 must carry Strong QC on #101");
    assert_eq!(qc101.block_num, 101);
    assert!(qc101.is_strong());

    // 4. ADVERSARIAL FAIL-CLOSED TESTS: craft tampered copies of block #102 with valid producer
    //    signature and valid header, altering ONLY the embedded QC, and submit to Peer WHILE Peer
    //    ALREADY holds a valid local `VerifiedQcProof` for block #101!
    let resign_with_tampered_qc =
        |mut sb: SignedBlock, mutate: &dyn Fn(&mut antelope_primitives::Qc)| {
            let mut found = false;
            for ext in &mut sb.block_extensions {
                if let Ok(BlockExtension::QuorumCertificate(mut qc_ext)) =
                    BlockExtension::from_extension(ext)
                {
                    mutate(&mut qc_ext.qc);
                    *ext = BlockExtension::QuorumCertificate(qc_ext)
                        .to_extension()
                        .unwrap();
                    found = true;
                }
            }
            assert!(found, "expected QuorumCertificateExtension on block #102");
            let block_id = sb.signed_header.header.block_id().unwrap();
            sb.signed_header.producer_signature = fx.prod_sk.sign_digest(&block_id).unwrap();
            sb.to_fc_bytes().unwrap()
        };

    // 4a. Flip 1 byte in aggregated BLS signature.
    let tampered_sig_block = resign_with_tampered_qc(blk102.signed_block.clone(), &|qc| {
        qc.active_policy_sig.sig.0[0] ^= 0x80;
    });
    assert!(
        peer.apply_raw_block(tampered_sig_block.clone())
            .await
            .is_err(),
        "peer MUST reject tampered QC signature even when a valid local VerifiedQcProof exists"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 101);

    // 4b. Alter voter bitset ({0,1} -> {0,2}) while keeping {0,1}'s BLS signature.
    let tampered_bits_block = resign_with_tampered_qc(blk102.signed_block.clone(), &|qc| {
        let bits = qc.active_policy_sig.strong_votes.as_mut().unwrap();
        bits.set(1, false);
        bits.set(2, true);
    });
    assert!(
        peer.apply_raw_block(tampered_bits_block.clone())
            .await
            .is_err(),
        "peer MUST reject tampered QC bitset even when a valid local VerifiedQcProof exists"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 101);

    // 4c. Direct controller fail-closed check: passing the VALID `VerifiedQcProof` of honest
    //     `qc101` alongside a tampered block OR tampered `ProduceBlockRequest.qc` MUST STILL FAIL!
    let mut agg101 =
        AggregatingQc::new(strong_digest_101, Arc::new(fx.fin_policy.clone()), None).unwrap();
    agg101.ingest_vote(&vote0).unwrap();
    agg101.ingest_vote(&vote1).unwrap();
    let (honest_qc101, honest_proof101) = agg101
        .get_best_qc_with_proof(101)
        .unwrap()
        .expect("honest qc+proof");
    assert_eq!(honest_qc101, qc101);

    let mut direct_ctrl = load_controller_from_snapshot(
        &fx.spec,
        &fx.snapshot_path,
        ExecutionTier::Tiered,
        Some(tmp.path().join("direct-cache")),
    );
    direct_ctrl
        .apply_block_detailed(&blk101.raw_signed_block)
        .expect("direct apply #101");
    assert!(
        direct_ctrl
            .apply_block_detailed_with_verified_qc(&tampered_sig_block, Some(&honest_proof101))
            .is_err(),
        "apply_block_detailed_with_verified_qc MUST fail closed when block QC differs from proof"
    );
    let mut tampered_qc = honest_qc101.clone();
    tampered_qc.active_policy_sig.sig.0[3] ^= 0xFF;
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(fx.prod_sk.clone());
    assert!(
        direct_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot::new(fx.genesis_slot.as_u32() + 2),
                    expected_producer: Some(n("proda")),
                    qc: Some(tampered_qc),
                    qc_proof: Some(honest_proof101.clone()),
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .is_err(),
        "produce_block MUST fail closed when tampered QC is paired with valid VerifiedQcProof"
    );
    // Honest block #102 with matching proof succeeds directly too!
    let direct_102 = direct_ctrl
        .apply_block_detailed_with_verified_qc(&blk102.raw_signed_block, Some(&honest_proof101))
        .expect("direct apply #102 with valid VerifiedQcProof");
    assert!(direct_102.qc_verified);
    assert_eq!(
        direct_102.outcome.block_id,
        blk102.detailed.outcome.block_id
    );

    // 5. Honest block #102 succeeds on Peer via `apply_block_in_writer` ->
    //    `matching_verified_qc_proof` -> `apply_block_detailed_with_verified_qc(..., Some(&proof))`!
    let peer102 = peer
        .apply_raw_block(blk102.raw_signed_block.clone())
        .await
        .expect("peer apply honest #102 via VerifiedQcProof fast-path");
    assert_eq!(peer102.block_num, 102);
    assert_eq!(peer102.block_id, blk102.detailed.outcome.block_id);

    // 6. Complete a second Strong QC on #102 and produce/apply #103 -> 2-chain LIB advances to #101!
    let id102 = blk102.detailed.outcome.block_id;
    let strong_digest_102 = blk102.detailed.strong_digest;
    let vote102_0 = VoteMessage {
        block_id: id102,
        strong: true,
        finalizer_key: fx.fin_sks[0].public_key(),
        sig: bls_sign_vote(&fx.fin_sks[0], &strong_digest_102, true).unwrap(),
    };
    let vote102_1 = VoteMessage {
        block_id: id102,
        strong: true,
        finalizer_key: fx.fin_sks[1].public_key(),
        sig: bls_sign_vote(&fx.fin_sks[1], &strong_digest_102, true).unwrap(),
    };
    producer
        .ingest_vote(finality_vote_to_wire(&vote102_1))
        .await
        .expect("producer ingest vote102_1");
    peer.ingest_vote(finality_vote_to_wire(&vote102_0))
        .await
        .expect("peer ingest vote102_0");
    peer.ingest_vote(finality_vote_to_wire(&vote102_1))
        .await
        .expect("peer ingest vote102_1");

    let blk103 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 3)))
        .await
        .expect("produce #103")
        .expect("block #103 produced");
    assert!(blk103.detailed.qc_verified);
    assert_eq!(blk103.detailed.outcome.last_irreversible_block_num, 101);

    let peer103 = peer
        .apply_raw_block(blk103.raw_signed_block.clone())
        .await
        .expect("peer apply #103 via VerifiedQcProof fast-path");
    assert_eq!(peer103.block_id, blk103.detailed.outcome.block_id);
    assert_eq!(peer103.last_irreversible_block_num, 101);

    producer.wait_stopped().await.expect("stop producer");
    peer.wait_stopped().await.expect("stop peer");
}

/// Fetches the Prometheus exposition of a runtime's monitor endpoint.
async fn scrape_metrics(addr: std::net::SocketAddr) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect monitor");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("send metrics request");
    let mut body = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut body))
        .await
        .expect("metrics response in time")
        .expect("read metrics response");
    String::from_utf8_lossy(&body).into_owned()
}

/// Value of one metric line (`name` including labels) in a Prometheus exposition.
fn metric_value(metrics: &str, name: &str) -> u64 {
    metrics
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix(' ')?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("metric {name} missing"))
}

/// Strong votes of finalizers 0 and 1 (threshold 2/3) on a produced block.
fn strong_votes_on(
    fx: &TestnetFixture,
    blk: &antelope_chain::ProducedBlockOutcome,
) -> [VoteMessage; 2] {
    let id = blk.detailed.outcome.block_id;
    let digest = blk.detailed.strong_digest;
    [0usize, 1].map(|i| VoteMessage {
        block_id: id,
        strong: true,
        finalizer_key: fx.fin_sks[i].public_key(),
        sig: bls_sign_vote(&fx.fin_sks[i], &digest, true).unwrap(),
    })
}

/// PRR-069: an `[ha_mesh]` standby whose local finalizer key is in a strong QC that is newer
/// than its in-memory safety info must fast-forward it without the closed signing gate. Before
/// the fix the fast-forward persist hit the gate and every such block apply failed after the
/// block was committed (no relay, peers blamed).
#[tokio::test]
async fn prr069_ha_standby_applies_blocks_whose_qc_needs_fsi_fast_forward() {
    use antelope_crypto::MeshIdentitySecret;
    use antelope_node::ha_mesh::{FsiSyncMode, HaMeshConfig, HaMeshPeerConfig, HaNodeRole};

    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x53);

    // The producer holds no finalizer key; the votes below are fed to it explicitly.
    let producer = NodeRuntime::start_with_producer(
        node_runtime_cfg(
            &fx.spec,
            &fx.snapshot_path,
            tmp.path().join("ha-producer"),
            ExecutionTier::Wasmi,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![format_ecdsa_provider(&fx.prod_sk)],
            allow_non_durable_safety_store: true,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start producer");

    // A standby that can never win an election: both mesh peers are unreachable, so its
    // signing gate stays closed for the whole test.
    let mesh_dir = tmp.path().join("mesh");
    std::fs::create_dir_all(&mesh_dir).unwrap();
    let own_key = MeshIdentitySecret::generate().unwrap();
    let own_key_file = mesh_dir.join("standby.key");
    std::fs::write(&own_key_file, own_key.to_prefixed_hex()).unwrap();
    let peer = |id: &str, role| HaMeshPeerConfig {
        id: id.to_owned(),
        address: "127.0.0.1:0".to_owned(),
        public_key: MeshIdentitySecret::generate()
            .unwrap()
            .public_key()
            .to_prefixed_hex(),
        role,
    };
    let safety_path = tmp.path().join("standby-safety.dat");
    let standby = NodeRuntime::start_with_producer(
        node_runtime_cfg(
            &fx.spec,
            &fx.snapshot_path,
            tmp.path().join("ha-standby"),
            ExecutionTier::Wasmi,
        ),
        ProducerNodeConfig {
            signature_providers: vec![format_bls_provider(&fx.fin_sks[0])],
            allow_non_durable_safety_store: true,
            safety_file: Some(safety_path.clone()),
            enable_production_loop: false,
            ha_mesh: Some(HaMeshConfig {
                enabled: true,
                cluster_id: "prr069".to_owned(),
                node_id: "standby".to_owned(),
                role: HaNodeRole::Producer,
                listen: "127.0.0.1:0".to_owned(),
                identity_key_file: own_key_file,
                state_file: mesh_dir.join("standby_state.dat"),
                safety_mirror_file: None,
                priority: 1,
                heartbeat_interval_ms: 50,
                lease_ttl_ms: 200,
                election_timeout_ms: 300,
                lease_safety_margin_ms: None,
                max_clock_drift_ppm: 1_000,
                fsi_sync_mode: FsiSyncMode::Quorum,
                fsi_sync_timeout_ms: 50,
                max_head_lag_ms: 5_000,
                allow_non_durable_state: true,
                threshold_bls_share_file: None,
                threshold_sign_timeout_ms: 50,
                threshold_cosign_wait_ms: None,
                chain_timing: None,
                max_future_vote_ms: 5_000,
                peers: vec![
                    peer("other-producer", HaNodeRole::Producer),
                    peer("witness", HaNodeRole::Witness),
                ],
            }),
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start ha standby");

    let slot = |offset: u32| Some(BlockSlot::new(fx.genesis_slot.as_u32() + offset));
    let mut produced = Vec::new();
    for offset in 1..=3u32 {
        let blk = producer
            .produce_block_for_slot(slot(offset))
            .await
            .expect("produce")
            .expect("block produced");
        // #103 carries a strong QC on #102 that contains the standby's key and is newer than
        // its safety info: the fast-forward the closed gate used to refuse.
        let applied = standby
            .apply_raw_block(blk.raw_signed_block.clone())
            .await
            .unwrap_or_else(|e| panic!("standby apply #{}: {e:#}", 100 + offset));
        assert_eq!(applied.block_id, blk.detailed.outcome.block_id);
        for vote in strong_votes_on(&fx, &blk) {
            producer
                .ingest_vote(finality_vote_to_wire(&vote))
                .await
                .expect("producer ingest vote");
        }
        produced.push(blk);
    }
    assert!(
        extract_qc_from_signed_block(&produced[2].signed_block)
            .is_some_and(|qc| qc.block_num == 102)
    );
    assert_eq!(standby.head_state().await.unwrap().block_num, 103);
    // Local finalizer work runs on the finalizer worker (PRR-069 phase 2).
    assert!(
        standby
            .wait_local_finalizer_idle(Duration::from_secs(10))
            .await
    );

    // The standby's safety file advanced to the QC (lock #101, last vote #102) without a vote.
    let decoded = antelope_finality::decode_safety_file_v2(&std::fs::read(&safety_path).unwrap())
        .expect("decode standby safety file");
    let record = decoded
        .bls_records
        .get(&fx.fin_sks[0].public_key())
        .expect("fast-forwarded record");
    assert_eq!(
        record.last_vote.as_ref().unwrap().block_id,
        produced[1].detailed.outcome.block_id
    );
    assert_eq!(
        record.lock.as_ref().unwrap().block_id,
        produced[0].detailed.outcome.block_id
    );

    producer.wait_stopped().await.expect("stop producer");
    standby.wait_stopped().await.expect("stop standby");
}

/// PRR-069 reply-then-vote: a produced block is returned (and broadcast) even when the local
/// finalizer vote on it fails, and voting resumes once the safety store recovers. Before the
/// fix the vote error failed the production call after the block was committed, so the block
/// was never broadcast.
#[tokio::test]
async fn prr069_produced_block_is_broadcast_even_when_its_local_vote_fails() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x54);
    let safety_dir = tmp.path().join("fin-safety");
    std::fs::create_dir_all(&safety_dir).unwrap();

    let mut cfg = node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("vote-fail-producer"),
        ExecutionTier::Wasmi,
    );
    cfg.monitor_listen = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    let producer = NodeRuntime::start_with_producer(
        cfg,
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![
                format_ecdsa_provider(&fx.prod_sk),
                format_bls_provider(&fx.fin_sks[0]),
            ],
            allow_non_durable_safety_store: true,
            safety_file: Some(safety_dir.join("safety.dat")),
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start producer");
    let monitor = producer.monitor_local_addr().expect("monitor endpoint");

    // Make the safety file unwritable: its directory is replaced by a regular file.
    std::fs::remove_dir_all(&safety_dir).unwrap();
    std::fs::write(&safety_dir, b"not a directory").unwrap();

    let blk101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("a failed local vote must not fail block production")
        .expect("block #101 produced");
    assert_eq!(producer.head_state().await.unwrap().block_num, 101);
    // The vote on #101 runs on the finalizer worker after the reply (PRR-069 phase 2).
    assert!(
        producer
            .wait_local_finalizer_idle(Duration::from_secs(10))
            .await
    );
    let metrics = scrape_metrics(monitor).await;
    assert_eq!(
        metric_value(
            &metrics,
            "antelope_finalizer_vote_failures_total{kind=\"io\"}"
        ),
        1
    );
    assert_eq!(
        metric_value(&metrics, "antelope_savanna_votes_emitted_total"),
        0
    );

    // The store recovers: the next produced block is voted on again.
    std::fs::remove_file(&safety_dir).unwrap();
    let blk102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("block #102 produced");
    assert_eq!(
        blk102.signed_block.signed_header.header.previous,
        blk101.detailed.outcome.block_id
    );
    assert_eq!(producer.head_state().await.unwrap().block_num, 102);
    assert!(
        producer
            .wait_local_finalizer_idle(Duration::from_secs(10))
            .await
    );
    let metrics = scrape_metrics(monitor).await;
    assert_eq!(
        metric_value(&metrics, "antelope_savanna_votes_emitted_total"),
        1
    );
    assert_eq!(
        metric_value(
            &metrics,
            "antelope_finalizer_vote_failures_total{kind=\"io\"}"
        ),
        1
    );

    producer.wait_stopped().await.expect("stop producer");
}

/// PRR-069 reply-then-vote: when a graceful drain ends with the produced block (the last block
/// of the round), the producer must still vote on that block before the drain pauses its
/// finalizer, and the vote must be in `safety.dat`. Before the fix the vote was deferred past
/// the reply, by which time the drain had paused the finalizer, so the key cast no vote on the
/// round's last block.
#[tokio::test]
async fn prr069_draining_producer_still_votes_on_the_last_block_of_its_round() {
    use antelope_node::producer::{ProducerDrainRequest, ProducerDrainState};

    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x55);
    let safety_path = tmp.path().join("drain-safety.dat");

    let mut cfg = node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("drain-producer"),
        ExecutionTier::Wasmi,
    );
    cfg.monitor_listen = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    let producer = NodeRuntime::start_with_producer(
        cfg,
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![
                format_ecdsa_provider(&fx.prod_sk),
                format_bls_provider(&fx.fin_sks[0]),
            ],
            allow_non_durable_safety_store: true,
            safety_file: Some(safety_path.clone()),
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start producer");
    let monitor = producer.monitor_local_addr().expect("monitor endpoint");

    // 12-block rounds from slot 1000: slot 1007 (`(1007 + 1) % 12 == 0`) ends the round.
    let base = fx.genesis_slot.as_u32();
    let armed = producer
        .producer_drain_at(
            ProducerDrainRequest {
                min_quiet_seconds: Some(10),
                cancel: false,
            },
            Some(BlockSlot::new(base + 6)),
        )
        .await
        .expect("arm drain");
    assert_eq!(armed.state, ProducerDrainState::Armed);

    let blk101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(base + 6)))
        .await
        .expect("produce #101")
        .expect("block #101 produced");
    let blk102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(base + 7)))
        .await
        .expect("produce the last block of the round")
        .expect("block #102 produced");
    assert_eq!(
        blk102.signed_block.signed_header.header.previous,
        blk101.detailed.outcome.block_id
    );

    let status = producer
        .producer_drain_status_at(Some(BlockSlot::new(base + 8)))
        .await
        .expect("drain status");
    assert_eq!(status.state, ProducerDrainState::Exiting);
    assert!(status.finalizer_paused);

    // Both blocks were voted on, the round's last one included, and nothing hit the gate.
    let metrics = scrape_metrics(monitor).await;
    assert_eq!(
        metric_value(&metrics, "antelope_savanna_votes_emitted_total"),
        2,
        "the draining producer must vote on the last block of its round"
    );
    assert_eq!(
        metric_value(
            &metrics,
            "antelope_finalizer_vote_failures_total{kind=\"gate\"}"
        ),
        0
    );

    // The vote on the final block is in the safety file before the drain completes.
    let decoded = antelope_finality::decode_safety_file_v2(&std::fs::read(&safety_path).unwrap())
        .expect("decode producer safety file");
    let record = decoded
        .bls_records
        .get(&fx.fin_sks[0].public_key())
        .expect("producer finalizer record");
    assert_eq!(
        record.last_vote.as_ref().unwrap().block_id,
        blk102.detailed.outcome.block_id
    );

    tokio::time::timeout(Duration::from_secs(5), producer.wait_for_drain_exit())
        .await
        .expect("drain exit signalled")
        .expect("graceful drain resolves Ok");
    producer.shutdown();
    producer.wait_stopped().await.expect("stop producer");
}
