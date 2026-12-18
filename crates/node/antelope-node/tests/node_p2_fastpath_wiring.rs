//! End-to-end integration tests for Track P2 Wave 2 (`antelope-node` fast-path wiring):
//!
//! 1. **Remote QC Subset Proof Fast Path (`SavannaForkTree::matching_verified_qc_proof`):**
//!    - 21-finalizer (threshold = 15) policy with 18 cached local votes:
//!      - Fast Path 1 (`Exact`): identical 18-vote QC hits `QcProofMatchKind::Exact`.
//!      - Fast Path 2 (`SubsetVotes`): differing 15-of-21 strong subsets hit
//!        `QcProofMatchKind::SubsetVotes`.
//!      - Weak-from-Strong (`is_strong_met() == true` locally while `incoming_qc` is weak):
//!        hits `QcProofMatchKind::SubsetVotes`.
//!      - Missing voter, 1-bit signature tamper, bitset tamper, and strong/weak cross-kind
//!        tamper all fail closed (`None`).
//!    - Live `NodeRuntime` E2E confirming `qc_proof_subset_hits` increments on remote 15-of-21
//!      strong & weak-from-strong blocks and rejects tampered subset QCs fail-closed.
//! 2. **Off-Thread `PreRecoveryPool` + Mempool `PreRecoveredTx` Wiring (`NodeRuntime`):**
//!    - Empty 0-tx blocks skip `PreRecoveryPool` dispatch cleanly (`prerecover_block_empty_skips`).
//!    - `push_transaction` (async `NodeRuntimeHandle` + off-thread HTTP `/v1/chain/push_transaction`)
//!      pre-recovers signatures off the single-writer thread, caches `PreRecoveredTx` in
//!      `PendingTrxPool`, and feeds `produce_block_with_pre_recovered`.
//!    - Tampered/invalid transactions never panic during pre-recovery and return the **exact**
//!      canonical `ChainError` from the writer (parity-checked against direct controller oracle).
//!    - Multi-tx signed blocks (K1, R1, uncompressed + zlib-compressed) apply through
//!      `apply_raw_block` -> `PreRecoveryPool` -> `apply_block_detailed_with_hints` with
//!      bit-exact `block_id`, `action_mroot`, and state parity against an independent oracle.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    ExecutionTier, PreRecoveredTx, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_to_str, bls_secret_key_to_str,
    format_ecdsa_public_key,
};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    NextHeaderBuildInput, SavannaBlockHeaderState, SavannaBootstrapState, VoteIngestOutcome,
    VoteMessage, bls_sign_vote, verify_qc,
};
use antelope_node::http_api::format_wire_signature;
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::{
    ForkVoteOutcome, PendingTrxPool, ProducerNodeConfig, QcProofMatchKind, SavannaForkTree,
    extract_qc_from_signed_block, finality_vote_to_wire,
};
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, QuorumCertificateExtension, SavannaValidState, SignedBlock,
    SignedBlockHeader, SignedTransaction, TimingSpec, Transaction, TransactionHeader, VarUint32,
    WirePublicKey,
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
use reqwest::Client;
use serde_json::{Value, json};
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

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(29)
            .wrapping_add((i as u8).wrapping_mul(43))
            .wrapping_add(11);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-p2-fastpath-wiring-bls-{tag:0<32}");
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
            name: "p2-fastpath-testnet".to_owned(),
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

fn make_21_finalizer_policy() -> (Vec<BlsSecretKey>, FinalizerPolicy) {
    let sks: Vec<BlsSecretKey> = (0..21)
        .map(|i| deterministic_bls(&format!("bp21-fin-{i:02}")))
        .collect();
    let policy = FinalizerPolicy {
        generation: 1,
        threshold: 15, // 2/3 + 1 of 21 BPs (exact Alcor/Telos Savanna threshold)
        finalizers: sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("fin-{i:02}"),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };
    (sks, policy)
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
    genesis_slot: BlockSlot,
    prod_sk: PrivateKey,
    alice_sk: PrivateKey,
    bob_sk: PrivateKey,
    fin_sks: Vec<BlsSecretKey>,
    fin_policy: FinalizerPolicy,
}

fn build_testnet_fixture(tmp_dir: &Path, chain_tag: u8, num_finalizers: usize) -> TestnetFixture {
    let spec = make_spec(chain_tag);
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(1_000);
    let prod_name = n("proda");
    let alice_name = n("alice");
    let bob_name = n("bob");

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(22)).unwrap();
    let bob_sk = PrivateKey::from_r1_bytes(deterministic_scalar(33)).unwrap();
    let (fin_sks, fin_policy) = if num_finalizers == 21 {
        make_21_finalizer_policy()
    } else {
        let sks: Vec<BlsSecretKey> = (0..num_finalizers)
            .map(|i| deterministic_bls(&format!("small-fin-{i:02}")))
            .collect();
        let threshold = if num_finalizers <= 3 {
            2
        } else {
            ((num_finalizers * 2) / 3 + 1) as u64
        };
        let pol = FinalizerPolicy {
            generation: 1,
            threshold,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i:02}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };
        (sks, pol)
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
    let hs = SavannaBlockHeaderState::from_bootstrap(bootstrap.clone()).unwrap();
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
        (alice_name, alice_sk.public_key(), 0),
        (bob_name, bob_sk.public_key(), 0),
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
    let snapshot_path = tmp_dir.join(format!("fixture-p2-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    TestnetFixture {
        spec,
        snapshot_path,
        genesis_slot,
        prod_sk,
        alice_sk,
        bob_sk,
        fin_sks,
        fin_policy,
    }
}

fn node_runtime_cfg(
    spec: &ChainSpec,
    snapshot_path: &Path,
    data_dir: PathBuf,
    http_listen: Option<SocketAddr>,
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
        engine: ExecutionTier::Wasmi,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen,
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
) -> SavannaChainController<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(snapshot_path))
        .expect("load fixture snapshot");
    SavannaChainController::from_chain_state(spec.clone(), state).expect("construct controller")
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

#[allow(clippy::too_many_arguments)]
fn build_ping_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    contract: Name,
    actor: Name,
    payload: &[u8],
    signer: &PrivateKey,
    compression: CompressionType,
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
        compression,
    )
    .unwrap()
}

fn packed_tx_to_push_json(packed: &PackedTransaction) -> Value {
    let sigs: Vec<String> = packed
        .signatures
        .iter()
        .map(|s| format_wire_signature(s).expect("format wire sig"))
        .collect();
    let compression = match packed.compression {
        CompressionType::None => "none",
        CompressionType::Zlib => "zlib",
    };
    json!({
        "signatures": sigs,
        "compression": compression,
        "packed_context_free_data": hex::encode(&packed.packed_context_free_data),
        "packed_trx": hex::encode(&packed.packed_trx),
    })
}

fn build_qc_for_subset(
    policy: &FinalizerPolicy,
    block_num: u32,
    block_id: Checksum256,
    strong_digest: Checksum256,
    votes: &[(&BlsSecretKey, bool)],
) -> Qc {
    let mut agg =
        AggregatingQc::new(strong_digest, Arc::new(policy.clone()), None).expect("init agg");
    for &(sk, strong) in votes {
        let sig = bls_sign_vote(sk, &strong_digest, strong).expect("bls sign");
        let outcome = agg
            .ingest_vote(&VoteMessage {
                block_id,
                strong,
                finalizer_key: sk.public_key(),
                sig,
            })
            .expect("ingest vote");
        assert!(matches!(outcome, VoteIngestOutcome::Accepted { .. }));
    }
    agg.get_best_qc(block_num)
        .expect("get_best_qc")
        .expect("quorum met")
}

fn sign_empty_child_header(
    parent: &SavannaBlockHeaderState,
    slot: BlockSlot,
    sk: &PrivateKey,
    qc: Option<Qc>,
    valid: &SavannaValidState,
    timing: &TimingSpec,
) -> (SavannaBlockHeaderState, SavannaValidState, Vec<u8>) {
    let producer = parent
        .producer_for_block_at(slot, timing)
        .unwrap()
        .producer_name;
    let qc_claim = qc
        .as_ref()
        .map(|q| antelope_finality::QcClaim::from(q.to_qc_claim()))
        .unwrap_or_else(|| parent.latest_qc_claim());
    let f_mroot = parent.finality_mroot_claim_for(valid, qc_claim).unwrap();
    let applied = parent
        .build_next_header_state(
            NextHeaderBuildInput {
                timestamp: slot,
                producer,
                transaction_mroot: Checksum256::ZERO,
                qc_claim,
                finality_mroot_claim: f_mroot,
                new_protocol_feature_activations: Vec::new(),
                new_proposer_policy: None,
                new_finalizer_policy: None,
            },
            timing,
        )
        .unwrap();
    let sig = sk.sign_digest(&applied.block_id).unwrap();
    let mut block_extensions = Vec::new();
    if let Some(q) = qc {
        block_extensions.push(
            BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc: q }))
                .to_extension()
                .unwrap(),
        );
    }
    let sb = SignedBlock {
        signed_header: SignedBlockHeader {
            header: applied.state.header().clone(),
            producer_signature: sig,
        },
        transactions: Vec::new(),
        block_extensions,
    };
    let leaf = FinalityLeafNode {
        major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
        minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
        block_num: applied.block_num,
        timestamp: slot,
        parent_timestamp: parent.timestamp(),
        finality_digest: applied.strong_digest,
        action_mroot: Checksum256::ZERO,
    };
    let next_valid = valid
        .advance(parent.last_final_block_num(), applied.new_lib, &leaf)
        .unwrap();
    (applied.state, next_valid, sb.to_fc_bytes().unwrap())
}

// =============================================================================
// 1. SavannaForkTree 18-of-21 Subset Proof Fast Path (Strong, Weak-from-Strong, Tamper)
// =============================================================================

#[test]
fn fork_tree_subset_qc_proof_18_of_21_strong_weak_from_strong_and_tamper_fail_closed() {
    let timing = TimingSpec::ANTELOPE_500MS;
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x11)).unwrap();
    let prod_name = n("proda");
    let (fin_sks, fin_pol) = make_21_finalizer_policy();

    let schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![make_producer_auth(prod_name, prod_sk.public_key())],
    };
    let mut prev_id = [0u8; 32];
    prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
    let gen_fin_ext = FinalityExtension {
        qc_claim: QcClaim {
            block_num: 100,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: Some(FinalizerPolicy::default().create_diff(&fin_pol).unwrap()),
        new_proposer_policy_diff: None,
    };
    let gen_header = BlockHeader {
        timestamp: BlockSlot(100),
        producer: prod_name,
        confirmed: 0,
        previous: Checksum256(prev_id),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(gen_fin_ext)
                .to_extension()
                .unwrap(),
        ],
    };
    let gen_hs =
        SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
            .unwrap();
    let leaf = FinalityLeafNode {
        major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
        minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
        block_num: 100,
        timestamp: BlockSlot(100),
        parent_timestamp: BlockSlot(0),
        finality_digest: gen_hs.strong_digest(),
        action_mroot: Checksum256::ZERO,
    };
    let mut val_tree = IncrementalMerkleTree::default();
    val_tree.append(leaf.digest().unwrap());
    let gen_valid = SavannaValidState {
        validation_mroots: vec![val_tree.root()],
        validation_tree: val_tree,
    };

    let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
    let (hs101, valid101, raw101) =
        sign_empty_child_header(&gen_hs, BlockSlot(101), &prod_sk, None, &gen_valid, &timing);
    let id101 = hs101.block_id();
    let sd101 = hs101.strong_digest();
    tree.record_applied_block(hs101.clone(), valid101.clone(), raw101, None)
        .unwrap();

    // Cache 18 of 21 strong votes locally (`0..18`).
    for sk in &fin_sks[0..18] {
        let vote = VoteMessage {
            block_id: id101,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd101, true).unwrap(),
        };
        assert!(matches!(
            tree.ingest_vote(&vote).unwrap(),
            ForkVoteOutcome::Accepted { block_num: 101, .. }
        ));
    }

    let policies_101 = hs101.get_finalizer_policies(101).unwrap();

    // Case A: Exact 18-of-21 QC hits Fast Path 1 (`Exact`).
    let (local_18_qc, local_18_proof) = tree
        .best_qc_for_parent_with_proof(&id101)
        .expect("local 18-vote QC");
    let local_18_proof = local_18_proof.expect("local proof");
    let (exact_proof, exact_kind) = tree
        .matching_verified_qc_proof_with_kind(&id101, &local_18_qc)
        .expect("exact 18-vote QC must hit Fast Path 1");
    assert_eq!(exact_kind, QcProofMatchKind::Exact);
    assert_eq!(exact_proof, local_18_proof);

    // Case B: Different 15-of-21 Strong subset (`3..18`) hits Fast Path 2 (`SubsetVotes`)!
    let subset_votes_a: Vec<(&BlsSecretKey, bool)> =
        fin_sks[3..18].iter().map(|sk| (sk, true)).collect();
    let remote_15_qc_a = build_qc_for_subset(&fin_pol, 101, id101, sd101, &subset_votes_a);
    assert!(remote_15_qc_a.is_strong());
    assert_ne!(remote_15_qc_a, local_18_qc);
    verify_qc(&remote_15_qc_a, &policies_101)
        .expect("remote 15-of-21 QC is cryptographically valid");

    let (subset_proof_a, subset_kind_a) = tree
        .matching_verified_qc_proof_with_kind(&id101, &remote_15_qc_a)
        .expect("15-of-21 subset of 18 cached votes MUST hit Fast Path 2");
    assert_eq!(subset_kind_a, QcProofMatchKind::SubsetVotes);
    assert!(
        subset_proof_a
            .matches(&remote_15_qc_a, &policies_101)
            .unwrap()
    );
    assert_eq!(
        tree.matching_verified_qc_proof(&id101, &remote_15_qc_a),
        Some(subset_proof_a.clone())
    );

    // Second differing 15-of-21 subset (`0..7` + `10..18`) also hits Fast Path 2.
    let subset_votes_b: Vec<(&BlsSecretKey, bool)> = fin_sks[0..7]
        .iter()
        .chain(fin_sks[10..18].iter())
        .map(|sk| (sk, true))
        .collect();
    let remote_15_qc_b = build_qc_for_subset(&fin_pol, 101, id101, sd101, &subset_votes_b);
    let (subset_proof_b, subset_kind_b) = tree
        .matching_verified_qc_proof_with_kind(&id101, &remote_15_qc_b)
        .expect("second 15-of-21 subset MUST hit Fast Path 2");
    assert_eq!(subset_kind_b, QcProofMatchKind::SubsetVotes);
    assert!(
        subset_proof_b
            .matches(&remote_15_qc_b, &policies_101)
            .unwrap()
    );

    // Case C: Missing voter outside cached 18 (`5..20`, includes #18 & #19) -> fail-closed `None`.
    let missing_voter_votes: Vec<(&BlsSecretKey, bool)> =
        fin_sks[5..20].iter().map(|sk| (sk, true)).collect();
    let remote_missing_qc = build_qc_for_subset(&fin_pol, 101, id101, sd101, &missing_voter_votes);
    assert!(
        tree.matching_verified_qc_proof_with_kind(&id101, &remote_missing_qc)
            .is_none(),
        "QC containing uncached voter MUST return None (fail-closed fallback to full pairing)"
    );

    // Case D: Tampered 15-of-21 subset QC (1-bit signature flip + voter bitset swap) -> `None`!
    let mut tampered_sig = remote_15_qc_a.clone();
    tampered_sig.active_policy_sig.sig.0[0] ^= 0x01;
    assert!(
        tree.matching_verified_qc_proof_with_kind(&id101, &tampered_sig)
            .is_none(),
        "1-bit tampered signature on subset QC MUST fail closed to None"
    );

    let mut tampered_bits = remote_15_qc_a.clone();
    let bits = tampered_bits
        .active_policy_sig
        .strong_votes
        .as_mut()
        .unwrap();
    bits.set(3, false);
    bits.set(0, true); // still a valid cached voter, but mismatched signature!
    assert!(
        tree.matching_verified_qc_proof_with_kind(&id101, &tampered_bits)
            .is_none(),
        "tampered voter bitset on subset QC MUST fail closed to None"
    );

    // Case E: Weak-from-Strong (`is_strong_met() == true` locally, `incoming_qc.is_strong() == false`)!
    // Advance to block #102 and cache 15 strong votes (`0..15`, so `is_strong_met() == true`)
    // PLUS 3 weak votes (`15..18`).
    let (hs102, valid102, raw102) = sign_empty_child_header(
        &hs101,
        BlockSlot(102),
        &prod_sk,
        Some(remote_15_qc_a.clone()),
        &valid101,
        &timing,
    );
    let id102 = hs102.block_id();
    let sd102 = hs102.strong_digest();
    tree.record_applied_block_with_qc_proof(
        hs102.clone(),
        valid102,
        raw102,
        Some(&remote_15_qc_a),
        Some(&subset_proof_a),
    )
    .unwrap();

    for sk in &fin_sks[0..15] {
        let v = VoteMessage {
            block_id: id102,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd102, true).unwrap(),
        };
        assert!(matches!(
            tree.ingest_vote(&v).unwrap(),
            ForkVoteOutcome::Accepted { block_num: 102, .. }
        ));
    }
    for sk in &fin_sks[15..18] {
        let v = VoteMessage {
            block_id: id102,
            strong: false,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd102, false).unwrap(),
        };
        assert!(matches!(
            tree.ingest_vote(&v).unwrap(),
            ForkVoteOutcome::Accepted { block_num: 102, .. }
        ));
    }

    // Remote block carries a Weak QC (13 strong `2..15` + 2 weak `15..17` = weight 15, weak!)
    // while our local aggregator ALREADY met Strong quorum (`is_strong_met() == true`).
    let weak_subset_votes: Vec<(&BlsSecretKey, bool)> = fin_sks[2..15]
        .iter()
        .map(|sk| (sk, true))
        .chain(fin_sks[15..17].iter().map(|sk| (sk, false)))
        .collect();
    let remote_weak_qc = build_qc_for_subset(&fin_pol, 102, id102, sd102, &weak_subset_votes);
    assert!(!remote_weak_qc.is_strong(), "remote QC must be weak");
    let policies_102 = hs102.get_finalizer_policies(102).unwrap();
    verify_qc(&remote_weak_qc, &policies_102).expect("remote weak QC is valid");

    let (weak_proof, weak_kind) = tree
        .matching_verified_qc_proof_with_kind(&id102, &remote_weak_qc)
        .expect("weak QC from locally cached strong+weak votes MUST hit Fast Path 2");
    assert_eq!(weak_kind, QcProofMatchKind::SubsetVotes);
    assert!(weak_proof.matches(&remote_weak_qc, &policies_102).unwrap());

    // Cross-kind tamper: attempt to move cached strong voter #2 into `weak_votes` -> MUST fail closed!
    let mut cross_kind_qc = remote_weak_qc.clone();
    cross_kind_qc
        .active_policy_sig
        .strong_votes
        .as_mut()
        .unwrap()
        .set(2, false);
    cross_kind_qc
        .active_policy_sig
        .weak_votes
        .as_mut()
        .unwrap()
        .set(2, true);
    assert!(
        tree.matching_verified_qc_proof_with_kind(&id102, &cross_kind_qc)
            .is_none(),
        "mixing strong voter into weak bitset MUST fail closed to None"
    );
}

// =============================================================================
// 2. Live NodeRuntime E2E: Remote 15-of-21 Subset QC Fast Path & Fail-Closed Rejection
// =============================================================================

#[tokio::test]
async fn node_runtime_remote_subset_qc_fast_path_e2e_and_tamper_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x71, 21);

    let peer = NodeRuntime::start(node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("subset-qc-peer"),
        None,
    ))
    .await
    .expect("start peer runtime");

    // Independent remote producer controller (produces blocks carrying custom 15-of-21 subsets).
    let mut remote_ctrl = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    let mut remote_signer = LocalKeyStore::new();
    remote_signer.insert_block_key(fx.prod_sk.clone());

    // Block #101 (no QC yet).
    let blk101 = remote_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &remote_signer,
            None,
        )
        .expect("produce remote #101");
    let id101 = blk101.detailed.outcome.block_id;
    let sd101 = blk101.detailed.strong_digest;
    peer.apply_raw_block(blk101.raw_signed_block.clone())
        .await
        .expect("peer apply #101");

    // Feed 18 of 21 strong votes (`0..18`) into Peer.
    for sk in &fx.fin_sks[0..18] {
        let vote = VoteMessage {
            block_id: id101,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd101, true).unwrap(),
        };
        let out = peer
            .ingest_vote(finality_vote_to_wire(&vote))
            .await
            .expect("peer ingest vote on #101");
        assert!(matches!(
            out,
            ForkVoteOutcome::Accepted { block_num: 101, .. }
        ));
    }

    // Remote producer builds block #102 carrying a DIFFERENT 15-of-21 Strong QC subset (`3..18`).
    let votes_101_subset: Vec<(&BlsSecretKey, bool)> =
        fx.fin_sks[3..18].iter().map(|sk| (sk, true)).collect();
    let qc101_subset = build_qc_for_subset(&fx.fin_policy, 101, id101, sd101, &votes_101_subset);
    assert!(qc101_subset.is_strong());

    let blk102 = remote_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 2),
                expected_producer: Some(n("proda")),
                qc: Some(qc101_subset.clone()),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &remote_signer,
            None,
        )
        .expect("produce remote #102 with 15-of-21 strong subset QC");
    let id102 = blk102.detailed.outcome.block_id;
    let sd102 = blk102.detailed.strong_digest;
    assert!(extract_qc_from_signed_block(&blk102.signed_block).is_some());

    let out102 = peer
        .apply_raw_block(blk102.raw_signed_block.clone())
        .await
        .expect("peer apply #102 via subset VerifiedQcProof fast path");
    assert_eq!(out102.block_id, id102);

    let stats_after_102 = peer.fast_path_stats();
    assert_eq!(
        stats_after_102.qc_proof_subset_hits, 1,
        "remote 15-of-21 strong QC subset MUST hit Fast Path 2 inside NodeRuntime"
    );
    assert_eq!(stats_after_102.qc_proof_misses, 0);

    // Feed 15 strong (`0..15`) + 3 weak (`15..18`) votes for #102 into Peer (so Peer is Strong).
    for sk in &fx.fin_sks[0..15] {
        let vote = VoteMessage {
            block_id: id102,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd102, true).unwrap(),
        };
        peer.ingest_vote(finality_vote_to_wire(&vote))
            .await
            .expect("peer ingest strong vote on #102");
    }
    for sk in &fx.fin_sks[15..18] {
        let vote = VoteMessage {
            block_id: id102,
            strong: false,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd102, false).unwrap(),
        };
        peer.ingest_vote(finality_vote_to_wire(&vote))
            .await
            .expect("peer ingest weak vote on #102");
    }

    // Remote producer builds block #103 carrying a Weak QC subset (`2..15` strong + `15..17` weak).
    let votes_102_weak: Vec<(&BlsSecretKey, bool)> = fx.fin_sks[2..15]
        .iter()
        .map(|sk| (sk, true))
        .chain(fx.fin_sks[15..17].iter().map(|sk| (sk, false)))
        .collect();
    let qc102_weak = build_qc_for_subset(&fx.fin_policy, 102, id102, sd102, &votes_102_weak);
    assert!(!qc102_weak.is_strong());

    let blk103 = remote_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 3),
                expected_producer: Some(n("proda")),
                qc: Some(qc102_weak),
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &remote_signer,
            None,
        )
        .expect("produce remote #103 with weak-from-strong subset QC");

    // Adversarial fail-closed checks BEFORE honest #103:
    // (a) Off-curve 1-bit flip (`sig.0[10] ^= 0x01`) -> rejected fail-closed at wire decode.
    // (b) Valid on-curve BLS12-381 G2 signature from a DIFFERENT block/subset (`qc101_subset`)
    //     substituted into #103's QC -> decodes cleanly, misses Fast Path 2 (`qc_proof_misses == 1`),
    //     and is rejected fail-closed by full BLS12-381 pairing!
    // (c) Swap a voter bitset (`2 -> 0`, both valid cached voters!) while keeping #103's signature
    //     -> decodes cleanly, misses Fast Path 2 (`qc_proof_misses == 2`), and is rejected fail-closed!
    let resign_with_qc_mutation = |mut sb: SignedBlock, mutate: &dyn Fn(&mut Qc)| -> Vec<u8> {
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
        assert!(found, "expected QuorumCertificate extension on block #103");
        let id = sb.signed_header.header.block_id().unwrap();
        sb.signed_header.producer_signature = fx.prod_sk.sign_digest(&id).unwrap();
        sb.to_fc_bytes().unwrap()
    };

    let off_curve_sig_raw = resign_with_qc_mutation(blk103.signed_block.clone(), &|qc| {
        qc.active_policy_sig.sig.0[10] ^= 0x01;
    });
    assert!(
        peer.apply_raw_block(off_curve_sig_raw).await.is_err(),
        "Peer MUST reject off-curve tampered subset QC signature fail-closed"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 102);

    let wrong_on_curve_sig_raw = resign_with_qc_mutation(blk103.signed_block.clone(), &|qc| {
        qc.active_policy_sig.sig = qc101_subset.active_policy_sig.sig;
    });
    assert!(
        peer.apply_raw_block(wrong_on_curve_sig_raw).await.is_err(),
        "Peer MUST reject forged on-curve G2 signature fail-closed"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 102);
    assert_eq!(peer.fast_path_stats().qc_proof_misses, 1);

    let tampered_bits_raw = resign_with_qc_mutation(blk103.signed_block.clone(), &|qc| {
        let strong = qc.active_policy_sig.strong_votes.as_mut().unwrap();
        strong.set(2, false);
        strong.set(0, true);
    });
    assert!(
        peer.apply_raw_block(tampered_bits_raw).await.is_err(),
        "Peer MUST reject tampered subset QC bitset fail-closed"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 102);
    assert_eq!(peer.fast_path_stats().qc_proof_misses, 2);

    // Honest #103 succeeds and hits Fast Path 2 (`qc_proof_subset_hits == 2`)!
    let out103 = peer
        .apply_raw_block(blk103.raw_signed_block.clone())
        .await
        .expect("peer apply honest #103 via weak-from-strong subset fast path");
    assert_eq!(out103.block_id, blk103.detailed.outcome.block_id);
    assert_eq!(out103.action_mroot, blk103.detailed.outcome.action_mroot);
    let stats_after_103 = peer.fast_path_stats();
    assert_eq!(stats_after_103.qc_proof_subset_hits, 2);
    assert_eq!(stats_after_103.qc_proof_misses, 2);

    // Cross-check bit-exact parity against independent oracle without hints.
    let mut oracle = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    for raw in [
        &blk101.raw_signed_block,
        &blk102.raw_signed_block,
        &blk103.raw_signed_block,
    ] {
        oracle
            .apply_block_detailed(raw)
            .expect("oracle apply block");
    }
    assert_eq!(oracle.head().block_id, out103.block_id);
    assert_eq!(
        oracle.head().last_irreversible_block_num,
        out103.last_irreversible_block_num
    );

    peer.wait_stopped().await.expect("clean peer shutdown");
}

// =============================================================================
// 3. NodeRuntime PreRecoveryPool E2E: Empty-Block Skip, Multi-Tx Block, PushTx, Mempool, Parity
// =============================================================================

#[tokio::test]
async fn node_runtime_pre_recovery_pool_multi_tx_block_push_tx_mempool_and_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0x82, 3);

    let producer = NodeRuntime::start_with_producer(
        node_runtime_cfg(
            &fx.spec,
            &fx.snapshot_path,
            tmp.path().join("p2-producer"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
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
    .expect("start producer runtime");
    let http_addr = producer.http_local_addr().expect("http addr");

    let peer = NodeRuntime::start(node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("p2-peer"),
        None,
    ))
    .await
    .expect("start peer runtime");

    // A. Empty 0-tx block #101 skips PreRecoveryPool cleanly (`prerecover_block_empty_skips == 1`).
    let blk101 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 1)))
        .await
        .expect("produce empty #101")
        .expect("block #101 produced");
    assert_eq!(blk101.detailed.outcome.transactions_applied, 0);

    let peer101 = peer
        .apply_raw_block(blk101.raw_signed_block.clone())
        .await
        .expect("peer apply empty #101");
    assert_eq!(peer101.block_id, blk101.detailed.outcome.block_id);
    let peer_stats_101 = peer.fast_path_stats();
    assert_eq!(
        peer_stats_101.prerecover_block_empty_skips, 1,
        "0-tx block MUST skip PreRecoveryPool dispatch"
    );
    assert_eq!(peer_stats_101.prerecover_block_dispatches, 0);

    // B. Push valid K1 `setcode` tx + test canonical error parity on invalid/tampered txs.
    let id101 = blk101.detailed.outcome.block_id;
    let slot101 = blk101.detailed.outcome.slot;

    // B1. Tampered unrecoverable K1 signature (corrupt recovery ID byte) -> fails pre-recovery
    //     silently (`None`), writer returns EXACT canonical ChainError matching direct oracle!
    let mut bad_sig_tx = build_setcode_tx(
        &fx.spec,
        id101,
        slot101,
        n("alice"),
        MINIMAL_APPLY_WASM,
        &fx.alice_sk,
    );
    if let antelope_primitives::WireSignature::K1(ref mut bytes) = bad_sig_tx.signatures[0] {
        bytes[0] = 0xFF; // invalid recovery ID
    }
    let mut err_oracle = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    err_oracle
        .apply_block_detailed(&blk101.raw_signed_block)
        .expect("oracle apply #101");
    let expected_bad_sig_err = err_oracle
        .push_transaction_speculative(&bad_sig_tx, false)
        .expect_err("oracle must reject corrupted K1 signature");
    let actual_bad_sig_err = producer
        .push_transaction(bad_sig_tx, false)
        .await
        .expect_err("NodeRuntime must reject corrupted K1 signature");
    assert_eq!(
        actual_bad_sig_err.to_string(),
        expected_bad_sig_err.to_string(),
        "corrupted-signature tx must return exact canonical ChainError"
    );
    assert_eq!(producer.fast_path_stats().prerecover_tx_misses, 1);
    assert_eq!(producer.mempool_len().await.unwrap(), 0);

    // B2. Valid K1 signature by WRONG key (`bob_sk` signing for `alice@active`) -> pre-recovery
    //     succeeds off-thread, writer authority check returns EXACT canonical ChainError!
    let wrong_auth_tx = build_setcode_tx(
        &fx.spec,
        id101,
        slot101,
        n("alice"),
        MINIMAL_APPLY_WASM,
        &fx.bob_sk,
    );
    let expected_wrong_auth_err = err_oracle
        .push_transaction_speculative(&wrong_auth_tx, false)
        .expect_err("oracle must reject wrong-authority tx");
    let actual_wrong_auth_err = producer
        .push_transaction(wrong_auth_tx, false)
        .await
        .expect_err("NodeRuntime must reject wrong-authority tx");
    assert_eq!(
        actual_wrong_auth_err.to_string(),
        expected_wrong_auth_err.to_string(),
        "wrong-authority tx must return exact canonical ChainError"
    );
    assert_eq!(producer.fast_path_stats().prerecover_tx_hits, 1);
    assert_eq!(producer.mempool_len().await.unwrap(), 0);

    // B3. Valid K1 `setcode` tx for `alice` -> pre-recovered off-thread, queued with cached hint!
    let deploy_tx = build_setcode_tx(
        &fx.spec,
        id101,
        slot101,
        n("alice"),
        MINIMAL_APPLY_WASM,
        &fx.alice_sk,
    );
    let deploy_trace = producer
        .push_transaction(deploy_tx, false)
        .await
        .expect("push valid K1 setcode tx");
    assert!(!deploy_trace.action_traces.is_empty());
    assert_eq!(producer.fast_path_stats().prerecover_tx_hits, 2);
    assert_eq!(producer.mempool_len().await.unwrap(), 1);

    // Produce block #102 from mempool -> supplies cached PreRecoveredTx into produce_block_with_pre_recovered!
    let blk102 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("block #102 produced");
    assert_eq!(blk102.included_trx_ids.len(), 1);
    assert_eq!(
        producer.fast_path_stats().prerecover_mempool_hints_supplied,
        1
    );

    // Peer applies block #102 -> dispatches to PreRecoveryPool and recovers 1 tx!
    let peer102 = peer
        .apply_raw_block(blk102.raw_signed_block.clone())
        .await
        .expect("peer apply #102");
    assert_eq!(peer102.block_id, blk102.detailed.outcome.block_id);
    assert_eq!(peer102.action_mroot, blk102.detailed.outcome.action_mroot);
    assert_eq!(peer.fast_path_stats().prerecover_block_dispatches, 1);
    assert_eq!(peer.fast_path_stats().prerecover_block_txs_recovered, 1);

    // C. Multi-tx block #103: push 4 txs via async NodeRuntimeHandle (K1 + R1 + Zlib) and 4 txs
    //    via off-thread HTTP POST `/v1/chain/push_transaction` (exercising `pre_recover_tx_sync`).
    let id102 = blk102.detailed.outcome.block_id;
    let slot102 = blk102.detailed.outcome.slot;
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let push_url = format!("http://{http_addr}/v1/chain/push_transaction");

    for i in 0u8..4 {
        let (actor, signer) = if i % 2 == 0 {
            (n("alice"), &fx.alice_sk) // K1
        } else {
            (n("bob"), &fx.bob_sk) // R1
        };
        let compression = if i == 3 {
            CompressionType::Zlib
        } else {
            CompressionType::None
        };
        let tx = build_ping_tx(
            &fx.spec,
            id102,
            slot102,
            n("alice"),
            actor,
            format!("async-ping-{i}").as_bytes(),
            signer,
            compression,
        );
        producer
            .push_transaction(tx, false)
            .await
            .expect("push async ping tx");
    }

    for i in 4u8..8 {
        let (actor, signer) = if i % 2 == 0 {
            (n("alice"), &fx.alice_sk) // K1
        } else {
            (n("bob"), &fx.bob_sk) // R1
        };
        let tx = build_ping_tx(
            &fx.spec,
            id102,
            slot102,
            n("alice"),
            actor,
            format!("http-ping-{i}").as_bytes(),
            signer,
            CompressionType::None,
        );
        let resp = http
            .post(&push_url)
            .json(&packed_tx_to_push_json(&tx))
            .send()
            .await
            .expect("http push_transaction request");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::ACCEPTED,
            "HTTP push_transaction failed: {}",
            resp.text().await.unwrap_or_default()
        );
        let body: Value = resp.json().await.expect("http push_transaction json");
        assert!(body["transaction_id"].as_str().is_some());
    }

    assert_eq!(producer.mempool_len().await.unwrap(), 8);
    assert_eq!(
        producer.fast_path_stats().prerecover_tx_hits,
        10, // 1 wrong-auth + 1 setcode + 4 async + 4 HTTP
        "all 8 valid signed txs (async + HTTP) must pre-recover off-thread"
    );

    // Produce multi-tx block #103 containing all 8 transactions via `produce_block_with_pre_recovered`!
    let blk103 = producer
        .produce_block_for_slot(Some(BlockSlot::new(fx.genesis_slot.as_u32() + 3)))
        .await
        .expect("produce multi-tx #103")
        .expect("block #103 produced");
    assert_eq!(blk103.included_trx_ids.len(), 8);
    assert_eq!(blk103.detailed.outcome.transactions_applied, 8);
    assert_eq!(producer.mempool_len().await.unwrap(), 0);
    assert_eq!(
        producer.fast_path_stats().prerecover_mempool_hints_supplied,
        9, // 1 from #102 + 8 from #103
        "mempool must supply all 8 cached PreRecoveredTx hints into produce_block_with_pre_recovered"
    );

    // Peer applies multi-tx block #103 via off-thread PreRecoveryPool -> apply_block_detailed_with_hints!
    let peer103 = peer
        .apply_raw_block(blk103.raw_signed_block.clone())
        .await
        .expect("peer apply multi-tx #103");
    assert_eq!(peer103.block_num, 103);
    assert_eq!(peer103.block_id, blk103.detailed.outcome.block_id);
    assert_eq!(peer103.action_mroot, blk103.detailed.outcome.action_mroot);
    assert_eq!(peer103.transactions_applied, 8);

    let peer_stats_103 = peer.fast_path_stats();
    assert_eq!(peer_stats_103.prerecover_block_empty_skips, 1);
    assert_eq!(peer_stats_103.prerecover_block_dispatches, 2);
    assert_eq!(peer_stats_103.prerecover_block_txs_recovered, 9);

    // D. Malformed raw block bytes never panic during pre-recovery and fail cleanly in writer.
    assert!(
        peer.apply_raw_block(vec![0xFF, 0x00, 0xAB, 0xCD])
            .await
            .is_err(),
        "malformed raw block must return Err without panicking"
    );
    assert_eq!(peer.head_state().await.unwrap().block_num, 103);

    // E. Bit-exact state & `action_mroot` parity against independent SavannaChainController oracle
    //    applying the exact same blocks synchronously with ZERO fast-path hints!
    let mut oracle = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    let o101 = oracle
        .apply_block_detailed(&blk101.raw_signed_block)
        .expect("oracle #101");
    let o102 = oracle
        .apply_block_detailed(&blk102.raw_signed_block)
        .expect("oracle #102");
    let o103 = oracle
        .apply_block_detailed(&blk103.raw_signed_block)
        .expect("oracle #103");

    assert_eq!(o101.outcome.block_id, peer101.block_id);
    assert_eq!(o101.outcome.action_mroot, peer101.action_mroot);
    assert_eq!(o102.outcome.block_id, peer102.block_id);
    assert_eq!(o102.outcome.action_mroot, peer102.action_mroot);
    assert_eq!(o103.outcome.block_id, peer103.block_id);
    assert_eq!(o103.outcome.action_mroot, peer103.action_mroot);
    assert_eq!(o103.outcome.transactions_applied, 8);
    assert_eq!(o103.strong_digest, blk103.detailed.strong_digest);

    // F. Clean shutdown joins all PreRecoveryPool threads cleanly.
    producer
        .wait_stopped()
        .await
        .expect("clean producer shutdown");
    peer.wait_stopped().await.expect("clean peer shutdown");
}

// =============================================================================
// 4. PendingTrxPool PreRecoveredTx Caching & Fail-Closed Mismatch Discard
// =============================================================================

#[test]
fn mempool_retains_pre_recovered_hints_and_discards_mismatched_hints_fail_closed() {
    let spec = make_spec(0x93);
    let sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x44)).unwrap();
    let ref_id = Checksum256::from_bytes([0x33; 32]);
    let ref_slot = BlockSlot::new(1_000);
    let now_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();

    let tx1 = build_ping_tx(
        &spec,
        ref_id,
        ref_slot,
        n("alice"),
        n("alice"),
        b"tx-1",
        &sk,
        CompressionType::None,
    );
    let tx2 = build_ping_tx(
        &spec,
        ref_id,
        ref_slot,
        n("alice"),
        n("alice"),
        b"tx-2",
        &sk,
        CompressionType::None,
    );
    let tx3 = build_ping_tx(
        &spec,
        ref_id,
        ref_slot,
        n("alice"),
        n("alice"),
        b"tx-3",
        &sk,
        CompressionType::None,
    );

    let pre1 = PreRecoveredTx::recover(spec.network.chain_id, &spec, &tx1).expect("recover tx1");

    let mut pool = PendingTrxPool::new(16, 1024 * 1024);
    let id1 = pool
        .insert_with_pre_recovered(tx1.clone(), Some(pre1.clone()), now_sec)
        .unwrap()
        .expect("queued tx1");
    let id2 = pool
        .insert(tx2.clone(), now_sec)
        .unwrap()
        .expect("queued tx2");
    // Deliberately pair tx3 with tx1's PreRecoveredTx -> must be discarded fail-closed while tx3
    // still queues cleanly via synchronous unpack!
    let id3 = pool
        .insert_with_pre_recovered(tx3.clone(), Some(pre1.clone()), now_sec)
        .unwrap()
        .expect("queued tx3");
    assert_ne!(id1, id2);
    assert_ne!(id2, id3);
    assert_ne!(id1, id3);

    let (candidates, hints) = pool.snapshot_candidates_with_pre_recovered(16, now_sec);
    assert_eq!(candidates, vec![tx1, tx2, tx3]);
    assert_eq!(
        hints.len(),
        1,
        "only matching PreRecoveredTx hint should be retained; mismatched hint must be discarded"
    );
    assert_eq!(hints[0], pre1);
}

// =============================================================================
// 5. Fork-Switch Replay (`qc_proof` + `PreRecoveredBlock`) & Live Loopback P2P Sync
// =============================================================================

#[tokio::test]
async fn node_runtime_fork_switch_preserves_qc_proof_and_p2p_sync_pre_recovers() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_testnet_fixture(tmp.path(), 0xA4, 3);

    // Part A: Fork switch on `peer` where competing branch carries a transaction + a subset QC
    // (2-of-3 subset out of 3 cached local votes) -> verifies `apply_block_in_writer` fork-switch
    // path preserves `qc_proof` (`qc_proof_subset_hits >= 1`) and `PreRecoveredBlock`!
    let mut branch_a = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    let mut branch_b = load_controller_from_snapshot(&fx.spec, &fx.snapshot_path);
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(fx.prod_sk.clone());

    let blk101a = branch_a
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 1),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce 101a");

    // Competing fork branch B starts at slot +2 with a signed `setcode` tx, then #102b carries
    // a 2-of-3 Strong QC subset (`fin_sks[1..3]`) while Peer caches all 3 votes (`0..3`)!
    let genesis_id = branch_b.head().block_id;
    let deploy_b = build_setcode_tx(
        &fx.spec,
        genesis_id,
        fx.genesis_slot,
        n("alice"),
        MINIMAL_APPLY_WASM,
        &fx.alice_sk,
    );
    let blk101b = branch_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 2),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![deploy_b],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce 101b");
    let id101b = blk101b.detailed.outcome.block_id;
    let sd101b = blk101b.detailed.strong_digest;

    let qc101b_subset = build_qc_for_subset(
        &fx.fin_policy,
        101,
        id101b,
        sd101b,
        &[(&fx.fin_sks[1], true), (&fx.fin_sks[2], true)],
    );
    let ping_b = build_ping_tx(
        &fx.spec,
        id101b,
        blk101b.detailed.outcome.slot,
        n("alice"),
        n("alice"),
        b"fork-b-ping",
        &fx.alice_sk,
        CompressionType::None,
    );
    let blk102b = branch_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(fx.genesis_slot.as_u32() + 3),
                expected_producer: Some(n("proda")),
                qc: Some(qc101b_subset),
                qc_proof: None,
                candidate_transactions: vec![ping_b],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce 102b");

    // Start producer-serving peer (also enables P2P listener for Part B!).
    let mut peer_cfg = node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("fork-peer"),
        None,
    );
    peer_cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let peer = NodeRuntime::start(peer_cfg).await.expect("start fork peer");
    let peer_p2p_addr = peer.p2p_local_addr().expect("peer p2p addr");

    // Apply 101a (canonical head = 101a), then buffer all 3 votes for 101b BEFORE 101b arrives!
    peer.apply_raw_block(blk101a.raw_signed_block.clone())
        .await
        .expect("apply 101a");
    for sk in &fx.fin_sks {
        let v = VoteMessage {
            block_id: id101b,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &sd101b, true).unwrap(),
        };
        assert_eq!(
            peer.ingest_vote(finality_vote_to_wire(&v)).await.unwrap(),
            ForkVoteOutcome::Buffered
        );
    }

    // Apply 101b -> triggers fork switch from 101a to 101b (slot 1002 > 1001) + drains 3 votes!
    let out101b = peer
        .apply_raw_block(blk101b.raw_signed_block.clone())
        .await
        .expect("fork switch to 101b");
    assert_eq!(out101b.block_id, id101b);
    assert_eq!(out101b.transactions_applied, 1);

    // Apply 102b carrying 2-of-3 subset QC (while 3 votes are cached on 101b) + 1 signed tx!
    let out102b = peer
        .apply_raw_block(blk102b.raw_signed_block.clone())
        .await
        .expect("apply 102b via subset QC + PreRecoveryPool");
    assert_eq!(out102b.block_id, blk102b.detailed.outcome.block_id);
    assert_eq!(out102b.action_mroot, blk102b.detailed.outcome.action_mroot);
    assert_eq!(out102b.transactions_applied, 1);
    let peer_stats = peer.fast_path_stats();
    assert_eq!(peer_stats.qc_proof_subset_hits, 1);
    assert_eq!(peer_stats.prerecover_block_dispatches, 2);
    assert_eq!(peer_stats.prerecover_block_txs_recovered, 2);
    assert_eq!(peer_stats.prerecover_block_empty_skips, 1);

    // Part B: Outbound P2P follower syncs #101b & #102b directly over binary Antelope P2P
    // (`NetMessage::SignedBlock` -> `apply_raw_block_with_parsed`) and pre-recovers both!
    let mut follower_cfg = node_runtime_cfg(
        &fx.spec,
        &fx.snapshot_path,
        tmp.path().join("p2p-follower"),
        None,
    );
    follower_cfg.p2p_peers = vec![peer_p2p_addr.to_string()];
    let follower = NodeRuntime::start(follower_cfg)
        .await
        .expect("start p2p follower");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let h = follower.head_state().await.expect("follower head");
        if h.block_num >= 102 {
            assert_eq!(h.block_id, blk102b.detailed.outcome.block_id);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for P2P follower to sync #102b (head={h:?})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let follower_stats = follower.fast_path_stats();
    assert_eq!(
        follower_stats.prerecover_block_dispatches, 2,
        "outbound P2P sync must dispatch both non-empty synced blocks to PreRecoveryPool"
    );
    assert_eq!(follower_stats.prerecover_block_txs_recovered, 2);

    follower
        .wait_stopped()
        .await
        .expect("clean follower shutdown");
    peer.wait_stopped().await.expect("clean peer shutdown");
}
