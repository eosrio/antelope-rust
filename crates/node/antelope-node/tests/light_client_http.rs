//! End-to-end HTTP -> WASM Savanna light-client integration tests for `antelope-node`.
//!
//! Spins up real, mock-free [`NodeRuntime`] instances backed by [`HttpApiServer`],
//! [`RuntimeBlockProvider`], and [`SavannaChainController`], and feeds exact loopback HTTP JSON
//! responses directly into [`antelope_light_wasm::verifier::CoreSavannaLightClient`]:
//!
//! 1. Full multi-block live Savanna producer + BLS12-381 finalizer `NodeRuntime`:
//!    - `POST /v1/chain/get_block_header` (`include_extensions: false` and `true`)
//!    - `GET` & `POST /v1/chain/get_light_bootstrap` (default LIB preference, `blocks_behind_head`
//!      + earliest-cached clamping, specific block height/ID, unknown height -> `400`)
//!    - `POST /v1/chain/get_action_proof` (default index `0`, explicit `action_index`, lookup by
//!      `receipt_digest`, out-of-range index -> `400`, both-specified -> `400`, unknown digest -> `400`)
//!    - `CoreSavannaLightClient` (`from_bootstrap_json`, `apply_rpc_block_json`,
//!      `verify_finalized_action_proof`) end-to-end verification + tamper rejection
//!      (flipped `receipt_digest`, flipped `pre_validation_tree`, flipped Merkle sibling,
//!      and unfinalized block rejected when `require_finalized = true`).
//! 2. Canonical Savanna fork-switch eviction over HTTP (shorter strong-QC branch replacing
//!    longer uncertified branch evicts both higher-height and replaced same-height entries from
//!    `LightProofCache`, and the winning branch verifies end-to-end in `CoreSavannaLightClient`).
//! 3. Real Telos Testnet golden v8 snapshot `#458,494,128` + real signed Savanna blocks
//!    `#458,494,129` (`eosio::claimrewards` action receipts) and `#458,494,130` (21-finalizer
//!    BLS12-381 strong QC) verified end-to-end over HTTP into `CoreSavannaLightClient`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
    SavannaActionProof, SavannaBootstrapState, VoteMessage, bls_sign_vote,
};
use antelope_light_wasm::verifier::CoreSavannaLightClient;
use antelope_node::config::NodeStorageConfig;
use antelope_node::http_api::{ActionProofResponse, LightBootstrapResponse};
use antelope_node::node_runtime::{
    DEFAULT_LIGHT_PROOF_CACHE_BLOCKS, NodeRuntime, NodeRuntimeConfig,
};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::ProducerNodeConfig;
use antelope_node::replay::{ReplayBackendKind, read_blocks_file};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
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
            .wrapping_add(5);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-rust-p7-light-http-bls-{tag:0<32}");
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
            name: "p7-light-http-testnet".to_owned(),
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

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 0,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();

    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0); // latest_proposed_proposer_policy
    bs.write_u8(0); // latest_pending_proposer_policy
    bs.write_varuint32(0); // proposed_finalizer_policies
    bs.write_u8(0); // pending_finalizer_policy
    bs.write_u8(0); // latest_qc_claim_block_active_finalizer_policy
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1); // valid: Some
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct TestGenesis {
    genesis_block_num: u32,
    genesis_id: Checksum256,
    snapshot_path: PathBuf,
    controller_builder: Box<dyn Fn() -> SavannaChainController<MemBackend>>,
}

fn create_savanna_snapshot(
    tmp_dir: &Path,
    spec: ChainSpec,
    genesis_slot: BlockSlot,
    producers: Vec<ProducerAuthority>,
    active_finalizer_policy: FinalizerPolicy,
    accounts: Vec<(Name, WirePublicKey, bool)>,
) -> TestGenesis {
    let genesis_block_num = 100u32;
    let build_state = {
        let spec = spec.clone();
        let producers = producers.clone();
        let active_finalizer_policy = active_finalizer_policy.clone();
        let accounts = accounts.clone();
        move || -> (ChainState<MemBackend>, Checksum256) {
            let chain_id = spec.network.chain_id;
            let fin_policy_digest = active_finalizer_policy.digest().unwrap();
            let active_proposer_policy = ProposerPolicy {
                proposal_time: genesis_slot,
                proposer_schedule: ProducerAuthoritySchedule {
                    version: 1,
                    producers: producers.clone(),
                },
            };
            let mut prev_99 = [0u8; 32];
            prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
            let genesis_header = BlockHeader {
                timestamp: genesis_slot,
                producer: producers[0].producer_name,
                confirmed: 0,
                previous: Checksum256::from_bytes(prev_99),
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(FinalityExtension {
                        qc_claim: QcClaim {
                            block_num: genesis_block_num,
                            is_strong_qc: false,
                        },
                        new_finalizer_policy_diff: None,
                        new_proposer_policy_diff: None,
                    })
                    .to_extension()
                    .unwrap(),
                ],
            };
            let genesis_id = genesis_header.block_id().unwrap();
            let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
            let activated_set: BTreeSet<Checksum256> = ProtocolFeature::ALL
                .iter()
                .map(|f| f.default_digest())
                .collect();
            let bootstrap = SavannaBootstrapState {
                block_id: genesis_id,
                header: genesis_header,
                activated_protocol_features: activated_set,
                core,
                active_finalizer_policy: active_finalizer_policy.clone(),
                active_proposer_policy,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: vec![],
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: active_finalizer_policy.generation,
                last_pending_finalizer_policy_digest: fin_policy_digest,
                last_pending_finalizer_policy_start_timestamp: genesis_slot,
            };

            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
            state
                .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
                .unwrap();
            state
                .put_global_property(&GlobalPropertyRow {
                    proposed_schedule_block_num: None,
                    proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                        version: 1,
                        producers: vec![],
                    },
                    configuration: default_chain_config(),
                    chain_id: *chain_id.as_bytes(),
                    wasm_configuration: StateWasmConfig {
                        max_mutable_global_bytes: 1024,
                        max_table_elements: 1024,
                        max_section_elements: 8192,
                        max_linear_memory_init: 65_536,
                        max_func_local_bytes: 8192,
                        max_nested_structures: 1024,
                        max_symbol_bytes: 8192,
                        max_module_bytes: 20 * 1024 * 1024,
                        max_code_bytes: 20 * 1024 * 1024,
                        max_pages: 528,
                        max_call_depth: 251,
                    },
                })
                .unwrap();
            state
                .put_protocol_state(&ProtocolStateRow {
                    activated_protocol_features: ProtocolFeature::ALL
                        .iter()
                        .map(|f| ActivatedProtocolFeature {
                            feature_digest: *f.default_digest().as_bytes(),
                            activation_block_num: genesis_block_num,
                        })
                        .collect(),
                    preactivated_protocol_features: vec![],
                    whitelisted_intrinsics: vec![],
                    num_supported_key_types: 3,
                })
                .unwrap();
            state
                .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                    global_action_sequence: 1,
                })
                .unwrap();
            state
                .put_resource_limits_config(&ResourceLimitsConfigRow {
                    cpu_limit_parameters: ElasticLimitParameters {
                        target: 20_000 * 172_800,
                        max: 200_000 * 172_800,
                        periods: 172_800,
                        max_multiplier: 1000,
                        contract_rate: Ratio {
                            numerator: 99,
                            denominator: 100,
                        },
                        expand_rate: Ratio {
                            numerator: 1000,
                            denominator: 999,
                        },
                    },
                    net_limit_parameters: ElasticLimitParameters {
                        target: 104_857 * 172_800,
                        max: 1_048_576 * 172_800,
                        periods: 172_800,
                        max_multiplier: 1000,
                        contract_rate: Ratio {
                            numerator: 99,
                            denominator: 100,
                        },
                        expand_rate: Ratio {
                            numerator: 1000,
                            denominator: 999,
                        },
                    },
                    account_cpu_usage_average_window: 172_800,
                    account_net_usage_average_window: 172_800,
                })
                .unwrap();
            state
                .put_resource_limits_state(&ResourceLimitsStateRow {
                    average_block_net_usage: UsageAccumulator {
                        last_ordinal: genesis_block_num,
                        value_ex: 0,
                        consumed: 0,
                    },
                    average_block_cpu_usage: UsageAccumulator {
                        last_ordinal: genesis_block_num,
                        value_ex: 0,
                        consumed: 0,
                    },
                    pending_net_usage: 0,
                    pending_cpu_usage: 0,
                    total_net_weight: 1_000_000,
                    total_cpu_weight: 1_000_000,
                    total_ram_bytes: 64 * 1024 * 1024,
                    virtual_net_limit: 1_048_576 * 172_800,
                    virtual_cpu_limit: 200_000 * 172_800,
                })
                .unwrap();
            state
                .put_block_summary(
                    genesis_block_num as u16,
                    &BlockSummaryRow {
                        block_id: *genesis_id.as_bytes(),
                    },
                )
                .unwrap();
            for (acct, pk, priv_flag) in &accounts {
                seed_account(&mut state, *acct, pk, *priv_flag);
            }
            (state, genesis_id)
        }
    };

    let (state, genesis_id) = build_state();
    let mut ctrl =
        SavannaChainController::from_chain_state(spec.clone(), state).expect("init genesis ctrl");
    let bs = ctrl
        .encode_v8_block_state_bytes()
        .expect("encode v8 block_state");
    ctrl.state_mut()
        .set_block_state_raw(bs)
        .expect("set block_state raw");
    let snapshot_path = tmp_dir.join("genesis-savanna-v8.bin");
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export valid Savanna v8 snapshot");

    TestGenesis {
        genesis_block_num,
        genesis_id,
        snapshot_path,
        controller_builder: Box::new(move || {
            let (st, _) = build_state();
            SavannaChainController::from_chain_state(spec.clone(), st)
                .expect("init helper controller")
        }),
    }
}

fn mk_newaccount_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    creator: Name,
    new_account: Name,
    new_pk: WirePublicKey,
    signer: &PrivateKey,
) -> PackedTransaction {
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_account.fc_encode(&mut w).unwrap();
    single_key_auth(new_pk.clone()).fc_encode(&mut w).unwrap();
    single_key_auth(new_pk).fc_encode(&mut w).unwrap();
    mk_signed_tx(
        spec,
        ref_block_id,
        ref_slot,
        vec![Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: creator,
                permission: well_known_name("active"),
            }],
            data: w.into_bytes(),
        }],
        signer,
    )
}

fn mk_signed_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    actions: Vec<Action>,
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
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig: WireSignature = signer.sign_digest(&digest).expect("sign tx");
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack signed tx")
}

fn base_runtime_config(
    spec: &ChainSpec,
    snapshot_path: &Path,
    data_dir: PathBuf,
) -> NodeRuntimeConfig {
    NodeRuntimeConfig {
        spec: spec.clone(),
        chain_id: spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(snapshot_path.to_string_lossy().into_owned()),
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
        http_listen: Some(loopback_ephemeral()),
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
        sync_batch_size: 16,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
    }
}

#[tokio::test]
async fn live_http_endpoints_and_wasm_light_client_finalized_action_proof_e2e() {
    let tmp = TempDir::new().expect("temp dir");
    let spec = make_spec(0x71);
    let genesis_slot = BlockSlot::new(2_000);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(1)).unwrap();
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(2)).unwrap();
    let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(3)).unwrap();
    let fin_sks = [
        deterministic_bls("fin1"),
        deterministic_bls("fin2"),
        deterministic_bls("fin3"),
    ];

    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_sk.public_key(),
                weight: 1,
            }],
        }),
    }];
    let finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("fin{}", i + 1),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };

    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        finalizer_policy,
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let cfg = base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("node-data"));
    let mut prod_cfg = ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&prod_sk),
            format_bls_provider(&fin_sks[0]),
            format_bls_provider(&fin_sks[1]),
            format_bls_provider(&fin_sks[2]),
        ],
        safety_file: Some(tmp.path().join("safety.dat")),
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        vote_only_when_live: false,
        enable_stale_production: true,
        ..ProducerNodeConfig::default()
    };
    prod_cfg.start_paused = false;

    let handle = NodeRuntime::start_with_producer(cfg, prod_cfg)
        .await
        .expect("start live NodeRuntime with HTTP API");
    let http_addr = handle.http_local_addr().expect("http_local_addr");
    let base_url = format!("http://{http_addr}");
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    // 1. Immediately after startup (before any blocks produced), `GET /v1/chain/get_light_bootstrap`
    //    must already serve the startup-seeded genesis bootstrap (#100).
    let init_bs_resp = http
        .get(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .send()
        .await
        .expect("initial GET get_light_bootstrap");
    assert_eq!(init_bs_resp.status(), StatusCode::OK);
    let init_bs: LightBootstrapResponse = init_bs_resp.json().await.expect("decode init bootstrap");
    assert_eq!(init_bs.block_num, genesis.genesis_block_num);
    assert_eq!(init_bs.block_id, genesis.genesis_id);
    assert_eq!(init_bs.chain_id, spec.network.chain_id);
    assert_eq!(init_bs.timing_spec, spec.timing);

    // 2. Produce 5 consecutive real Savanna blocks (#101..=#105) with real signed transactions
    //    (real action_receipt_digests) and real 3-of-3 BLS12-381 strong QCs advancing LIB:
    //    - #101: 3 signed `eosio::newaccount` transactions -> 3 action receipts (finalized by #103)
    //    - #102: carries strong QC over #101 (certifies #101's `validation_mroot`)
    //    - #103: carries strong QC over #102 -> LIB advances to #101
    //    - #104: 2 signed `eosio::newaccount` transactions -> 2 action receipts (unfinalized at #105!)
    //    - #105: carries strong QC over #104 (certifies #104's `validation_mroot`), LIB = #103.
    let mut block_ids = vec![genesis.genesis_id];
    let mut b101_receipt_digests = Vec::new();
    let mut b104_receipt_digests = Vec::new();

    for offset in 1..=5u32 {
        let slot = BlockSlot::new(genesis_slot.as_u32() + offset);
        if offset == 1 {
            for acct_name in ["user1", "user2", "user3"] {
                let tx = mk_newaccount_tx(
                    &spec,
                    genesis.genesis_id,
                    genesis_slot,
                    EOSIO_ACCOUNT,
                    n(acct_name),
                    user_sk.public_key(),
                    &eosio_sk,
                );
                handle
                    .push_transaction(tx, false)
                    .await
                    .expect("queue tx for #101");
            }
        } else if offset == 4 {
            let ref_id = *block_ids.last().unwrap();
            let ref_slot = BlockSlot::new(genesis_slot.as_u32() + 3);
            for acct_name in ["user4", "user5"] {
                let tx = mk_newaccount_tx(
                    &spec,
                    ref_id,
                    ref_slot,
                    EOSIO_ACCOUNT,
                    n(acct_name),
                    user_sk.public_key(),
                    &eosio_sk,
                );
                handle
                    .push_transaction(tx, false)
                    .await
                    .expect("queue tx for #104");
            }
        }

        let produced = handle
            .produce_block_for_slot(Some(slot))
            .await
            .expect("produce_block_for_slot")
            .expect("block produced");
        assert_eq!(produced.detailed.outcome.block_num, 100 + offset);
        block_ids.push(produced.detailed.outcome.block_id);
        if offset == 1 {
            b101_receipt_digests = produced.detailed.action_receipt_digests.clone();
            assert!(
                b101_receipt_digests.len() >= 3,
                "expected >= 3 real action receipts in #101, got {}",
                b101_receipt_digests.len()
            );
        } else if offset == 4 {
            b104_receipt_digests = produced.detailed.action_receipt_digests.clone();
            assert!(
                b104_receipt_digests.len() >= 2,
                "expected >= 2 real action receipts in #104, got {}",
                b104_receipt_digests.len()
            );
        }
    }

    let final_head = handle.head_state().await.expect("head_state");
    assert_eq!(final_head.block_num, 105);
    assert_eq!(
        final_head.last_irreversible_block_num, 103,
        "2-chain Savanna BLS finality should advance LIB to #103 at head #105"
    );

    // 3. Test `POST /v1/chain/get_block_header` (`include_extensions: false` and `true`).
    let hdr_no_ext: Value = http
        .post(format!("{base_url}/v1/chain/get_block_header"))
        .json(&json!({ "block_num_or_id": 102, "include_extensions": false }))
        .send()
        .await
        .expect("get_block_header false")
        .json()
        .await
        .expect("json");
    assert_eq!(hdr_no_ext["block_num"], 102);
    assert_eq!(hdr_no_ext["id"], block_ids[2].to_string());
    assert!(hdr_no_ext.get("signed_block_header").is_some());
    assert!(
        hdr_no_ext.get("block_extensions").is_none(),
        "include_extensions=false must omit block_extensions"
    );

    let hdr_with_ext: Value = http
        .post(format!("{base_url}/v1/chain/get_block_header"))
        .json(&json!({
            "block_num_or_id": block_ids[2].to_string(),
            "include_extensions": true
        }))
        .send()
        .await
        .expect("get_block_header true")
        .json()
        .await
        .expect("json");
    assert_eq!(hdr_with_ext["block_num"], 102);
    assert_eq!(hdr_with_ext["id"], block_ids[2].to_string());
    let exts = hdr_with_ext["block_extensions"]
        .as_array()
        .expect("block_extensions array present");
    assert!(!exts.is_empty(), "block #102 must carry Savanna BLS QC ext");

    // 4. Test `GET` & `POST /v1/chain/get_light_bootstrap` (default, blocks_behind_head, height, unknown).
    let get_default: LightBootstrapResponse = http
        .get(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .send()
        .await
        .expect("GET default bootstrap")
        .json()
        .await
        .expect("json");
    assert_eq!(
        get_default.block_num, 103,
        "Default lookup must prefer cached LIB (#103) over head (#105)"
    );
    assert_eq!(get_default.block_id, block_ids[3]);

    let post_default: LightBootstrapResponse = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({}))
        .send()
        .await
        .expect("POST default bootstrap")
        .json()
        .await
        .expect("json");
    assert_eq!(post_default, get_default);

    let behind_2: LightBootstrapResponse = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "blocks_behind_head": 2 }))
        .send()
        .await
        .expect("POST blocks_behind_head=2")
        .json()
        .await
        .expect("json");
    assert_eq!(behind_2.block_num, 103);

    // Clamping: requesting 500 blocks behind head clamps cleanly to earliest cached (#100).
    let clamped_resp = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "blocks_behind_head": 500 }))
        .send()
        .await
        .expect("POST blocks_behind_head=500");
    assert_eq!(clamped_resp.status(), StatusCode::OK);
    let bootstrap_100_raw_json = clamped_resp.text().await.expect("raw bootstrap JSON");
    let bootstrap_100: LightBootstrapResponse =
        serde_json::from_str(&bootstrap_100_raw_json).expect("decode clamped bootstrap");
    assert_eq!(bootstrap_100.block_num, 100);
    assert_eq!(bootstrap_100.block_id, genesis.genesis_id);

    // Specific height & block ID lookups.
    let by_num: LightBootstrapResponse = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 101 }))
        .send()
        .await
        .expect("POST block 101")
        .json()
        .await
        .expect("json");
    assert_eq!(by_num.block_num, 101);
    assert_eq!(by_num.block_id, block_ids[1]);

    let by_id: LightBootstrapResponse = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": block_ids[4].to_string() }))
        .send()
        .await
        .expect("POST block id 104")
        .json()
        .await
        .expect("json");
    assert_eq!(by_id.block_num, 104);

    // Unknown height -> HTTP 400 (`unknown_block_exception`).
    let unknown_bs = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 999_999 }))
        .send()
        .await
        .expect("POST unknown height");
    assert_eq!(unknown_bs.status(), StatusCode::BAD_REQUEST);
    let unknown_bs_body: Value = unknown_bs.json().await.expect("error json");
    assert_eq!(unknown_bs_body["error"]["name"], "unknown_block_exception");

    // 5. Test `POST /v1/chain/get_action_proof` (default index, explicit index, receipt_digest, errors).
    let proof_101_default: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 101 }))
        .send()
        .await
        .expect("action proof default")
        .json()
        .await
        .expect("decode action proof");
    assert_eq!(proof_101_default.block_num, 101);
    assert_eq!(proof_101_default.leaf_index, 0);
    assert_eq!(proof_101_default.leaf_count, b101_receipt_digests.len());
    assert_eq!(proof_101_default.receipt_digest, b101_receipt_digests[0]);

    let target_idx = b101_receipt_digests.len() - 1;
    let proof_101_by_idx_resp = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 101, "action_index": target_idx }))
        .send()
        .await
        .expect("action proof by index");
    assert_eq!(proof_101_by_idx_resp.status(), StatusCode::OK);
    let proof_101_raw_json = proof_101_by_idx_resp.text().await.expect("proof text");
    let proof_101_by_idx: ActionProofResponse =
        serde_json::from_str(&proof_101_raw_json).expect("decode proof");
    assert_eq!(proof_101_by_idx.leaf_index, target_idx);
    assert_eq!(
        proof_101_by_idx.receipt_digest,
        b101_receipt_digests[target_idx]
    );

    let proof_101_by_digest: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num_or_id": block_ids[1].to_string(),
            "receipt_digest": b101_receipt_digests[target_idx].to_string()
        }))
        .send()
        .await
        .expect("action proof by receipt_digest")
        .json()
        .await
        .expect("decode proof by digest");
    assert_eq!(proof_101_by_digest, proof_101_by_idx);

    // Out-of-range index -> 400.
    let oob_resp = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 101, "action_index": 999 }))
        .send()
        .await
        .expect("oob action proof");
    assert_eq!(oob_resp.status(), StatusCode::BAD_REQUEST);

    // Invalid both-specified (`action_index` AND `receipt_digest`) -> 400.
    let both_resp = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num_or_id": 101,
            "action_index": 0,
            "receipt_digest": b101_receipt_digests[0].to_string()
        }))
        .send()
        .await
        .expect("both-specified action proof");
    assert_eq!(both_resp.status(), StatusCode::BAD_REQUEST);

    // Unknown receipt_digest -> 400.
    let missing_digest_resp = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num_or_id": 101,
            "receipt_digest": "ff".repeat(32)
        }))
        .send()
        .await
        .expect("unknown receipt_digest");
    assert_eq!(missing_digest_resp.status(), StatusCode::BAD_REQUEST);

    // Malformed parameters & empty block (0 action receipts at #102) -> 400; GET on POST-only -> 405.
    let bad_behind = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "blocks_behind_head": -1 }))
        .send()
        .await
        .expect("negative blocks_behind_head");
    assert_eq!(bad_behind.status(), StatusCode::BAD_REQUEST);

    let bad_receipt_hex = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 101, "receipt_digest": "not-valid-hex" }))
        .send()
        .await
        .expect("invalid receipt_digest hex");
    assert_eq!(bad_receipt_hex.status(), StatusCode::BAD_REQUEST);

    // Block #102 has no user transactions, only implicit `eosio::onblock` (`leaf_count == 1`):
    // index 0 succeeds and index 1 returns 400.
    let onblock_only: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 102, "action_index": 0 }))
        .send()
        .await
        .expect("onblock-only action proof")
        .json()
        .await
        .expect("decode onblock proof");
    assert_eq!(onblock_only.leaf_count, 1);

    let onblock_oob = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 102, "action_index": 1 }))
        .send()
        .await
        .expect("onblock-only oob action proof");
    assert_eq!(onblock_oob.status(), StatusCode::BAD_REQUEST);

    let wrong_method = http
        .get(format!("{base_url}/v1/chain/get_action_proof"))
        .send()
        .await
        .expect("GET get_action_proof");
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 6. Feed exact loopback HTTP JSON responses directly into `CoreSavannaLightClient`!
    let mut light_client =
        CoreSavannaLightClient::from_bootstrap_json(&bootstrap_100_raw_json, spec.timing)
            .expect("bootstrap CoreSavannaLightClient from exact HTTP response");
    assert_eq!(light_client.status().head_block_num, 100);

    for bn in 101..=105u32 {
        let resp = http
            .post(format!("{base_url}/v1/chain/get_block_header"))
            .json(&json!({ "block_num_or_id": bn, "include_extensions": true }))
            .send()
            .await
            .expect("fetch header over HTTP");
        assert_eq!(resp.status(), StatusCode::OK);
        let hdr_raw = resp.text().await.expect("header raw json");
        let applied = light_client
            .apply_rpc_block_json(&hdr_raw)
            .unwrap_or_else(|e| panic!("light client failed verifying HTTP block #{bn}: {e}"));
        assert_eq!(applied.block_num, bn);
        assert_eq!(applied.block_id, block_ids[(bn - 100) as usize].to_string());
        if bn >= 102 {
            assert!(
                applied.qc_verified,
                "block #{bn} must carry a verified BLS12-381 QC"
            );
            assert_eq!(applied.qc_is_strong, Some(true));
        }
    }

    let lc_status = light_client.status();
    assert_eq!(lc_status.head_block_num, 105);
    assert_eq!(lc_status.last_irreversible_block_num, 103);
    assert_eq!(lc_status.blocks_verified, 5);
    assert_eq!(lc_status.strong_qcs_verified, 4);

    // Deserialize exact HTTP `/v1/chain/get_action_proof` JSON directly into `SavannaActionProof`
    // (proving zero reshaping is required between node HTTP output and WASM verifier input).
    let wasm_proof_101: SavannaActionProof = serde_json::from_str(&proof_101_raw_json)
        .expect("HTTP JSON deserializes to SavannaActionProof");
    let verified_101 = light_client
        .verify_finalized_action_proof(&wasm_proof_101, true)
        .expect("finalized action proof for #101 must verify end-to-end");
    assert!(verified_101.verified);
    assert!(verified_101.finalized);
    assert_eq!(verified_101.block_num, 101);
    assert_eq!(verified_101.block_id, block_ids[1].to_string());
    assert_eq!(verified_101.certified_by_block_num, 102);
    assert_eq!(verified_101.leaf_index, target_idx);
    assert_eq!(verified_101.leaf_count, b101_receipt_digests.len());
    assert_eq!(
        verified_101.receipt_digest,
        b101_receipt_digests[target_idx].to_string()
    );

    // 7. Adversarial tamper rejections on real HTTP proofs!
    // (a) Flipped `receipt_digest`:
    let mut bad_receipt = wasm_proof_101.clone();
    bad_receipt.receipt_digest.0[0] ^= 0x01;
    let err = light_client
        .verify_finalized_action_proof(&bad_receipt, true)
        .expect_err("flipped receipt_digest must be rejected");
    assert!(
        err.contains("rejected") || err.contains("inclusion") || err.contains("proof"),
        "unexpected error for flipped receipt_digest: {err}"
    );

    // (b) Flipped `pre_validation_tree`:
    let mut bad_tree = wasm_proof_101.clone();
    assert!(
        !bad_tree.pre_validation_tree.trees.is_empty(),
        "pre_validation_tree at #101 must contain genesis frontier"
    );
    bad_tree.pre_validation_tree.trees[0].0[0] ^= 0x80;
    let err = light_client
        .verify_finalized_action_proof(&bad_tree, true)
        .expect_err("flipped pre_validation_tree must be rejected");
    assert!(
        err.contains("rejected") || err.contains("finality_mroot") || err.contains("mismatch"),
        "unexpected error for flipped pre_validation_tree: {err}"
    );

    // (c) Flipped `action_proof` sibling hash:
    if !wasm_proof_101.action_proof.steps.is_empty() {
        let mut bad_step = wasm_proof_101.clone();
        bad_step.action_proof.steps[0].sibling.0[3] ^= 0x04;
        assert!(
            light_client
                .verify_finalized_action_proof(&bad_step, true)
                .is_err(),
            "flipped Merkle proof sibling must be rejected"
        );
    }

    // (d) Unfinalized block (#104 > LIB #103, certified by #105's strong QC):
    //     MUST pass when `require_finalized = false` (`finalized == false`),
    //     and MUST REJECT when `require_finalized = true`!
    let proof_104_raw = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 104, "action_index": 1 }))
        .send()
        .await
        .expect("fetch unfinalized #104 proof")
        .text()
        .await
        .expect("raw #104 proof");
    let wasm_proof_104: SavannaActionProof =
        serde_json::from_str(&proof_104_raw).expect("decode #104 SavannaActionProof");
    let unfinalized_err = light_client
        .verify_finalized_action_proof(&wasm_proof_104, true)
        .expect_err("unfinalized block #104 must fail when require_finalized=true");
    assert!(
        unfinalized_err.contains("not yet finalized"),
        "unexpected unfinalized error: {unfinalized_err}"
    );

    let verified_104_nonfinal = light_client
        .verify_finalized_action_proof(&wasm_proof_104, false)
        .expect("certified unfinalized block #104 must pass when require_finalized=false");
    assert!(verified_104_nonfinal.verified);
    assert!(!verified_104_nonfinal.finalized);
    assert_eq!(verified_104_nonfinal.block_num, 104);
    assert_eq!(verified_104_nonfinal.certified_by_block_num, 105);
    assert_eq!(
        verified_104_nonfinal.receipt_digest,
        b104_receipt_digests[1].to_string()
    );

    handle.wait_stopped().await.expect("clean shutdown");
}

#[tokio::test]
async fn fork_switch_evicts_abandoned_branch_from_light_proof_cache_over_http() {
    let tmp = TempDir::new().expect("temp dir");
    let spec = make_spec(0x72);
    // Give the competing branches different signed-head freshness. A stale QC-certified
    // branch still wins consensus, but cannot authorize private peering until it catches up.
    let wall_slot = || {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        spec.timing.timestamp_ms_to_slot(now_ms).unwrap()
    };
    let genesis_slot = BlockSlot::new(wall_slot().as_u32() - 180);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(12)).unwrap();
    let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(13)).unwrap();
    let fin_sks = [
        deterministic_bls("fork-fin1"),
        deterministic_bls("fork-fin2"),
        deterministic_bls("fork-fin3"),
    ];

    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_sk.public_key(),
                weight: 1,
            }],
        }),
    }];
    let finalizer_policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("fin{}", i + 1),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    });

    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        (*finalizer_policy).clone(),
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let mut ks = LocalKeyStore::new();
    ks.add_signature_provider(&format_ecdsa_provider(&prod_sk))
        .unwrap();

    // Build abandoned branch A (#101a -> #102a -> #103a, no QCs).
    let mut ctrl_a = (genesis.controller_builder)();
    let mut branch_a_raws = Vec::new();
    let mut branch_a_ids = Vec::new();
    let first_a_slot = wall_slot().as_u32() - 2;
    for (i, acct) in ["forka1", "forka2", "forka3"].iter().enumerate() {
        let slot = BlockSlot::new(first_a_slot + i as u32);
        let tx = mk_newaccount_tx(
            &spec,
            genesis.genesis_id,
            genesis_slot,
            EOSIO_ACCOUNT,
            n(acct),
            user_sk.public_key(),
            &eosio_sk,
        );
        let out = ctrl_a
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(n("proda")),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce branch A block");
        branch_a_ids.push(out.detailed.outcome.block_id);
        branch_a_raws.push(out.raw_signed_block);
    }

    // Build superior shorter branch B (#101b -> #102b with real 2-of-3 BLS12-381 strong QC over #101b).
    let mut ctrl_b = (genesis.controller_builder)();
    let tx_b1 = mk_newaccount_tx(
        &spec,
        genesis.genesis_id,
        genesis_slot,
        EOSIO_ACCOUNT,
        n("forkb1"),
        user_sk.public_key(),
        &eosio_sk,
    );
    let out_b1 = ctrl_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(genesis_slot.as_u32() + 4),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_b1],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce #101b");
    let b1_id = out_b1.detailed.outcome.block_id;
    let b1_strong_digest = out_b1.detailed.strong_digest;
    let mut agg_b1 = AggregatingQc::new(b1_strong_digest, Arc::clone(&finalizer_policy), None)
        .expect("init AggregatingQc");
    for sk in &fin_sks[..2] {
        let sig = bls_sign_vote(sk, &b1_strong_digest, true).expect("bls sign");
        agg_b1
            .ingest_vote(&VoteMessage {
                block_id: b1_id,
                strong: true,
                finalizer_key: sk.public_key(),
                sig,
            })
            .expect("ingest vote");
    }
    let qc_b1 = agg_b1
        .get_best_qc(101)
        .expect("extract qc")
        .expect("strong qc formed");

    let tx_b2 = mk_newaccount_tx(
        &spec,
        b1_id,
        BlockSlot::new(genesis_slot.as_u32() + 4),
        EOSIO_ACCOUNT,
        n("forkb2"),
        user_sk.public_key(),
        &eosio_sk,
    );
    let out_b2 = ctrl_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(genesis_slot.as_u32() + 5),
                expected_producer: Some(n("proda")),
                qc: Some(qc_b1),
                qc_proof: None,
                candidate_transactions: vec![tx_b2],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce #102b");
    let b2_id = out_b2.detailed.outcome.block_id;

    // Boot observer NodeRuntime with HTTP API and apply Branch A (#101a, #102a, #103a).
    let mut cfg = base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("fork-node"));
    cfg.monitor_listen = Some(loopback_ephemeral());
    let mut producer_cfg = ProducerNodeConfig::default();
    let issuer_file = tmp.path().join("issuer.key");
    let sentry_file = tmp.path().join("sentry.key");
    let cert_file = tmp.path().join("sentry.cert");
    let sentry = PrivateKey::from_k1_bytes(deterministic_scalar(14)).unwrap();
    std::fs::write(&issuer_file, prod_sk.to_pvt_string()).unwrap();
    std::fs::write(&sentry_file, sentry.to_pvt_string()).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_antelope-node"))
        .args([
            "bp-peering",
            "sign-cert",
            "--producer",
            "proda",
            "--chain-id",
            &spec.network.chain_id.to_string(),
            "--sentry-pubkey",
            &antelope_crypto::format_public_key(&sentry.public_key()).unwrap(),
            "--cert-seq",
            "1",
            "--issuer-key-file",
        ])
        .arg(issuer_file)
        .arg("--out")
        .arg(&cert_file)
        .status()
        .unwrap();
    assert!(status.success());
    producer_cfg.bp.mode = antelope_node::bp_peering::transport::Mode::Prefer;
    producer_cfg.bp.peering.sentry_cert_path = Some(cert_file);
    producer_cfg.bp.peering.sentry_peering_key_path = Some(sentry_file);
    let handle = NodeRuntime::start_with_producer(cfg, producer_cfg)
        .await
        .expect("start observer node");
    let bp_url = format!(
        "http://{}/v1/monitor/bp_peering",
        handle.monitor_local_addr().unwrap()
    );
    let base_url = format!("http://{}", handle.http_local_addr().expect("http addr"));
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    let bp_membership = || async {
        let status = http
            .get(&bp_url)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        (
            status["membership_epoch"].as_u64().unwrap(),
            status["authority_fresh"].as_bool().unwrap(),
        )
    };
    let (epoch, fresh) = bp_membership().await;
    assert_ne!(
        epoch, 0,
        "stale snapshot must retain its completed schedule for block sync"
    );
    assert!(!fresh, "stale snapshot authorized private peering");

    // First replace a competing block at the snapshot boundary. The winning
    // #101a is now borrowed from fork_db when the QC forces the second switch.
    let earlier = (genesis.controller_builder)()
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(first_a_slot - 1),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .unwrap();
    handle
        .apply_raw_block(earlier.raw_signed_block)
        .await
        .unwrap();
    for raw in &branch_a_raws {
        handle
            .apply_raw_block(raw.clone())
            .await
            .expect("apply branch A");
    }
    assert_eq!(handle.head_state().await.unwrap().block_num, 103);

    assert_eq!(
        bp_membership().await,
        (epoch, true),
        "fresh branch A failed to authorize private peering"
    );
    // Verify Branch A is currently served over HTTP.
    let pre_bs: LightBootstrapResponse = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 103 }))
        .send()
        .await
        .expect("pre-switch bootstrap 103")
        .json()
        .await
        .expect("json");
    assert_eq!(pre_bs.block_id, branch_a_ids[2]);

    let metrics = http
        .get(format!(
            "http://{}/metrics",
            handle.monitor_local_addr().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    let borrowed = format!(
        "antelope_recent_block_borrowed_bytes {}",
        branch_a_raws[0].len()
    );
    assert!(metrics.lines().any(|line| line == borrowed));

    // Trigger real Savanna fork switch onto shorter strong-QC Branch B (#101b -> #102b).
    handle
        .apply_raw_block(out_b1.raw_signed_block)
        .await
        .expect("apply #101b");
    assert_eq!(handle.head_state().await.unwrap().block_id, branch_a_ids[2]);
    assert_eq!(
        bp_membership().await,
        (epoch, true),
        "noncanonical B1 revoked peering"
    );
    handle
        .apply_raw_block(out_b2.raw_signed_block)
        .await
        .expect("apply #102b (fork switch)");
    let switched_head = handle.head_state().await.unwrap();
    assert_eq!(switched_head.block_num, 102);
    assert_eq!(switched_head.block_id, b2_id);
    assert_eq!(
        bp_membership().await,
        (epoch, false),
        "stale winning tip retained branch A authority"
    );

    // Stale higher height (#103a) and all abandoned branch-A block IDs must be evicted from BOTH
    // `get_light_bootstrap` and `get_action_proof`!
    for stale_lookup in [
        json!(103),
        json!(branch_a_ids[0].to_string()),
        json!(branch_a_ids[1].to_string()),
        json!(branch_a_ids[2].to_string()),
    ] {
        let bs_res = http
            .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
            .json(&json!({ "block_num_or_id": stale_lookup }))
            .send()
            .await
            .expect("stale bootstrap query");
        assert_eq!(
            bs_res.status(),
            StatusCode::BAD_REQUEST,
            "abandoned branch lookup {stale_lookup} must be evicted from bootstrap cache"
        );
        let ap_res = http
            .post(format!("{base_url}/v1/chain/get_action_proof"))
            .json(&json!({ "block_num_or_id": stale_lookup }))
            .send()
            .await
            .expect("stale action proof query");
        assert_eq!(
            ap_res.status(),
            StatusCode::BAD_REQUEST,
            "abandoned branch lookup {stale_lookup} must be evicted from action-proof cache"
        );
    }

    // Winning branch B (#100 -> #101b -> #102b) must verify cleanly end-to-end in WASM light client!
    let bs_100_json = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 100 }))
        .send()
        .await
        .expect("bs 100")
        .text()
        .await
        .expect("text");
    let mut lc =
        CoreSavannaLightClient::from_bootstrap_json(&bs_100_json, spec.timing).expect("lc boot");
    for (bn, expected_id) in [(101u32, b1_id), (102u32, b2_id)] {
        let hdr_json = http
            .post(format!("{base_url}/v1/chain/get_block_header"))
            .json(&json!({ "block_num_or_id": bn, "include_extensions": true }))
            .send()
            .await
            .expect("hdr")
            .text()
            .await
            .expect("text");
        let applied = lc
            .apply_rpc_block_json(&hdr_json)
            .expect("apply branch B header");
        assert_eq!(applied.block_id, expected_id.to_string());
    }
    let proof_b1_json = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 101, "action_index": 0 }))
        .send()
        .await
        .expect("proof 101b")
        .text()
        .await
        .expect("text");
    let proof_b1: SavannaActionProof = serde_json::from_str(&proof_b1_json).expect("decode proof");
    let verified_b1 = lc
        .verify_finalized_action_proof(&proof_b1, false)
        .expect("winning branch #101b action proof must verify");
    assert!(verified_b1.verified);
    assert_eq!(verified_b1.block_id, b1_id.to_string());
    assert_eq!(verified_b1.certified_by_block_num, 102);

    let recovered = ctrl_b
        .produce_block(
            ProduceBlockRequest {
                slot: wall_slot(),
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fresh #103b");
    handle
        .apply_raw_block(recovered.raw_signed_block)
        .await
        .expect("apply fresh #103b");
    assert_eq!(
        handle.head_state().await.unwrap().block_id,
        recovered.detailed.outcome.block_id
    );
    assert_eq!(
        bp_membership().await,
        (epoch, true),
        "fresh canonical extension did not restore peering"
    );
    handle.wait_stopped().await.expect("clean shutdown");
}

#[tokio::test]
async fn real_telos_testnet_golden_blocks_http_light_client_and_action_proof() {
    let root = workspace_root();
    let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
        .expect("load telos-testnet spec");
    let snap_path = root
        .join("crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz");
    let blocks_path = root.join(
        "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
    );
    let raw_blocks = read_blocks_file(&blocks_path).expect("read golden Telos blocks");
    assert_eq!(raw_blocks.len(), 2);

    let tmp = TempDir::new().expect("temp dir");
    let cfg = base_runtime_config(&spec, &snap_path, tmp.path().join("telos-node"));
    let handle = NodeRuntime::start(cfg)
        .await
        .expect("start Telos Testnet NodeRuntime");
    let base_url = format!("http://{}", handle.http_local_addr().expect("http addr"));
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    for raw in &raw_blocks {
        handle
            .apply_raw_block(raw.clone())
            .await
            .expect("apply real Telos Testnet block");
    }

    // Bootstrap light client from HTTP `/v1/chain/get_light_bootstrap` at #458,494,128.
    let bs_128_json = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 458_494_128 }))
        .send()
        .await
        .expect("bootstrap 458494128")
        .text()
        .await
        .expect("text");
    let mut lc = CoreSavannaLightClient::from_bootstrap_json(&bs_128_json, spec.timing)
        .expect("bootstrap CoreSavannaLightClient on real Telos Testnet");
    assert_eq!(lc.status().active_finalizer_policy.finalizers.len(), 21);

    for bn in [458_494_129u32, 458_494_130u32] {
        let hdr_json = http
            .post(format!("{base_url}/v1/chain/get_block_header"))
            .json(&json!({ "block_num_or_id": bn, "include_extensions": true }))
            .send()
            .await
            .expect("get_block_header")
            .text()
            .await
            .expect("text");
        let summary = lc
            .apply_rpc_block_json(&hdr_json)
            .unwrap_or_else(|e| panic!("failed verifying real Telos block #{bn}: {e}"));
        assert_eq!(summary.block_num, bn);
        assert!(summary.qc_verified);
        assert_eq!(summary.qc_is_strong, Some(true));
    }

    // Verify EVERY real action receipt in Telos Testnet block #458,494,129 (`onblock` + `claimrewards`
    // + inline transfers) against #458,494,130's 21-finalizer BLS-certified `finality_mroot_claim`!
    let first_raw = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 458_494_129, "action_index": 0 }))
        .send()
        .await
        .expect("action proof 0")
        .text()
        .await
        .expect("text");
    let first_resp: ActionProofResponse =
        serde_json::from_str(&first_raw).expect("decode ActionProofResponse");
    assert!(
        first_resp.leaf_count >= 2,
        "real Telos block #458,494,129 should contain multiple action receipts"
    );
    assert_eq!(
        first_resp.finality_mroot.to_string(),
        "bdaa542cd17afaadff708d53082025c693089e0d2781efeeaff4e6167831b07d"
    );

    for idx in 0..first_resp.leaf_count {
        let raw_proof = http
            .post(format!("{base_url}/v1/chain/get_action_proof"))
            .json(&json!({ "block_num_or_id": 458_494_129, "action_index": idx }))
            .send()
            .await
            .expect("action proof idx")
            .text()
            .await
            .expect("text");
        let proof: SavannaActionProof = serde_json::from_str(&raw_proof).expect("decode proof");
        let verified = lc
            .verify_finalized_action_proof(&proof, false)
            .unwrap_or_else(|e| panic!("real Telos action #{idx} failed verification: {e}"));
        assert!(verified.verified);
        assert!(!verified.finalized);
        assert_eq!(verified.block_num, 458_494_129);
        assert_eq!(verified.certified_by_block_num, 458_494_130);
        assert_eq!(verified.leaf_index, idx);
        // Must reject when `require_finalized = true` since LIB at #458,494,130 is #458,494,128.
        assert!(lc.verify_finalized_action_proof(&proof, true).is_err());
    }

    handle.wait_stopped().await.expect("clean shutdown");
}

#[tokio::test]
async fn enriched_action_proof_lookup_filters_and_onblock_preservation_over_http() {
    let tmp = TempDir::new().expect("temp dir");
    let spec = make_spec(0x73);
    let genesis_slot = BlockSlot::new(3_000);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(12)).unwrap();
    let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(13)).unwrap();
    let fin_sks = [
        deterministic_bls("efin1"),
        deterministic_bls("efin2"),
        deterministic_bls("efin3"),
    ];

    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_sk.public_key(),
                weight: 1,
            }],
        }),
    }];
    let finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("efin{}", i + 1),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        finalizer_policy,
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let cfg = base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("node"));
    let mut producer_cfg = ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&prod_sk),
            format_bls_provider(&fin_sks[0]),
            format_bls_provider(&fin_sks[1]),
            format_bls_provider(&fin_sks[2]),
        ],
        safety_file: Some(tmp.path().join("safety.dat")),
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        vote_only_when_live: false,
        enable_stale_production: true,
        ..ProducerNodeConfig::default()
    };
    producer_cfg.start_paused = false;

    let handle = NodeRuntime::start_with_producer(cfg, producer_cfg)
        .await
        .expect("start NodeRuntime");
    let base_url = format!("http://{}", handle.http_local_addr().expect("http addr"));
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    // Queue 3 distinct `eosio::newaccount` transactions into block #101 (leaf 0 is `eosio::onblock`,
    // leaves 1..=3 are the three `newaccount` executions).
    for acct_name in ["alice1", "bob2", "carol3"] {
        let tx = mk_newaccount_tx(
            &spec,
            genesis.genesis_id,
            genesis_slot,
            EOSIO_ACCOUNT,
            n(acct_name),
            user_sk.public_key(),
            &eosio_sk,
        );
        handle
            .push_transaction(tx, false)
            .await
            .expect("queue newaccount tx");
    }

    let produced = handle
        .produce_block_for_slot(Some(BlockSlot::new(genesis_slot.as_u32() + 1)))
        .await
        .expect("produce #101")
        .expect("block #101");
    assert_eq!(produced.detailed.outcome.block_num, 101);
    assert_eq!(produced.detailed.action_receipt_digests.len(), 4);

    // 1. Leaf 0 (`eosio::onblock`) is NEVER masked: returns all 10 standard fields + `chain_id`,
    //    omitting `action` / `return_value` / `receipt` to keep idle blocks lean.
    let onblock_resp: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num": 101, "action_index": 0 }))
        .send()
        .await
        .expect("onblock proof")
        .json()
        .await
        .expect("decode onblock proof");
    assert_eq!(onblock_resp.leaf_index, 0);
    assert_eq!(onblock_resp.leaf_count, 4);
    assert_eq!(onblock_resp.chain_id, Some(spec.network.chain_id));
    assert!(!onblock_resp.details_omitted);
    assert!(onblock_resp.action.is_none());
    assert!(onblock_resp.return_value.is_none());
    assert!(onblock_resp.receipt.is_none());

    // 2. `leaf_index` alias works identically to `action_index`.
    let by_leaf_idx: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num": 101, "leaf_index": 2 }))
        .send()
        .await
        .expect("leaf_index proof")
        .json()
        .await
        .expect("decode leaf_index proof");
    assert_eq!(by_leaf_idx.leaf_index, 2);

    // 3. Action filter `{ account, action_name }` skips `eosio::onblock` at leaf 0 and returns
    //    leaf 1 (`alice1`) with full enriched `chain_id`, `action`, `return_value`, and `receipt`!
    let filter_occ0_raw = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num": 101,
            "account": "eosio",
            "action_name": "newaccount",
            "occurrence": 0
        }))
        .send()
        .await
        .expect("filter occ 0")
        .text()
        .await
        .expect("text");
    let filter_occ0: ActionProofResponse =
        serde_json::from_str(&filter_occ0_raw).expect("decode filter occ 0");
    assert_eq!(filter_occ0.leaf_index, 1);
    assert_eq!(filter_occ0.leaf_count, 4);
    assert_eq!(filter_occ0.chain_id, Some(spec.network.chain_id));
    let act0 = filter_occ0
        .action
        .as_ref()
        .expect("enriched action present");
    let rv0 = filter_occ0
        .return_value
        .as_deref()
        .expect("enriched return_value present");
    let rcpt0 = filter_occ0
        .receipt
        .as_ref()
        .expect("enriched receipt present");
    assert_eq!(act0.account, EOSIO_ACCOUNT);
    assert_eq!(act0.name, n("newaccount"));
    assert_eq!(act0.authorization.len(), 1);
    assert_eq!(act0.authorization[0].actor, EOSIO_ACCOUNT);
    assert_eq!(act0.authorization[0].permission, n("active"));
    assert_eq!(rv0, "");
    assert_eq!(rcpt0.receiver, EOSIO_ACCOUNT);

    // Cryptographic binding check: `Action::digest(return_value) == receipt.act_digest` and
    // `receipt.digest_savanna(action.account, action.name) == resp.receipt_digest`.
    let reconstructed_action = Action {
        account: act0.account,
        name: act0.name,
        authorization: act0.authorization.clone(),
        data: hex::decode(&act0.data).expect("valid lowercase hex action data"),
    };
    assert_eq!(act0.data, act0.data.to_ascii_lowercase());
    let reconstructed_rv = hex::decode(rv0).expect("valid hex return_value");
    assert_eq!(
        reconstructed_action
            .digest(&reconstructed_rv)
            .expect("action digest"),
        rcpt0.act_digest
    );
    assert_eq!(
        rcpt0
            .digest_savanna(reconstructed_action.account, reconstructed_action.name)
            .expect("receipt savanna digest"),
        filter_occ0.receipt_digest
    );

    // Existing callers deserializing `SavannaActionProof` directly from HTTP JSON still work!
    let raw_savanna_proof: SavannaActionProof =
        serde_json::from_str(&filter_occ0_raw).expect("SavannaActionProof backwards-compatible");
    assert_eq!(raw_savanna_proof.receipt_digest, filter_occ0.receipt_digest);
    let mut legacy: Value = serde_json::from_str(&filter_occ0_raw).unwrap();
    assert_eq!(
        legacy.as_object_mut().unwrap().remove("details_omitted"),
        Some(json!(false))
    );
    assert_eq!(
        serde_json::from_value::<ActionProofResponse>(legacy).unwrap(),
        filter_occ0
    );

    // 4. `data_contains_hex` (case-insensitive + optional `0x`) deterministically pinpoints
    //    `bob2` at leaf 2 even with 3 `newaccount` actions in the same block!
    let mut bob_writer = FcWriter::new();
    n("bob2").fc_encode(&mut bob_writer).expect("encode bob2");
    let bob_hex_upper = format!("0x{}", hex::encode(bob_writer.into_bytes()).to_uppercase());
    let by_contains: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num": 101,
            "account": "eosio",
            "action_name": "newaccount",
            "data_contains_hex": bob_hex_upper
        }))
        .send()
        .await
        .expect("data_contains_hex")
        .json()
        .await
        .expect("decode data_contains_hex");
    assert_eq!(by_contains, by_leaf_idx);
    assert_eq!(by_contains.leaf_index, 2);

    // 5. `data_prefix_hex` (creator + carol3) deterministically pinpoints `carol3` at leaf 3!
    let mut prefix_writer = FcWriter::new();
    EOSIO_ACCOUNT
        .fc_encode(&mut prefix_writer)
        .expect("encode creator");
    n("carol3")
        .fc_encode(&mut prefix_writer)
        .expect("encode carol3");
    let by_prefix: ActionProofResponse = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num": 101,
            "account": "eosio",
            "action_name": "newaccount",
            "data_prefix_hex": hex::encode(prefix_writer.into_bytes())
        }))
        .send()
        .await
        .expect("data_prefix_hex")
        .json()
        .await
        .expect("decode data_prefix_hex");
    assert_eq!(by_prefix.leaf_index, 3);

    // 6. Error handling (`400 Bad Request`) for invalid combinations and misses.
    for bad_body in [
        json!({ "block_num": 101, "action_index": 1, "leaf_index": 1 }),
        json!({ "block_num": 101, "action_index": 1, "account": "eosio" }),
        json!({ "block_num": 101, "occurrence": 0 }),
        json!({ "block_num": 101, "account": "eosio", "action_name": "newaccount", "occurrence": 3 }),
        json!({ "block_num": 101, "account": "mpc.signer", "action_name": "sign" }),
        json!({ "block_num": 101, "data_contains_hex": "not-hex!" }),
    ] {
        let resp = http
            .post(format!("{base_url}/v1/chain/get_action_proof"))
            .json(&bad_body)
            .send()
            .await
            .expect("bad get_action_proof");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for body {bad_body}"
        );
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            3_010_000
        );
    }

    // 7. A real oversized action between two matches must not renumber the third leaf.
    let actions = [vec![0xaa], vec![0xaa; 64 * 1024 + 1], vec![0xaa, 0xbb]]
        .into_iter()
        .map(|data| Action {
            account: n("proda"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("proda"),
                permission: well_known_name("active"),
            }],
            data,
        })
        .collect();
    let tx = mk_signed_tx(
        &spec,
        produced.detailed.outcome.block_id,
        BlockSlot::new(genesis_slot.as_u32() + 1),
        actions,
        &prod_sk,
    );
    handle
        .push_transaction(tx, false)
        .await
        .expect("queue noops");
    let block = handle
        .produce_block_for_slot(Some(BlockSlot::new(genesis_slot.as_u32() + 2)))
        .await
        .expect("produce #102")
        .expect("block #102");
    let digests = &block.detailed.action_receipt_digests;
    assert_eq!(digests.len(), 4);
    let request = |params: Value| {
        http.post(format!("{base_url}/v1/chain/get_action_proof"))
            .json(&params)
            .send()
    };
    let proof = async |params: Value| {
        request(params)
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<ActionProofResponse>()
            .await
            .unwrap()
    };
    let known = proof(json!({"block_num": 102, "action_name": "noop", "occurrence": 0})).await;
    assert_eq!(known.leaf_index, 1);
    assert_eq!(known.receipt_digest, digests[1]);
    assert!(known.details_omitted);
    assert_eq!(known.action.unwrap().data, "aa");

    for params in [
        json!({"block_num": 102, "action_name": "noop", "occurrence": 1}),
        json!({"block_num": 102, "data_contains_hex": "bb"}),
        json!({"block_num": 102, "account": "alice1"}),
    ] {
        let response = request(params).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], 3_990_001);
        assert_eq!(body["error"]["name"], "action_proof_details_omitted");
    }

    // Exact selectors retain a verifiable proof for the gap and enrichment after it.
    for idx in [2, 3] {
        let by_index = proof(json!({"block_num": 102, "action_index": idx})).await;
        let response = request(json!({"block_num": 102, "receipt_digest": digests[idx]}))
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<ActionProofResponse>(&response).unwrap(),
            by_index
        );
        let raw: SavannaActionProof = serde_json::from_str(&response).unwrap();
        assert_eq!(raw.receipt_digest, digests[idx]);
        assert!(antelope_crypto::SavannaMerkle::verify_inclusion(
            &block.detailed.finality_leaf.action_mroot,
            &digests[idx],
            &raw.action_proof,
        ));
        assert_eq!(by_index.leaf_index, idx);
        assert!(by_index.details_omitted);
        if idx == 2 {
            assert!(by_index.action.is_none());
            assert!(by_index.receipt.is_none());
            assert!(by_index.return_value.is_none());
        } else {
            assert_eq!(by_index.action.unwrap().data, "aabb");
            assert!(by_index.receipt.is_some());
            assert_eq!(by_index.return_value.as_deref(), Some(""));
        }
    }

    handle.wait_stopped().await.expect("clean shutdown");
}

#[tokio::test]
async fn o1_same_generation_gap_jump_and_configurable_light_proof_cache_over_http() {
    assert_eq!(DEFAULT_LIGHT_PROOF_CACHE_BLOCKS, 18_000);

    let tmp = TempDir::new().expect("temp dir");
    let spec = make_spec(0x74);
    let genesis_slot = BlockSlot::new(4_000);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(21)).unwrap();
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(22)).unwrap();
    let user_sk = PrivateKey::from_k1_bytes(deterministic_scalar(23)).unwrap();
    let fin_sks = [
        deterministic_bls("jfin1"),
        deterministic_bls("jfin2"),
        deterministic_bls("jfin3"),
    ];

    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_sk.public_key(),
                weight: 1,
            }],
        }),
    }];
    let finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("jfin{}", i + 1),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        finalizer_policy,
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let cfg = base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("node"));
    let mut producer_cfg = ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&prod_sk),
            format_bls_provider(&fin_sks[0]),
            format_bls_provider(&fin_sks[1]),
            format_bls_provider(&fin_sks[2]),
        ],
        safety_file: Some(tmp.path().join("safety.dat")),
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        vote_only_when_live: false,
        enable_stale_production: true,
        ..ProducerNodeConfig::default()
    };
    producer_cfg.start_paused = false;
    let storage_cfg = NodeStorageConfig {
        light_proof_cache_blocks: 16,
        ..NodeStorageConfig::default()
    };

    let handle = NodeRuntime::start_with_producer_and_storage(cfg, producer_cfg, storage_cfg)
        .await
        .expect("start NodeRuntime with custom light_proof_cache_blocks");
    let base_url = format!("http://{}", handle.http_local_addr().expect("http addr"));
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    // Pin initial anchor at block #100 (capturing trusted active finalizer policy digest).
    let anchor_bs: LightBootstrapResponse = http
        .get(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .send()
        .await
        .expect("anchor bootstrap")
        .json()
        .await
        .expect("decode anchor bootstrap");
    assert_eq!(anchor_bs.block_num, 100);
    let trusted_policy_digest = anchor_bs
        .bootstrap
        .active_finalizer_policy
        .digest()
        .expect("anchor policy digest");

    // Produce 12 finalized Savanna blocks (#101..=#112) under the same finalizer policy generation,
    // placing a real transaction in block #110.
    let mut last_id = genesis.genesis_id;
    let mut last_slot = genesis_slot;
    for offset in 1..=12u32 {
        let slot = BlockSlot::new(genesis_slot.as_u32() + offset);
        if offset == 10 {
            let tx = mk_newaccount_tx(
                &spec,
                last_id,
                last_slot,
                EOSIO_ACCOUNT,
                n("jumpuser"),
                user_sk.public_key(),
                &eosio_sk,
            );
            handle
                .push_transaction(tx, false)
                .await
                .expect("queue tx for #110");
        }
        let produced = handle
            .produce_block_for_slot(Some(slot))
            .await
            .expect("produce block")
            .expect("block");
        last_id = produced.detailed.outcome.block_id;
        last_slot = slot;
    }

    // O(1) same-generation jump from anchor #100 -> #110 (skipping #101..=#109 completely!)
    // using ONLY 3 HTTP calls: `get_light_bootstrap(110)` + `get_block_header(111)` + `get_block_header(112)`.
    let jump_bs_raw = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 110 }))
        .send()
        .await
        .expect("jump bootstrap #110")
        .text()
        .await
        .expect("text");
    let jump_bs: LightBootstrapResponse =
        serde_json::from_str(&jump_bs_raw).expect("decode jump bootstrap");
    assert_eq!(jump_bs.chain_id, spec.network.chain_id);
    assert_eq!(jump_bs.block_num, 110);
    assert_eq!(
        jump_bs
            .bootstrap
            .active_finalizer_policy
            .digest()
            .expect("jump policy digest"),
        trusted_policy_digest,
        "O(1) jump requires identical trusted finalizer policy digest"
    );

    let mut jumped_lc = CoreSavannaLightClient::from_bootstrap_json(&jump_bs_raw, spec.timing)
        .expect("instantiate candidate light client at #110");
    for bn in [111u32, 112u32] {
        let hdr_raw = http
            .post(format!("{base_url}/v1/chain/get_block_header"))
            .json(&json!({ "block_num_or_id": bn, "include_extensions": true }))
            .send()
            .await
            .expect("fetch certifying header")
            .text()
            .await
            .expect("header text");
        let applied = jumped_lc
            .apply_rpc_block_json(&hdr_raw)
            .unwrap_or_else(|e| panic!("BLS QC header #{bn} failed: {e}"));
        assert!(applied.qc_verified);
        assert_eq!(applied.qc_is_strong, Some(true));
    }
    assert!(
        jumped_lc.status().last_irreversible_block_num >= 110,
        "2-chain strong BLS QCs at #111 and #112 must finalize #110"
    );

    // Fetch enriched action proof for #110 via filter and verify with `require_finalized = true`!
    let mut name_w = FcWriter::new();
    n("jumpuser").fc_encode(&mut name_w).expect("encode name");
    let proof_raw = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({
            "block_num": 110,
            "account": "eosio",
            "action_name": "newaccount",
            "data_contains_hex": hex::encode(name_w.into_bytes())
        }))
        .send()
        .await
        .expect("fetch #110 action proof")
        .text()
        .await
        .expect("text");
    let proof_resp: ActionProofResponse =
        serde_json::from_str(&proof_raw).expect("decode ActionProofResponse");
    assert_eq!(proof_resp.leaf_index, 1);
    assert!(proof_resp.action.is_some());
    assert!(proof_resp.receipt.is_some());

    let proof: SavannaActionProof =
        serde_json::from_str(&proof_raw).expect("decode SavannaActionProof");
    let verified = jumped_lc
        .verify_finalized_action_proof(&proof, true)
        .expect("O(1) jumped light client must verify finalized action proof at #110");
    assert!(verified.verified);
    assert!(verified.finalized);
    assert_eq!(verified.block_num, 110);
    assert_eq!(verified.certified_by_block_num, 111);

    handle.wait_stopped().await.expect("clean shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_pinned_peer_recovers_stale_head_before_private_publication() {
    use antelope_node::bp_peering::{PeeringConfig, transport::Mode};
    use antelope_node::node_runtime::NodeRuntimeHandle;
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x79);
    let slot_now = || {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        spec.timing.timestamp_ms_to_slot(ms).unwrap().as_u32()
    };
    let names = [n("proda"), n("prodb")];
    let issuers = [
        PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap(),
        PrivateKey::from_k1_bytes(deterministic_scalar(22)).unwrap(),
    ];
    let producers = names
        .iter()
        .zip(&issuers)
        .map(|(&name, key)| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: key.public_key(),
                    weight: 1,
                }],
            }),
        })
        .collect();
    let fin = deterministic_bls("required-pin-finalizer");
    let policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fixture".into(),
            weight: 1,
            public_key: fin.public_key(),
        }],
    };
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        BlockSlot::new(slot_now() - 240),
        producers,
        policy,
        vec![
            (EOSIO_ACCOUNT, issuers[0].public_key(), true),
            (names[0], issuers[0].public_key(), false),
            (names[1], issuers[1].public_key(), false),
        ],
    );
    let identity = |i: usize| {
        let path = |suffix: &str| tmp.path().join(format!("{}-{suffix}", names[i]));
        let issuer = path("issuer");
        let key = path("sentry");
        let cert = path("cert");
        let local = PrivateKey::from_k1_bytes(deterministic_scalar(41 + i as u8)).unwrap();
        std::fs::write(&key, local.to_pvt_string()).unwrap();
        std::fs::write(&issuer, issuers[i].to_pvt_string()).unwrap();
        let command = std::process::Command::new(env!("CARGO_BIN_EXE_antelope-node"))
            .args([
                "bp-peering",
                "sign-cert",
                "--producer",
                &names[i].to_string(),
                "--chain-id",
                &spec.network.chain_id.to_string(),
                "--sentry-pubkey",
                &antelope_crypto::format_public_key(&local.public_key()).unwrap(),
                "--cert-seq",
                "1",
                "--issuer-key-file",
            ])
            .arg(issuer)
            .arg("--out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(
            command.status.success(),
            "{}",
            String::from_utf8_lossy(&command.stderr)
        );
        // Publish a loopback address but leave dynamic loopback dials disabled. The pinned
        // required connection is therefore the only possible path to the signed blocks.
        let mut peering: PeeringConfig =
            toml::from_str("enabled=true\n[[advertise_endpoints]]\naddr='127.0.0.1:9876'").unwrap();
        peering.sentry_cert_path = Some(cert);
        peering.sentry_peering_key_path = Some(key);
        let mut p = ProducerNodeConfig::default();
        p.bp.mode = Mode::Required;
        p.bp.peering = peering;
        p
    };
    let mut receiver_cfg =
        base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("receiver"));
    receiver_cfg.backend = ReplayBackendKind::Redb;
    receiver_cfg.monitor_listen = Some(loopback_ephemeral());
    receiver_cfg.p2p_keepalive_interval = Duration::from_millis(250);
    let receiver_identity = identity(1);
    let old = NodeRuntime::start_with_producer(receiver_cfg.clone(), receiver_identity.clone())
        .await
        .unwrap();
    assert_eq!(old.head_state().await.unwrap().block_id, genesis.genesis_id);
    old.wait_stopped().await.unwrap();

    let mut source_cfg =
        base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("source"));
    source_cfg.p2p_listen = Some(loopback_ephemeral());
    source_cfg.monitor_listen = Some(loopback_ephemeral());
    source_cfg.p2p_keepalive_interval = Duration::from_millis(250);
    let source = NodeRuntime::start_with_producer(source_cfg, identity(0))
        .await
        .unwrap();
    receiver_cfg.snapshot = None;
    receiver_cfg.p2p_peers = vec![source.p2p_local_addr().unwrap().to_string()];
    let receiver = NodeRuntime::start_with_producer(receiver_cfg, receiver_identity)
        .await
        .unwrap();
    let http = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let monitor = |handle: &NodeRuntimeHandle| {
        http.get(format!(
            "http://{}/v1/monitor/bp_peering",
            handle.monitor_local_addr().unwrap()
        ))
    };
    let mut oracle = (genesis.controller_builder)();
    let mut keys = LocalKeyStore::new();
    for key in &issuers {
        keys.add_signature_provider(&format_ecdsa_provider(key))
            .unwrap();
    }
    let mut signed = |slot| {
        oracle
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot::new(slot),
                    expected_producer: None,
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &keys,
                None,
            )
            .unwrap()
    };

    // Let the receiver authenticate and verify #101 from its required pin while both
    // authorities remain stale. It must not publish or admit private endpoint data.
    for (advance, slot) in [slot_now() - 120, slot_now()].into_iter().enumerate() {
        let block = signed(slot);
        let expected = block.detailed.outcome.block_id;
        source
            .apply_raw_block(block.raw_signed_block)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let head = receiver.head_state().await.unwrap();
                if head.block_num == 101 + advance as u32 {
                    assert_eq!(head.block_id, expected);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("required-only peer must sync the exact signed block");
        if advance == 0 {
            for handle in [&source, &receiver] {
                let v: Value = monitor(handle)
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(v["authority_fresh"], false, "{v}");
                assert_eq!(v["block_sync_only_sessions"], 1, "{v}");
                assert_eq!(v["accepted_envelopes"], 0, "{v}");
                assert_eq!(v["known_recipient_keys"], 0, "{v}");
            }
        }
    }
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let v: Value = monitor(&receiver)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            if v["authority_fresh"] == true
                && v["block_sync_only_sessions"] == 0
                && v["accepted_envelopes"].as_u64().unwrap() > 0
                && v["announcements"].as_u64().unwrap() > 0
                && v["healthy_outbound"].as_u64().unwrap() > 0
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("fresh signed tip restores mutually authenticated private publication");
    // A live source need not re-handshake as it pushes blocks. Advance
    // beyond the two-block handshake tolerance, then allow fresh pongs.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(550)).await;
        let block = signed(slot_now());
        let expected = block.detailed.outcome.block_id;
        source
            .apply_raw_block(block.raw_signed_block)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while receiver.head_state().await.unwrap().block_id != expected {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("pinned source must deliver each signed tip");
    }
    tokio::time::sleep(Duration::from_millis(750)).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let v: Value = monitor(&receiver)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(v["verified_sessions"], 1, "{v}");
            if v["healthy_outbound"] == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a pinned source delivering verified canonical blocks must remain healthy");
    receiver.wait_stopped().await.unwrap();
    source.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn light_proof_cache_blocks_zero_disables_cache_and_answers_cleanly_over_http() {
    let tmp = TempDir::new().expect("temp dir");
    let spec = make_spec(0x75);
    let genesis_slot = BlockSlot::new(5_000);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(31)).unwrap();
    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(32)).unwrap();
    let fin_sks = [
        deterministic_bls("zfin1"),
        deterministic_bls("zfin2"),
        deterministic_bls("zfin3"),
    ];

    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_sk.public_key(),
                weight: 1,
            }],
        }),
    }];
    let finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: fin_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| FinalizerAuthority {
                description: format!("zfin{}", i + 1),
                weight: 1,
                public_key: sk.public_key(),
            })
            .collect(),
    };
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        finalizer_policy,
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let cfg = base_runtime_config(&spec, &genesis.snapshot_path, tmp.path().join("node"));
    let mut producer_cfg = ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&prod_sk),
            format_bls_provider(&fin_sks[0]),
            format_bls_provider(&fin_sks[1]),
            format_bls_provider(&fin_sks[2]),
        ],
        safety_file: Some(tmp.path().join("safety.dat")),
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        vote_only_when_live: false,
        enable_stale_production: true,
        ..ProducerNodeConfig::default()
    };
    producer_cfg.start_paused = false;
    let storage_cfg = NodeStorageConfig {
        light_proof_cache_blocks: 0,
        ..NodeStorageConfig::default()
    };

    // Startup must refuse enabling `[light_webtransport]` when `light_proof_cache_blocks = 0`.
    {
        let mut wt_producer_cfg = producer_cfg.clone();
        wt_producer_cfg.light_webtransport =
            Some(antelope_node::light_webtransport::LightWebTransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                certificate: None,
                private_key: None,
                public_url: Some("https://127.0.0.1:4433/v1/chain/light_stream".into()),
            });
        let err = NodeRuntime::start_with_producer_and_storage(
            cfg.clone(),
            wt_producer_cfg,
            storage_cfg.clone(),
        )
        .await
        .err()
        .expect("light_webtransport + light_proof_cache_blocks=0 must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("light_webtransport"), "{msg}");
        assert!(msg.contains("light_proof_cache_blocks"), "{msg}");
    }

    let handle = NodeRuntime::start_with_producer_and_storage(cfg, producer_cfg, storage_cfg)
        .await
        .expect("start NodeRuntime with light_proof_cache_blocks = 0");
    let base_url = format!("http://{}", handle.http_local_addr().expect("http addr"));
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    // Produce two blocks while the light-proof cache is disabled.
    for offset in 1..=2u32 {
        let slot = BlockSlot::new(genesis_slot.as_u32() + offset);
        let produced = handle
            .produce_block_for_slot(Some(slot))
            .await
            .expect("produce block")
            .expect("scheduled");
        assert_eq!(produced.detailed.outcome.block_num, 100 + offset);
    }

    // Standard chain endpoints continue operating normally.
    let info_resp = http
        .get(format!("{base_url}/v1/chain/get_info"))
        .send()
        .await
        .expect("get_info");
    assert_eq!(info_resp.status(), 200);
    let info_json: Value = info_resp.json().await.expect("decode get_info");
    assert_eq!(info_json["head_block_num"], 102);

    let hdr_resp = http
        .post(format!("{base_url}/v1/chain/get_block_header"))
        .json(&json!({ "block_num_or_id": 102 }))
        .send()
        .await
        .expect("get_block_header");
    assert_eq!(hdr_resp.status(), 200);

    // Light-stream and light-proof routes must NOT be advertised when the cache is disabled.
    let supported_resp = http
        .get(format!("{base_url}/v1/node/get_supported_apis"))
        .send()
        .await
        .expect("get_supported_apis");
    assert_eq!(supported_resp.status(), 200);
    let supported_json: Value = supported_resp.json().await.expect("decode supported apis");
    let apis = supported_json["apis"].as_array().expect("apis array");
    for omitted in [
        "/v1/chain/get_light_stream_info",
        "/v1/chain/get_light_bootstrap",
        "/v1/chain/get_action_proof",
    ] {
        assert!(
            !apis.iter().any(|v| v == omitted),
            "expected {omitted} to be omitted when light_proof_cache_blocks = 0"
        );
    }

    // Light stream discovery and WebSocket subscription must both be refused cleanly.
    let stream_info = http
        .get(format!("{base_url}/v1/chain/get_light_stream_info"))
        .send()
        .await
        .expect("get_light_stream_info");
    assert_eq!(stream_info.status(), 404);

    let ws_refused = http
        .get(format!("{base_url}/v1/chain/light_stream"))
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await
        .expect("light_stream WS refusal");
    assert_eq!(ws_refused.status(), 404);

    // Light-proof endpoints return a distinct `unsupported_feature` error (`3100008`, HTTP 500)
    // rather than `unknown_block_exception`, and never panic.
    let bs_get = http
        .get(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .send()
        .await
        .expect("GET get_light_bootstrap");
    assert_eq!(bs_get.status(), 500);
    let bs_get_json: Value = bs_get.json().await.expect("decode GET bootstrap error");
    assert_eq!(bs_get_json["error"]["name"], "unsupported_feature");
    assert_eq!(bs_get_json["error"]["code"], 3_100_008);
    assert!(
        bs_get_json["error"]["details"][0]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("disabled")
    );

    let bs_post = http
        .post(format!("{base_url}/v1/chain/get_light_bootstrap"))
        .json(&json!({ "block_num_or_id": 102 }))
        .send()
        .await
        .expect("POST get_light_bootstrap");
    assert_eq!(bs_post.status(), 500);
    let bs_post_json: Value = bs_post.json().await.expect("decode POST bootstrap error");
    assert_eq!(bs_post_json["error"]["name"], "unsupported_feature");
    assert_eq!(bs_post_json["error"]["code"], 3_100_008);

    let ap_post = http
        .post(format!("{base_url}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 102, "action_index": 0 }))
        .send()
        .await
        .expect("POST get_action_proof");
    assert_eq!(ap_post.status(), 500);
    let ap_post_json: Value = ap_post
        .json()
        .await
        .expect("decode POST action proof error");
    assert_eq!(ap_post_json["error"]["name"], "unsupported_feature");
    assert_eq!(ap_post_json["error"]["code"], 3_100_008);
    assert!(
        ap_post_json["error"]["details"][0]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("disabled")
    );

    handle.wait_stopped().await.expect("clean shutdown");
}
