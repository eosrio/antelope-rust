//! Independent Phase 5 adversarial E2E verification suite for `antelope-node`.
//!
//! Derived strictly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `plugins/producer_plugin/` & `plugins/producer_api_plugin/` (producer slot
//!   rotation, pause/resume/runtime_options/schedule_protocol_feature_activations,
//!   opt-in HTTP admin gating)
//! - `libraries/chain/finalizer.cpp` & `safety.dat` (`SB-04` crash/restart zero
//!   equivocation monotonicity across restarts)
//! - `libraries/chain/fork_database.cpp` & `finality_core.cpp` (reversible sibling
//!   fork switching with mempool transaction return, `SB-05` strong-QC branch lockout)
//! - `libraries/chain/qc.cpp` & `plugins/net_plugin/` (P2P block/tx/vote gossip,
//!   zero forged/unknown-vote amplification, BLS12-381 Strong QC 2-chain LIB advance)
//! - `plugins/state_history_plugin/` (SHiP v1 live streaming of `block`, `traces`,
//!   `deltas`, and `finality_data`).
//!
//! Covers:
//! 1. 4-Node loopback P2P Savanna testnet E2E (3 rotating producers + 3 active BLS
//!    finalizers + 1 SHiP/HTTP observer), HTTP `push_transaction` -> P2P mempool
//!    gossip -> inclusion -> 2-chain LIB advance -> SHiP v1 `GetBlocksV1`, plus
//!    live wall-clock `enable_production_loop: true` auto-production check.
//! 2. Competing fork resolution (`101a` -> `101b` atomic switch + mempool return),
//!    `SB-05` Strong-QC branch lockout (`102b` resists higher-slot `101c`), and
//!    zero forged/unknown-finalizer vote amplification over P2P.
//! 3. Finalizer crash/restart `safety.dat` (`SB-04` zero equivocation at same slot)
//!    and opt-in Producer Admin HTTP API gating (`enable_producer_api: false` -> 403
//!    & absent from `get_supported_apis`; `true` -> all 6 active & functional).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    AggregatingQc, BlsSecretKey, FileSafetyStore, FinalityCore, FinalizerAuthority,
    FinalizerPolicy, SafetyStore, SavannaBootstrapState, VoteIngestOutcome, VoteMessage,
    bls_sign_vote, verify_qc,
};
use antelope_node::http_api::format_wire_signature;
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig, NodeRuntimeHandle};
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, NetMessage, P2pClient, P2pError};
use antelope_node::producer::{
    ForkVoteOutcome, ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus,
    ProducerNodeConfig, ProducerRuntimeOptions, extract_qc_from_signed_block,
    finality_vote_to_wire, wire_vote_to_finality,
};
use antelope_node::replay::ReplayBackendKind;
use antelope_node::ship_server::{
    GetBlocksRequestV0, GetBlocksRequestV1, SHIP_ABI_JSON, ShipRequest, ShipResult, ShipWsClient,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use reqwest::Client;
use serde_json::{Value, json};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

// =============================================================================
// Deterministic Key, ChainSpec & Savanna v8 Snapshot Helpers
// =============================================================================

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(19)
            .wrapping_add((i as u8).wrapping_mul(37))
            .wrapping_add(3);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-rust-phase5-node-e2e-bls-{tag:0<32}");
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

fn make_spec(chain_tag: u8, blocks_per_round: u32) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "phase5-e2e-testnet".to_string(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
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

struct TestnetGenesis {
    genesis_block_num: u32,
    genesis_id: Checksum256,
    snapshot_path: PathBuf,
    controller_state_builder: Box<dyn Fn() -> SavannaChainController<MemBackend>>,
}

fn create_savanna_snapshot(
    tmp_dir: &Path,
    spec: ChainSpec,
    genesis_slot: BlockSlot,
    producers: Vec<ProducerAuthority>,
    active_finalizer_policy: FinalizerPolicy,
    accounts: Vec<(Name, WirePublicKey, bool)>,
) -> TestnetGenesis {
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

    let spec_for_builder = spec;
    TestnetGenesis {
        genesis_block_num,
        genesis_id,
        snapshot_path,
        controller_state_builder: Box::new(move || {
            let (st, _) = build_state();
            SavannaChainController::from_chain_state(spec_for_builder.clone(), st)
                .expect("init helper controller")
        }),
    }
}

fn base_node_config(
    spec: &ChainSpec,
    snapshot_path: &Path,
    data_dir: PathBuf,
    p2p_listen: Option<SocketAddr>,
    p2p_peers: Vec<String>,
    http_listen: Option<SocketAddr>,
    ship_listen: Option<SocketAddr>,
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
        p2p_listen,
        p2p_peers,
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen,
        ship_listen,
        ship_dir: None,
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: ship_listen.is_some(),
        ship_retain_blocks: 128,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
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
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_account.fc_encode(&mut w).unwrap();
    single_key_auth(new_pk.clone()).fc_encode(&mut w).unwrap();
    single_key_auth(new_pk).fc_encode(&mut w).unwrap();
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: creator,
                permission: well_known_name("active"),
            }],
            data: w.into_bytes(),
        }],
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

fn packed_tx_to_push_json(packed: &PackedTransaction) -> Value {
    let sigs: Vec<String> = packed
        .signatures
        .iter()
        .map(|s| format_wire_signature(s).expect("format wire sig"))
        .collect();
    json!({
        "signatures": sigs,
        "compression": "none",
        "packed_context_free_data": hex::encode(&packed.packed_context_free_data),
        "packed_trx": hex::encode(&packed.packed_trx),
    })
}

/// Decodes a SHiP `traces` payload with the Spring SHiP ABI, checks that the onblock trace and
/// every block transaction trace carry Spring's `partial_transaction_v0` (PRR-059), and returns
/// how many input transaction partials carried signatures.
fn assert_ship_trace_partials(traces: &[u8], raw_block: &[u8]) -> usize {
    let abieos = rs_abieos::Abieos::new();
    abieos
        .set_abi_json("eosio", SHIP_ABI_JSON)
        .expect("load Spring SHiP ABI");
    let json = abieos
        .bin_to_json("eosio", "transaction_trace[]", traces)
        .expect("SHiP traces must decode with the Spring SHiP ABI");
    let decoded: Value = serde_json::from_str(&json).expect("traces JSON");
    let decoded = decoded.as_array().expect("transaction_trace[]");
    let block = <antelope_primitives::SignedBlock as antelope_primitives::FcDecode>::from_fc_bytes(
        raw_block,
    )
    .expect("signed block");
    assert_eq!(decoded.len(), block.transactions.len() + 1, "{json}");
    let mut signed = 0usize;
    for (idx, trace) in decoded.iter().enumerate() {
        let partial = &trace[1]["partial"];
        assert_eq!(partial[0], "partial_transaction_v0", "{json}");
        if idx == 0 {
            assert_eq!(partial[1]["signatures"], json!([]), "onblock partial");
        } else if let antelope_primitives::TransactionReceiptTrx::Packed(packed) =
            &block.transactions[idx - 1].trx
        {
            let sigs = partial[1]["signatures"].as_array().expect("signatures");
            assert_eq!(sigs.len(), packed.signatures.len(), "{json}");
            if !sigs.is_empty() {
                signed += 1;
            }
        }
    }
    signed
}

async fn wait_for_head(
    handle: &NodeRuntimeHandle,
    expected_num: u32,
    expected_id: Option<Checksum256>,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let h = handle.head_state().await.expect("head_state");
        if h.block_num >= expected_num
            && expected_id.is_none_or(|id| h.block_num == expected_num && h.block_id == id)
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for head >= {expected_num} (id={expected_id:?}), current head={h:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_mempool_at_least(handle: &NodeRuntimeHandle, min_len: usize, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let len = handle.mempool_len().await.expect("mempool_len");
        if len >= min_len {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for mempool_len >= {min_len}, current={len}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn aggregate_votes_ctrl(
    ctrl: &SavannaChainController<MemBackend>,
    votes: &[(&BlsSecretKey, bool)],
) -> Qc {
    let hs = ctrl.header_state();
    let bn = hs.block_num();
    let bid = hs.block_id();
    let policies = hs.get_finalizer_policies(bn).unwrap();
    let mut agg = AggregatingQc::new(
        policies.finality_digest,
        Arc::clone(&policies.active_policy),
        policies.pending_policy.clone(),
    )
    .unwrap();
    for &(sk, strong) in votes {
        let sig = bls_sign_vote(sk, &policies.finality_digest, strong).unwrap();
        let out = agg
            .ingest_vote(&VoteMessage {
                block_id: bid,
                strong,
                finalizer_key: sk.public_key(),
                sig,
            })
            .unwrap();
        assert!(matches!(out, VoteIngestOutcome::Accepted { .. }));
    }
    let qc = agg.get_best_qc(bn).unwrap().expect("QC quorum met");
    verify_qc(&qc, &policies).unwrap();
    qc
}

// =============================================================================
// 1a. 4-Node Loopback P2P Savanna Testnet E2E (3 Producers + 3 Finalizers + Observer)
// =============================================================================

#[tokio::test]
async fn four_node_loopback_p2p_savanna_testnet_e2e_rotation_gossip_lib_and_ship_v1() {
    let tmp = TempDir::new().unwrap();
    // blocks_per_round = 2 -> proda (2 slots) -> prodb (2 slots) -> prodc (2 slots) -> proda ...
    let blocks_per_round = 2u32;
    let spec = make_spec(0x61, blocks_per_round);

    let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x01)).unwrap();
    let proda_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x02)).unwrap();
    let prodb_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x03)).unwrap();
    let prodc_sk = PrivateKey::from_r1_bytes(deterministic_scalar(0x04)).unwrap();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x05)).unwrap();
    let bob_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x06)).unwrap();
    let charlie_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x07)).unwrap();

    let fin1 = deterministic_bls("testnet-fin-1");
    let fin2 = deterministic_bls("testnet-fin-2");
    let fin3 = deterministic_bls("testnet-fin-3");

    let mk_prod = |name: Name, sk: &PrivateKey| ProducerAuthority {
        producer_name: name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: sk.public_key(),
                weight: 1,
            }],
        }),
    };
    let producers = vec![
        mk_prod(n("proda"), &proda_sk),
        mk_prod(n("prodb"), &prodb_sk),
        mk_prod(n("prodc"), &prodc_sk),
    ];
    let fin_policy = FinalizerPolicy {
        generation: 1,
        threshold: 2, // 2/3 BFT supermajority
        finalizers: vec![
            FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            },
            FinalizerAuthority {
                description: "fin2".into(),
                weight: 1,
                public_key: fin2.public_key(),
            },
            FinalizerAuthority {
                description: "fin3".into(),
                weight: 1,
                public_key: fin3.public_key(),
            },
        ],
    };

    // Genesis at slot 1000 (1000 / 2 = 500; 500 % 3 = 2, next slot 1001 = 500%3=2(prodc),
    // 1002 = 501%3=0(proda), 1004 = 502%3=1(prodb), 1006 = 503%3=2(prodc)!)
    let genesis_slot = BlockSlot::new(1000);
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        producers,
        fin_policy,
        vec![
            (EOSIO_ACCOUNT, eosio_sk.public_key(), true),
            (n("proda"), proda_sk.public_key(), false),
            (n("prodb"), prodb_sk.public_key(), false),
            (n("prodc"), prodc_sk.public_key(), false),
            (n("alice"), alice_sk.public_key(), false),
            (n("bob"), bob_sk.public_key(), false),
        ],
    );

    // Write real --signature-provider-file files on disk (zero hardcoded PVT_* literals!)
    let write_provider_file =
        |fname: &str, block_sk: &PrivateKey, bls_sk: &BlsSecretKey| -> PathBuf {
            let p = tmp.path().join(fname);
            let content = format!(
                "# Auto-generated test provider file\n{}\n{}\n",
                format_ecdsa_provider(block_sk),
                format_bls_provider(bls_sk),
            );
            std::fs::write(&p, content).expect("write signature provider file");
            p
        };
    let prov_file_1 = write_provider_file("node1-keys.txt", &proda_sk, &fin1);
    let prov_file_2 = write_provider_file("node2-keys.txt", &prodb_sk, &fin2);
    let prov_file_3 = write_provider_file("node3-keys.txt", &prodc_sk, &fin3);

    // Boot 4 real NodeRuntime instances forming a real inbound + outbound loopback P2P mesh:
    //   Node 1 (proda + fin1): listens on P2P
    //   Node 2 (prodb + fin2): listens on P2P, dials Node 1
    //   Node 3 (prodc + fin3): listens on P2P, dials Node 1 & Node 2
    //   Node 4 (Observer HTTP + SHiP v1): listens on P2P/HTTP/SHiP, dials Nodes 1, 2, 3
    let node1 = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node1"),
            Some(loopback_ephemeral()),
            vec![],
            None,
            None,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![],
            signature_provider_file: Some(prov_file_1),
            safety_file: Some(tmp.path().join("node1").join("safety.dat")),
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_producer_api: false,
            start_paused: false,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node 1 (proda + fin1)");
    let addr1 = node1.p2p_local_addr().unwrap().to_string();

    let node2 = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node2"),
            Some(loopback_ephemeral()),
            vec![addr1.clone()],
            None,
            None,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("prodb")],
            signature_providers: vec![],
            signature_provider_file: Some(prov_file_2),
            safety_file: Some(tmp.path().join("node2").join("safety.dat")),
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_producer_api: false,
            start_paused: false,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node 2 (prodb + fin2)");
    let addr2 = node2.p2p_local_addr().unwrap().to_string();

    let node3 = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node3"),
            Some(loopback_ephemeral()),
            vec![addr1.clone(), addr2.clone()],
            None,
            None,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("prodc")],
            signature_providers: vec![],
            signature_provider_file: Some(prov_file_3),
            safety_file: Some(tmp.path().join("node3").join("safety.dat")),
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_producer_api: false,
            start_paused: false,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node 3 (prodc + fin3)");
    let addr3 = node3.p2p_local_addr().unwrap().to_string();

    let node4 = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node4"),
            Some(loopback_ephemeral()),
            vec![addr1, addr2, addr3],
            Some(loopback_ephemeral()),
            Some(loopback_ephemeral()),
        ),
        ProducerNodeConfig {
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_producer_api: false,
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node 4 (SHiP/HTTP observer)");
    let http4 = format!("http://{}", node4.http_local_addr().unwrap());
    let ship4 = node4.ship_local_addr().unwrap();

    // Allow outbound P2P handshakes to complete across the 4-node mesh
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Submit a signed user transaction (`alice` creating `charlie`) via HTTP on Node 4 (Observer)!
    let user_tx = mk_newaccount_tx(
        &spec,
        genesis.genesis_id,
        genesis_slot,
        n("alice"),
        n("charlie"),
        charlie_sk.public_key(),
        &alice_sk,
    );
    let user_tx_id = user_tx.id().unwrap();
    let http_client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let push_resp = http_client
        .post(format!("{http4}/v1/chain/push_transaction"))
        .json(&packed_tx_to_push_json(&user_tx))
        .send()
        .await
        .expect("HTTP POST /v1/chain/push_transaction");
    let push_status = push_resp.status();
    let push_body: Value = push_resp.json().await.expect("push_transaction JSON");
    assert!(
        push_status.is_success(),
        "push_transaction on observer MUST succeed, got {push_status}: {push_body}"
    );
    assert_eq!(
        push_body["transaction_id"].as_str(),
        Some(user_tx_id.to_string().as_str())
    );

    // Verify P2P transaction gossip delivers `user_tx` from Observer (Node 4) into producing nodes' mempools!
    let producer_nodes: [&NodeRuntimeHandle; 3] = [&node1, &node2, &node3];
    for (idx, pnode) in producer_nodes.iter().enumerate() {
        wait_for_mempool_at_least(pnode, 1, Duration::from_secs(5)).await;
        assert!(
            pnode.mempool_len().await.unwrap() >= 1,
            "producing node {} must receive gossiped user tx",
            idx + 1
        );
    }

    // Step 8 consecutive slots across ALL 3 rotating producers (prodc -> proda -> prodb -> prodc -> proda)!
    // Each produced block gossips over P2P, triggers active FinalizerVoterPool BLS signing on
    // Nodes 1, 2, 3, gossips real BLS12-381 votes over P2P, assembles Strong QCs in AggregatingQc,
    // and advances 2-chain LIB across all 4 nodes!
    let mut producers_seen = BTreeSet::new();
    let mut tx_included_block = None;
    let mut last_block_num = genesis.genesis_block_num;
    let mut last_block_id = genesis.genesis_id;
    let mut qc_blocks_seen = 0u32;

    for step in 1u32..=8 {
        let slot_val = genesis_slot.as_u32() + step;
        let slot = BlockSlot::new(slot_val);
        let sched_idx = ((slot_val / blocks_per_round) % 3) as usize;
        let sched_node = producer_nodes[sched_idx];

        let produced = sched_node
            .produce_block_for_slot(Some(slot))
            .await
            .expect("produce_block_for_slot")
            .unwrap_or_else(|| {
                panic!(
                    "scheduled producer node {} must produce at slot {slot_val}",
                    sched_idx + 1
                )
            });

        let bn = produced.detailed.outcome.block_num;
        let bid = produced.detailed.outcome.block_id;
        assert_eq!(bn, genesis.genesis_block_num + step);
        producers_seen.insert(produced.signed_block.signed_header.header.producer);
        if produced.included_trx_ids.contains(&user_tx_id) {
            tx_included_block = Some(bn);
        }
        if extract_qc_from_signed_block(&produced.signed_block).is_some_and(|qc| qc.is_strong()) {
            qc_blocks_seen += 1;
        }
        last_block_num = bn;
        last_block_id = bid;

        // Wait for ALL 4 nodes to receive & apply block `bn` over P2P
        for node in [&node1, &node2, &node3, &node4] {
            wait_for_head(node, bn, Some(bid), Duration::from_secs(5)).await;
        }
        // Brief window for finalizer BLS votes to gossip across P2P before next slot
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    assert_eq!(
        producers_seen.len(),
        3,
        "all 3 rotating producers (proda, prodb, prodc) must produce blocks, saw {producers_seen:?}"
    );
    assert!(
        tx_included_block.is_some(),
        "gossiped user tx MUST be included in a produced block"
    );
    assert!(
        qc_blocks_seen >= 3,
        "real gossiped BLS12-381 Strong QCs must be assembled & attached in produced blocks (saw {qc_blocks_seen})"
    );

    // Verify ALL 4 nodes converged on identical head AND advanced LIB via real Strong QCs!
    let mut converged_lib = None;
    for (i, node) in [&node1, &node2, &node3, &node4].iter().enumerate() {
        let h = node.head_state().await.unwrap();
        assert_eq!(h.block_num, last_block_num, "node {} head num", i + 1);
        assert_eq!(h.block_id, last_block_id, "node {} head id", i + 1);
        assert!(
            h.last_irreversible_block_num >= genesis.genesis_block_num + 3,
            "node {} LIB must advance via real gossiped BLS Strong QCs, got {}",
            i + 1,
            h.last_irreversible_block_num
        );
        if let Some(prev_lib) = converged_lib {
            assert_eq!(
                h.last_irreversible_block_num, prev_lib,
                "LIB mismatch across nodes"
            );
        } else {
            converged_lib = Some(h.last_irreversible_block_num);
        }
    }

    // Verify user transaction (`charlie` account) is committed in state on Observer Node 4 via HTTP!
    let charlie_resp = http_client
        .post(format!("{http4}/v1/chain/get_account"))
        .json(&json!({ "account_name": "charlie" }))
        .send()
        .await
        .expect("HTTP get_account charlie");
    assert_eq!(charlie_resp.status(), 200);
    let charlie_json: Value = charlie_resp.json().await.unwrap();
    assert_eq!(charlie_json["account_name"], "charlie");

    let tx_bn = tx_included_block.unwrap();
    let blk_json: Value = http_client
        .post(format!("{http4}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": tx_bn }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        blk_json["transactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["trx"]["id"].as_str() == Some(user_tx_id.to_string().as_str())),
        "included tx must appear in HTTP get_block({tx_bn}): {blk_json}"
    );

    // Connect real ShipWsClient to Node 4 and verify GetBlocksV1 streams block + traces + deltas + finality_data!
    let (mut ship_ws, abi_text) =
        ShipWsClient::connect(ship4, Duration::from_secs(5), DEFAULT_MAX_FRAME_BYTES)
            .await
            .expect("connect ShipWsClient to Node 4");
    assert_eq!(
        abi_text, SHIP_ABI_JSON,
        "SHiP initial ABI frame must match SHIP_ABI_JSON"
    );

    ship_ws
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: genesis.genesis_block_num + 1,
                end_block_num: last_block_num + 1,
                max_messages_in_flight: 16,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .expect("send SHiP GetBlocksV1");

    let mut ship_received = 0u32;
    let mut ship_saw_non_empty_traces = false;
    let mut ship_signed_partials = 0usize;
    for expected_bn in (genesis.genesis_block_num + 1)..=last_block_num {
        match ship_ws.recv_result().await.expect("recv SHiP GetBlocksV1") {
            ShipResult::GetBlocksV1(res) => {
                assert_eq!(res.base.this_block.unwrap().block_num, expected_bn);
                assert!(
                    !res.base
                        .block
                        .as_ref()
                        .expect("SHiP block bytes")
                        .is_empty(),
                    "SHiP block {expected_bn} must be non-empty"
                );
                assert!(
                    !res.base
                        .deltas
                        .as_ref()
                        .expect("SHiP deltas bytes")
                        .is_empty(),
                    "SHiP deltas {expected_bn} must be non-empty"
                );
                assert!(
                    !res.finality_data
                        .as_ref()
                        .expect("SHiP finality_data bytes")
                        .is_empty(),
                    "SHiP finality_data {expected_bn} must be non-empty"
                );
                if res.base.traces.as_ref().is_some_and(|tr| !tr.is_empty()) {
                    ship_saw_non_empty_traces = true;
                    ship_signed_partials += assert_ship_trace_partials(
                        res.base.traces.as_deref().unwrap_or_default(),
                        res.base.block.as_deref().unwrap_or_default(),
                    );
                }
                ship_received += 1;
            }
            other => panic!("expected ShipResult::GetBlocksV1, got {other:?}"),
        }
    }
    assert_eq!(ship_received, 8);
    assert!(
        ship_saw_non_empty_traces,
        "SHiP v1 must stream non-empty traces for produced blocks"
    );
    assert!(
        ship_signed_partials > 0,
        "the included user transaction's SHiP trace must carry its signed partial"
    );

    ship_ws.close().await.unwrap();
    for node in [node4, node3, node2, node1] {
        node.shutdown();
        node.wait_stopped().await.unwrap();
    }
}

// =============================================================================
// 1b. Live Wall-Clock Auto-Production Loop (`enable_production_loop: true`)
// =============================================================================

#[tokio::test]
async fn live_wall_clock_auto_production_loop_produces_blocks_and_advances_lib() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x62, 12);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x12)).unwrap();
    let fin1 = deterministic_bls("wallclock-fin-1");

    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let now_slot = spec.timing.timestamp_ms_to_slot(now_ms).unwrap();
    let genesis_slot = BlockSlot::new(now_slot.as_u32().saturating_sub(2));

    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let node = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("wallclock_node"),
            None,
            vec![],
            None,
            None,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![format_ecdsa_provider(&prod_sk), format_bls_provider(&fin1)],
            signature_provider_file: None,
            safety_file: Some(tmp.path().join("wallclock_node").join("safety.dat")),
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_producer_api: false,
            start_paused: false,
            enable_production_loop: true,
            // Single-producer chain: no block ever arrives from the network, so production
            // must be enabled explicitly (Spring `--enable-stale-production`, PRR-042).
            enable_stale_production: true,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start wall-clock auto-producing NodeRuntime");

    // Wait up to 6 seconds for live wall-clock slots to auto-produce >= 3 blocks AND advance LIB!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let h = node.head_state().await.unwrap();
        if h.block_num >= genesis.genesis_block_num + 3
            && h.last_irreversible_block_num > genesis.genesis_block_num
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "wall-clock production loop failed to produce >= 3 blocks & advance LIB within 6s: {h:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    node.shutdown();
    node.wait_stopped().await.unwrap();
}

// =============================================================================
// 2. Competing Fork Resolution, SB-05 Strong-QC Lockout & Zero Forged-Vote Relay
// =============================================================================

#[tokio::test]
async fn competing_fork_resolution_sb05_strong_qc_lockout_and_zero_forged_vote_amplification() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x63, 12);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x21)).unwrap();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x22)).unwrap();
    let new_acct_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x23)).unwrap();
    let fin1 = deterministic_bls("fork-fin-1");
    let fin2 = deterministic_bls("fork-fin-2");
    let fin3 = deterministic_bls("fork-fin-3");
    let rogue = deterministic_bls("fork-rogue");

    let genesis_slot = BlockSlot::new(1000);
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 2, // 2/3 threshold
            finalizers: vec![
                FinalizerAuthority {
                    description: "fin1".into(),
                    weight: 1,
                    public_key: fin1.public_key(),
                },
                FinalizerAuthority {
                    description: "fin2".into(),
                    weight: 1,
                    public_key: fin2.public_key(),
                },
                FinalizerAuthority {
                    description: "fin3".into(),
                    weight: 1,
                    public_key: fin3.public_key(),
                },
            ],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
            (n("alice"), alice_sk.public_key(), false),
        ],
    );

    // Boot 2 live NodeRuntime peers (Node A & Node B) over loopback TCP P2P.
    // Neither holds BLS finalizer keys so we deterministically drive & verify exact votes/QCs!
    let node_a = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node_a"),
            Some(loopback_ephemeral()),
            vec![],
            None,
            None,
        ),
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![format_ecdsa_provider(&prod_sk)],
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node A");
    let addr_a = node_a.p2p_local_addr().unwrap();

    let node_b = NodeRuntime::start_with_producer(
        base_node_config(
            &spec,
            &genesis.snapshot_path,
            tmp.path().join("node_b"),
            Some(loopback_ephemeral()),
            vec![addr_a.to_string()],
            None,
            None,
        ),
        ProducerNodeConfig {
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start Node B");

    // Also attach a direct P2pClient wire observer to Node A to prove ZERO forged/unknown vote relay!
    let timeout = Duration::from_secs(5);
    let mut wire_obs = P2pClient::connect(
        &addr_a.to_string(),
        spec.network.chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .expect("connect P2pClient observer to Node A");
    wire_obs
        .handshake(
            spec.network.chain_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            timeout,
        )
        .await
        .expect("observer P2P handshake");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1. Push a user transaction `tx_a` to Node A and produce Block 101a (slot 1001)
    let tx_a = mk_newaccount_tx(
        &spec,
        genesis.genesis_id,
        genesis_slot,
        n("alice"),
        n("forkacct"),
        new_acct_sk.public_key(),
        &alice_sk,
    );
    let tx_a_id = tx_a.id().unwrap();
    node_a
        .push_transaction(tx_a, false)
        .await
        .expect("push tx_a to Node A mempool");
    assert_eq!(node_a.mempool_len().await.unwrap(), 1);

    let out_101a = node_a
        .produce_block_for_slot(Some(BlockSlot::new(1001)))
        .await
        .expect("produce 101a")
        .expect("101a produced");
    let id_101a = out_101a.detailed.outcome.block_id;
    let strong_digest_101a = out_101a.detailed.strong_digest;
    assert_eq!(out_101a.included_trx_ids, vec![tx_a_id]);
    assert_eq!(
        node_a.mempool_len().await.unwrap(),
        0,
        "mempool should drain once tx_a is included in 101a"
    );

    // Wait for Node B and wire_obs to receive 101a over P2P
    wait_for_head(&node_b, 101, Some(id_101a), timeout).await;
    match wire_obs.recv_message(timeout).await.unwrap() {
        NetMessage::SignedBlock(b) => assert_eq!(b.block_id().unwrap(), id_101a),
        other => panic!("expected broadcast SignedBlock 101a, got {other:?}"),
    }

    // 2. Adversarial Zero Forged-Vote & Unknown-Finalizer Amplification Check:
    //    (a) Forged BLS vote (fin1's key, signed by fin2's secret!) -> InvalidSignature
    let forged_vote = finality_vote_to_wire(&VoteMessage {
        block_id: id_101a,
        strong: true,
        finalizer_key: fin1.public_key(),
        sig: bls_sign_vote(&fin2, &strong_digest_101a, true).unwrap(),
    });
    assert_eq!(
        node_a.ingest_vote(forged_vote).await.unwrap(),
        ForkVoteOutcome::InvalidSignature,
        "forged BLS signature MUST return InvalidSignature"
    );

    //    (b) Unknown finalizer vote (rogue key, validly self-signed) -> UnknownFinalizer
    let unknown_vote = finality_vote_to_wire(&VoteMessage {
        block_id: id_101a,
        strong: true,
        finalizer_key: rogue.public_key(),
        sig: bls_sign_vote(&rogue, &strong_digest_101a, true).unwrap(),
    });
    assert_eq!(
        node_a.ingest_vote(unknown_vote).await.unwrap(),
        ForkVoteOutcome::UnknownFinalizer,
        "unknown finalizer vote MUST return UnknownFinalizer"
    );

    // Neither forged nor unknown vote may be relayed to wire_obs or Node B!
    let leaked = wire_obs.recv_message(Duration::from_millis(250)).await;
    assert!(
        matches!(leaked, Err(P2pError::Timeout(_))),
        "forged/unknown votes MUST NOT be relayed to P2P peers, got {leaked:?}"
    );

    // Positive relay proof: 1 valid vote from fin1 (below 2/3 threshold so no QC yet!)
    // MUST be accepted by Node A AND relayed over P2P to wire_obs AND Node B!
    let fin1_vote = VoteMessage {
        block_id: id_101a,
        strong: true,
        finalizer_key: fin1.public_key(),
        sig: bls_sign_vote(&fin1, &strong_digest_101a, true).unwrap(),
    };
    let valid_v1 = finality_vote_to_wire(&fin1_vote);
    assert_eq!(
        wire_vote_to_finality(&valid_v1),
        fin1_vote,
        "finality_vote_to_wire <-> wire_vote_to_finality must round-trip losslessly"
    );
    assert!(matches!(
        node_a.ingest_vote(valid_v1.clone()).await.unwrap(),
        ForkVoteOutcome::Accepted {
            block_num: 101,
            quorum_newly_met: false,
            strong_newly_met: false,
        }
    ));
    match wire_obs.recv_message(timeout).await.unwrap() {
        NetMessage::Vote(v) => {
            assert_eq!(v.block_id, id_101a);
            assert_eq!(v.finalizer_key.0, *fin1.public_key().as_bytes());
        }
        other => panic!("expected relayed valid Vote from Node A, got {other:?}"),
    }
    // Wait briefly for Node B to process relayed vote, then assert re-submitting returns Duplicate!
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        node_b.ingest_vote(valid_v1).await.unwrap(),
        ForkVoteOutcome::Duplicate,
        "Node B must already have received the relayed valid vote from Node A"
    );

    // 3. Competing Reversible Sibling Fork Switch (`101a` slot 1001 -> `101b` slot 1002):
    //    Build `101b` (slot 1002, empty) and `102b` (slot 1003, carrying Strong QC on 101b)
    //    on an isolated offline controller starting from genesis 100.
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(prod_sk.clone());

    let mut fork_b_ctrl = (genesis.controller_state_builder)();
    let out_101b = fork_b_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1002),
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
        .expect("produce competing sibling 101b at slot 1002");
    let id_101b = out_101b.detailed.outcome.block_id;
    assert_ne!(id_101b, id_101a);

    // Feed `101b` (slot 1002 > slot 1001) to Node A (currently on `101a`):
    // MUST atomically switch head to `101b` AND return abandoned `tx_a` to Node A's mempool!
    node_a
        .apply_raw_block(out_101b.raw_signed_block.clone())
        .await
        .expect("apply competing sibling 101b on Node A");
    let head_after_switch = node_a.head_state().await.unwrap();
    assert_eq!(
        head_after_switch.block_id, id_101b,
        "Node A MUST atomically switch fork from 101a (slot 1001) to 101b (slot 1002)"
    );
    assert_eq!(
        node_a.mempool_len().await.unwrap(),
        1,
        "abandoned transaction tx_a from rolled-back fork 101a MUST return to Node A's mempool"
    );

    // 4. `SB-05` Strong-QC Branch Lockout:
    //    Advance `102b` (slot 1003) on top of `101b` carrying a Strong QC on `101b` (fin1 + fin2).
    let qc_101b = aggregate_votes_ctrl(&fork_b_ctrl, &[(&fin1, true), (&fin2, true)]);
    assert!(qc_101b.is_strong());
    let out_102b = fork_b_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1003),
                expected_producer: Some(n("proda")),
                qc: Some(qc_101b),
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
        .expect("produce 102b with Strong QC on 101b");
    let id_102b = out_102b.detailed.outcome.block_id;

    node_a
        .apply_raw_block(out_102b.raw_signed_block)
        .await
        .expect("apply 102b on Node A");
    assert_eq!(node_a.head_state().await.unwrap().block_id, id_102b);

    // Build higher-slot competing fork `101c` (slot 1005) on genesis 100!
    let mut fork_c_ctrl = (genesis.controller_state_builder)();
    let out_101c = fork_c_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1005),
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
        .expect("produce competing higher-slot fork 101c at slot 1005");
    let id_101c = out_101c.detailed.outcome.block_id;

    // Feed `101c` to Node A -> SB-05 branch lockout MUST keep head on `102b`!
    let _ = node_a.apply_raw_block(out_101c.raw_signed_block).await;
    let head_after_101c = node_a.head_state().await.unwrap();
    assert_eq!(
        head_after_101c.block_id, id_102b,
        "SB-05 Strong-QC lockout MUST keep head on 102b instead of higher-slot competing fork 101c ({id_101c})"
    );
    assert_eq!(head_after_101c.block_num, 102);

    drop(wire_obs);
    node_b.shutdown();
    node_a.shutdown();
    node_b.wait_stopped().await.unwrap();
    node_a.wait_stopped().await.unwrap();
}

// =============================================================================
// 2b. PRR-046: Peer Vote -> Vote Pool -> Chain Writer -> Fork-Tree QC (End to End)
// =============================================================================

/// One `[u32 LE len][varuint32 9][vote_message]` frame, as a Spring peer sends a vote.
fn vote_frame(vote: &VoteMessage) -> Vec<u8> {
    let wire = finality_vote_to_wire(vote);
    let mut w = FcWriter::new();
    w.write_varuint32(9);
    wire.block_id.fc_encode(&mut w).unwrap();
    wire.strong.fc_encode(&mut w).unwrap();
    wire.finalizer_key.fc_encode(&mut w).unwrap();
    wire.sig.fc_encode(&mut w).unwrap();
    let payload = w.into_bytes();
    let mut frame = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    frame.extend_from_slice(&payload);
    frame
}

/// Reads one Prometheus sample from the node's `/metrics`.
async fn metric_value(client: &Client, monitor: SocketAddr, name: &str) -> u64 {
    let body = client
        .get(format!("http://{monitor}/metrics"))
        .send()
        .await
        .expect("scrape /metrics")
        .text()
        .await
        .expect("metrics body");
    body.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == name).then(|| value.trim().parse::<u64>().ok())?
        })
        .unwrap_or_else(|| panic!("metric {name} missing"))
}

/// PRR-046: valid Savanna votes sent by a peer over a loopback socket are verified off the
/// chain writer by the vote pool, handed by the bridge task to `WriterClient::ingest_vote`,
/// aggregated in the fork tree into a strong QC, and that QC goes into the next block, with no
/// direct `ingest_vote` call anywhere.
#[tokio::test]
async fn prr046_peer_votes_over_p2p_are_verified_aggregated_and_form_a_qc() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x64, 12);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x31)).unwrap();
    let fin1 = deterministic_bls("e2e-vote-fin-1");
    let fin2 = deterministic_bls("e2e-vote-fin-2");
    let fin3 = deterministic_bls("e2e-vote-fin-3");
    let genesis_slot = BlockSlot::new(1000);
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: [&fin1, &fin2, &fin3]
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin{}", i + 1),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    // A producer without finalizer keys: every vote it aggregates came from the peer.
    let mut cfg = base_node_config(
        &spec,
        &genesis.snapshot_path,
        tmp.path().join("node"),
        Some(loopback_ephemeral()),
        vec![],
        None,
        None,
    );
    cfg.monitor_listen = Some(loopback_ephemeral());
    let node = NodeRuntime::start_with_producer(
        cfg,
        ProducerNodeConfig {
            producer_names: vec![n("proda")],
            signature_providers: vec![format_ecdsa_provider(&prod_sk)],
            allow_non_durable_safety_store: cfg!(not(unix)),
            enable_production_loop: false,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start node");
    let addr = node.p2p_local_addr().unwrap();
    let monitor = node.monitor_local_addr().expect("monitor listener");
    let http = Client::new();

    let timeout = Duration::from_secs(5);
    let mut peer = P2pClient::connect(
        &addr.to_string(),
        spec.network.chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .expect("connect peer");
    peer.handshake(
        spec.network.chain_id,
        genesis.genesis_block_num,
        genesis.genesis_id,
        genesis.genesis_block_num,
        genesis.genesis_id,
        timeout,
    )
    .await
    .expect("peer handshake");
    let (mut peer_rx, mut peer_tx) = peer.into_split();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let out_101 = node
        .produce_block_for_slot(Some(BlockSlot::new(1001)))
        .await
        .expect("produce 101")
        .expect("101 produced");
    let id_101 = out_101.detailed.outcome.block_id;
    let digest_101 = out_101.detailed.strong_digest;
    assert_eq!(out_101.detailed.outcome.block_num, 101);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        assert!(tokio::time::Instant::now() < deadline, "101 never relayed");
        if let (NetMessage::SignedBlock(b), _) =
            peer_rx.recv_message_with_raw(timeout).await.expect("frame")
        {
            assert_eq!(b.block_id().unwrap(), id_101);
            break;
        }
    }
    assert_eq!(
        metric_value(&http, monitor, "antelope_p2p_vote_threads").await,
        4,
        "Spring's default vote-threads"
    );

    // Two of three finalizers vote strong on 101, over the wire only.
    for sk in [&fin1, &fin2] {
        let frame = vote_frame(&VoteMessage {
            block_id: id_101,
            strong: true,
            finalizer_key: sk.public_key(),
            sig: bls_sign_vote(sk, &digest_101, true).unwrap(),
        });
        peer_tx
            .send_raw_frame(&frame, timeout)
            .await
            .expect("send vote");
    }

    // Verified by the pool, then aggregated by the writer into a strong QC on 101.
    let reg = node.peer_registry();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let verified = reg.stats().votes_verified;
        let qc_block = metric_value(&http, monitor, "antelope_savanna_last_qc_block_num").await;
        if verified >= 2 && qc_block >= 101 {
            assert_eq!(qc_block, 101);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer votes never formed a QC (verified={verified}, last QC block={qc_block}): {:?}",
            reg.stats()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let stats = reg.stats();
    assert_eq!(stats.votes_verified, 2, "{stats:?}");
    assert_eq!(stats.votes_rejected_invalid, 0, "{stats:?}");
    assert_eq!(
        metric_value(&http, monitor, "antelope_savanna_votes_accepted_total").await,
        2
    );

    // The next block carries the strong QC the peer's votes formed, and it verifies.
    let out_102 = node
        .produce_block_for_slot(Some(BlockSlot::new(1002)))
        .await
        .expect("produce 102")
        .expect("102 produced");
    let qc = extract_qc_from_signed_block(&out_102.signed_block).expect("102 carries a QC");
    assert_eq!(qc.block_num, 101);
    assert!(qc.is_strong(), "two strong votes of three form a strong QC");

    drop((peer_rx, peer_tx));
    node.shutdown();
    node.wait_stopped().await.unwrap();
}

// =============================================================================
// 3a. Finalizer Crash/Restart `safety.dat` (`SB-04` Zero Equivocation)
// =============================================================================

#[tokio::test]
async fn finalizer_crash_restart_safety_dat_sb04_zero_equivocation() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x64, 12);

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x31)).unwrap();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x32)).unwrap();
    let extra_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x33)).unwrap();
    let fin1 = deterministic_bls("sb04-crash-fin-1");

    let genesis_slot = BlockSlot::new(1000);
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
            (n("alice"), alice_sk.public_key(), false),
        ],
    );

    // Pre-build TWO distinct valid competing blocks `101a` and `101b` at the EXACT SAME SLOT 1001!
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(prod_sk.clone());

    let mut ctrl_a = (genesis.controller_state_builder)();
    let out_101a = ctrl_a
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001),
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
        .expect("produce 101a at slot 1001");
    let id_101a = out_101a.detailed.outcome.block_id;

    let mut ctrl_b = (genesis.controller_state_builder)();
    let tx_b = mk_newaccount_tx(
        &spec,
        genesis.genesis_id,
        genesis_slot,
        n("alice"),
        n("equivacct"),
        extra_sk.public_key(),
        &alice_sk,
    );
    let out_101b = ctrl_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1001), // EXACT SAME SLOT 1001!
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_b],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce competing 101b at same slot 1001");
    let id_101b = out_101b.detailed.outcome.block_id;
    assert_ne!(
        id_101a, id_101b,
        "competing blocks at slot 1001 must have distinct IDs"
    );

    // Also build `102b` at strictly greater slot 1002 atop `101b` (to prove liveness after restart!)
    let out_102b = ctrl_b
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(1002),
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
        .expect("produce 102b at slot 1002");
    let id_102b = out_102b.detailed.outcome.block_id;

    let safety_path = tmp.path().join("persistent_safety.dat");
    let timeout = Duration::from_secs(5);

    // Phase 1: Start finalizer Node F1 with persistent `safety.dat`, accept `101a` -> emits Strong vote!
    {
        let node_f1 = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("fin_run_1"),
                Some(loopback_ephemeral()),
                vec![],
                None,
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![],
                signature_providers: vec![format_bls_provider(&fin1)],
                safety_file: Some(safety_path.clone()),
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start finalizer Node F1");

        let mut obs1 = P2pClient::connect(
            &node_f1.p2p_local_addr().unwrap().to_string(),
            spec.network.chain_id,
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        obs1.handshake(
            spec.network.chain_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            timeout,
        )
        .await
        .unwrap();

        node_f1
            .apply_raw_block(out_101a.raw_signed_block)
            .await
            .expect("Node F1 applies 101a");

        // Observe the Strong BLS vote broadcast by Node F1 for 101a!
        let mut saw_vote_101a = false;
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            match obs1.recv_message(Duration::from_millis(500)).await {
                Ok(NetMessage::Vote(v)) => {
                    assert_eq!(v.block_id, id_101a);
                    assert!(v.strong, "initial vote on 101a must be strong");
                    assert_eq!(v.finalizer_key.0, *fin1.public_key().as_bytes());
                    saw_vote_101a = true;
                    break;
                }
                Ok(NetMessage::SignedBlock(_)) => continue,
                Ok(other) => panic!("unexpected P2P message from Node F1: {other:?}"),
                Err(P2pError::Timeout(_)) => continue,
                Err(e) => panic!("P2P observer error: {e}"),
            }
        }
        assert!(
            saw_vote_101a,
            "Node F1 MUST cast and broadcast a strong BLS vote on 101a"
        );

        drop(obs1);
        node_f1.shutdown();
        node_f1.wait_stopped().await.unwrap();
    }

    // Verify `safety.dat` on disk persisted `last_vote = (id_101a, slot 1001)`!
    let open_safety = |p: &Path| -> FileSafetyStore {
        #[cfg(unix)]
        {
            FileSafetyStore::open(p).expect("open FileSafetyStore on unix")
        }
        #[cfg(not(unix))]
        {
            FileSafetyStore::open_without_dir_sync_for_dev(p)
                .expect("open FileSafetyStore on windows")
        }
    };
    {
        let store = open_safety(&safety_path);
        let fsi = store
            .load(&fin1.public_key())
            .unwrap()
            .expect("safety.dat must contain persisted FSI for fin1");
        let lv = fsi.last_vote.expect("last_vote must be persisted");
        assert_eq!(lv.block_id, id_101a);
        assert_eq!(lv.timestamp, BlockSlot::new(1001));
    }

    // Phase 2: Restart a FRESH NodeRuntime (fresh `data_dir` from genesis, SAME `safety.dat`!),
    // feed competing block `101b` at the EXACT SAME SLOT 1001 -> ZERO equivocating votes!
    {
        let node_f2 = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("fin_run_2_fresh_data"),
                Some(loopback_ephemeral()),
                vec![],
                None,
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![],
                signature_providers: vec![format_bls_provider(&fin1)],
                safety_file: Some(safety_path.clone()),
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("restart fresh finalizer Node F2 with persistent safety.dat");

        let mut obs2 = P2pClient::connect(
            &node_f2.p2p_local_addr().unwrap().to_string(),
            spec.network.chain_id,
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        obs2.handshake(
            spec.network.chain_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            genesis.genesis_block_num,
            genesis.genesis_id,
            timeout,
        )
        .await
        .unwrap();

        node_f2
            .apply_raw_block(out_101b.raw_signed_block)
            .await
            .expect("Node F2 accepts valid block 101b");
        assert_eq!(node_f2.head_state().await.unwrap().block_id, id_101b);

        // Drain any broadcast SignedBlock, and strictly assert ZERO Vote messages are emitted for 101b!
        let quiet_until = tokio::time::Instant::now() + Duration::from_millis(350);
        while tokio::time::Instant::now() < quiet_until {
            match obs2.recv_message(Duration::from_millis(100)).await {
                Ok(NetMessage::Vote(v)) => {
                    panic!(
                        "SB-04 EQUIVOCATION VIOLATION: restarted finalizer cast vote on competing same-slot block 101b: {v:?}"
                    );
                }
                Ok(NetMessage::SignedBlock(_)) => continue,
                Err(P2pError::Timeout(_)) => continue,
                Ok(other) => panic!("unexpected P2P frame on F2: {other:?}"),
                Err(e) => panic!("obs2 error: {e}"),
            }
        }

        // Verify `safety.dat` STILL holds `101a` untouched!
        {
            let store = open_safety(&safety_path);
            let fsi = store.load(&fin1.public_key()).unwrap().unwrap();
            let lv = fsi.last_vote.unwrap();
            assert_eq!(
                lv.block_id, id_101a,
                "safety.dat last_vote MUST stay monotonically locked on 101a"
            );
            assert_eq!(lv.timestamp, BlockSlot::new(1001));
        }

        // Positive liveness check: at strictly higher slot 1002 (`102b`), restarted voter IS alive
        // and casts a vote (weak, since 102b does not extend last_vote 101a!) advancing safety.dat!
        node_f2
            .apply_raw_block(out_102b.raw_signed_block)
            .await
            .expect("Node F2 applies 102b");
        let mut saw_vote_102b = false;
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            match obs2.recv_message(Duration::from_millis(300)).await {
                Ok(NetMessage::Vote(v)) => {
                    assert_eq!(v.block_id, id_102b);
                    assert!(
                        !v.strong,
                        "vote on non-extending higher-slot branch 102b after voting 101a must be weak"
                    );
                    saw_vote_102b = true;
                    break;
                }
                Ok(NetMessage::SignedBlock(_)) => continue,
                Err(P2pError::Timeout(_)) => continue,
                Ok(other) => panic!("unexpected frame: {other:?}"),
                Err(e) => panic!("obs2 error: {e}"),
            }
        }
        assert!(
            saw_vote_102b,
            "restarted finalizer must remain live and vote weak on strictly greater slot 1002"
        );

        drop(obs2);
        node_f2.shutdown();
        node_f2.wait_stopped().await.unwrap();
    }
}

// =============================================================================
// 3b. Opt-In Producer Admin HTTP API Gating (`enable_producer_api: false` vs `true`)
// =============================================================================

#[tokio::test]
async fn producer_admin_http_api_opt_in_gating_and_controls() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x65, 12);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x41)).unwrap();
    let fin1 = deterministic_bls("admin-api-fin-1");

    let genesis_slot = BlockSlot::new(1000);
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        genesis_slot,
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );

    let producer_endpoints = [
        "/v1/producer/pause",
        "/v1/producer/resume",
        "/v1/producer/paused",
        "/v1/producer/get_runtime_options",
        "/v1/producer/update_runtime_options",
        "/v1/producer/schedule_protocol_feature_activations",
    ];
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // --- Part A: Default (`enable_producer_api: false`) -> ALL 6 return 403 & ABSENT ---
    {
        let default_prod_cfg = ProducerNodeConfig::default();
        assert!(
            !default_prod_cfg.enable_producer_api,
            "ProducerNodeConfig::default() MUST default enable_producer_api to false"
        );
        let node_disabled = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("admin_disabled"),
                None,
                vec![],
                Some(loopback_ephemeral()),
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![n("proda")],
                signature_providers: vec![format_ecdsa_provider(&prod_sk)],
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_producer_api: false,
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start node with enable_producer_api = false");
        let base = format!("http://{}", node_disabled.http_local_addr().unwrap());

        let apis: Value = client
            .get(format!("{base}/v1/node/get_supported_apis"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let api_list = apis["apis"].as_array().expect("apis array");
        for ep in producer_endpoints {
            assert!(
                !api_list.iter().any(|v| v.as_str() == Some(ep)),
                "{ep} MUST be absent from get_supported_apis when enable_producer_api = false"
            );
            let resp = client
                .post(format!("{base}{ep}"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                403,
                "{ep} MUST return 403 Forbidden when enable_producer_api = false"
            );
            let err_json: Value = resp.json().await.unwrap();
            assert_eq!(err_json["code"], 403);
        }

        node_disabled.shutdown();
        node_disabled.wait_stopped().await.unwrap();
    }

    // --- Part B: Opt-in (`enable_producer_api: true`) -> ALL 6 present & functional ---
    {
        let node_enabled = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("admin_enabled"),
                None,
                vec![],
                Some(loopback_ephemeral()),
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![n("proda")],
                signature_providers: vec![format_ecdsa_provider(&prod_sk)],
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_producer_api: true,
                start_paused: false,
                enable_production_loop: false,
                runtime_options: ProducerRuntimeOptions::default(),
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start node with enable_producer_api = true");
        let base = format!("http://{}", node_enabled.http_local_addr().unwrap());

        // 1. All 6 endpoints MUST appear in `/v1/node/get_supported_apis`
        let apis: Value = client
            .get(format!("{base}/v1/node/get_supported_apis"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let api_list = apis["apis"].as_array().expect("apis array");
        for ep in producer_endpoints {
            assert!(
                api_list.iter().any(|v| v.as_str() == Some(ep)),
                "{ep} MUST appear in get_supported_apis when enable_producer_api = true"
            );
        }

        // 2. Initially paused == false
        let paused0: Value = client
            .post(format!("{base}/v1/producer/paused"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused0, json!(false));
        assert!(!node_enabled.is_production_paused().await.unwrap());

        // 3. `/v1/producer/pause` sets paused == true and BLOCKS `produce_block_for_slot`!
        let pause_resp = client
            .post(format!("{base}/v1/producer/pause"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert!(pause_resp.status().is_success());
        let paused1: Value = client
            .post(format!("{base}/v1/producer/paused"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused1, json!(true));
        assert!(node_enabled.is_production_paused().await.unwrap());

        let blocked_prod = node_enabled
            .produce_block_for_slot(Some(BlockSlot::new(1001)))
            .await;
        assert!(
            matches!(blocked_prod, Ok(None) | Err(_)),
            "paused node MUST block produce_block_for_slot from producing, got {blocked_prod:?}"
        );
        assert_eq!(
            node_enabled.head_state().await.unwrap().block_num,
            genesis.genesis_block_num
        );

        // 4. `/v1/producer/resume` restores paused == false and ALLOWS production!
        let resume_resp = client
            .post(format!("{base}/v1/producer/resume"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert!(resume_resp.status().is_success());
        let paused2: Value = client
            .post(format!("{base}/v1/producer/paused"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused2, json!(false));
        assert!(!node_enabled.is_production_paused().await.unwrap());

        // Also exercise direct NodeRuntimeHandle pause/resume controls
        node_enabled.pause_production().await.unwrap();
        assert!(node_enabled.is_production_paused().await.unwrap());
        node_enabled.resume_production().await.unwrap();
        assert!(!node_enabled.is_production_paused().await.unwrap());

        let produced = node_enabled
            .produce_block_for_slot(Some(BlockSlot::new(1001)))
            .await
            .expect("produce_block_for_slot after resume")
            .expect("resumed producer MUST produce block 101");
        assert_eq!(
            produced.detailed.outcome.block_num,
            genesis.genesis_block_num + 1
        );

        // 5. `/v1/producer/update_runtime_options` updates `cpu_effort_percent` and persists in `get_runtime_options`
        let upd_resp = client
            .post(format!("{base}/v1/producer/update_runtime_options"))
            .json(&json!({ "cpu_effort_percent": 65 }))
            .send()
            .await
            .unwrap();
        assert!(
            upd_resp.status().is_success(),
            "update_runtime_options must succeed, got {}",
            upd_resp.status()
        );
        let opts: Value = client
            .post(format!("{base}/v1/producer/get_runtime_options"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            opts["cpu_effort_percent"],
            json!(65),
            "get_runtime_options MUST reflect updated cpu_effort_percent: {opts}"
        );

        // 6. `/v1/producer/schedule_protocol_feature_activations` (Spring producer_plugin.cpp:1875-1890):
        //    - Rejects already-activated features (`PreactivateFeature`), `preactivation_required`
        //      features (`ReplaceDeferred`), duplicate digests, and unknown digests with 400 Bad Request.
        //    - Accepts valid empty list `[]` (clearing/replacing the scheduled list) with 201 Created!
        let sched_url = format!("{base}/v1/producer/schedule_protocol_feature_activations");
        let already_active_digest = ProtocolFeature::PreactivateFeature
            .default_digest()
            .to_string();
        let preact_req_digest = ProtocolFeature::ReplaceDeferred
            .default_digest()
            .to_string();
        let unknown_digest = Checksum256::from_bytes([0xFF; 32]).to_string();

        for (label, digests) in [
            (
                "already-activated feature",
                vec![already_active_digest.clone()],
            ),
            ("preactivation-required feature", vec![preact_req_digest]),
            (
                "duplicate digests",
                vec![already_active_digest.clone(), already_active_digest],
            ),
            ("unknown digest", vec![unknown_digest]),
        ] {
            let bad_resp = client
                .post(&sched_url)
                .json(&json!({ "protocol_features_to_activate": digests }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                bad_resp.status(),
                400,
                "schedule_protocol_feature_activations MUST reject {label} with 400 Bad Request"
            );
        }

        let clear_resp = client
            .post(&sched_url)
            .json(&json!({
                "protocol_features_to_activate": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            clear_resp.status(),
            201,
            "schedule_protocol_feature_activations with empty valid list [] MUST return 201 Created"
        );

        node_enabled.shutdown();
        node_enabled.wait_stopped().await.unwrap();
    }
}

#[tokio::test]
async fn producer_graceful_drain_after_round_and_finalizer_pause_e2e() {
    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x66, 12);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x71)).unwrap();
    let fin1 = deterministic_bls("drain-e2e-fin-1");
    let fin2 = deterministic_bls("drain-e2e-fin-2");
    let fin3 = deterministic_bls("drain-e2e-fin-3");

    // Single scheduled producer `proda` with 12-block rounds (`blocks_per_round = 12`).
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec.clone(),
        BlockSlot::new(1000),
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![
                FinalizerAuthority {
                    description: "fin1".into(),
                    weight: 1,
                    public_key: fin1.public_key(),
                },
                FinalizerAuthority {
                    description: "fin2".into(),
                    weight: 1,
                    public_key: fin2.public_key(),
                },
                FinalizerAuthority {
                    description: "fin3".into(),
                    weight: 1,
                    public_key: fin3.public_key(),
                },
            ],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Gated off when `enable_producer_api = false` -> 403 Forbidden.
    {
        let node = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("drain_disabled"),
                None,
                vec![],
                Some(loopback_ephemeral()),
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![n("proda")],
                signature_providers: vec![format_ecdsa_provider(&prod_sk)],
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_producer_api: false,
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start node with producer api disabled");
        let base = format!("http://{}", node.http_local_addr().unwrap());

        for ep in [
            "/v1/producer/pause_finalizer",
            "/v1/producer/resume_finalizer",
            "/v1/producer/drain",
            "/v1/producer/drain_status",
        ] {
            let resp = client
                .post(format!("{base}{ep}"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 403, "{ep} MUST return 403 when disabled");
        }
        node.shutdown();
        node.wait_stopped().await.unwrap();
    }

    // 2. Armed drain waits through active round until final slot (`is_last_block_of_round`),
    //    supports cancel before exit, then triggers `wait_for_drain_exit()` cleanly.
    {
        let node = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("drain_round_end"),
                None,
                vec![],
                Some(loopback_ephemeral()),
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![n("proda")],
                signature_providers: vec![
                    format_ecdsa_provider(&prod_sk),
                    format_bls_provider(&fin1),
                ],
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_producer_api: true,
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start producer node with drain API enabled");
        let base = format!("http://{}", node.http_local_addr().unwrap());

        // Pause & resume Savanna BLS finalizer voting over HTTP.
        let pf_resp = client
            .post(format!("{base}/v1/producer/pause_finalizer"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(pf_resp.status(), 201);
        let st1: ProducerDrainStatus = client
            .get(format!("{base}/v1/producer/drain_status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(st1.finalizer_paused);
        assert!(!st1.producer_paused);
        assert_eq!(st1.state, ProducerDrainState::Idle);

        let rf_resp = client
            .post(format!("{base}/v1/producer/resume_finalizer"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(rf_resp.status(), 201);
        let st2: ProducerDrainStatus = client
            .get(format!("{base}/v1/producer/drain_status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!st2.finalizer_paused);

        // Arm drain while inside `proda`'s own round (slot 1001, blocks_per_round=12 -> last slot is 1007).
        let armed = node
            .producer_drain_at(
                ProducerDrainRequest {
                    min_quiet_seconds: Some(10),
                    cancel: false,
                },
                Some(BlockSlot::new(1001)),
            )
            .await
            .unwrap();
        assert_eq!(armed.state, ProducerDrainState::Armed);
        assert!(armed.in_own_round);
        assert_eq!(armed.remaining_round_slots, 7);
        assert!(!armed.producer_paused);

        // Cancel armed drain -> returns cleanly to Idle.
        let canceled = node
            .producer_drain_at(
                ProducerDrainRequest {
                    min_quiet_seconds: None,
                    cancel: true,
                },
                Some(BlockSlot::new(1001)),
            )
            .await
            .unwrap();
        assert_eq!(canceled.state, ProducerDrainState::Idle);

        // Re-arm drain, produce non-final slot 1006 -> stays Armed; produce final round slot 1007 -> Exiting!
        let rearmed = node
            .producer_drain_at(
                ProducerDrainRequest {
                    min_quiet_seconds: Some(10),
                    cancel: false,
                },
                Some(BlockSlot::new(1006)),
            )
            .await
            .unwrap();
        assert_eq!(rearmed.state, ProducerDrainState::Armed);

        let b101 = node
            .produce_block_for_slot(Some(BlockSlot::new(1006)))
            .await
            .unwrap()
            .expect("slot 1006 must produce while armed");
        assert_eq!(b101.detailed.outcome.block_num, 101);
        let mid_st = node
            .producer_drain_status_at(Some(BlockSlot::new(1006)))
            .await
            .unwrap();
        assert_eq!(mid_st.state, ProducerDrainState::Armed);

        // Slot 1007 has `(1007 + 1) % 12 == 0` -> final block of round!
        let b102 = node
            .produce_block_for_slot(Some(BlockSlot::new(1007)))
            .await
            .unwrap()
            .expect("final round slot 1007 must produce before draining");
        assert_eq!(b102.detailed.outcome.block_num, 102);

        let end_st = node
            .producer_drain_status_at(Some(BlockSlot::new(1008)))
            .await
            .unwrap();
        assert_eq!(end_st.state, ProducerDrainState::Exiting);
        assert!(end_st.producer_paused);
        assert!(end_st.finalizer_paused);

        // `wait_for_drain_exit()` MUST resolve right after the 250ms P2P broadcast grace period.
        tokio::time::timeout(Duration::from_secs(2), node.wait_for_drain_exit())
            .await
            .expect("wait_for_drain_exit must fire after final block of round")
            .expect("graceful drain must resolve Ok, not as a critical failure");

        node.shutdown();
        node.wait_stopped().await.unwrap();
    }

    // 3. Immediate HTTP `POST /v1/producer/drain` when node is paused -> 200 OK & immediate exit.
    {
        let node = NodeRuntime::start_with_producer(
            base_node_config(
                &spec,
                &genesis.snapshot_path,
                tmp.path().join("drain_immediate"),
                None,
                vec![],
                Some(loopback_ephemeral()),
                None,
            ),
            ProducerNodeConfig {
                producer_names: vec![n("proda")],
                signature_providers: vec![format_ecdsa_provider(&prod_sk)],
                allow_non_durable_safety_store: cfg!(not(unix)),
                enable_producer_api: true,
                start_paused: true,
                enable_production_loop: false,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start paused producer node");
        let base = format!("http://{}", node.http_local_addr().unwrap());

        let resp = client
            .post(format!("{base}/v1/producer/drain"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let st: ProducerDrainStatus = resp.json().await.unwrap();
        assert_eq!(st.state, ProducerDrainState::Exiting);
        assert!(st.producer_paused);
        assert!(st.finalizer_paused);

        tokio::time::timeout(Duration::from_secs(2), node.wait_for_drain_exit())
            .await
            .expect("immediate quiet/paused drain must resolve wait_for_drain_exit")
            .expect("graceful drain must resolve Ok, not as a critical failure");

        node.shutdown();
        node.wait_stopped().await.unwrap();
    }
}

/// PRR-067: in `[ha_mesh]` mode the block signer re-checks the signing lease right before the
/// signature. A lease that expires while the block is being assembled refuses the signature
/// with `CryptoError::SigningRefused`, and the controller (which signs before it commits)
/// leaves head and state untouched, so the same slot can still be produced later.
#[test]
fn ha_gated_block_signer_aborts_production_without_state_change_when_lease_expires() {
    use antelope_chain::ChainController;
    use antelope_node::ha_mesh::{
        HA_BLOCK_SIGNING_REFUSED_MSG, HaGatedBlockSigner, HaSigningGate, ManualClock,
    };

    let tmp = TempDir::new().unwrap();
    let spec = make_spec(0x67, 12);
    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x31)).unwrap();
    let fin1 = deterministic_bls("ha-gated-fin-1");
    let genesis = create_savanna_snapshot(
        tmp.path(),
        spec,
        BlockSlot::new(1000),
        vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }],
        FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".into(),
                weight: 1,
                public_key: fin1.public_key(),
            }],
        },
        vec![
            (EOSIO_ACCOUNT, prod_sk.public_key(), true),
            (n("proda"), prod_sk.public_key(), false),
        ],
    );
    let mut keys = LocalKeyStore::new();
    keys.insert_block_key(prod_sk);
    let request = || ProduceBlockRequest {
        slot: BlockSlot::new(1001),
        expected_producer: Some(n("proda")),
        qc: None,
        qc_proof: None,
        candidate_transactions: vec![],
        additional_protocol_feature_activations: vec![],
        max_block_cpu_budget_us: None,
        max_transaction_time_us: None,
        production_deadline: None,
    };

    let mut ctrl = (genesis.controller_state_builder)();
    let head_before = ctrl.head();
    let header_id_before = ctrl.header_state().block_id();

    // The lease was valid when production started (the writer's entry check passed) but has
    // expired by the time the block is signed.
    let clock = ManualClock::new(5_000);
    let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
    gate.grant_lease(1, 5_100);
    assert!(gate.is_signing_allowed_now());
    clock.advance(100);
    let signer = HaGatedBlockSigner::new(&keys, &gate);
    let err = ctrl
        .produce_block(request(), &signer, None)
        .expect_err("an expired lease must refuse the block signature");
    assert!(signer.refused());
    assert!(
        err.to_string().contains(HA_BLOCK_SIGNING_REFUSED_MSG),
        "unexpected error: {err}"
    );
    assert_eq!(
        ctrl.head(),
        head_before,
        "a refused signature leaves the head untouched"
    );
    assert_eq!(ctrl.header_state().block_id(), header_id_before);

    // With a renewed lease the very same slot is produced on the same controller.
    gate.grant_lease(1, 10_000);
    let signer = HaGatedBlockSigner::new(&keys, &gate);
    let produced = ctrl
        .produce_block(request(), &signer, None)
        .expect("produce after the lease was renewed");
    assert!(!signer.refused());
    assert_eq!(
        produced.detailed.outcome.block_num,
        head_before.block_num + 1
    );
    assert_eq!(ctrl.head().block_num, head_before.block_num + 1);
}
