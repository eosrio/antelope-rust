//! PRR-043: Spring production timing, the injected writer clock, and mid-round fork-switch
//! deferral.
//!
//! Every test drives the chain writer with a manual [`WallClock`], so production timing is
//! exact and independent of the machine's clock or load.
//!
//! 1. The wall-clock loop produces the first block of a round one interval before its timestamp
//!    (Spring `production_round_block_start_time`), waits for each later block's start, and
//!    drain/HA windows see the round from its production start, so an armed drain finishes only
//!    after the round's last block.
//! 2. One injected clock drives the planner, the production latch and the block-from-the-future
//!    check: with the clock 40 minutes ahead of the system clock they all agree.
//! 3. A better branch arriving mid-round does not orphan the round (Spring does not apply
//!    incoming blocks while producing); the switch happens once the round is over.
//! 4. A better branch whose last final block is not an ancestor of the head forces an
//!    immediate switch even mid-round (Spring `is_head_descendant_of_pending_lib`).
//! 5. `produce_block_offset_ms` is a startup option and a runtime option of the producer API
//!    (Spring keys accepted, out-of-range offsets rejected) and drives the schedule.
//! 6. Spring `production-pause-vote-timeout-ms`: production pauses when no validated vote
//!    followed a block within the timeout; a validated vote or an explicit resume lifts it.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    HeadState, ProtocolFeature, SavannaChainController, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    PrivateKey, bls_public_key_to_str, bls_secret_key_to_str, format_ecdsa_public_key,
};
use antelope_finality::{
    BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBlockHeaderState,
    SavannaBootstrapState, VoteMessage, bls_sign_vote,
};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig, NodeRuntimeHandle};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::{
    ForkVoteOutcome, ProducerDrainRequest, ProducerDrainState, ProducerNodeConfig, WallClock,
    calculate_producing_block_deadline_us, current_unix_us, default_produce_block_cpu_effort_us,
    extract_qc_from_signed_block, finality_vote_to_wire, produce_block_cpu_effort_us,
    production_round_block_start_time_us,
};
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::codec::{FcDecode, FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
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
use antelope_state::{ChainState, ReversibleLimits, SINGLETON_KEY, StateStore, StorageSlot};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const TEST_BLOCK_INTERVAL_MS: u64 = 100;
const TEST_BLOCKS_PER_ROUND: u32 = 12;
/// Age of the genesis block (the head every node starts from) at fixture creation.
const GENESIS_AGE_MS: u64 = 5_000;
/// Upper bound for waiting on the production loop after a clock step.
const STEP_WAIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------------------
// Manual clock
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct ManualClock(Arc<AtomicI64>);

impl ManualClock {
    fn new(unix_us: i64) -> Self {
        Self(Arc::new(AtomicI64::new(unix_us)))
    }

    fn set(&self, unix_us: i64) {
        self.0.store(unix_us, Ordering::SeqCst);
    }

    fn wall_clock(&self) -> WallClock {
        let inner = Arc::clone(&self.0);
        Arc::new(move || inner.load(Ordering::SeqCst))
    }

    /// Moves on by 1 us with every reading, so a later reading is never equal to an earlier one.
    fn ticking_wall_clock(&self) -> WallClock {
        let inner = Arc::clone(&self.0);
        Arc::new(move || inner.fetch_add(1, Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------------------------
// Chain fixture
// ---------------------------------------------------------------------------------------------

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(31)
            .wrapping_add((i as u8).wrapping_mul(47))
            .wrapping_add(7);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn format_ecdsa_provider(sk: &PrivateKey) -> String {
    let pub_str = format_ecdsa_public_key(&sk.public_key()).expect("format ECDSA pubkey");
    format!("{pub_str}=KEY:{}", sk.to_pvt_string())
}

fn format_bls_provider(sk: &BlsSecretKey) -> String {
    format!(
        "{}=KEY:{}",
        bls_public_key_to_str(&sk.public_key()),
        bls_secret_key_to_str(sk.as_bytes())
    )
}

fn single_key_auth(key: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: vec![],
        waits: vec![],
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

struct Fixture {
    spec: ChainSpec,
    snapshot_path: PathBuf,
    genesis_slot: BlockSlot,
    prod_sk: PrivateKey,
    prodb_sk: PrivateKey,
    fin_sk: BlsSecretKey,
    /// Header state of the genesis block, to derive the finality digests of blocks built on it.
    genesis_hs: SavannaBlockHeaderState,
}

/// Two-producer (`proda`, `prodb`, alternating 12-block rounds), single-finalizer chain whose
/// genesis block is [`GENESIS_AGE_MS`] old, on a 100 ms / 12-block timing spec anchored near the
/// current wall clock.
fn build_fixture(tmp_dir: &Path, chain_tag: u8) -> Fixture {
    let now_ms = current_unix_us() / 1_000;
    let epoch_ms = now_ms - 1_000_000;
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "prr043-timing-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: TEST_BLOCK_INTERVAL_MS,
            epoch_ms,
            blocks_per_round: TEST_BLOCKS_PER_ROUND,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: ForkExtensions::default(),
    };
    let wall_slot = u32::try_from((now_ms - epoch_ms) / TEST_BLOCK_INTERVAL_MS as i64).unwrap();
    let genesis_slot = BlockSlot::new(wall_slot - (GENESIS_AGE_MS / TEST_BLOCK_INTERVAL_MS) as u32);
    let genesis_block_num = 100u32;
    let prod_name = n("proda");

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(chain_tag)).unwrap();
    let prodb_name = n("prodb");
    let prodb_sk = PrivateKey::from_k1_bytes(deterministic_scalar(chain_tag ^ 0x80)).unwrap();
    let fin_sk = BlsSecretKey::from_seed(
        format!("antelope-prr043-timing-finalizer-{chain_tag:02x}-seed-padding").as_bytes(),
    )
    .unwrap();
    let fin_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-00".to_owned(),
            weight: 1,
            public_key: fin_sk.public_key(),
        }],
    };
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: [(prod_name, &prod_sk), (prodb_name, &prodb_sk)]
                .into_iter()
                .map(|(producer_name, sk)| ProducerAuthority {
                    producer_name,
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![KeyWeight {
                            key: sk.public_key(),
                            weight: 1,
                        }],
                    }),
                })
                .collect(),
        },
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
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header,
        activated_protocol_features: activated.clone(),
        core: FinalityCore::create_for_genesis_block(genesis_id, genesis_slot),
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

    let elastic = |target: u64, max: u64| ElasticLimitParameters {
        target,
        max,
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
    };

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
        cpu_limit_parameters: elastic(20_000, 200_000),
        net_limit_parameters: elastic(104_857, 1_048_576),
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

    for (acct, pk, flags) in [
        (EOSIO_ACCOUNT, prod_sk.public_key(), ACCOUNT_FLAG_PRIVILEGED),
        (well_known_name("eosio.prods"), prod_sk.public_key(), 0),
        (prod_name, prod_sk.public_key(), 0),
        (prodb_name, prodb_sk.public_key(), 0),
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
            flags,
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
        for (parent, perm) in [(0, "owner"), (well_known_name("owner").as_u64(), "active")] {
            put_chain_permission(
                &mut blk,
                &ChainPermissionRow {
                    parent,
                    owner: acct.as_u64(),
                    name: well_known_name(perm).as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: auth.clone(),
                },
            )
            .unwrap();
        }
    }

    blk.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bs_bytes)
        .unwrap();
    blk.commit_block(genesis_block_num, genesis_id).unwrap();
    state.commit_irreversible(genesis_block_num).unwrap();

    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state)
        .expect("init fixture controller");
    let raw_bs = ctrl.encode_v8_block_state_bytes().unwrap();
    ctrl.state_mut().set_block_state_raw(raw_bs).unwrap();
    let snapshot_path = tmp_dir.join(format!("prr043-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    Fixture {
        spec,
        snapshot_path,
        genesis_slot,
        prod_sk,
        prodb_sk,
        fin_sk,
        genesis_hs: hs,
    }
}
fn runtime_cfg(
    fx: &Fixture,
    data_dir: PathBuf,
    monitor: bool,
    p2p_peers: Vec<String>,
) -> NodeRuntimeConfig {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    NodeRuntimeConfig {
        spec: fx.spec.clone(),
        chain_id: fx.spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: Some(fx.snapshot_path.display().to_string()),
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
        p2p_peers,
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: None,
        monitor_listen: monitor.then_some(loopback),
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

/// Producer config: `proda` (and the finalizer key with `finalizer`) on the given clock.
fn producer_cfg(
    fx: &Fixture,
    sk: &PrivateKey,
    name: &str,
    finalizer: bool,
    enable_stale_production: bool,
    enable_production_loop: bool,
    clock: Option<&ManualClock>,
) -> ProducerNodeConfig {
    let mut signature_providers = vec![format_ecdsa_provider(sk)];
    if finalizer {
        signature_providers.push(format_bls_provider(&fx.fin_sk));
    }
    let mut cfg = ProducerNodeConfig {
        producer_names: vec![n(name)],
        signature_providers,
        allow_non_durable_safety_store: true,
        enable_production_loop,
        enable_stale_production,
        ..ProducerNodeConfig::default()
    };
    if let Some(clock) = clock {
        cfg.wall_clock = clock.wall_clock();
    }
    cfg
}

/// `proda` with the production loop on the manual clock, without a finalizer key.
async fn start_looping_proda(
    fx: &Fixture,
    dir: PathBuf,
    clock: &ManualClock,
    enable_stale_production: bool,
) -> NodeRuntimeHandle {
    NodeRuntime::start_with_producer(
        runtime_cfg(fx, dir, true, Vec::new()),
        producer_cfg(
            fx,
            &fx.prod_sk,
            "proda",
            false,
            enable_stale_production,
            true,
            Some(clock),
        ),
    )
    .await
    .expect("start proda")
}

/// "The network": `prodb` with the finalizer key, explicit slots only, on the system clock.
async fn start_network_prodb(fx: &Fixture, dir: PathBuf) -> NodeRuntimeHandle {
    NodeRuntime::start_with_producer(
        runtime_cfg(fx, dir, false, Vec::new()),
        producer_cfg(fx, &fx.prodb_sk, "prodb", true, true, false, None),
    )
    .await
    .expect("start prodb")
}

async fn stop(node: NodeRuntimeHandle) {
    node.shutdown();
    node.wait_stopped().await.expect("node stops");
}

async fn fetch_metrics(addr: SocketAddr) -> String {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .expect("GET /metrics")
        .text()
        .await
        .expect("metrics body")
}

fn metric_value(metrics: &str, name: &str) -> Option<i64> {
    metrics.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?.strip_prefix(' ')?;
        rest.trim().parse().ok()
    })
}

/// A transaction of `proda` that always succeeds: an action on an account without a contract.
fn proda_transaction(fx: &Fixture, head: &HeadState) -> PackedTransaction {
    let head_ms = fx.spec.timing.slot_to_timestamp_ms(head.slot).unwrap();
    let mut header = TransactionHeader {
        expiration: u32::try_from(head_ms / 1_000).unwrap() + 300,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&head.block_id);
    let transaction = Transaction {
        header,
        context_free_actions: vec![],
        actions: vec![Action {
            account: n("proda"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("proda"),
                permission: well_known_name("active"),
            }],
            data: vec![],
        }],
        transaction_extensions: vec![],
    };
    let digest = transaction
        .sig_digest(&fx.spec.network.chain_id, &[])
        .unwrap();
    let signed = SignedTransaction {
        transaction,
        signatures: vec![fx.prod_sk.sign_digest(&digest).unwrap()],
        context_free_data: vec![],
    };
    PackedTransaction::from_signed_transaction(&signed, CompressionType::None).unwrap()
}

async fn produce_at(node: &NodeRuntimeHandle, slot: BlockSlot) -> Vec<u8> {
    node.produce_block_for_slot(Some(slot))
        .await
        .expect("explicit-slot production")
        .map(|p| p.raw_signed_block)
        .expect("block produced")
}

fn decode(raw: &[u8]) -> SignedBlock {
    SignedBlock::from_fc_bytes(raw).expect("decode signed block")
}

fn block_id(raw: &[u8]) -> Checksum256 {
    decode(raw).signed_header.header.block_id().unwrap()
}

fn slot(n: u32) -> BlockSlot {
    BlockSlot::new(n)
}

fn ts(fx: &Fixture, n: u32) -> i64 {
    fx.spec.timing.slot_to_timestamp_us(slot(n)).unwrap()
}

/// Spring start time of block `n` for the default `produce-block-offset-ms`.
fn start_of(fx: &Fixture, n: u32) -> i64 {
    let effort = default_produce_block_cpu_effort_us(&fx.spec.timing);
    production_round_block_start_time_us(&fx.spec.timing, effort, slot(n)).unwrap()
}

/// First `proda` round start (`slot % 24 == 0`) at least `min_gap` slots after genesis.
fn proda_round_after(fx: &Fixture, min_gap: u32) -> u32 {
    let period = 2 * TEST_BLOCKS_PER_ROUND;
    let from = fx.genesis_slot.as_u32() + min_gap;
    from.div_ceil(period) * period
}

/// Waits until the head reaches `want` (or a later slot), then returns it.
async fn wait_head_slot(node: &NodeRuntimeHandle, want: u32) -> HeadState {
    let deadline = Instant::now() + STEP_WAIT;
    loop {
        let head = node.head_state().await.expect("head state");
        if head.slot.as_u32() >= want {
            return head;
        }
        assert!(
            Instant::now() < deadline,
            "head never reached slot {want} (head slot {})",
            head.slot.as_u32()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Sets the clock to the Spring start of block `n` and waits for the loop to produce it.
async fn produce_on_clock(node: &NodeRuntimeHandle, fx: &Fixture, clock: &ManualClock, n: u32) {
    clock.set(start_of(fx, n));
    let head = wait_head_slot(node, n).await;
    assert_eq!(head.slot.as_u32(), n, "the loop produced another slot");
}

const LEAD_METRIC: &str = "antelope_produced_block_lead_ms";
const DEFERRED_METRIC: &str = "antelope_deferred_fork_switches_total";
const QUEUE_WAIT_MAX_METRIC: &str = "antelope_producer_writer_queue_wait_max_us";

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_round_starts_one_interval_early_and_drain_waits_for_its_last_block() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x43);
    let r = proda_round_after(&fx, 30);
    // prodb's last block before our round, live on the clock below.
    let network = start_network_prodb(&fx, tmp.path().join("prodb")).await;
    let prev = produce_at(&network, slot(r - 1)).await;
    stop(network).await;

    // Stale production disabled: nothing is produced until prodb's block arrives.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start_looping_proda(&fx, tmp.path().join("proda"), &clock, false).await;
    let monitor = node.monitor_local_addr().expect("monitor addr");

    // 1 ms into prodb's slot R - 1: our round is the pending one (Spring pending block time).
    // The old drain window used the wall-clock slot R - 1, reported prodb's round and exited.
    clock.set(ts(&fx, r - 1) + 1_000);
    assert_eq!(clock_slot(&fx, ts(&fx, r - 1) + 1_000), r - 1);
    let status = node
        .producer_drain_status_at(None)
        .await
        .expect("drain status");
    assert!(status.in_own_round, "{status:?}");
    assert_eq!(status.remaining_round_slots, TEST_BLOCKS_PER_ROUND);
    let armed = node
        .producer_drain_at(
            ProducerDrainRequest {
                min_quiet_seconds: Some(0),
                cancel: false,
            },
            None,
        )
        .await
        .expect("drain request");
    assert_eq!(
        armed.state,
        ProducerDrainState::Armed,
        "a drain at the start of our round must wait for the round: {armed:?}"
    );

    // prodb's block enables production; the loop produces R now, one interval before ts(R).
    // The old planner waited for ts(R).
    node.apply_raw_block(prev).await.expect("apply prodb block");
    let head = wait_head_slot(&node, r).await;
    assert_eq!(head.slot.as_u32(), r);
    // R + 1 waits for its start (the deadline of R), even with the writer idle.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(node.head_state().await.unwrap().slot.as_u32(), r);
    produce_on_clock(&node, &fx, &clock, r + 1).await;
    let metrics = fetch_metrics(monitor).await;
    // R + 1 is signed at its start on the frozen clock: ts(R + 1) - start(R + 1) early.
    assert_eq!(
        metric_value(&metrics, LEAD_METRIC),
        Some((ts(&fx, r + 1) - start_of(&fx, r + 1)) / 1_000)
    );
    assert!(metric_value(&metrics, QUEUE_WAIT_MAX_METRIC).is_some());
    assert_eq!(
        metric_value(&metrics, "antelope_produced_blocks_past_deadline_total"),
        Some(0)
    );

    for i in 2..TEST_BLOCKS_PER_ROUND {
        produce_on_clock(&node, &fx, &clock, r + i).await;
    }
    // The last block of the round is released 450 ms before its timestamp, and the armed drain
    // completes right after it.
    let last = r + TEST_BLOCKS_PER_ROUND - 1;
    let effort = default_produce_block_cpu_effort_us(&fx.spec.timing);
    assert_eq!(
        calculate_producing_block_deadline_us(&fx.spec.timing, effort, slot(last)).unwrap(),
        ts(&fx, last) - 450_000
    );
    assert_eq!(start_of(&fx, last), ts(&fx, last) - 450_000 - effort);
    tokio::time::timeout(STEP_WAIT, node.wait_for_drain_exit())
        .await
        .expect("drain exits after the round")
        .expect("graceful drain");
    stop(node).await;
}

fn clock_slot(fx: &Fixture, unix_us: i64) -> u32 {
    antelope_node::producer::unix_us_to_slot(unix_us, &fx.spec.timing).as_u32()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_one_injected_clock_drives_planner_latch_and_future_check() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x53);
    // A prodb block 40 minutes ahead of the system clock, ending prodb's round (X + 1 starts a
    // proda round).
    let forty_min_slots = u32::try_from(40 * 60 * 1_000 / TEST_BLOCK_INTERVAL_MS).unwrap();
    let r = proda_round_after(&fx, forty_min_slots);
    let x = r - 1;
    let network = start_network_prodb(&fx, tmp.path().join("prodb")).await;
    let x_raw = produce_at(&network, slot(x)).await;
    stop(network).await;
    assert!(ts(&fx, x) > current_unix_us() + 30 * 60 * 1_000_000);

    // Stale production disabled: only a live network block enables production.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start_looping_proda(&fx, tmp.path().join("proda"), &clock, false).await;
    let monitor = node.monitor_local_addr().expect("monitor addr");
    clock.set(ts(&fx, x) + 1_000);
    // On the system clock this block is 40 minutes in the future and a producer rejects it.
    node.apply_raw_block(x_raw)
        .await
        .expect("the block is live on the injected clock");
    // The latch saw a live block on the same clock, and the planner starts our round at ts(X).
    let head = wait_head_slot(&node, r).await;
    assert_eq!(head.slot.as_u32(), r);
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(
        metric_value(&metrics, "antelope_production_enabled"),
        Some(1)
    );
    stop(node).await;
}

/// Starts `proda` on A1, produces R, R + 1 and R + 2, then applies the late A2 (newer QC claim)
/// mid-round and checks that the switch is deferred.
async fn deferred_mid_round(
    fx: &Fixture,
    dir: PathBuf,
    r: u32,
    a1: &[u8],
    a2: &[u8],
) -> (NodeRuntimeHandle, ManualClock, HeadState) {
    let clock = ManualClock::new(ts(fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start_looping_proda(fx, dir, &clock, true).await;
    let monitor = node.monitor_local_addr().expect("monitor addr");
    node.apply_raw_block(a1.to_vec()).await.expect("apply A1");
    // Our round: R, R + 1, R + 2 on A1.
    clock.set(ts(fx, r - 1) + 1_000);
    wait_head_slot(&node, r).await;
    produce_on_clock(&node, fx, &clock, r + 1).await;
    produce_on_clock(&node, fx, &clock, r + 2).await;
    let ours = node.head_state().await.unwrap();

    // A2 wins Savanna fork choice against R + 2, but we are producing: no switch now. Before,
    // the switch orphaned the round mid-round.
    node.apply_raw_block(a2.to_vec())
        .await
        .expect("apply late A2");
    let head = node.head_state().await.unwrap();
    assert_eq!(
        head.block_id, ours.block_id,
        "a mid-round better branch orphaned the round"
    );
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, DEFERRED_METRIC), Some(1));
    (node, clock, ours)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_better_branch_mid_round_is_deferred_until_the_round_ends() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x63);
    let r = proda_round_after(&fx, 30);
    // prodb's late blocks: A1 at R - 2 and A2 at R - 1 carrying a strong QC on A1.
    let network = start_network_prodb(&fx, tmp.path().join("prodb")).await;
    let a1 = produce_at(&network, slot(r - 2)).await;
    let a2 = produce_at(&network, slot(r - 1)).await;
    stop(network).await;
    let qc = extract_qc_from_signed_block(&decode(&a2)).expect("A2 carries a QC");
    assert_eq!(qc.block_num, decode(&a1).block_num());
    let a2_id = block_id(&a2);

    // 1. Nothing else happens in the round: past our last slot the deferred switch runs.
    let (node, clock, _) = deferred_mid_round(&fx, tmp.path().join("switch"), r, &a1, &a2).await;
    clock.set(ts(&fx, r + TEST_BLOCKS_PER_ROUND - 1) + 1_000);
    let deadline = Instant::now() + STEP_WAIT;
    while node.head_state().await.unwrap().block_id != a2_id {
        assert!(
            Instant::now() < deadline,
            "the deferred fork switch never ran"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    stop(node).await;

    // 2. The round goes on: R + 3 builds on R + 2 and carries A2's QC on A1, so our branch now
    //    wins and the deferred switch is dropped at the end of the round.
    let (node, clock, ours) = deferred_mid_round(&fx, tmp.path().join("keep"), r, &a1, &a2).await;
    produce_on_clock(&node, &fx, &clock, r + 3).await;
    let next = node.head_state().await.unwrap();
    assert_eq!(next.block_num, ours.block_num + 1);
    clock.set(ts(&fx, r + TEST_BLOCKS_PER_ROUND - 1) + 1_000);
    // The production loop re-evaluates the deferred switch on its next ticks.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        node.head_state().await.unwrap().block_id,
        next.block_id,
        "switched to a branch our later block beats"
    );
    stop(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_better_branch_finalizing_off_our_branch_switches_immediately() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x73);
    let r = proda_round_after(&fx, 30);
    // prodb's branch from genesis: B1..B4 at R - 5..R - 2, each carrying a strong QC on its
    // parent, so B3 and B4 claim a last final block (B1) that is not on our branch.
    let network = start_network_prodb(&fx, tmp.path().join("prodb")).await;
    let mut branch = Vec::new();
    for s in (r - 5)..=(r - 2) {
        branch.push(produce_at(&network, slot(s)).await);
    }
    stop(network).await;

    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start_looping_proda(&fx, tmp.path().join("proda"), &clock, true).await;
    let monitor = node.monitor_local_addr().expect("monitor addr");
    // Our round on genesis: R, R + 1.
    clock.set(ts(&fx, r - 1) + 1_000);
    wait_head_slot(&node, r).await;
    produce_on_clock(&node, &fx, &clock, r + 1).await;
    let ours = node.head_state().await.unwrap();

    // B1 loses fork choice; B2 (QC on B1) wins but finalizes nothing new: deferred.
    node.apply_raw_block(branch[0].clone()).await.expect("B1");
    node.apply_raw_block(branch[1].clone()).await.expect("B2");
    assert_eq!(node.head_state().await.unwrap().block_id, ours.block_id);
    // B3 claims B1 final, and our head does not descend from B1: switch now, mid-round.
    let b3_id = block_id(&branch[2]);
    node.apply_raw_block(branch[2].clone()).await.expect("B3");
    assert_eq!(
        node.head_state().await.unwrap().block_id,
        b3_id,
        "a branch finalizing off our head must not be deferred"
    );
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, DEFERRED_METRIC), Some(1));
    stop(node).await;
}

// ---------------------------------------------------------------------------------------------
// Step 6: produce_block_offset_ms (config and producer API)
// ---------------------------------------------------------------------------------------------

async fn post_json(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let resp = client
        .post(format!("{base}{path}"))
        .json(body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST {path}: {e}"));
    let status = resp.status().as_u16();
    let json = resp.json().await.unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_produce_block_offset_ms_is_a_spring_runtime_option_that_drives_the_schedule() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x83);
    let r = proda_round_after(&fx, 30);

    // An offset of a whole round (12 x 100 ms) is out of Spring's range: startup error.
    let mut bad = producer_cfg(&fx, &fx.prod_sk, "proda", false, true, true, None);
    bad.runtime_options.produce_block_offset_ms = 1_200;
    let started = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("bad"), false, Vec::new()),
        bad,
    )
    .await;
    assert!(
        started.is_err(),
        "an out-of-range produce_block_offset_ms must be a startup error"
    );

    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let mut cfg = runtime_cfg(&fx, tmp.path().join("proda"), false, Vec::new());
    cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut pcfg = producer_cfg(&fx, &fx.prod_sk, "proda", false, true, true, Some(&clock));
    pcfg.enable_producer_api = true;
    let node = NodeRuntime::start_with_producer(cfg, pcfg)
        .await
        .expect("start proda");
    let base = format!("http://{}", node.http_local_addr().expect("http addr"));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let get = "/v1/producer/get_runtime_options";
    let update = "/v1/producer/update_runtime_options";

    // Spring's default is reported. Before, the key did not exist.
    let (status, opts) = post_json(&client, &base, get, &serde_json::json!({})).await;
    assert_eq!(status, 200, "{opts}");
    assert_eq!(opts["produce_block_offset_ms"], 450, "{opts}");

    // Spring `set_produce_block_offset` range [0, 1200) on this chain; unknown keys rejected.
    for rejected in [
        serde_json::json!({ "produce_block_offset_ms": 1_200 }),
        serde_json::json!({ "produce_block_offset_ms": -1 }),
        serde_json::json!({ "produce_block_offset_ms": 100, "max_transaction_time": 0 }),
        serde_json::json!({ "produce_block_offset": 100 }),
    ] {
        let (status, body) = post_json(&client, &base, update, &rejected).await;
        assert_eq!(status, 400, "{rejected} must be rejected: {body}");
    }
    let (_, opts) = post_json(&client, &base, get, &serde_json::json!({})).await;
    assert_eq!(opts["produce_block_offset_ms"], 450, "{opts}");
    assert_eq!(opts["max_transaction_time"], 30, "{opts}");

    // A Spring client's full payload is accepted (subjective_cpu_leeway_us and greylist_limit
    // are ignored with a warning).
    let spring_payload = serde_json::json!({
        "max_transaction_time": 30,
        "max_irreversible_block_age": -1,
        "produce_block_offset_ms": 0,
        "subjective_cpu_leeway_us": 0,
        "greylist_limit": 1_000,
    });
    let (status, body) = post_json(&client, &base, update, &spring_payload).await;
    assert_eq!(status, 201, "{body}");
    let (_, opts) = post_json(&client, &base, get, &serde_json::json!({})).await;
    assert_eq!(opts["produce_block_offset_ms"], 0, "{opts}");

    // Offset 0: every block gets the whole interval, so R + 1 starts at ts(R), not at
    // ts(R - 1) + 62.5 ms as with the default offset.
    let effort_0 = produce_block_cpu_effort_us(&fx.spec.timing, 0).unwrap();
    assert_eq!(
        production_round_block_start_time_us(&fx.spec.timing, effort_0, slot(r + 1)).unwrap(),
        ts(&fx, r)
    );
    assert!(start_of(&fx, r + 1) < ts(&fx, r) - 1_000);
    clock.set(ts(&fx, r - 1) + 1_000);
    wait_head_slot(&node, r).await;
    clock.set(ts(&fx, r) - 1_000);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        node.head_state().await.unwrap().slot.as_u32(),
        r,
        "R + 1 was produced before its start for produce_block_offset_ms = 0"
    );
    clock.set(ts(&fx, r));
    let head = wait_head_slot(&node, r + 1).await;
    assert_eq!(head.slot.as_u32(), r + 1);
    stop(node).await;
}

// ---------------------------------------------------------------------------------------------
// Follow-up F1: production-pause-vote-timeout-ms
// ---------------------------------------------------------------------------------------------

const VOTE_TIMEOUT_GATE: &str = "antelope_production_gate{reason=\"vote_timeout\"}";
const MAX_REVERSIBLE_GATE: &str = "antelope_production_gate{reason=\"max_reversible\"}";

/// Waits until the monitor reports the production gate `gate` as `want`.
async fn wait_production_gate(monitor: SocketAddr, gate: &str, want: i64) {
    let deadline = Instant::now() + STEP_WAIT;
    loop {
        let metrics = fetch_metrics(monitor).await;
        if metric_value(&metrics, gate) == Some(want) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{gate} never became {want}:\n{metrics}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits until the monitor reports the `vote_timeout` production gate as `want`.
async fn wait_vote_timeout_gate(monitor: SocketAddr, want: i64) {
    wait_production_gate(monitor, VOTE_TIMEOUT_GATE, want).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_production_pauses_without_recent_votes_until_a_vote_or_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x93);
    let r = proda_round_after(&fx, 30);

    // proda produces without a finalizer key; the only finalizer, "fin-00", is someone else.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let mut pcfg = producer_cfg(&fx, &fx.prod_sk, "proda", false, true, true, Some(&clock));
    pcfg.production_pause_vote_timeout_ms = 1_000;
    let node = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("proda"), true, Vec::new()),
        pcfg,
    )
    .await
    .expect("start proda");
    let monitor = node.monitor_local_addr().expect("monitor addr");

    // R is accepted now, more than the timeout before our next start; nobody votes on it.
    let raw_r = produce_at(&node, slot(r)).await;
    clock.set(start_of(&fx, r + 1));
    wait_vote_timeout_gate(monitor, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        node.head_state().await.unwrap().slot.as_u32(),
        r,
        "produced without a vote on a block older than production-pause-vote-timeout-ms"
    );
    // Spring `paused()` is `_pause_production || implicitly_paused()`.
    assert!(
        node.is_production_paused().await.unwrap(),
        "/v1/producer/paused must report the vote-timeout pause"
    );

    // A validated vote from the finalizer on R lifts the pause.
    let block_r = decode(&raw_r);
    let applied = fx
        .genesis_hs
        .apply_block_header(
            &block_r.signed_header,
            &block_r.block_extensions,
            &fx.spec.timing,
        )
        .expect("R extends genesis");
    let vote = VoteMessage {
        block_id: applied.block_id,
        strong: true,
        finalizer_key: fx.fin_sk.public_key(),
        sig: bls_sign_vote(&fx.fin_sk, &applied.strong_digest, true).unwrap(),
    };
    assert!(matches!(
        node.ingest_vote(finality_vote_to_wire(&vote))
            .await
            .unwrap(),
        ForkVoteOutcome::Accepted { .. }
    ));
    let head = wait_head_slot(&node, r + 1).await;
    assert_eq!(head.slot.as_u32(), r + 1);
    wait_vote_timeout_gate(monitor, 0).await;
    assert!(!node.is_production_paused().await.unwrap());

    // Our next round: R + 24 is the first block after the vote, and nobody votes on it, so
    // production pauses again one round later. By then a whole turn has passed without a block,
    // so one block is still made, for finalizers to vote on, but not a second one.
    produce_on_clock(&node, &fx, &clock, r + 24).await;
    produce_on_clock(&node, &fx, &clock, r + 48).await;
    clock.set(start_of(&fx, r + 49));
    wait_vote_timeout_gate(monitor, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(node.head_state().await.unwrap().slot.as_u32(), r + 48);
    assert!(node.is_production_paused().await.unwrap());
    // An explicit resume lifts the pause (Spring `resume`).
    node.resume_production().await.expect("resume");
    assert!(!node.is_production_paused().await.unwrap());
    let head = wait_head_slot(&node, r + 49).await;
    assert_eq!(head.slot.as_u32(), r + 49);
    stop(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_blocks_replayed_at_startup_do_not_pause_production() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0xB3);
    let r = proda_round_after(&fx, 30);
    let dir = tmp.path().join("proda");
    let start = |clock: &ManualClock| {
        // proda also holds the only finalizer key, so only its own production brings votes.
        let mut pcfg = producer_cfg(&fx, &fx.prod_sk, "proda", true, true, true, Some(clock));
        pcfg.production_pause_vote_timeout_ms = 1_000;
        NodeRuntime::start_with_producer(runtime_cfg(&fx, dir.clone(), true, Vec::new()), pcfg)
    };

    // First run: proda produces and votes on R..R+5; the finalized part reaches the block log.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start(&clock).await.expect("start proda");
    for n in r..=r + 5 {
        produce_at(&node, slot(n)).await;
    }
    let lib_before = node.head_state().await.unwrap().last_irreversible_block_num;
    assert!(lib_before > 100, "nothing became final before the restart");
    stop(node).await;

    // Restart about 30 s later: the replayed blocks are far older than the timeout and nobody
    // voted on them in this run. They must not open a pause window (Spring connects the
    // tracker only after the startup replay), or this producer never produces again.
    let next = r + 13 * 2 * TEST_BLOCKS_PER_ROUND;
    let clock = ManualClock::new(ts(&fx, next) - 2_000_000);
    let node = start(&clock).await.expect("restart proda");
    let monitor = node.monitor_local_addr().expect("monitor addr");
    let head = node.head_state().await.unwrap();
    assert!(
        head.block_num >= lib_before,
        "the restart did not replay the finalized blocks"
    );
    clock.set(start_of(&fx, next));
    let head = wait_head_slot(&node, next).await;
    assert_eq!(head.slot.as_u32(), next);
    wait_vote_timeout_gate(monitor, 0).await;
    assert!(!node.is_production_paused().await.unwrap());
    stop(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr043_disabled_vote_timeout_keeps_producing_without_votes() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0xA3);
    let r = proda_round_after(&fx, 30);
    // The embedder default (0) disables the pause.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let node = start_looping_proda(&fx, tmp.path().join("proda"), &clock, true).await;
    produce_at(&node, slot(r)).await;
    produce_on_clock(&node, &fx, &clock, r + 24).await;
    produce_on_clock(&node, &fx, &clock, r + 48).await;
    stop(node).await;
}

// ---------------------------------------------------------------------------------------------
// max_reversible_blocks: a paused producer still gives the finalizers a recent block
// ---------------------------------------------------------------------------------------------

/// Pauses the local finalizer, retrying while a vote round that started before is still running.
async fn pause_finalizer(node: &NodeRuntimeHandle) {
    let deadline = Instant::now() + STEP_WAIT;
    while let Err(e) = node.producer_pause_finalizer().await {
        assert!(Instant::now() < deadline, "the finalizer never paused: {e}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr052_max_reversible_pause_makes_one_block_a_turn_until_finality_returns() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0xC5);
    let r = proda_round_after(&fx, 30);

    // proda holds the only finalizer key. With the finalizer paused nothing becomes final, as
    // when too many finalizers are away.
    let clock = ManualClock::new(ts(&fx, fx.genesis_slot.as_u32()) + 1_000);
    let mut pcfg = producer_cfg(&fx, &fx.prod_sk, "proda", true, true, true, Some(&clock));
    pcfg.wall_clock = clock.ticking_wall_clock();
    pcfg.max_reversible_blocks = 4;
    let node = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("proda"), true, Vec::new()),
        pcfg,
    )
    .await
    .expect("start proda");
    let monitor = node.monitor_local_addr().expect("monitor addr");
    pause_finalizer(&node).await;
    let lib = node.head_state().await.unwrap().last_irreversible_block_num;

    // Five blocks without finality: head - LIB = 5 > 4, so production stops.
    for n in r..r + 5 {
        produce_on_clock(&node, &fx, &clock, n).await;
    }
    clock.set(start_of(&fx, r + 5));
    wait_production_gate(monitor, MAX_REVERSIBLE_GATE, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let head = node.head_state().await.unwrap();
    assert_eq!(head.slot.as_u32(), r + 4);
    let trx = proda_transaction(&fx, &head);
    node.push_transaction(trx.clone(), false)
        .await
        .expect("a paused producer still takes transactions");

    // Our next round starts more than a whole turn after the head: one block is still made, so
    // that returning finalizers have a recent block to vote on, but not a second one. It leaves
    // the transaction in the mempool.
    produce_on_clock(&node, &fx, &clock, r + 24).await;
    clock.set(start_of(&fx, r + 25));
    tokio::time::sleep(Duration::from_millis(30)).await;
    let head = node.head_state().await.unwrap();
    assert_eq!(
        head.slot.as_u32(),
        r + 24,
        "a second block in the same turn"
    );
    assert_eq!(head.last_irreversible_block_num, lib);
    assert_eq!(node.mempool_len().await.unwrap(), 1);

    // The finalizer is back. Its QC on the head is newer than the head's claim, so a block
    // follows in every slot until finality catches up; then the pause is over.
    node.producer_resume_finalizer()
        .await
        .expect("resume finalizer");
    for n in r + 48..r + 53 {
        produce_on_clock(&node, &fx, &clock, n).await;
    }
    wait_production_gate(monitor, MAX_REVERSIBLE_GATE, 0).await;
    let head = node.head_state().await.unwrap();
    assert!(
        head.last_irreversible_block_num > lib,
        "finality did not come back (LIB #{}, head #{})",
        head.last_irreversible_block_num,
        head.block_num
    );

    // The pause is over, so the transaction is in a block. No block started past its deadline.
    produce_on_clock(&node, &fx, &clock, r + 53).await;
    assert_eq!(node.mempool_len().await.unwrap(), 0);
    let again = node.push_transaction(trx, false).await;
    assert!(
        matches!(&again, Err(e) if e.to_string().contains("duplicate transaction")),
        "the transaction is in no block: {again:?}"
    );
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(
        metric_value(&metrics, "antelope_produced_blocks_past_deadline_total"),
        Some(0),
        "{metrics}"
    );
    stop(node).await;
}
