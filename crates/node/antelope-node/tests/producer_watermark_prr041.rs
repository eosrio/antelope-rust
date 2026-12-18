//! PRR-041: producer watermarks (Spring `producer_plugin` `_producer_watermarks`), the restart
//! signing ceiling and Spring's `block_from_the_future` check on producer nodes.
//!
//! 1. After a fork switch to a branch whose head is at an earlier slot (a late block with a
//!    newer QC claim), the producer never signs a second block for the slot it already signed.
//! 2. A block signed with the producer's key that stays on a losing branch still blocks its slot.
//! 3. A producer node rejects a block whose timestamp is 15 s or more ahead of its clock; a
//!    non-producer node accepts it.
//! 4. After a (re)start the production loop never signs a slot the node may have signed before.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    ProtocolFeature, SavannaChainController, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    PrivateKey, bls_public_key_to_str, bls_secret_key_to_str, format_ecdsa_public_key,
};
use antelope_finality::{
    BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBlockHeaderState,
    SavannaBootstrapState,
};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig, NodeRuntimeHandle};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::{
    ProducerNodeConfig, current_unix_us, default_produce_block_offset_us,
    extract_qc_from_signed_block, signed_slot_ceiling, unix_us_to_slot,
};
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::codec::{FcDecode, FcEncode, FcWriter};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, FinalityLeafNode, ForkExtensions, HeaderExtension, IdentitySpec,
    IncrementalMerkleTree, KeyWeight, Name, NetworkSpec, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SignedBlock, TimingSpec, WirePublicKey,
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
/// Upper bound for waiting on wall-clock production.
const SLOT_WAIT: Duration = Duration::from_secs(5);

// Log capture (the chain writer runs on its own thread, so the subscriber is process-global).
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(LOGS.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = CaptureWriter(Arc::clone(&buf));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("install log capture");
        buf
    }))
}

fn captured_text(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    let bytes = buf
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    String::from_utf8_lossy(&bytes).into_owned()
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
    fin_sk: BlsSecretKey,
}

/// Single-producer (`proda`), single-finalizer chain whose genesis block is [`GENESIS_AGE_MS`]
/// old, on a 100 ms / 12-block timing spec anchored near the current wall clock.
fn build_fixture(tmp_dir: &Path, chain_tag: u8) -> Fixture {
    let now_ms = current_unix_us() / 1_000;
    let epoch_ms = now_ms - 1_000_000;
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "prr041-watermark-testnet".to_owned(),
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
    let fin_sk = BlsSecretKey::from_seed(
        format!("antelope-prr041-watermark-finalizer-{chain_tag:02x}-seed-pad").as_bytes(),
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
            producers: vec![ProducerAuthority {
                producer_name: prod_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_sk.public_key(),
                        weight: 1,
                    }],
                }),
            }],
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
    let snapshot_path = tmp_dir.join(format!("prr041-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    Fixture {
        spec,
        snapshot_path,
        genesis_slot,
        prod_sk,
        fin_sk,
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

/// Producer config for `proda`. With `finalizer`, the node also holds the only finalizer key
/// and forms QCs on its own blocks; without it, it only receives QCs carried by other blocks.
fn producer_cfg(
    fx: &Fixture,
    finalizer: bool,
    enable_stale_production: bool,
    enable_production_loop: bool,
) -> ProducerNodeConfig {
    let mut signature_providers = vec![format_ecdsa_provider(&fx.prod_sk)];
    if finalizer {
        signature_providers.push(format_bls_provider(&fx.fin_sk));
    }
    ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers,
        allow_non_durable_safety_store: true,
        enable_production_loop,
        enable_stale_production,
        ..ProducerNodeConfig::default()
    }
}

async fn start_producer(
    fx: &Fixture,
    dir: PathBuf,
    monitor: bool,
    cfg: ProducerNodeConfig,
) -> NodeRuntimeHandle {
    NodeRuntime::start_with_producer(runtime_cfg(fx, dir, monitor, Vec::new()), cfg)
        .await
        .expect("start producer node")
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

fn metric_value(metrics: &str, name: &str) -> Option<u64> {
    metrics.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?.strip_prefix(' ')?;
        rest.trim().parse().ok()
    })
}

const WATERMARK_SKIPS_METRIC: &str =
    "antelope_producer_watermark_skips_total{producer=\"proda\",reason=\"watermark\"}";
const RESTART_CEILING_SKIPS_METRIC: &str =
    "antelope_producer_watermark_skips_total{producer=\"proda\",reason=\"restart_ceiling\"}";
const FUTURE_REJECTED_METRIC: &str = "antelope_blocks_from_future_rejected_total";
const WATERMARK_SLOT_METRIC: &str = "antelope_producer_watermark_slot{producer=\"proda\"}";

fn slot_after(base: BlockSlot, n: u32) -> BlockSlot {
    BlockSlot::new(base.as_u32() + n)
}

async fn produce_at(node: &NodeRuntimeHandle, slot: BlockSlot) -> Option<(u32, Vec<u8>)> {
    node.produce_block_for_slot(Some(slot))
        .await
        .expect("explicit-slot production")
        .map(|p| (p.detailed.outcome.block_num, p.raw_signed_block))
}

fn decode(raw: &[u8]) -> SignedBlock {
    SignedBlock::from_fc_bytes(raw).expect("decode signed block")
}

fn block_id(raw: &[u8]) -> Checksum256 {
    decode(raw).signed_header.header.block_id().unwrap()
}

/// Blocks from "the network": a node holding the producer and finalizer keys signs block 101
/// at `genesis + 1` and block 102 at `genesis + 2`. Its own vote on 101 forms a strong QC that
/// block 102 carries, so 102 claims a newer QC than any block built on 101 without that QC.
async fn qc_branch(fx: &Fixture, dir: PathBuf) -> (Vec<u8>, Vec<u8>) {
    let net = start_producer(fx, dir, false, producer_cfg(fx, true, true, false)).await;
    let (n1, a1) = produce_at(&net, slot_after(fx.genesis_slot, 1))
        .await
        .expect("network block 101");
    // Spring votes asynchronously (async_voting); wait until our own vote on 101 is cast so 102
    // carries its QC.
    assert!(
        net.wait_local_finalizer_idle(Duration::from_secs(30)).await,
        "own vote on block 101 was not cast"
    );
    let (n2, a2) = produce_at(&net, slot_after(fx.genesis_slot, 2))
        .await
        .expect("network block 102");
    stop(net).await;
    assert_eq!((n1, n2), (101, 102));
    let qc = extract_qc_from_signed_block(&decode(&a2)).expect("block 102 carries a QC");
    assert_eq!(qc.block_num, 101, "block 102 claims a QC on block 101");
    (a1, a2)
}

/// Slot of recent block `block_num`, from the monitor snapshot.
async fn recent_block_slot(addr: SocketAddr, timing: &TimingSpec, block_num: u32) -> BlockSlot {
    let snap: serde_json::Value = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .get(format!("http://{addr}/api/snapshot"))
        .send()
        .await
        .expect("GET /api/snapshot")
        .json()
        .await
        .expect("snapshot json");
    let ts_ms = snap["recent_blocks"]
        .as_array()
        .expect("recent_blocks")
        .iter()
        .find(|b| b["block_num"].as_u64() == Some(u64::from(block_num)))
        .and_then(|b| b["timestamp_ms"].as_i64())
        .expect("block in recent_blocks");
    unix_us_to_slot(ts_ms * 1_000, timing)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr041_fork_switch_to_an_earlier_slot_never_re_signs_the_same_slot() {
    let logs = captured_logs();
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x41);
    let g = fx.genesis_slot;
    let (a1, a2) = qc_branch(&fx, tmp.path().join("network")).await;

    // The producer has no finalizer key, so it never forms the QC on 101 itself.
    let producer = start_producer(
        &fx,
        tmp.path().join("producer"),
        true,
        producer_cfg(&fx, false, false, false),
    )
    .await;
    let monitor = producer.monitor_local_addr().expect("monitor addr");
    producer.apply_raw_block(a1).await.expect("apply 101");
    // It signs B at slot S = genesis + 3 on 101.
    let (b_num, b_raw) = produce_at(&producer, slot_after(g, 3))
        .await
        .expect("B signed at slot S");
    assert_eq!(b_num, 102);
    let b_id = block_id(&b_raw);

    // The late block A at S - 1 claims a newer QC, so Savanna fork choice switches to it.
    let a2_id = block_id(&a2);
    producer.apply_raw_block(a2).await.expect("apply late 102");
    let head = producer.head_state().await.unwrap();
    assert_eq!(
        head.block_id, a2_id,
        "fork switch to the block with the newer QC"
    );
    assert_ne!(head.block_id, b_id);
    assert_eq!(head.slot, slot_after(g, 2));

    // Slot S is now after the head, but the producer already signed it: never again.
    assert!(
        produce_at(&producer, slot_after(g, 3)).await.is_none(),
        "the producer signed a second, different block for slot S"
    );
    // The next slot is fine and builds on the new head.
    let (next_num, next_raw) = produce_at(&producer, slot_after(g, 4))
        .await
        .expect("slot S + 1 is produced");
    assert_eq!(next_num, 103);
    assert_eq!(decode(&next_raw).signed_header.header.previous, a2_id);

    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, WATERMARK_SKIPS_METRIC), Some(1));
    assert_eq!(
        metric_value(&metrics, WATERMARK_SLOT_METRIC),
        Some(u64::from(g.as_u32() + 4))
    );
    let text = captured_text(&logs);
    assert!(
        text.lines().any(|l| l.contains("ERROR")
            && l.contains(
                "Not producing block because \"proda\" signed a block at the next block time or later"
            )),
        "missing Spring watermark error log in:\n{text}"
    );
    stop(producer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr041_own_block_on_a_losing_branch_still_blocks_its_slot() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x51);
    let g = fx.genesis_slot;
    let (a1, a2) = qc_branch(&fx, tmp.path().join("network")).await;

    // Another instance holding the same producer key signs block 101' at genesis + 8 directly
    // on genesis, claiming only the genesis QC.
    let other = start_producer(
        &fx,
        tmp.path().join("other"),
        false,
        producer_cfg(&fx, false, true, false),
    )
    .await;
    let (side_num, side_raw) = produce_at(&other, slot_after(g, 8))
        .await
        .expect("side block 101'");
    stop(other).await;
    assert_eq!(side_num, 101);

    let producer = start_producer(
        &fx,
        tmp.path().join("producer"),
        false,
        producer_cfg(&fx, false, false, false),
    )
    .await;
    producer.apply_raw_block(a1).await.expect("apply 101");
    let a2_id = block_id(&a2);
    producer.apply_raw_block(a2).await.expect("apply 102");
    // 101' is valid and signed with our key, but loses fork choice (older QC claim).
    producer
        .apply_raw_block(side_raw)
        .await
        .expect("side block accepted into the fork tree");
    let head = producer.head_state().await.unwrap();
    assert_eq!(head.block_id, a2_id, "the side block does not become head");

    // Its slot (and any earlier one) is after the head but was already signed.
    for s in [8, 5] {
        assert!(
            produce_at(&producer, slot_after(g, s)).await.is_none(),
            "signed a second block at or before an already signed slot (genesis + {s})"
        );
    }
    let (num, raw) = produce_at(&producer, slot_after(g, 9))
        .await
        .expect("the slot after the watermark is produced");
    assert_eq!(num, 103);
    assert_eq!(decode(&raw).signed_header.header.previous, a2_id);
    stop(producer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr041_producer_node_rejects_blocks_from_the_future() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x61);
    let interval_slots_per_sec = 1_000 / TEST_BLOCK_INTERVAL_MS as u32;

    // Blocks 14 s and 17 s ahead of the wall clock, signed by another instance.
    let signer = start_producer(
        &fx,
        tmp.path().join("signer"),
        false,
        producer_cfg(&fx, false, true, false),
    )
    .await;
    let wall = unix_us_to_slot(current_unix_us(), &fx.spec.timing);
    let near_slot = slot_after(wall, 14 * interval_slots_per_sec);
    let (_, near) = produce_at(&signer, near_slot)
        .await
        .expect("block 14 s ahead");
    let (_, far) = produce_at(&signer, slot_after(wall, 17 * interval_slots_per_sec))
        .await
        .expect("block 17 s ahead");
    stop(signer).await;

    let producer = start_producer(
        &fx,
        tmp.path().join("producer"),
        true,
        producer_cfg(&fx, false, false, false),
    )
    .await;
    let monitor = producer.monitor_local_addr().expect("monitor addr");
    producer
        .apply_raw_block(near.clone())
        .await
        .expect("a block inside the 15 s skew is accepted");
    let err = producer
        .apply_raw_block(far.clone())
        .await
        .expect_err("a producer node rejects a block from the future");
    assert!(
        format!("{err:#}").contains("received a block from the future"),
        "unexpected error: {err:#}"
    );
    assert_eq!(producer.head_state().await.unwrap().slot, near_slot);
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, FUTURE_REJECTED_METRIC), Some(1));
    // The accepted block carries our producer name: it is recorded as the watermark.
    assert_eq!(
        metric_value(&metrics, WATERMARK_SLOT_METRIC),
        Some(u64::from(near_slot.as_u32()))
    );
    stop(producer).await;

    // A node without producers accepts both (Spring checks only on producer nodes).
    let full = NodeRuntime::start(runtime_cfg(&fx, tmp.path().join("full"), false, Vec::new()))
        .await
        .expect("start full node");
    full.apply_raw_block(near).await.expect("full node: near");
    full.apply_raw_block(far)
        .await
        .expect("a non-producer node accepts a block from the future");
    stop(full).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr041_restart_never_re_signs_a_slot_signed_before_the_start() {
    let logs = captured_logs();
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x71);
    let timing = fx.spec.timing;
    // Any slot the previous run could have signed before this instant.
    let started_at = current_unix_us();
    let ceiling = signed_slot_ceiling(started_at, &timing, default_produce_block_offset_us());
    assert!(ceiling.as_u32() >= unix_us_to_slot(started_at, &timing).as_u32() + 5);

    let producer = start_producer(
        &fx,
        tmp.path().join("producer"),
        true,
        producer_cfg(&fx, true, true, true),
    )
    .await;
    let running_at = current_unix_us();
    let monitor = producer.monitor_local_addr().expect("monitor addr");

    // The production loop signs block 101; read its slot from the monitor's recent blocks.
    let deadline = Instant::now() + SLOT_WAIT;
    while producer.head_state().await.unwrap().block_num < 101 {
        assert!(
            Instant::now() < deadline,
            "the production loop never produced"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let first_slot = recent_block_slot(monitor, &timing, 101).await;
    assert!(
        first_slot > ceiling,
        "signed slot {} at or below the restart ceiling {}",
        first_slot.as_u32(),
        ceiling.as_u32()
    );
    // When the loop was already running well before the ceiling passed, it must have refused
    // (and logged) at least one slot inside it.
    let ceiling_us = timing.slot_to_timestamp_us(ceiling).unwrap();
    if running_at + 200_000 < ceiling_us {
        let metrics = fetch_metrics(monitor).await;
        assert!(metric_value(&metrics, RESTART_CEILING_SKIPS_METRIC).unwrap_or(0) >= 1);
        let text = captured_text(&logs);
        assert!(
            text.contains("within restart signing ceiling"),
            "missing restart ceiling log in:\n{text}"
        );
    }
    stop(producer).await;
}
