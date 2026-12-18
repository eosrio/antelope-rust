//! PRR-042: Spring stale-production gate and production latch.
//!
//! Spring (`producer_plugin.cpp`) never gates production on heads advertised by peers. Its only
//! staleness control is the `_production_enabled` latch: set by `--enable-stale-production`,
//! otherwise only when a block from the network is applied and
//! `head.timestamp().next() >= now`. Until then it logs "Not producing block because stale
//! production not enabled". Once set, nothing clears it and no head-age limit applies.
//!
//! 1. A restarted producer whose fork database head is only a few seconds old does not produce
//!    on its own head; the first live block from the network enables production.
//! 2. A block the producer signs itself never enables production.
//! 3. A peer that advertises an absurd head (`u32::MAX`) can neither stop a producer from
//!    enabling production nor stop it from producing afterwards.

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
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, HandshakeMessage, NetMessage};
use antelope_node::producer::{ProducerNodeConfig, current_unix_us, unix_us_to_slot};
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, FinalityLeafNode, ForkExtensions, HeaderExtension, IdentitySpec,
    IncrementalMerkleTree, KeyWeight, Name, NetworkSpec, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, TimingSpec, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, ReversibleLimits, SINGLETON_KEY, StateStore, StorageSlot};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const TEST_BLOCK_INTERVAL_MS: u64 = 100;
const TEST_BLOCKS_PER_ROUND: u32 = 12;
/// Age of the fork database head at fixture creation: well inside the old 15 s window in which
/// the previous gate enabled production on the node's own head.
const GENESIS_AGE_MS: u64 = 5_000;
/// Upper bound for waiting on a due slot (each wait normally ends within one 100 ms interval).
const SLOT_WAIT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------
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
    prod_sk: PrivateKey,
    fin_sk: BlsSecretKey,
}

/// Single-producer (`proda`), single-finalizer chain whose genesis block (the fork database
/// head a restarted node resumes from) is [`GENESIS_AGE_MS`] old, on a 100 ms / 12-block timing
/// spec anchored near the current wall clock.
fn build_fixture(tmp_dir: &Path, chain_tag: u8) -> Fixture {
    let now_ms = current_unix_us() / 1_000;
    let epoch_ms = now_ms - 1_000_000;
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "prr042-stale-gate-testnet".to_owned(),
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
        format!("antelope-prr042-stale-gate-finalizer-{chain_tag:02x}-seed-pad").as_bytes(),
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
    let snapshot_path = tmp_dir.join(format!("prr042-{chain_tag:02x}-v8.bin"));
    ctrl.state()
        .export_to_v8_snapshot_file(&snapshot_path)
        .expect("export fixture snapshot");

    Fixture {
        spec,
        snapshot_path,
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

fn producer_cfg(fx: &Fixture, enable_stale_production: bool) -> ProducerNodeConfig {
    ProducerNodeConfig {
        producer_names: vec![n("proda")],
        signature_providers: vec![
            format_ecdsa_provider(&fx.prod_sk),
            format_bls_provider(&fx.fin_sk),
        ],
        allow_non_durable_safety_store: true,
        enable_production_loop: false,
        enable_stale_production,
        ..ProducerNodeConfig::default()
    }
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

const STALE_GATE_METRIC: &str = "antelope_production_gate{reason=\"stale_not_enabled\"}";
const ENABLED_METRIC: &str = "antelope_production_enabled";

/// Calls wall-clock production (`produce_block_for_slot(None)`, the production loop's call)
/// until a block is produced or `SLOT_WAIT` passes.
async fn produce_on_wall_clock(node: &NodeRuntimeHandle) -> Option<(u32, Vec<u8>)> {
    let deadline = Instant::now() + SLOT_WAIT;
    while Instant::now() < deadline {
        if let Some(produced) = node
            .produce_block_for_slot(None)
            .await
            .expect("wall-clock production tick")
        {
            return Some((
                produced.detailed.outcome.block_num,
                produced.raw_signed_block,
            ));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

/// Runs the wall-clock production tick through `slots` of the node's scheduled slots (every
/// slot is ours on this single-producer chain) and asserts that nothing is produced.
async fn assert_no_wall_clock_production(node: &NodeRuntimeHandle, slots: u64, why: &str) {
    let until = Instant::now() + Duration::from_millis(slots * TEST_BLOCK_INTERVAL_MS);
    while Instant::now() < until {
        let produced = node
            .produce_block_for_slot(None)
            .await
            .expect("wall-clock production tick");
        assert!(
            produced.is_none(),
            "{why}: produced block #{}",
            produced.map(|p| p.detailed.outcome.block_num).unwrap_or(0)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A fresh block from "the network": another node of the same chain, with stale production
/// enabled, produces it on the wall clock.
async fn network_block(fx: &Fixture, data_dir: PathBuf) -> (u32, Vec<u8>) {
    let peer = NodeRuntime::start_with_producer(
        runtime_cfg(fx, data_dir, false, Vec::new()),
        producer_cfg(fx, true),
    )
    .await
    .expect("start network producer");
    let block = produce_on_wall_clock(&peer)
        .await
        .expect("network producer produces a block");
    peer.shutdown();
    peer.wait_stopped().await.expect("network producer stops");
    block
}

// ---------------------------------------------------------------------------------------------
// Lying outbound peer
// ---------------------------------------------------------------------------------------------

async fn read_frame(sock: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > DEFAULT_MAX_FRAME_BYTES {
        return None;
    }
    let mut payload = vec![0u8; len];
    sock.read_exact(&mut payload).await.ok()?;
    Some(payload)
}

/// Peer that answers the node's handshake claiming a fork database head of `u32::MAX`, then
/// ignores everything it receives. Returns its loopback address.
async fn spawn_lying_peer(chain_id: Checksum256) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind lying peer");
    let addr = listener.local_addr().expect("lying peer addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                if read_frame(&mut sock).await.is_none() {
                    return;
                }
                let hs = HandshakeMessage::new_full_node(
                    chain_id,
                    Checksum256::from_bytes([0xE1; 32]),
                    0,
                    Checksum256::ZERO,
                    u32::MAX,
                    Checksum256::ZERO,
                    1,
                );
                let payload = NetMessage::Handshake(Box::new(hs))
                    .encode_payload()
                    .expect("encode handshake");
                let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
                frame.extend_from_slice(&payload);
                if sock.write_all(&frame).await.is_err() {
                    return;
                }
                while read_frame(&mut sock).await.is_some() {}
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr042_restart_waits_for_a_live_network_block_before_producing() {
    let logs = captured_logs();
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x42);
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), true, Vec::new()),
        producer_cfg(&fx, false),
    )
    .await
    .expect("start producer");
    let monitor = producer.monitor_local_addr().expect("monitor addr");

    // The fork database head is a few seconds old and no block came from the network: no
    // scheduled slot is produced (the old gate enabled production on the node's own head).
    assert_no_wall_clock_production(
        &producer,
        5,
        "a restarted producer must wait for a live network block",
    )
    .await;
    assert_eq!(producer.head_state().await.unwrap().block_num, 100);
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, STALE_GATE_METRIC), Some(1));
    assert_eq!(metric_value(&metrics, ENABLED_METRIC), Some(0));
    let text = captured_text(&logs);
    assert!(
        text.lines().any(|l| l.contains("ERROR")
            && l.contains("Not producing block because stale production not enabled")),
        "missing Spring stale-production error log in:\n{text}"
    );

    // A live block from the network enables production; the next scheduled slot is produced.
    let (net_num, net_raw) = network_block(&fx, tmp.path().join("network")).await;
    assert_eq!(net_num, 101);
    producer
        .apply_raw_block(net_raw)
        .await
        .expect("apply network block");
    assert_eq!(
        metric_value(&fetch_metrics(monitor).await, ENABLED_METRIC),
        Some(1)
    );
    let (num, _) = produce_on_wall_clock(&producer)
        .await
        .expect("production enabled by a live network block");
    assert_eq!(num, 102);
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, STALE_GATE_METRIC), Some(0));

    producer.shutdown();
    producer.wait_stopped().await.expect("producer stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr042_a_locally_produced_block_never_enables_production() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x43);
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(&fx, tmp.path().join("producer"), true, Vec::new()),
        producer_cfg(&fx, false),
    )
    .await
    .expect("start producer");
    let monitor = producer.monitor_local_addr().expect("monitor addr");

    // Explicit-slot production (tooling) bypasses the gate and signs a block with a fresh
    // timestamp. That block is ours, so it must not enable wall-clock production.
    let slot = unix_us_to_slot(current_unix_us(), &fx.spec.timing);
    let own = producer
        .produce_block_for_slot(Some(slot))
        .await
        .expect("explicit-slot production")
        .expect("explicit-slot block produced");
    assert_eq!(own.detailed.outcome.block_num, 101);
    assert_no_wall_clock_production(
        &producer,
        4,
        "a block produced locally must not enable production",
    )
    .await;
    assert_eq!(producer.head_state().await.unwrap().block_num, 101);
    let metrics = fetch_metrics(monitor).await;
    assert_eq!(metric_value(&metrics, ENABLED_METRIC), Some(0));
    assert_eq!(metric_value(&metrics, STALE_GATE_METRIC), Some(1));

    producer.shutdown();
    producer.wait_stopped().await.expect("producer stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prr042_peer_advertised_head_neither_blocks_the_latch_nor_production() {
    let tmp = TempDir::new().expect("tempdir");
    let fx = build_fixture(tmp.path(), 0x44);
    let liar = spawn_lying_peer(fx.spec.network.chain_id).await;
    let producer = NodeRuntime::start_with_producer(
        runtime_cfg(
            &fx,
            tmp.path().join("producer"),
            false,
            vec![liar.to_string()],
        ),
        producer_cfg(&fx, false),
    )
    .await
    .expect("start producer");

    // Wait until the session with the lying peer (head u32::MAX) is up.
    let deadline = Instant::now() + SLOT_WAIT;
    while producer.connected_peers() == 0 {
        assert!(
            Instant::now() < deadline,
            "the lying peer never completed its handshake"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // A live network block still enables production (the old latch required every connected
    // peer to be within 2 blocks of it) ...
    let (net_num, net_raw) = network_block(&fx, tmp.path().join("network")).await;
    assert_eq!(net_num, 101);
    producer
        .apply_raw_block(net_raw)
        .await
        .expect("apply network block");
    assert!(
        producer.connected_peers() > 0,
        "the lying peer must still be connected"
    );
    // ... and the producer produces in its scheduled slots (the old gate returned BehindPeers
    // while the peer stayed connected).
    let (num, _) = produce_on_wall_clock(&producer)
        .await
        .expect("a peer-advertised head must not stop production");
    assert_eq!(num, 102);
    let (num, _) = produce_on_wall_clock(&producer)
        .await
        .expect("production continues while the lying peer is connected");
    assert_eq!(num, 103);

    producer.shutdown();
    producer.wait_stopped().await.expect("producer stops");
}
