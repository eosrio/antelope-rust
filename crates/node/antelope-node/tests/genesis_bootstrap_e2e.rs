//! End-to-end integration tests for Savanna genesis bootstrap (`init-genesis` and
//! `NodeRuntime` `--genesis-json` / `[chain].genesis_json`).
//!
//! Covers:
//! 1. Exact canonical `chain_id` parity with `SpringGenesisState::compute_chain_id()` (unaffected
//!    by `"savanna"` extension fields) and fail-closed rejection on explicit `--chain-id` conflict.
//! 2. Fail-closed runtime validation on missing finalizer keys, mutual exclusions (`--snapshot`,
//!    `--reset-from-snapshot`, `--snapshot-sha256`), and CLI/config `--finalizer-key` overrides.
//! 3. Bit-for-bit parity between `init-genesis` -> `--snapshot` boot and direct `--genesis-json`
//!    boot across `chain_id`, head block `#1`, `protocol_state` (23 features + 197 intrinsics),
//!    `eosio` privileged account & permissions, `FinalityCore`, and re-exported Spring v8 snapshot.
//! 4. Full live Savanna block production (`#2..#6+`), real BLS12-381 QC formation, LIB advancing
//!    past `#1`, clean MDBX restart/resume without wiping state, and `BlockLog` integrity (both
//!    `NativeV2` and `Spring` formats) from both `--genesis-json` and `init-genesis` + `--snapshot`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_chain::{ACCOUNT_FLAG_PRIVILEGED, ChainController, ExecutionTier, ProtocolFeature};
use antelope_crypto::{
    PrivateKey, bls_public_key_to_str, bls_secret_key_to_str, format_ecdsa_public_key, sha256,
};
use antelope_finality::{BlsSecretKey, SavannaBootstrapState};
use antelope_node::block_log::{BlockLog, BlockLogFormat};
use antelope_node::block_log_spring::{
    SpringBlockLog, SpringBlockLogConfig, SpringChainConfigV0, SpringGenesisState,
};
use antelope_node::config::NodeStorageConfig;
use antelope_node::genesis::{
    load_and_resolve_genesis, parse_and_resolve_genesis_str, write_genesis_v8_snapshot_atomic,
};
use antelope_node::node_runtime::{BootMode, NodeRuntime, NodeRuntimeConfig, NodeRuntimeHandle};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::producer::ProducerNodeConfig;
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::{ChainSpec, Checksum256, Name};
use antelope_state::{ChainState, ReversibleLimits, SnapshotInput};
use serde_json::{Value, json};
use tempfile::TempDir;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn load_spec(rel: &str) -> ChainSpec {
    ChainSpec::from_toml_file(workspace_root().join(rel)).expect("load chain spec")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(37)
            .wrapping_add((i as u8).wrapping_mul(53))
            .wrapping_add(11);
    }
    s[0] &= 0x1F;
    s[31] &= 0x1F;
    s[1] |= 1;
    s
}

struct TestKeys {
    prod_sk: PrivateKey,
    prod_pub: String,
    fin_sk: BlsSecretKey,
    fin_pub: String,
}

impl TestKeys {
    fn new(tag: u8) -> Self {
        let prod_sk =
            PrivateKey::from_k1_bytes(deterministic_scalar(tag)).expect("deterministic K1 key");
        let prod_pub = format_ecdsa_public_key(&prod_sk.public_key()).expect("format K1 pub");
        let fin_sk = BlsSecretKey::from_bytes(deterministic_scalar(tag.wrapping_add(100)))
            .expect("deterministic BLS key");
        let fin_pub = bls_public_key_to_str(&fin_sk.public_key());
        Self {
            prod_sk,
            prod_pub,
            fin_sk,
            fin_pub,
        }
    }

    fn signature_providers(&self) -> Vec<String> {
        vec![
            format!("{}=KEY:{}", self.prod_pub, self.prod_sk.to_pvt_string()),
            format!(
                "{}=KEY:{}",
                self.fin_pub,
                bls_secret_key_to_str(self.fin_sk.as_bytes())
            ),
        ]
    }
}

fn write_genesis_file(dir: &Path, name: &str, value: &Value) -> PathBuf {
    let path = dir.join(name);
    let body = serde_json::to_string_pretty(value).expect("serialize genesis json");
    std::fs::write(&path, body).expect("write genesis json");
    path
}

fn base_genesis_json(initial_key: &str, finalizer_pub: Option<&str>) -> Value {
    let mut doc = json!({
        "initial_timestamp": "2026-01-01T00:00:00.000",
        "initial_key": initial_key,
        "initial_configuration": {
            "max_block_net_usage": 1048576,
            "target_block_net_usage_pct": 1000,
            "max_transaction_net_usage": 524288,
            "base_per_transaction_net_usage": 12,
            "net_usage_leeway": 500,
            "context_free_discount_net_usage_num": 20,
            "context_free_discount_net_usage_den": 100,
            "max_block_cpu_usage": 200000,
            "target_block_cpu_usage_pct": 1000,
            "max_transaction_cpu_usage": 150000,
            "min_transaction_cpu_usage": 100,
            "max_transaction_lifetime": 3600,
            "deferred_trx_expiration_window": 600,
            "max_transaction_delay": 3888000,
            "max_inline_action_size": 524288,
            "max_inline_action_depth": 4,
            "max_authority_depth": 6
        }
    });
    if let Some(fin_pub) = finalizer_pub {
        doc["savanna"] = json!({
            "initial_finalizers": [
                {
                    "description": "genesis-fin-0",
                    "weight": 1,
                    "public_key": fin_pub
                }
            ]
        });
    }
    doc
}

fn make_runtime_cfg(
    spec: ChainSpec,
    data_dir: PathBuf,
    backend: ReplayBackendKind,
    http_listen: Option<SocketAddr>,
) -> NodeRuntimeConfig {
    let chain_id = spec.network.chain_id;
    NodeRuntimeConfig {
        spec,
        chain_id,
        allow_chain_id_override: false,
        snapshot: None,
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend,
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

fn make_producer_cfg(keys: &TestKeys, enable_production_loop: bool) -> ProducerNodeConfig {
    ProducerNodeConfig {
        producer_names: vec![Name::from_str("eosio").expect("eosio")],
        signature_providers: keys.signature_providers(),
        allow_non_durable_safety_store: true,
        enable_production_loop,
        enable_stale_production: true,
        vote_only_when_live: true,
        ..ProducerNodeConfig::default()
    }
}

async fn http_get_json(client: &reqwest::Client, addr: SocketAddr, path: &str) -> Value {
    client
        .get(format!("http://{addr}{path}"))
        .send()
        .await
        .expect("HTTP GET")
        .error_for_status()
        .expect("HTTP 200")
        .json::<Value>()
        .await
        .expect("JSON response")
}

async fn http_post_json(
    client: &reqwest::Client,
    addr: SocketAddr,
    path: &str,
    body: &Value,
) -> Value {
    client
        .post(format!("http://{addr}{path}"))
        .json(body)
        .send()
        .await
        .expect("HTTP POST")
        .error_for_status()
        .expect("HTTP 200")
        .json::<Value>()
        .await
        .expect("JSON response")
}

async fn wait_for_head_and_lib(
    node: &NodeRuntimeHandle,
    min_head: u32,
    min_lib: u32,
    timeout: Duration,
) -> (u32, u32) {
    let deadline = Instant::now() + timeout;
    loop {
        assert!(
            node.critical_failure().is_none(),
            "unexpected critical failure: {:?}",
            node.critical_failure()
        );
        let head = node.head_state().await.expect("head_state");
        if head.block_num >= min_head && head.last_irreversible_block_num >= min_lib {
            return (head.block_num, head.last_irreversible_block_num);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for head >= {min_head} and lib >= {min_lib} (got head={}, lib={})",
            head.block_num,
            head.last_irreversible_block_num
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 1. Canonical `chain_id` strictly derives from the 3 standard Spring fields (unaffected by
/// `"savanna"` fields), and explicit `--chain-id` conflict fails closed in `NodeRuntime::start`.
#[tokio::test]
async fn genesis_chain_id_parity_and_explicit_chain_id_conflict_fails_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = load_spec("specs/telos-testnet.toml");
    let keys_a = TestKeys::new(1);
    let keys_b = TestKeys::new(2);

    let doc_a = base_genesis_json(&keys_a.prod_pub, Some(&keys_a.fin_pub));
    let mut doc_b = base_genesis_json(&keys_a.prod_pub, None);
    doc_b["savanna"] = json!({
        "initial_finalizers": [
            { "description": "alt-fin-0", "weight": 3, "public_key": keys_a.fin_pub },
            { "description": "alt-fin-1", "weight": 2, "public_key": keys_b.fin_pub }
        ],
        "finalizer_threshold": 4,
        "initial_producers": [
            { "producer_name": "eosio", "block_signing_key": keys_b.prod_pub },
            { "producer_name": "proda", "block_signing_key": keys_a.prod_pub }
        ],
        "activated_features": ["PREACTIVATE_FEATURE", "SAVANNA", "BLS_PRIMITIVES2"]
    });

    let resolved_a =
        parse_and_resolve_genesis_str(&doc_a.to_string(), &spec, &[]).expect("resolve doc_a");
    let resolved_b =
        parse_and_resolve_genesis_str(&doc_b.to_string(), &spec, &[]).expect("resolve doc_b");

    // Independent SpringGenesisState check from the 3 standard Spring fields.
    let expected_spring = SpringGenesisState {
        initial_timestamp_us: resolved_a.spring_genesis.initial_timestamp_us,
        initial_key: keys_a.prod_sk.public_key(),
        initial_configuration: SpringChainConfigV0::default(),
    };
    let expected_cid = expected_spring
        .compute_chain_id()
        .expect("SpringGenesisState::compute_chain_id");

    assert_eq!(resolved_a.chain_id, expected_cid);
    assert_eq!(
        resolved_a.chain_id, resolved_b.chain_id,
        "changing savanna fields must never alter canonical Spring chain_id"
    );
    assert_ne!(resolved_a.chain_id, spec.network.chain_id);

    // Explicit conflicting `--chain-id` must fail closed at runtime startup.
    let genesis_path = write_genesis_file(tmp.path(), "genesis.json", &doc_a);
    let mut cfg = make_runtime_cfg(
        spec,
        tmp.path().join("conflict-data"),
        ReplayBackendKind::Mem,
        None,
    );
    cfg.genesis_json = Some(genesis_path);
    cfg.chain_id = Checksum256([0xEE; 32]);
    cfg.allow_chain_id_override = true;

    let err = NodeRuntime::start(cfg)
        .await
        .err()
        .expect("conflicting explicit --chain-id must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("conflicts with canonical genesis.json chain_id"),
        "unexpected error: {msg}"
    );
}

/// 2. Missing finalizers fail closed (no fabricated keys), mutual exclusions are enforced by
/// `NodeRuntime::start`, and `--finalizer-key` overrides allow booting standard Spring JSON.
#[tokio::test]
async fn genesis_runtime_fail_closed_missing_finalizers_and_mutual_exclusions() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = load_spec("specs/telos-testnet.toml");
    let keys = TestKeys::new(3);

    // Standard Spring genesis.json with no `savanna` section at all.
    let spring_only_doc = base_genesis_json(&keys.prod_pub, None);
    let spring_only_path = write_genesis_file(tmp.path(), "spring-only.json", &spring_only_doc);

    // Plain genesis selects legacy replay. Its chain ID must match the chain spec.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("wrong-chain"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_json = Some(spring_only_path.clone());
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("plain genesis for another chain must fail");
        assert!(format!("{err:#}").contains("conflicts with canonical plain Spring genesis"));
    }

    // Explicit Savanna bootstrap still requires a finalizer.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("missing-fin"),
            ReplayBackendKind::Mem,
            None,
        );
        let mut missing = spring_only_doc.clone();
        missing["savanna"] = serde_json::json!({});
        cfg.genesis_json = Some(write_genesis_file(
            tmp.path(),
            "missing-finalizers.json",
            &missing,
        ));
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("missing finalizers must fail closed");
        let msg = format!("{err:#}");
        assert!(msg.contains("savanna.initial_finalizers"), "got: {msg}");
        assert!(msg.contains("--finalizer-key"), "got: {msg}");
        assert!(msg.contains("keygen --type bls"), "got: {msg}");
    }

    // Mutual exclusion: `--genesis-json` + `--snapshot`.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("excl-snap"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_json = Some(spring_only_path.clone());
        cfg.snapshot = Some(tmp.path().join("dummy.bin").display().to_string());
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("genesis + snapshot must fail");
        assert!(format!("{err:#}").contains("mutually exclusive"));
    }

    // Mutual exclusion: `--genesis-json` + `--reset-from-snapshot`.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("excl-reset"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_json = Some(spring_only_path.clone());
        cfg.reset_from_snapshot = true;
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("genesis + reset-from-snapshot must fail");
        assert!(format!("{err:#}").contains("mutually exclusive"));
    }

    // Mutual exclusion: `--genesis-json` + `--snapshot-sha256`.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("excl-sha"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_json = Some(spring_only_path.clone());
        cfg.snapshot_sha256 = Some(Checksum256([0x11; 32]));
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("genesis + snapshot-sha256 must fail");
        assert!(format!("{err:#}").contains("cannot be combined"));
    }

    // `--finalizer-key` without `--genesis-json` rejected.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            tmp.path().join("excl-key"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_finalizer_keys = vec![keys.fin_pub.clone()];
        let err = NodeRuntime::start(cfg)
            .await
            .err()
            .expect("finalizer-key without genesis-json must fail");
        assert!(format!("{err:#}").contains("requires --genesis-json"));
    }

    // Supplying `--finalizer-key` boots standard Spring genesis.json cleanly!
    {
        let mut cfg = make_runtime_cfg(
            spec,
            tmp.path().join("cli-override-ok"),
            ReplayBackendKind::Mem,
            None,
        );
        cfg.genesis_json = Some(spring_only_path);
        cfg.genesis_finalizer_keys = vec![keys.fin_pub.clone()];
        let node = NodeRuntime::start(cfg)
            .await
            .expect("boot with --finalizer-key override");
        assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });
        let head = node.head_state().await.expect("head_state");
        assert_eq!(head.block_num, 1);
        assert_eq!(head.last_irreversible_block_num, 1);
        node.wait_stopped().await.expect("clean stop");
    }
}

/// 3. `init-genesis` -> `--snapshot` boot and direct `--genesis-json` boot produce bit-for-bit
/// identical state (`chain_id`, `block_id`, `block_num == 1`, `protocol_state`, `eosio` privileged
/// account & permissions, `FinalityCore`, and re-exported Spring v8 snapshot bytes).
#[tokio::test]
async fn init_genesis_snapshot_and_direct_genesis_boot_produce_bit_identical_state() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = load_spec("specs/telos-testnet.toml");
    let keys = TestKeys::new(4);

    let genesis_doc = base_genesis_json(&keys.prod_pub, Some(&keys.fin_pub));
    let genesis_path = write_genesis_file(tmp.path(), "genesis.json", &genesis_doc);
    let resolved =
        load_and_resolve_genesis(&genesis_path, &spec, &[]).expect("resolve genesis.json");

    // Emit both raw `.bin` and gzip `.bin.gz` via `write_genesis_v8_snapshot_atomic` (`init-genesis`).
    let snap_bin = tmp.path().join("genesis-v8.bin");
    let summary_bin =
        write_genesis_v8_snapshot_atomic(&resolved, &snap_bin).expect("write .bin snapshot");
    let bin_bytes = std::fs::read(&snap_bin).expect("read .bin");
    assert_eq!(summary_bin.snapshot_sha256, sha256(&bin_bytes).to_string());
    assert_eq!(summary_bin.snapshot_sha256, summary_bin.uncompressed_sha256);

    let snap_gz = tmp.path().join("genesis-v8.bin.gz");
    let summary_gz =
        write_genesis_v8_snapshot_atomic(&resolved, &snap_gz).expect("write .bin.gz snapshot");
    let gz_bytes = std::fs::read(&snap_gz).expect("read .bin.gz");
    assert_eq!(summary_gz.snapshot_sha256, sha256(&gz_bytes).to_string());
    assert_eq!(
        summary_gz.uncompressed_sha256, summary_bin.uncompressed_sha256,
        "gzip and raw v8 snapshots must encode identical uncompressed state"
    );

    // Boot Node A via `init-genesis` `.bin.gz` + `--snapshot-sha256`.
    let mut cfg_snap = make_runtime_cfg(
        spec.clone(),
        tmp.path().join("node-from-snapshot"),
        ReplayBackendKind::Mem,
        Some(loopback_ephemeral()),
    );
    cfg_snap.chain_id = resolved.chain_id;
    cfg_snap.allow_chain_id_override = true;
    cfg_snap.snapshot = Some(snap_gz.display().to_string());
    cfg_snap.snapshot_sha256 =
        Some(Checksum256::from_str(&summary_gz.snapshot_sha256).expect("parse sha256"));

    let node_snap = NodeRuntime::start(cfg_snap)
        .await
        .expect("start Node A from init-genesis snapshot");
    assert_eq!(node_snap.boot_mode(), &BootMode::Snapshot { block_num: 1 });

    // Boot Node B directly via `--genesis-json` (auto-deriving chain_id over telos-testnet spec).
    let mut cfg_gen = make_runtime_cfg(
        spec.clone(),
        tmp.path().join("node-from-genesis"),
        ReplayBackendKind::Mem,
        Some(loopback_ephemeral()),
    );
    cfg_gen.genesis_json = Some(genesis_path);

    let node_gen = NodeRuntime::start(cfg_gen)
        .await
        .expect("start Node B directly from genesis.json");
    assert_eq!(node_gen.boot_mode(), &BootMode::Genesis { block_num: 1 });

    // Compare `head_state()` directly.
    let head_snap = node_snap.head_state().await.expect("head A");
    let head_gen = node_gen.head_state().await.expect("head B");
    assert_eq!(head_snap.block_num, 1);
    assert_eq!(head_gen.block_num, 1);
    assert_eq!(head_snap.block_id, resolved.genesis_block_id());
    assert_eq!(head_gen.block_id, resolved.genesis_block_id());
    assert_eq!(head_snap.last_irreversible_block_num, 1);
    assert_eq!(head_gen.last_irreversible_block_num, 1);
    assert_eq!(head_snap.slot, head_gen.slot);

    // Compare HTTP `/v1/chain/get_info` and `/v1/chain/get_account` (`eosio`).
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let addr_snap = node_snap.http_local_addr().expect("http addr A");
    let addr_gen = node_gen.http_local_addr().expect("http addr B");

    let info_snap = http_get_json(&client, addr_snap, "/v1/chain/get_info").await;
    let info_gen = http_get_json(&client, addr_gen, "/v1/chain/get_info").await;
    assert_eq!(info_snap["chain_id"], resolved.chain_id.to_string());
    assert_eq!(info_gen["chain_id"], resolved.chain_id.to_string());
    assert_eq!(info_snap["head_block_num"], 1);
    assert_eq!(info_gen["head_block_num"], 1);
    assert_eq!(
        info_snap["head_block_id"],
        resolved.genesis_block_id().to_string()
    );
    assert_eq!(
        info_gen["head_block_id"],
        resolved.genesis_block_id().to_string()
    );
    assert_eq!(info_snap["last_irreversible_block_num"], 1);
    assert_eq!(info_gen["last_irreversible_block_num"], 1);

    let acct_snap = http_post_json(
        &client,
        addr_snap,
        "/v1/chain/get_account",
        &json!({ "account_name": "eosio" }),
    )
    .await;
    let acct_gen = http_post_json(
        &client,
        addr_gen,
        "/v1/chain/get_account",
        &json!({ "account_name": "eosio" }),
    )
    .await;
    assert_eq!(acct_snap["account_name"], "eosio");
    assert_eq!(acct_snap["privileged"], true);
    assert_eq!(acct_snap, acct_gen, "eosio account must match identically");

    // Re-export v8 snapshots from BOTH running nodes and compare byte-for-byte!
    let reexport_snap = tmp.path().join("reexport-from-snap.bin");
    let reexport_gen = tmp.path().join("reexport-from-gen.bin");
    let rep_a = node_snap
        .export_snapshot_now(Some(reexport_snap.clone()))
        .await
        .expect("export from Node A");
    let rep_b = node_gen
        .export_snapshot_now(Some(reexport_gen.clone()))
        .await
        .expect("export from Node B");

    let bytes_a = std::fs::read(&reexport_snap).expect("read reexport A");
    let bytes_b = std::fs::read(&reexport_gen).expect("read reexport B");
    assert_eq!(rep_a.uncompressed_sha256, rep_b.uncompressed_sha256);
    assert_eq!(
        bytes_a, bytes_b,
        "re-exported v8 snapshot bytes must be bit-for-bit identical between snapshot boot and direct genesis boot"
    );
    assert_eq!(
        bytes_a, bin_bytes,
        "re-exported v8 snapshot bytes must match original init-genesis .bin bytes verbatim"
    );

    // Deep state inspection: verify protocol_state, FinalityCore, and eosio account metadata.
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Bytes(&bytes_b))
        .expect("load into fresh ChainState");
    let ps = state
        .get_protocol_state()
        .expect("get_protocol_state")
        .expect("protocol_state row");
    assert_eq!(
        ps.activated_protocol_features.len(),
        ProtocolFeature::ALL.len()
    );
    assert_eq!(ps.whitelisted_intrinsics.len(), 197);

    let raw_bs = state
        .get_block_state_raw()
        .expect("get_block_state_raw")
        .expect("block_state row");
    let bs =
        SavannaBootstrapState::from_snapshot_v8_section_bytes(&raw_bs).expect("decode block_state");
    assert_eq!(bs.header.block_num(), 1);
    assert_eq!(bs.block_id, resolved.genesis_block_id());
    assert_eq!(bs.core.last_final_block_num(), 1);
    assert_eq!(bs.active_finalizer_policy.generation, 1);
    assert_eq!(bs.active_finalizer_policy.finalizers.len(), 1);

    let eosio = Name::from_str("eosio").expect("eosio");
    let meta = state
        .get_account_metadata(eosio.as_u64())
        .expect("get_account_metadata")
        .expect("eosio metadata");
    assert_ne!(meta.flags & ACCOUNT_FLAG_PRIVILEGED, 0);

    let ctrl = antelope_chain::SavannaChainController::from_chain_state(spec, state)
        .expect("SavannaChainController::from_chain_state");
    assert_eq!(ctrl.head().block_num, 1);
    assert_eq!(ctrl.head().block_id, resolved.genesis_block_id());

    node_snap.wait_stopped().await.expect("stop Node A");
    node_gen.wait_stopped().await.expect("stop Node B");
}

/// 4. Full live Savanna E2E from `--genesis-json`:
/// - Boots fresh MDBX node with `enable_stale_production = true`, `enable_production_loop = true`,
///   and `BlockLogFormat::Spring`.
/// - Produces live Savanna blocks `#2..#6+` with real BLS12-381 QCs forming and LIB advancing
///   past `#1` (`lib >= 3`).
/// - Cleanly stops, verifies `SpringBlockLog` on disk contains finalized blocks cleanly with
///   matching `chain_id`.
/// - Restarts on the same `data_dir` (still passing `genesis_json`) -> verifies
///   `BootMode::Resumed { backend: "mdbx", .. }` without wiping persisted state, preserving
///   `head >= 6` and `lib >= 3`, and continuing live production!
/// - Also verifies a second node booted via `init-genesis` `.bin` + `--snapshot` with default
///   `NativeV2` `BlockLog` produces live Savanna blocks `#2..#6+` with advancing LIB!
#[tokio::test]
async fn genesis_live_savanna_production_qc_lib_advance_restart_resume_and_block_log() {
    let tmp = TempDir::new().expect("tempdir");
    // Use 200 ms Alcor spec so 6+ live blocks & BLS QC two-chain finality complete in ~2-3 s.
    let spec = load_spec("specs/alcor-testnet.toml");
    let keys = TestKeys::new(5);

    let genesis_doc = base_genesis_json(&keys.prod_pub, Some(&keys.fin_pub));
    let genesis_path = write_genesis_file(tmp.path(), "genesis.json", &genesis_doc);
    let resolved =
        load_and_resolve_genesis(&genesis_path, &spec, &[]).expect("resolve genesis.json");

    // --- Part A: Direct `--genesis-json` boot + live production + Spring BlockLog + MDBX restart ---
    let data_dir_a = tmp.path().join("live-genesis-mdbx");
    let spring_storage = NodeStorageConfig {
        blocks_format: BlockLogFormat::Spring,
        ..NodeStorageConfig::legacy_default()
    };

    let (head_before_stop, lib_before_stop) = {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            data_dir_a.clone(),
            ReplayBackendKind::Mdbx,
            Some(loopback_ephemeral()),
        );
        cfg.genesis_json = Some(genesis_path.clone());

        let node = NodeRuntime::start_with_producer_and_storage(
            cfg,
            make_producer_cfg(&keys, true),
            spring_storage.clone(),
        )
        .await
        .expect("start live genesis producer");
        assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });
        assert_eq!(node.block_log_format(), BlockLogFormat::Spring);

        let (head_num, lib_num) = wait_for_head_and_lib(&node, 6, 3, Duration::from_secs(20)).await;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let addr = node.http_local_addr().expect("http addr");
        let info = http_get_json(&client, addr, "/v1/chain/get_info").await;
        assert_eq!(info["chain_id"], resolved.chain_id.to_string());
        assert!(
            info["head_block_num"].as_u64().unwrap_or(0) >= 6,
            "expected head >= 6, got {info}"
        );
        assert!(
            info["last_irreversible_block_num"].as_u64().unwrap_or(0) >= 3,
            "expected LIB >= 3 (real BLS QC two-chain finality), got {info}"
        );

        node.wait_stopped()
            .await
            .expect("clean stop before restart");
        (head_num, lib_num)
    };

    // Inspect the persisted Spring `blocks.log` on disk directly.
    {
        let blocks_dir = data_dir_a.join("blocks");
        let spring_log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(&blocks_dir))
            .expect("open SpringBlockLog read-only");
        let preamble = spring_log
            .active_preamble()
            .expect("SpringBlockLog must have initialized preamble");
        assert_eq!(preamble.chain_id, resolved.chain_id);
        assert_eq!(spring_log.first_block_num(), Some(2));
        let last_logged = spring_log
            .last_block_num()
            .expect("finalized blocks must be persisted in Spring blocks.log");
        assert!(
            last_logged >= lib_before_stop,
            "Spring blocks.log tip ({last_logged}) should be >= LIB ({lib_before_stop})"
        );
        for bn in 2..=last_logged {
            assert!(
                spring_log
                    .get_raw_block_by_num(bn)
                    .expect("read block")
                    .is_some(),
                "missing finalized block #{bn} in Spring blocks.log"
            );
        }
    }

    // Restart on the EXACT SAME `data_dir` still passing `genesis_json`: must resume MDBX cleanly
    // without wiping state and continue producing!
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            data_dir_a.clone(),
            ReplayBackendKind::Mdbx,
            None,
        );
        cfg.genesis_json = Some(genesis_path);

        let node = NodeRuntime::start_with_producer_and_storage(
            cfg,
            make_producer_cfg(&keys, true),
            spring_storage,
        )
        .await
        .expect("restart genesis producer from persisted MDBX");
        match node.boot_mode() {
            BootMode::Resumed {
                backend,
                checkpoint_block_num,
                ..
            } => {
                assert_eq!(*backend, "mdbx");
                assert!(
                    *checkpoint_block_num >= lib_before_stop,
                    "resumed checkpoint ({checkpoint_block_num}) should be >= prior LIB ({lib_before_stop})"
                );
            }
            other => panic!("expected BootMode::Resumed on restart, got {other:?}"),
        }

        let head_after_resume = node.head_state().await.expect("head after resume");
        assert!(
            head_after_resume.block_num >= head_before_stop,
            "resumed head ({}) must not regress below pre-stop head ({head_before_stop})",
            head_after_resume.block_num
        );
        assert!(
            head_after_resume.last_irreversible_block_num >= lib_before_stop,
            "resumed LIB ({}) must not regress below pre-stop LIB ({lib_before_stop})",
            head_after_resume.last_irreversible_block_num
        );

        // Confirm live production and BLS finality continue advancing after restart.
        let _ = wait_for_head_and_lib(
            &node,
            head_after_resume.block_num + 3,
            head_after_resume.last_irreversible_block_num + 2,
            Duration::from_secs(20),
        )
        .await;
        node.wait_stopped().await.expect("clean stop after resume");
    }

    // --- Part B: `init-genesis` `.bin` + `--snapshot` live production with NativeV2 BlockLog ---
    {
        let snap_bin = tmp.path().join("alcor-genesis.bin");
        let summary =
            write_genesis_v8_snapshot_atomic(&resolved, &snap_bin).expect("emit init-genesis .bin");

        let data_dir_b = tmp.path().join("live-snapshot-mdbx");
        let mut cfg = make_runtime_cfg(spec, data_dir_b.clone(), ReplayBackendKind::Mdbx, None);
        cfg.chain_id = resolved.chain_id;
        cfg.allow_chain_id_override = true;
        cfg.snapshot = Some(snap_bin.display().to_string());
        cfg.snapshot_sha256 =
            Some(Checksum256::from_str(&summary.snapshot_sha256).expect("parse sha256"));

        let node = NodeRuntime::start_with_producer(cfg, make_producer_cfg(&keys, true))
            .await
            .expect("start live producer from init-genesis snapshot");
        assert_eq!(node.boot_mode(), &BootMode::Snapshot { block_num: 1 });

        let (_head, lib) = wait_for_head_and_lib(&node, 6, 3, Duration::from_secs(20)).await;
        node.wait_stopped().await.expect("clean stop snapshot node");

        let block_log = BlockLog::open(data_dir_b.join("blocks")).expect("open NativeV2 BlockLog");
        assert!(
            block_log.last_block_num().unwrap_or(0) >= lib,
            "NativeV2 BlockLog tip ({:?}) should be >= LIB ({lib})",
            block_log.last_block_num()
        );
    }
}

/// 5. Distinct `savanna.initial_producers` (not `eosio`) seeds the producer account cleanly,
/// produces live Savanna blocks with advancing LIB, and refuses to resume an MDBX data_dir against
/// a different `genesis.json` (`chain_id` mismatch fails closed).
#[tokio::test]
async fn genesis_custom_initial_producer_and_wrong_genesis_restart_fails_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = load_spec("specs/alcor-testnet.toml");
    let sys_keys = TestKeys::new(7);
    let prod_keys = TestKeys::new(8);

    let mut genesis_doc = base_genesis_json(&sys_keys.prod_pub, None);
    genesis_doc["savanna"] = json!({
        "initial_finalizers": [
            { "description": "fin-custom", "weight": 1, "public_key": prod_keys.fin_pub }
        ],
        "initial_producers": [
            { "producer_name": "proda", "block_signing_key": prod_keys.prod_pub }
        ]
    });
    let genesis_path = write_genesis_file(tmp.path(), "genesis-proda.json", &genesis_doc);
    let data_dir = tmp.path().join("proda-mdbx");

    // Boot and produce live Savanna blocks as `proda`.
    {
        let mut cfg = make_runtime_cfg(
            spec.clone(),
            data_dir.clone(),
            ReplayBackendKind::Mdbx,
            Some(loopback_ephemeral()),
        );
        cfg.genesis_json = Some(genesis_path);

        let prod_cfg = ProducerNodeConfig {
            producer_names: vec![Name::from_str("proda").expect("proda")],
            signature_providers: prod_keys.signature_providers(),
            allow_non_durable_safety_store: true,
            enable_production_loop: true,
            enable_stale_production: true,
            vote_only_when_live: true,
            ..ProducerNodeConfig::default()
        };

        let node = NodeRuntime::start_with_producer(cfg, prod_cfg)
            .await
            .expect("boot custom initial_producer genesis");
        assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let addr = node.http_local_addr().expect("http addr");
        let acct = http_post_json(
            &client,
            addr,
            "/v1/chain/get_account",
            &json!({ "account_name": "proda" }),
        )
        .await;
        assert_eq!(acct["account_name"], "proda");
        assert_eq!(acct["privileged"], false);

        let (_head, _lib) = wait_for_head_and_lib(&node, 5, 2, Duration::from_secs(20)).await;
        node.wait_stopped().await.expect("clean stop");
    }

    // Attempting to start against the same `data_dir` with a different `genesis.json` (different
    // `initial_timestamp` => different `chain_id`) must fail closed!
    let mut other_doc = base_genesis_json(&sys_keys.prod_pub, Some(&prod_keys.fin_pub));
    other_doc["initial_timestamp"] = json!("2026-06-01T00:00:00.000");
    let other_path = write_genesis_file(tmp.path(), "genesis-other.json", &other_doc);

    let mut cfg = make_runtime_cfg(spec, data_dir, ReplayBackendKind::Mdbx, None);
    cfg.genesis_json = Some(other_path);
    let err = NodeRuntime::start(cfg)
        .await
        .err()
        .expect("restarting existing MDBX with different genesis.json must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("belongs to chain_id"),
        "expected chain_id mismatch error, got: {msg}"
    );
}

/// 6. Issue #202: `POST /v1/chain/get_finalizer_info` reports populated `last_tracked_votes` on
/// producing nodes, pure followers (`vote_threads = 0`), and `read_mode = "irreversible"`
/// followers once blocks carrying Savanna QCs have been accepted.
#[tokio::test]
async fn get_finalizer_info_reports_last_tracked_votes_on_producer_and_followers() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = load_spec("specs/alcor-testnet.toml");
    let keys = TestKeys::new(11);

    let mut genesis_doc = base_genesis_json(&keys.prod_pub, None);
    genesis_doc["savanna"] = json!({
        "initial_finalizers": [
            { "description": "fin-live", "weight": 1, "public_key": keys.fin_pub }
        ]
    });
    let genesis_path = write_genesis_file(tmp.path(), "genesis-tracked-votes.json", &genesis_doc);

    // 1. Producer node with P2P listener and HTTP API (`read_mode = "head"`).
    let mut prod_cfg = make_runtime_cfg(
        spec.clone(),
        tmp.path().join("producer-mdbx"),
        ReplayBackendKind::Mdbx,
        Some(loopback_ephemeral()),
    );
    prod_cfg.genesis_json = Some(genesis_path.clone());
    prod_cfg.p2p_listen = Some(loopback_ephemeral());
    let producer = NodeRuntime::start_with_producer(prod_cfg, make_producer_cfg(&keys, true))
        .await
        .expect("start producer");
    let prod_p2p = producer.p2p_local_addr().expect("producer p2p addr");
    let prod_http = producer.http_local_addr().expect("producer http addr");

    // 2. Pure follower (`vote_threads = 0`, `read_mode = "head"`) peering to producer.
    let mut head_follower_cfg = make_runtime_cfg(
        spec.clone(),
        tmp.path().join("follower-head-mdbx"),
        ReplayBackendKind::Mdbx,
        Some(loopback_ephemeral()),
    );
    head_follower_cfg.genesis_json = Some(genesis_path.clone());
    head_follower_cfg.p2p_peers = vec![prod_p2p.to_string()];
    head_follower_cfg.vote_threads = 0;
    let head_follower = NodeRuntime::start(head_follower_cfg)
        .await
        .expect("start head follower");
    let head_follower_http = head_follower.http_local_addr().expect("follower http addr");

    // 3. Irreversible-mode follower (`vote_threads = 0`, `read_mode = "irreversible"`).
    let mut irr_follower_cfg = make_runtime_cfg(
        spec,
        tmp.path().join("follower-irr-mdbx"),
        ReplayBackendKind::Mdbx,
        Some(loopback_ephemeral()),
    );
    irr_follower_cfg.genesis_json = Some(genesis_path);
    irr_follower_cfg.p2p_peers = vec![prod_p2p.to_string()];
    irr_follower_cfg.vote_threads = 0;
    let irr_follower = NodeRuntime::start_with_producer(
        irr_follower_cfg,
        ProducerNodeConfig {
            http_read_mode: antelope_node::read_view::HttpReadMode::Irreversible,
            ..ProducerNodeConfig::default()
        },
    )
    .await
    .expect("start irreversible follower");
    let irr_follower_http = irr_follower.http_local_addr().expect("irr http addr");

    // Wait until producer and both followers advance past block #6 / LIB >= 3 (multiple QCs).
    wait_for_head_and_lib(&producer, 6, 3, Duration::from_secs(20)).await;
    wait_for_head_and_lib(&head_follower, 6, 3, Duration::from_secs(20)).await;
    wait_for_head_and_lib(&irr_follower, 6, 3, Duration::from_secs(20)).await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    for (label, addr) in [
        ("producer-head", prod_http),
        ("follower-head", head_follower_http),
        ("follower-irreversible", irr_follower_http),
    ] {
        let fin = http_post_json(&client, addr, "/v1/chain/get_finalizer_info", &json!({})).await;
        let votes = fin["last_tracked_votes"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: missing last_tracked_votes array: {fin}"));
        assert_eq!(
            votes.len(),
            1,
            "{label}: expected 1 tracked vote for active finalizer, got: {fin}"
        );
        let vote = &votes[0];
        assert_eq!(vote["description"], "fin-live", "{label}: {vote}");
        assert_eq!(vote["public_key"], keys.fin_pub, "{label}: {vote}");
        assert_eq!(vote["is_vote_strong"], true, "{label}: {vote}");
        assert_eq!(vote["finalizer_policy_generation"], 1, "{label}: {vote}");
        let voted_bn = vote["voted_for_block_num"]
            .as_u64()
            .expect("voted_for_block_num");
        assert!(
            voted_bn >= 2,
            "{label}: voted_for_block_num must be >= 2, got {voted_bn}: {vote}"
        );
        let voted_id = vote["voted_for_block_id"]
            .as_str()
            .expect("voted_for_block_id");
        let voted_ts = vote["voted_for_block_timestamp"]
            .as_str()
            .expect("voted_for_block_timestamp");

        // Cross-check the reported block ID and timestamp against `get_block`.
        let blk = http_post_json(
            &client,
            prod_http,
            "/v1/chain/get_block",
            &json!({ "block_num_or_id": voted_bn }),
        )
        .await;
        assert_eq!(
            voted_id,
            blk["id"].as_str().expect("block id"),
            "{label}: voted_for_block_id mismatch"
        );
        assert_eq!(
            voted_ts,
            blk["timestamp"].as_str().expect("block timestamp"),
            "{label}: voted_for_block_timestamp mismatch"
        );
    }

    irr_follower
        .wait_stopped()
        .await
        .expect("stop irr follower");
    head_follower
        .wait_stopped()
        .await
        .expect("stop head follower");
    producer.wait_stopped().await.expect("stop producer");
}
