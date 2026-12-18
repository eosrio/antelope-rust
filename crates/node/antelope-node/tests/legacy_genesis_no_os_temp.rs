//! Regression test proving legacy `--genesis-json` bootstrap, live sync, and `--genesis-block-log`
//! offline archive replay create ZERO files or directories under `std::env::temp_dir()`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use antelope_chain::ExecutionTier;
use antelope_node::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use antelope_node::config::{DEFAULT_VOTE_THREADS, NodeStorageConfig};
use antelope_node::genesis::{LegacySpringGenesisState, resolve_legacy_spring_genesis};
use antelope_node::node_runtime::{BootMode, NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::p2p_admission::InboundAdmissionConfig;
use antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL;
use antelope_node::replay::ReplayBackendKind;
use antelope_primitives::{ChainSpec, FcDecode, FcEncode, FcReader, SignedBlock};
use anyhow::{Context, Result};

const CHILD_ENV: &str = "ANTELOPE_LEGACY_GENESIS_NO_OS_TEMP_CHILD";
const WORK_DIR_ENV: &str = "ANTELOPE_LEGACY_GENESIS_NO_OS_TEMP_WORK";

const ALCOR_LEGACY_GENESIS_JSON: &str = r#"{
  "initial_timestamp": "2026-11-23T22:23:51.000",
  "initial_key": "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54",
  "initial_configuration": {
    "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
    "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
    "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
    "context_free_discount_net_usage_den": 100,
    "max_block_cpu_usage": 140000, "target_block_cpu_usage_pct": 1000,
    "max_transaction_cpu_usage": 105000, "min_transaction_cpu_usage": 100,
    "max_transaction_lifetime": 3600, "deferred_trx_expiration_window": 600,
    "max_transaction_delay": 3888000, "max_inline_action_size": 524288,
    "max_inline_action_depth": 4, "max_authority_depth": 6
  }
}"#;

fn runtime_config(
    data_dir: PathBuf,
    spec: ChainSpec,
    genesis: &LegacySpringGenesisState,
    genesis_json: PathBuf,
    ship_dir: PathBuf,
    finality_data_history: bool,
) -> NodeRuntimeConfig {
    NodeRuntimeConfig {
        chain_id: genesis.chain_id,
        spec,
        allow_chain_id_override: false,
        snapshot: None,
        genesis_json: Some(genesis_json),
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mdbx,
        data_dir,
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: Some(ship_dir),
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history,
        ship_retain_blocks: 0,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(10),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 16,
        contracts_console: false,
        p2p_keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: InboundAdmissionConfig::default(),
        vote_threads: usize::from(DEFAULT_VOTE_THREADS),
    }
}

fn load_alcor_blocks() -> Result<Vec<SignedBlock>> {
    let mut blocks = Vec::new();
    for bytes in [
        include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        )
        .as_slice(),
        include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        )
        .as_slice(),
        include_bytes!("fixtures/alcor_genesis_blocks_87_to_100.fc").as_slice(),
    ] {
        let mut reader = FcReader::new(bytes);
        while reader.remaining() != 0 {
            blocks.push(SignedBlock::fc_decode(&mut reader)?);
        }
    }
    Ok(blocks)
}

fn write_spring_archive(
    dir: &Path,
    genesis: &LegacySpringGenesisState,
    blocks: &[SignedBlock],
) -> Result<()> {
    fs::create_dir_all(dir)?;
    let cfg = SpringBlockLogConfig::new(dir).with_genesis(&genesis.spring_genesis)?;
    let mut log = SpringBlockLog::open_rw(cfg)?;
    for block in blocks {
        let raw = block.to_fc_bytes()?;
        log.append_raw_with_sync(block.block_num(), block.block_id()?, &raw, false)?;
    }
    log.sync_all()?;
    Ok(())
}

async fn run_child_legacy_genesis_flows(work_root: &Path) -> Result<()> {
    let spec = ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))?;
    let genesis = resolve_legacy_spring_genesis(ALCOR_LEGACY_GENESIS_JSON, &spec, None)?;
    let blocks = load_alcor_blocks()?;
    let genesis_json = work_root.join("genesis.json");
    fs::write(&genesis_json, ALCOR_LEGACY_GENESIS_JSON)?;

    // 1. Live legacy --genesis-json bootstrap + sync into persistent MDBX + [blocks].dir + [ship].dir
    let mut live_cfg = runtime_config(
        work_root.join("live-node"),
        spec.clone(),
        &genesis,
        genesis_json.clone(),
        work_root.join("live-ship"),
        false,
    );
    live_cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
    let live =
        NodeRuntime::start_with_storage_options(live_cfg, NodeStorageConfig::default()).await?;
    assert_eq!(live.boot_mode(), &BootMode::Genesis { block_num: 1 });
    for block in &blocks[1..10] {
        live.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert_eq!(live.head_state().await?.block_num, 10);
    assert_eq!(live.committed_lib_block_num(), 9);
    live.shutdown();
    live.wait_stopped().await?;

    // 2. Offline --genesis-block-log archive replay through Savanna handoff (#1..=#100) into MDBX + SHiP
    let archive_dir = work_root.join("spring-archive");
    write_spring_archive(&archive_dir, &genesis, &blocks)?;
    let archive_cfg = runtime_config(
        work_root.join("archive-node"),
        spec,
        &genesis,
        genesis_json,
        work_root.join("archive-ship"),
        true,
    );
    let storage = NodeStorageConfig {
        genesis_block_log: Some(archive_dir),
        ..Default::default()
    };
    let offline = NodeRuntime::start_with_storage_options(archive_cfg, storage).await?;
    let head = offline.head_state().await?;
    assert_eq!(head.block_num, 100);
    assert_eq!(head.last_irreversible_block_num, 98);
    offline.shutdown();
    offline.wait_stopped().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_bootstrap_and_sync_creates_zero_os_temp_entries() -> Result<()> {
    if std::env::var_os(CHILD_ENV).is_some() {
        let work_root = std::env::var_os(WORK_DIR_ENV)
            .map(PathBuf::from)
            .context("missing child work root")?;
        return run_child_legacy_genesis_flows(&work_root).await;
    }

    let outer = tempfile::tempdir()?;
    let probe_temp = outer.path().join("os-temp-probe");
    let work_root = outer.path().join("work");
    fs::create_dir_all(&probe_temp)?;
    fs::create_dir_all(&work_root)?;

    let exe = std::env::current_exe().context("locating test executable")?;
    let output = Command::new(exe)
        .args([
            "--exact",
            "legacy_genesis_bootstrap_and_sync_creates_zero_os_temp_entries",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env(WORK_DIR_ENV, &work_root)
        .env("TMPDIR", &probe_temp)
        .env("TMP", &probe_temp)
        .env("TEMP", &probe_temp)
        .output()
        .context("running isolated child process")?;

    assert!(
        output.status.success(),
        "isolated child process failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let leaked: Vec<_> = fs::read_dir(&probe_temp)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    assert!(
        leaked.is_empty(),
        "legacy genesis bootstrap/sync created unexpected entries under std::env::temp_dir(): {leaked:?}"
    );
    Ok(())
}
