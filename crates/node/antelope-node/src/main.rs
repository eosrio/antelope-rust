//! Layer 5 CLI binary for `antelope-node` — node shell and Phase 1 Savanna P2P light client.
//!
//! All chain specs, snapshot paths, peer endpoints, RPC URLs, and data directories are
//! provided strictly via CLI flags (or environment variables); zero environment-specific
//! paths, hostnames, or IP addresses are compiled into the binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::{ExecutionTier, ProtocolFeature};
use antelope_finality::QuorumThresholds;
use antelope_node::light_client::{self, LightClientConfig, LightClientRunOptions};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE};
use antelope_node::producer::{
    DEFAULT_MAX_MEMPOOL_TRXS, ProducerNodeConfig, ProducerRuntimeOptions,
};
use antelope_node::replay::{self, ReplayBackendKind, ReplayConfig, ReplaySource};
use antelope_node::shadow::{self, ShadowConfig, ShadowTableCheck};
use antelope_node::ship_server::DEFAULT_SHIP_ARCHIVE_CAPACITY;
use antelope_primitives::{ChainSpec, Checksum256, Name};
use antelope_snapshot::SnapshotVersion;
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

/// Operating mode for top-level legacy scaffold invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NodeMode {
    /// Offline snapshot-forward block-log / SHiP replay verification.
    Replay,
    /// Phase 1 Savanna header, QC, and policy-transition light client.
    LightClient,
    /// Full validating node (Phase 2+).
    Validate,
}

/// Subcommands supported by `antelope-node`.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the Phase 1 Savanna finality light client over Antelope P2P (or auxiliary HTTP RPC).
    LightClient(LightClientArgs),
    /// Run the Phase 2 validating-node snapshot-forward replay with Layer 4 SHiP & Layer 5 snapshot oracles.
    Replay(ReplayArgs),
    /// Run a full validating node serving Antelope P2P, off-thread HTTP Chain API, SHiP v1 WebSocket, and atomic snapshots.
    Run(RunNodeArgs),
    /// Follow a live public Savanna chain over P2P and cross-check live outputs & state against a reference nodeos RPC.
    Shadow(ShadowArgs),
}

/// CLI selector for finalized storage backend in `antelope-node replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplayBackendArg {
    /// In-memory BTreeMap backend (`MemBackend`).
    Mem,
    /// Persistent pure-Rust `redb 5.0` backend (`RedbBackend`).
    Redb,
    /// Persistent `libmdbx 0.9` mmap B+tree backend (`MdbxBackend`).
    Mdbx,
}

impl From<ReplayBackendArg> for ReplayBackendKind {
    fn from(value: ReplayBackendArg) -> Self {
        match value {
            ReplayBackendArg::Mem => Self::Mem,
            ReplayBackendArg::Redb => Self::Redb,
            ReplayBackendArg::Mdbx => Self::Mdbx,
        }
    }
}

/// CLI selector for WASM execution tier in `antelope-node replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplayEngineArg {
    /// Reference pure-Rust `wasmi 2.0.5` MVP interpreter (default).
    Wasmi,
    /// Wasmtime `51.0` Winch single-pass baseline compiler (Approach B in-module SoftFloat).
    Winch,
    /// Out-of-process Wasmtime `51.0` Cranelift optimizing compiler with automatic Winch fallback.
    Cranelift,
    /// Dual-engine lockstep verification (`wasmi == Winch`, hard-fails on any divergence).
    Lockstep,
}

impl From<ReplayEngineArg> for ExecutionTier {
    fn from(value: ReplayEngineArg) -> Self {
        match value {
            ReplayEngineArg::Wasmi => Self::Wasmi,
            ReplayEngineArg::Winch => Self::Winch,
            ReplayEngineArg::Cranelift => Self::Cranelift,
            ReplayEngineArg::Lockstep => Self::Lockstep,
        }
    }
}

/// CLI arguments for `antelope-node replay`.
#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/telos.toml`, `specs/vaulta.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Optional hex chain ID override (when reusing a timing-compatible chain spec on a public testnet).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 portable snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: String,

    /// Optional expected SHA-256 hex digest pinning the `--snapshot` file or URL download.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs and HTTPS->HTTP redirects for `--snapshot` (disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = ReplayBackendArg::Mem)]
    pub backend: ReplayBackendArg,

    /// Path to persistent `.redb` database file (required when `--backend redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Path to persistent `libmdbx` database directory (required when `--backend mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, or `lockstep`).
    #[arg(long, value_enum, default_value_t = ReplayEngineArg::Wasmi)]
    pub engine: ReplayEngineArg,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`) for live/sync block replay.
    #[arg(long, value_name = "HOST:PORT")]
    pub p2p_peer: Option<String>,

    /// Public Antelope HTTP/HTTPS API endpoint (`https://...`) for `get_raw_block` replay.
    #[arg(long, alias = "rpc-url", value_name = "URL")]
    pub rpc: Option<String>,

    /// Offline block-log file (`ABLG\x01` binary, raw length-prefixed, JSON array/golden object, or JSONL).
    #[arg(long, value_name = "PATH")]
    pub blocks_file: Option<PathBuf>,

    /// Optional maximum number of consecutive blocks to replay before stopping.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional inclusive target end block height.
    #[arg(long, value_name = "HEIGHT")]
    pub end_block: Option<u32>,

    /// Optional output path to export the post-replay 25-section Spring v8 portable snapshot (`.bin` or `.bin.gz`).
    #[arg(long, value_name = "PATH")]
    pub export_snapshot: Option<PathBuf>,

    /// Optional expected Spring v8 snapshot path for strict Layer 5 25-section canonical comparison (exits non-zero on any diff).
    #[arg(long, value_name = "PATH")]
    pub compare_snapshot: Option<PathBuf>,

    /// Strictly compare non-consensus `code_object::first_block_used` metadata during `--compare-snapshot` (default: false).
    #[arg(long, default_value_t = false)]
    pub strict_code_meta: bool,

    /// Optional output path to write per-block Layer 4 SHiP deltas (NDJSON).
    #[arg(long, value_name = "PATH")]
    pub deltas_out: Option<PathBuf>,

    /// Optional expected Layer 4 SHiP delta fixture path (NDJSON or JSON array; exits non-zero on any diff).
    #[arg(long, value_name = "PATH")]
    pub verify_ship_deltas: Option<PathBuf>,

    /// Optional output path for the structured machine-readable JSON replay report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Per-socket / HTTP request timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,

    /// Enable WASM contract console output capture (`prints*`).
    #[arg(long, default_value_t = false)]
    pub contracts_console: bool,
}

/// CLI arguments for `antelope-node run`.
#[derive(Args)]
pub struct RunNodeArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/telos-testnet.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Optional hex chain ID override.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 portable snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: String,

    /// Optional expected SHA-256 hex digest pinning `--snapshot`.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot`.
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = ReplayBackendArg::Mdbx)]
    pub backend: ReplayBackendArg,

    /// Root directory for node data (`blocks/`, `fork_db.dat`, default state & snapshots).
    #[arg(long, value_name = "DIR", default_value = "node-data")]
    pub data_dir: PathBuf,

    /// Optional explicit path to `.redb` database file (defaults to `<data-dir>/state.redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Optional explicit path to `libmdbx` directory (defaults to `<data-dir>/state-mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, or `lockstep`).
    #[arg(long, value_enum, default_value_t = ReplayEngineArg::Winch)]
    pub engine: ReplayEngineArg,

    /// Optional local TCP address for inbound Antelope P2P server (e.g. `0.0.0.0:9876`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub p2p_listen: Option<SocketAddr>,

    /// Outbound Antelope P2P peers (`HOST:PORT`) to sync and follow (repeatable).
    #[arg(long = "p2p-peer", value_name = "HOST:PORT")]
    pub p2p_peers: Vec<String>,

    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (e.g. `127.0.0.1:8888`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub http_listen: Option<SocketAddr>,

    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server (e.g. `127.0.0.1:8080`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub ship_listen: Option<SocketAddr>,

    /// Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1` (`--finality-data-history`).
    #[arg(long, default_value_t = true)]
    pub finality_data_history: bool,

    /// Maximum recent blocks retained in memory by the SHiP archive ring.
    #[arg(long, default_value_t = DEFAULT_SHIP_ARCHIVE_CAPACITY)]
    pub ship_retain_blocks: usize,

    /// Directory for periodic and on-demand atomic v8 snapshot exports.
    #[arg(long, value_name = "DIR")]
    pub snapshot_dir: Option<PathBuf>,

    /// Automatically export an atomic Spring v8 snapshot every N applied blocks.
    #[arg(long, value_name = "N")]
    pub snapshot_interval_blocks: Option<u64>,

    /// Explicitly enable `POST /v1/producer/create_snapshot` over HTTP (disabled by default).
    #[arg(long, default_value_t = false)]
    pub enable_admin_snapshot_api: bool,

    /// Per-socket I/O timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,

    /// Enable WASM contract console output capture (`prints*`).
    #[arg(long, default_value_t = false)]
    pub contracts_console: bool,

    /// Scheduled producer account name(s) authorized to produce blocks on this node (repeatable).
    #[arg(long = "producer-name", value_name = "ACCOUNT")]
    pub producer_names: Vec<String>,

    /// Spring-compatible `PUB=KEY:...` block or BLS12-381 finalizer signature provider (repeatable).
    /// Prefer `--signature-provider-file` in production so secrets do not appear in process lists.
    #[arg(long = "signature-provider", value_name = "PUB=KEY:SECRET")]
    pub signature_providers: Vec<String>,

    /// Line-oriented file containing `PUB=KEY:...` signature providers (`#` comments allowed).
    #[arg(long = "signature-provider-file", value_name = "PATH")]
    pub signature_provider_file: Option<PathBuf>,

    /// Explicit path to Savanna finalizer `safety.dat` (defaults to `<data_dir>/safety.dat`).
    #[arg(long = "safety-file", value_name = "PATH")]
    pub safety_file: Option<PathBuf>,

    /// Explicitly allow non-durable `FileSafetyStore` without parent-directory `fsync` on
    /// platforms lacking directory `fsync` (such as Windows dev/test runs).
    #[arg(long, default_value_t = false)]
    pub allow_non_durable_safety_store: bool,

    /// Explicitly enable `/v1/producer/{pause,resume,paused,get_runtime_options,
    /// update_runtime_options,schedule_protocol_feature_activations}` over HTTP (disabled by default).
    #[arg(long, default_value_t = false)]
    pub enable_producer_api: bool,

    /// Start block production paused until resumed via `/v1/producer/resume`.
    #[arg(long, default_value_t = false)]
    pub start_paused: bool,

    /// Maximum pending transactions retained in the mempool.
    #[arg(long, default_value_t = DEFAULT_MAX_MEMPOOL_TRXS)]
    pub max_mempool_trxs: usize,

    /// Percentage (`1..=100`) of block interval spent packing transactions.
    #[arg(long, default_value_t = 80)]
    pub cpu_effort_percent: u32,
}

impl std::fmt::Debug for RunNodeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunNodeArgs")
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("producer_names", &self.producer_names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field("enable_producer_api", &self.enable_producer_api)
            .field("start_paused", &self.start_paused)
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .finish()
    }
}

/// CLI arguments for `antelope-node shadow`.
#[derive(Debug, Args)]
pub struct ShadowArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/telos-testnet.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Optional hex chain ID override.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 portable snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: String,

    /// Optional expected SHA-256 hex digest pinning `--snapshot`.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot`.
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = ReplayBackendArg::Mem)]
    pub backend: ReplayBackendArg,

    /// Path to persistent `.redb` database file (required when `--backend redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Path to persistent `libmdbx` database directory (required when `--backend mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, or `lockstep`).
    #[arg(long, value_enum, default_value_t = ReplayEngineArg::Wasmi)]
    pub engine: ReplayEngineArg,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`) streaming live/catch-up blocks.
    #[arg(long, value_name = "HOST:PORT")]
    pub p2p_peer: String,

    /// Reference public `nodeos` HTTP/HTTPS API endpoint (`https://...`) for live cross-checking.
    #[arg(long, value_name = "URL")]
    pub reference_rpc: String,

    /// Optional maximum number of consecutive blocks to validate before exiting.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional inclusive target end block height.
    #[arg(long, value_name = "HEIGHT")]
    pub end_block: Option<u32>,

    /// Cross-check cadence against `--reference-rpc` in blocks (always checks final block).
    #[arg(long, default_value_t = 50, value_name = "N")]
    pub check_every: u64,

    /// Accounts cross-checked via `/v1/chain/get_account` and `/v1/chain/get_currency_balance` (repeatable).
    #[arg(long = "check-account", value_name = "ACCOUNT")]
    pub check_accounts: Vec<String>,

    /// Token contract account for `get_currency_balance` checks.
    #[arg(long, default_value = "eosio.token", value_name = "ACCOUNT")]
    pub currency_code: String,

    /// Optional symbol filter for `get_currency_balance` (e.g. `TLOS`).
    #[arg(long, value_name = "SYMBOL")]
    pub currency_symbol: Option<String>,

    /// Tables cross-checked via `get_table_rows` (`json: false`), formatted `CODE:SCOPE:TABLE[:LIMIT]` (repeatable).
    #[arg(long = "check-table", value_name = "CODE:SCOPE:TABLE[:LIMIT]")]
    pub check_tables: Vec<String>,

    /// Skip live-head account/balance/table checks while catching up behind `--reference-rpc` (block checks still run strictly).
    #[arg(long, default_value_t = false)]
    pub allow_lagged_state_skip: bool,

    /// Optional output path to atomically export a post-shadow 25-section Spring v8 snapshot.
    #[arg(long, value_name = "PATH")]
    pub export_snapshot: Option<PathBuf>,

    /// Optional output path for the structured machine-readable JSON shadow report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Per-socket / HTTP request timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,

    /// Enable WASM contract console output capture (`prints*`).
    #[arg(long, default_value_t = false)]
    pub contracts_console: bool,
}

/// CLI arguments for `antelope-node light-client`.
#[derive(Debug, Args)]
pub struct LightClientArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/vaulta.toml`).
    #[arg(long, value_name = "PATH")]
    pub chain_spec: PathBuf,

    /// Optional hex chain ID override (useful when reusing a timing-compatible chain spec on a public testnet).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Path to a local Spring v8 portable snapshot (`.bin`, `.bin.gz`, or `.bin.zst`) for bootstrap.
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Optional public HTTPS URL of a Spring v8 portable snapshot (streams only the leading 512 KiB bootstrap prefix unless `--snapshot-sha256` is pinned).
    #[arg(long, value_name = "URL")]
    pub snapshot_url: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot-url` (insecure; disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Optional expected SHA-256 hex digest pinning the `--snapshot` file or `--snapshot-url` download.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`, e.g. `peer.example.org:9876`).
    #[arg(long, value_name = "HOST:PORT")]
    pub peer: Option<String>,

    /// Auxiliary public Antelope HTTP/HTTPS API endpoint (`https://...`) for catch-up/verification.
    #[arg(long, value_name = "URL")]
    pub rpc_url: Option<String>,

    /// Optional maximum number of consecutive blocks to sync and verify before exiting.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional path to durable `safety.dat` state (`SB-04` atomic-fsync store).
    #[arg(long, value_name = "PATH")]
    pub safety_file: Option<PathBuf>,

    /// Optional path to write a machine-readable JSON verification report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Per-socket operation timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,
}

/// Command-line options for `antelope-node`.
#[derive(Debug, Parser)]
#[command(
    name = "antelope-node",
    version,
    about = "Antelope in Rust — independent second node implementation"
)]
pub struct Cli {
    /// Optional subcommand (`light-client`).
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Path to a public chain specification TOML file (e.g. `specs/vaulta.toml`).
    #[arg(long, value_name = "PATH")]
    pub chain_spec: Option<PathBuf>,

    /// Optional path to a Spring v8 portable snapshot for snapshot-forward bootstrap.
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Directory for local node state, WAL, and durable `safety.dat` storage.
    #[arg(long, value_name = "PATH", env = "ANTELOPE_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Node operating mode.
    #[arg(long, value_enum, default_value_t = NodeMode::Validate)]
    pub mode: NodeMode,

    /// Validate the chain specification and print resolved consensus parameters, then exit.
    #[arg(long, default_value_t = false)]
    pub validate_only: bool,
}

async fn run_light_client(args: LightClientArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.chain_spec).with_context(|| {
        format!(
            "failed to load chain spec from {}",
            args.chain_spec.display()
        )
    })?;
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let cfg = LightClientConfig {
        spec,
        chain_id,
        snapshot_path: args.snapshot,
        snapshot_url: args.snapshot_url,
        peer: args.peer,
        rpc_url: args.rpc_url,
        max_blocks: args.max_blocks,
        safety_file: args.safety_file,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
    };
    let opts = LightClientRunOptions {
        allow_insecure_http: args.allow_insecure_http,
        snapshot_sha256,
        allow_chain_id_override,
        max_rpc_response_bytes: None,
    };

    let _report = light_client::run_with_options(cfg, opts).await?;
    Ok(())
}

fn run_scaffold(cli: Cli) -> Result<()> {
    let chain_spec = cli
        .chain_spec
        .ok_or_else(|| anyhow::anyhow!("--chain-spec <PATH> is required"))?;
    let data_dir = cli.data_dir.unwrap_or_else(|| PathBuf::from("node-data"));

    let spec = ChainSpec::from_toml_file(&chain_spec)
        .with_context(|| format!("failed to load chain spec from {}", chain_spec.display()))?;

    let bft_reference = QuorumThresholds::standard_bft(21)
        .context("failed to compute reference 21-finalizer BFT quorum thresholds")?;

    tracing::info!(
        network = %spec.network.name,
        chain_id = %spec.network.chain_id,
        block_interval_ms = spec.timing.block_interval_ms,
        blocks_per_round = spec.timing.blocks_per_round,
        data_dir = %data_dir.display(),
        mode = ?cli.mode,
        "loaded antelope-node configuration"
    );

    println!(
        "antelope-node: network={} chain_id={} interval={}ms round={} snapshot_format=v{} builtin_features={} ref_quorum=(W={},T={},halt={},equiv={},fin={})",
        spec.network.name,
        spec.network.chain_id,
        spec.timing.block_interval_ms,
        spec.timing.blocks_per_round,
        SnapshotVersion::V8.as_u32(),
        ProtocolFeature::ALL.len(),
        bft_reference.total_weight,
        bft_reference.threshold,
        bft_reference.halt_weight,
        bft_reference.equivocation_weight,
        bft_reference.invalid_finalization_weight,
    );

    if let Some(snapshot_path) = &cli.snapshot {
        println!(
            "antelope-node: snapshot bootstrap path configured: {}",
            snapshot_path.display()
        );
    }

    if cli.validate_only {
        return Ok(());
    }

    println!(
        "antelope-node: scaffold ready (mode={:?}, data_dir={}); use `antelope-node light-client` for Phase 1 P2P verification",
        cli.mode,
        data_dir.display()
    );
    Ok(())
}

async fn run_replay_cmd(args: ReplayArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.spec)
        .with_context(|| format!("failed to load chain spec from {}", args.spec.display()))?;
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let mut sources: Vec<ReplaySource> = Vec::new();
    if let Some(path) = args.blocks_file {
        sources.push(ReplaySource::BlocksFile(path));
    }
    if let Some(peer) = args.p2p_peer {
        sources.push(ReplaySource::P2pPeer(peer));
    }
    if let Some(rpc) = args.rpc {
        sources.push(ReplaySource::Rpc(rpc));
    }
    if sources.len() > 1 {
        bail!("specify at most one block source (--blocks-file, --p2p-peer, or --rpc)");
    }

    let cfg = ReplayConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: args.snapshot,
        snapshot_sha256,
        allow_insecure_http: args.allow_insecure_http,
        backend: args.backend.into(),
        redb_path: args.redb_path,
        mdbx_path: args.mdbx_path,
        engine: args.engine.into(),
        source: sources.into_iter().next(),
        max_blocks: args.max_blocks,
        end_block: args.end_block,
        export_snapshot: args.export_snapshot,
        compare_snapshot: args.compare_snapshot,
        strict_code_meta: args.strict_code_meta,
        deltas_out: args.deltas_out,
        verify_ship_deltas: args.verify_ship_deltas,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
        max_rpc_response_bytes: None,
        contracts_console: args.contracts_console,
    };

    let _report = replay::run_replay(cfg).await?;
    Ok(())
}

fn parse_shadow_table_spec(raw: &str) -> Result<ShadowTableCheck> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        bail!("invalid --check-table '{raw}': expected CODE:SCOPE:TABLE or CODE:SCOPE:TABLE:LIMIT");
    }
    let limit = if parts.len() == 4 {
        parts[3]
            .parse::<u32>()
            .with_context(|| format!("invalid limit in --check-table '{raw}'"))?
    } else {
        10
    };
    Ok(ShadowTableCheck {
        code: parts[0].to_owned(),
        scope: parts[1].to_owned(),
        table: parts[2].to_owned(),
        limit,
    })
}

async fn run_shadow_cmd(args: ShadowArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.spec)
        .with_context(|| format!("failed to load chain spec from {}", args.spec.display()))?;
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };
    let check_accounts = if args.check_accounts.is_empty() {
        vec!["eosio.token".to_owned()]
    } else {
        args.check_accounts
    };
    let mut check_tables = Vec::with_capacity(args.check_tables.len());
    for raw in &args.check_tables {
        check_tables.push(parse_shadow_table_spec(raw)?);
    }
    if check_tables.is_empty() {
        check_tables.push(ShadowTableCheck {
            code: "eosio.token".to_owned(),
            scope: "eosio.token".to_owned(),
            table: "accounts".to_owned(),
            limit: 10,
        });
    }

    let cfg = ShadowConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: args.snapshot,
        snapshot_sha256,
        allow_insecure_http: args.allow_insecure_http,
        backend: args.backend.into(),
        redb_path: args.redb_path,
        mdbx_path: args.mdbx_path,
        engine: args.engine.into(),
        p2p_peer: args.p2p_peer,
        reference_rpc: args.reference_rpc,
        max_blocks: args.max_blocks,
        end_block: args.end_block,
        check_every_n_blocks: args.check_every.max(1),
        check_accounts,
        check_currency_code: args.currency_code,
        check_currency_symbol: args.currency_symbol,
        check_tables,
        require_tip_state_match: !args.allow_lagged_state_skip,
        export_snapshot: args.export_snapshot,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
        max_rpc_response_bytes: None,
        contracts_console: args.contracts_console,
    };

    let _report = shadow::run_shadow(cfg).await?;
    Ok(())
}

async fn run_full_node_cmd(args: RunNodeArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.spec)
        .with_context(|| format!("failed to load chain spec from {}", args.spec.display()))?;
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let cfg = NodeRuntimeConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: args.snapshot,
        snapshot_sha256,
        allow_insecure_http: args.allow_insecure_http,
        backend: args.backend.into(),
        data_dir: args.data_dir,
        redb_path: args.redb_path,
        mdbx_path: args.mdbx_path,
        engine: args.engine.into(),
        p2p_listen: args.p2p_listen,
        p2p_peers: args.p2p_peers,
        http_listen: args.http_listen,
        ship_listen: args.ship_listen,
        finality_data_history: args.finality_data_history,
        ship_retain_blocks: args.ship_retain_blocks,
        snapshot_dir: args.snapshot_dir,
        snapshot_interval_blocks: args.snapshot_interval_blocks,
        enable_admin_snapshot_api: args.enable_admin_snapshot_api,
        io_timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
        contracts_console: args.contracts_console,
    };

    let mut producer_names = Vec::with_capacity(args.producer_names.len());
    for raw in &args.producer_names {
        let name: Name = raw
            .parse()
            .with_context(|| format!("invalid --producer-name '{raw}'"))?;
        producer_names.push(name);
    }
    anyhow::ensure!(
        (1..=100).contains(&args.cpu_effort_percent),
        "--cpu-effort-percent must be in 1..=100"
    );
    let runtime_options = ProducerRuntimeOptions {
        cpu_effort_percent: args.cpu_effort_percent,
        last_block_cpu_effort_percent: args.cpu_effort_percent,
        ..ProducerRuntimeOptions::default()
    };

    let producer_cfg = ProducerNodeConfig {
        producer_names,
        signature_providers: args.signature_providers,
        signature_provider_file: args.signature_provider_file,
        safety_file: args.safety_file,
        allow_non_durable_safety_store: args.allow_non_durable_safety_store,
        enable_producer_api: args.enable_producer_api,
        start_paused: args.start_paused,
        enable_production_loop: true,
        max_mempool_trxs: args.max_mempool_trxs,
        runtime_options,
        ..ProducerNodeConfig::default()
    };

    let handle = NodeRuntime::start_with_producer(cfg, producer_cfg).await?;
    tokio::signal::ctrl_c()
        .await
        .context("failed awaiting Ctrl-C shutdown signal")?;
    println!("antelope-node run: received shutdown signal, flushing state and stopping...");
    handle.wait_stopped().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::LightClient(args)) => run_light_client(args).await,
        Some(Commands::Replay(args)) => run_replay_cmd(args).await,
        Some(Commands::Run(args)) => run_full_node_cmd(args).await,
        Some(Commands::Shadow(args)) => run_shadow_cmd(args).await,
        None => run_scaffold(cli),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_without_hardcoded_defaults() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "--chain-spec",
            "specs/vaulta.toml",
            "--snapshot",
            "bootstrap.bin",
            "--data-dir",
            "node-data",
            "--mode",
            "replay",
            "--validate-only",
        ])
        .expect("valid CLI flags");

        assert!(cli.command.is_none());
        assert_eq!(cli.chain_spec, Some(PathBuf::from("specs/vaulta.toml")));
        assert_eq!(cli.snapshot, Some(PathBuf::from("bootstrap.bin")));
        assert_eq!(cli.data_dir, Some(PathBuf::from("node-data")));
        assert_eq!(cli.mode, NodeMode::Replay);
        assert!(cli.validate_only);
    }

    #[test]
    fn parses_light_client_subcommand_flags() {
        let sha_hex = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "antelope-node",
            "light-client",
            "--chain-spec",
            "specs/vaulta.toml",
            "--snapshot",
            "snap.bin.zst",
            "--snapshot-sha256",
            &sha_hex,
            "--allow-insecure-http",
            "--peer",
            "peer.example.org:9876",
            "--max-blocks",
            "50",
            "--safety-file",
            "safety.dat",
            "--json-report",
            "report.json",
        ])
        .expect("valid light-client flags");

        match cli.command {
            Some(Commands::LightClient(args)) => {
                assert_eq!(args.chain_spec, PathBuf::from("specs/vaulta.toml"));
                assert_eq!(args.snapshot, Some(PathBuf::from("snap.bin.zst")));
                assert_eq!(args.snapshot_sha256.as_deref(), Some(sha_hex.as_str()));
                assert!(args.allow_insecure_http);
                assert_eq!(args.peer.as_deref(), Some("peer.example.org:9876"));
                assert_eq!(args.max_blocks, Some(50));
                assert_eq!(args.safety_file, Some(PathBuf::from("safety.dat")));
                assert_eq!(args.json_report, Some(PathBuf::from("report.json")));
            }
            _ => panic!("expected LightClient subcommand"),
        }
    }

    #[test]
    fn parses_replay_subcommand_flags() {
        let sha_hex = "b".repeat(64);
        let cli = Cli::try_parse_from([
            "antelope-node",
            "replay",
            "--spec",
            "specs/telos.toml",
            "--snapshot",
            "snap.bin.gz",
            "--snapshot-sha256",
            &sha_hex,
            "--backend",
            "redb",
            "--redb-path",
            "state.redb",
            "--blocks-file",
            "blocks.json",
            "--max-blocks",
            "10",
            "--end-block",
            "458494130",
            "--export-snapshot",
            "out.bin",
            "--compare-snapshot",
            "expected.bin",
            "--strict-code-meta",
            "--deltas-out",
            "deltas.ndjson",
            "--verify-ship-deltas",
            "expected_deltas.ndjson",
            "--json-report",
            "replay_report.json",
        ])
        .expect("valid replay flags");

        match cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(args.spec, PathBuf::from("specs/telos.toml"));
                assert_eq!(args.snapshot, "snap.bin.gz");
                assert_eq!(args.snapshot_sha256.as_deref(), Some(sha_hex.as_str()));
                assert_eq!(args.backend, ReplayBackendArg::Redb);
                assert_eq!(args.redb_path, Some(PathBuf::from("state.redb")));
                assert_eq!(args.blocks_file, Some(PathBuf::from("blocks.json")));
                assert_eq!(args.max_blocks, Some(10));
                assert_eq!(args.end_block, Some(458_494_130));
                assert_eq!(args.export_snapshot, Some(PathBuf::from("out.bin")));
                assert_eq!(args.compare_snapshot, Some(PathBuf::from("expected.bin")));
                assert!(args.strict_code_meta);
                assert_eq!(args.deltas_out, Some(PathBuf::from("deltas.ndjson")));
                assert_eq!(
                    args.verify_ship_deltas,
                    Some(PathBuf::from("expected_deltas.ndjson"))
                );
                assert_eq!(args.json_report, Some(PathBuf::from("replay_report.json")));
            }
            _ => panic!("expected Replay subcommand"),
        }

        let mdbx_cli = Cli::try_parse_from([
            "antelope-node",
            "replay",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--mdbx-path",
            "state.mdbx",
            "--engine",
            "winch",
            "--max-blocks",
            "2050",
        ])
        .expect("valid replay mdbx flags");
        match mdbx_cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(args.backend, ReplayBackendArg::Mdbx);
                assert_eq!(args.mdbx_path, Some(PathBuf::from("state.mdbx")));
                assert_eq!(args.engine, ReplayEngineArg::Winch);
                assert_eq!(args.max_blocks, Some(2050));
            }
            _ => panic!("expected Replay subcommand"),
        }

        for (raw, expected) in [
            ("wasmi", ReplayEngineArg::Wasmi),
            ("winch", ReplayEngineArg::Winch),
            ("cranelift", ReplayEngineArg::Cranelift),
            ("lockstep", ReplayEngineArg::Lockstep),
        ] {
            let cli = Cli::try_parse_from([
                "antelope-node",
                "replay",
                "--spec",
                "specs/telos-testnet.toml",
                "--snapshot",
                "snap.bin.zst",
                "--engine",
                raw,
            ])
            .expect("valid replay engine flag");
            match cli.command {
                Some(Commands::Replay(args)) => assert_eq!(args.engine, expected),
                _ => panic!("expected Replay subcommand"),
            }
        }
    }

    #[test]
    fn validates_public_vaulta_and_alcor_specs() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root");

        for rel in ["specs/vaulta.toml", "specs/alcor-testnet.toml"] {
            let spec_path = workspace_root.join(rel);
            let cli = Cli {
                command: None,
                chain_spec: Some(spec_path),
                snapshot: None,
                data_dir: Some(PathBuf::from("unused-validate-only")),
                mode: NodeMode::LightClient,
                validate_only: true,
            };
            run_scaffold(cli).expect("spec should validate cleanly");
        }
    }

    #[test]
    fn parses_run_and_shadow_subcommand_flags() {
        let run_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--engine",
            "winch",
            "--data-dir",
            "node-dir",
            "--p2p-listen",
            "127.0.0.1:9876",
            "--p2p-peer",
            "peer.example.org:9876",
            "--http-listen",
            "127.0.0.1:8888",
            "--ship-listen",
            "127.0.0.1:8080",
            "--snapshot-dir",
            "snaps",
            "--snapshot-interval-blocks",
            "500",
        ])
        .expect("valid run flags");
        match run_cli.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.backend, ReplayBackendArg::Mdbx);
                assert_eq!(args.engine, ReplayEngineArg::Winch);
                assert_eq!(args.p2p_listen, Some("127.0.0.1:9876".parse().unwrap()));
                assert_eq!(args.p2p_peers, vec!["peer.example.org:9876"]);
                assert_eq!(args.http_listen, Some("127.0.0.1:8888".parse().unwrap()));
                assert_eq!(args.ship_listen, Some("127.0.0.1:8080".parse().unwrap()));
                assert_eq!(args.snapshot_dir, Some(PathBuf::from("snaps")));
                assert_eq!(args.snapshot_interval_blocks, Some(500));
                assert!(!args.enable_admin_snapshot_api);
                assert!(!args.enable_producer_api);
                assert!(!args.allow_non_durable_safety_store);
                assert!(!args.start_paused);
                assert!(args.producer_names.is_empty());
            }
            _ => panic!("expected Run subcommand"),
        }

        let prod_run_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--producer-name",
            "proda",
            "--producer-name",
            "prodb",
            "--signature-provider-file",
            "keys.txt",
            "--safety-file",
            "safety.dat",
            "--allow-non-durable-safety-store",
            "--enable-producer-api",
            "--start-paused",
            "--max-mempool-trxs",
            "2048",
            "--cpu-effort-percent",
            "75",
        ])
        .expect("valid producer run flags");
        match prod_run_cli.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.producer_names, vec!["proda", "prodb"]);
                assert_eq!(
                    args.signature_provider_file,
                    Some(PathBuf::from("keys.txt"))
                );
                assert_eq!(args.safety_file, Some(PathBuf::from("safety.dat")));
                assert!(args.allow_non_durable_safety_store);
                assert!(args.enable_producer_api);
                assert!(args.start_paused);
                assert_eq!(args.max_mempool_trxs, 2048);
                assert_eq!(args.cpu_effort_percent, 75);
            }
            _ => panic!("expected Run subcommand"),
        }

        let shadow_cli = Cli::try_parse_from([
            "antelope-node",
            "shadow",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--mdbx-path",
            "mdbx-dir",
            "--engine",
            "winch",
            "--p2p-peer",
            "peer.example.org:9876",
            "--reference-rpc",
            "https://rpc.example.org",
            "--max-blocks",
            "550",
            "--check-every",
            "50",
            "--check-account",
            "eosio.token",
            "--check-table",
            "eosio.token:eosio.token:accounts:10",
            "--export-snapshot",
            "post.bin",
            "--json-report",
            "shadow.json",
        ])
        .expect("valid shadow flags");
        match shadow_cli.command {
            Some(Commands::Shadow(args)) => {
                assert_eq!(args.backend, ReplayBackendArg::Mdbx);
                assert_eq!(args.engine, ReplayEngineArg::Winch);
                assert_eq!(args.p2p_peer, "peer.example.org:9876");
                assert_eq!(args.reference_rpc, "https://rpc.example.org");
                assert_eq!(args.max_blocks, Some(550));
                assert_eq!(args.check_every, 50);
                assert_eq!(args.check_accounts, vec!["eosio.token"]);
                assert_eq!(
                    args.check_tables,
                    vec!["eosio.token:eosio.token:accounts:10"]
                );
                assert_eq!(args.export_snapshot, Some(PathBuf::from("post.bin")));
                assert_eq!(args.json_report, Some(PathBuf::from("shadow.json")));
            }
            _ => panic!("expected Shadow subcommand"),
        }
    }
}
