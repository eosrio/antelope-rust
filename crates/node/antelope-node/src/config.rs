//! TOML node configuration file (`--config <PATH>`) for `antelope-node run`.
//!
//! All sections use `#[serde(deny_unknown_fields)]` so typos fail fast on startup instead of
//! silently falling back to defaults. Relative paths inside a config file resolve against the
//! current working directory (matching CLI flags verbatim).
//!
//! Zero `unsafe` code. Secret `signature_providers` entries are redacted in all `Debug` output
//! and TOML parse errors omit raw source lines so secrets are never echoed to logs.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use antelope_chain::ExecutionTier;
use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::p2p::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE};
use crate::producer::DEFAULT_MAX_MEMPOOL_TRXS;
use crate::replay::ReplayBackendKind;
use crate::ship_server::DEFAULT_SHIP_ARCHIVE_CAPACITY;

/// Default node data directory when neither CLI nor config specifies one.
pub const DEFAULT_DATA_DIR: &str = "node-data";

/// Default per-socket I/O timeout in seconds.
pub const DEFAULT_IO_TIMEOUT_SECS: u64 = 15;

/// Default block production CPU effort percentage (`1..=100`).
pub const DEFAULT_CPU_EFFORT_PERCENT: u32 = 80;

/// Storage backend selector accepted in `[node].backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigBackend {
    /// In-memory `BTreeMap` backend (`MemBackend`).
    Mem,
    /// Persistent pure-Rust `redb` backend (`RedbBackend`).
    Redb,
    /// Persistent `libmdbx` mmap B+tree backend (`MdbxBackend`).
    Mdbx,
}

impl From<ConfigBackend> for ReplayBackendKind {
    fn from(value: ConfigBackend) -> Self {
        match value {
            ConfigBackend::Mem => Self::Mem,
            ConfigBackend::Redb => Self::Redb,
            ConfigBackend::Mdbx => Self::Mdbx,
        }
    }
}

impl fmt::Display for ConfigBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mem => f.write_str("mem"),
            Self::Redb => f.write_str("redb"),
            Self::Mdbx => f.write_str("mdbx"),
        }
    }
}

/// WASM execution tier selector accepted in `[node].engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigEngine {
    /// Reference pure-Rust `wasmi` MVP interpreter.
    Wasmi,
    /// Wasmtime Winch single-pass baseline compiler (Approach B in-module SoftFloat).
    Winch,
    /// Out-of-process Wasmtime Cranelift optimizing compiler with automatic Winch fallback.
    Cranelift,
    /// Live Winch baseline with non-blocking background OOP Cranelift promotion & `.aclr` disk cache.
    Tiered,
    /// Dual-engine lockstep verification (`wasmi == Winch`).
    Lockstep,
}

impl From<ConfigEngine> for ExecutionTier {
    fn from(value: ConfigEngine) -> Self {
        match value {
            ConfigEngine::Wasmi => Self::Wasmi,
            ConfigEngine::Winch => Self::Winch,
            ConfigEngine::Cranelift => Self::Cranelift,
            ConfigEngine::Tiered => Self::Tiered,
            ConfigEngine::Lockstep => Self::Lockstep,
        }
    }
}

impl fmt::Display for ConfigEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wasmi => f.write_str("wasmi"),
            Self::Winch => f.write_str("winch"),
            Self::Cranelift => f.write_str("cranelift"),
            Self::Tiered => f.write_str("tiered"),
            Self::Lockstep => f.write_str("lockstep"),
        }
    }
}

/// `[chain]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChainConfigSection {
    /// Path to a public chain specification TOML file (e.g. `specs/alcor-testnet.toml`).
    pub spec: Option<PathBuf>,
    /// Optional 64-char hex chain ID override.
    pub chain_id: Option<String>,
    /// Spring v8 portable snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or `https://` URL.
    pub snapshot: Option<String>,
    /// Optional expected SHA-256 hex digest pinning `snapshot`.
    pub snapshot_sha256: Option<String>,
    /// Explicitly allow plain `http://` URLs for `snapshot` (disabled by default).
    pub allow_insecure_http: Option<bool>,
}

/// `[node]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeConfigSection {
    /// Finalized state store backend (`"mem"`, `"redb"`, or `"mdbx"`).
    pub backend: Option<ConfigBackend>,
    /// Root directory for node data (`blocks/`, `fork_db.dat`, default state & snapshots).
    pub data_dir: Option<PathBuf>,
    /// Optional explicit path to `.redb` database file (defaults to `<data_dir>/state.redb`).
    pub redb_path: Option<PathBuf>,
    /// Optional explicit path to `libmdbx` directory (defaults to `<data_dir>/state-mdbx`).
    pub mdbx_path: Option<PathBuf>,
    /// WASM contract execution engine (`"wasmi"`, `"winch"`, `"cranelift"`, `"tiered"`, or `"lockstep"`).
    pub engine: Option<ConfigEngine>,
    /// Per-socket I/O timeout in seconds (default: 15).
    pub timeout_secs: Option<u64>,
    /// Enable WASM contract console output capture (`prints*`).
    pub contracts_console: Option<bool>,
}

/// `[p2p]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct P2pConfigSection {
    /// Optional local TCP address for inbound Antelope P2P server (e.g. `"0.0.0.0:9876"`).
    pub listen: Option<SocketAddr>,
    /// Outbound Antelope P2P peers (`"HOST:PORT"`) to sync and follow.
    pub peers: Vec<String>,
    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    pub max_frame_bytes: Option<usize>,
    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    pub sync_batch_size: Option<u32>,
    /// Enable opt-in hybrid PQ TLS 1.3 (`X25519MLKEM768`) transport for P2P mesh links (default: `false`).
    pub pq_tls: bool,
    /// Optional PEM certificate chain path for P2P TLS listener/peer identity.
    pub tls_cert: Option<PathBuf>,
    /// Optional PEM private key path for P2P TLS listener/peer identity.
    pub tls_key: Option<PathBuf>,
}

/// `[http]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfigSection {
    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (e.g. `"127.0.0.1:8888"`).
    pub listen: Option<SocketAddr>,
    /// Explicitly enable `POST /v1/producer/create_snapshot` over HTTP (disabled by default).
    pub enable_admin_snapshot_api: Option<bool>,
    /// Explicitly enable `/v1/producer/*` control endpoints over HTTP (disabled by default).
    pub enable_producer_api: Option<bool>,
}

/// `[ship]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShipConfigSection {
    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server.
    pub listen: Option<SocketAddr>,
    /// Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1` (default: `true`).
    pub finality_data_history: Option<bool>,
    /// Maximum recent blocks retained in memory by the SHiP archive ring.
    pub retain_blocks: Option<usize>,
}

/// `[monitor]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MonitorConfigSection {
    /// Optional isolated local TCP address for the read-only monitoring & profiling WebUI,
    /// SSE stream (`/api/stream`), JSON snapshot (`/api/snapshot`), and Prometheus `/metrics`
    /// (e.g. `"127.0.0.1:9090"`). Disabled by default.
    pub listen: Option<SocketAddr>,
}

/// `[snapshots]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotsConfigSection {
    /// Directory for periodic and on-demand atomic v8 snapshot exports.
    pub dir: Option<PathBuf>,
    /// Automatically export an atomic Spring v8 snapshot every `N` applied blocks.
    pub interval_blocks: Option<u64>,
}

/// `[producer]` section of an `antelope-node` TOML configuration file.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProducerConfigSection {
    /// Scheduled producer account name(s) authorized to produce blocks on this node.
    pub names: Vec<String>,
    /// Spring-compatible `PUB=KEY:...` block or BLS12-381 finalizer signature providers.
    /// Prefer `signature_provider_file` with restricted permissions in production.
    pub signature_providers: Vec<String>,
    /// Line-oriented file containing `PUB=KEY:...` signature providers (`#` comments allowed).
    pub signature_provider_file: Option<PathBuf>,
    /// Explicit path to Savanna finalizer `safety.dat` (defaults to `<data_dir>/safety.dat`).
    pub safety_file: Option<PathBuf>,
    /// Explicitly allow non-durable `FileSafetyStore` without parent-directory `fsync`
    /// (for platforms lacking directory `fsync`, such as Windows dev/test runs).
    pub allow_non_durable_safety_store: Option<bool>,
    /// Start block production paused until resumed via `/v1/producer/resume`.
    pub start_paused: Option<bool>,
    /// Maximum pending transactions retained in the mempool.
    pub max_mempool_trxs: Option<usize>,
    /// Percentage (`1..=100`) of block interval spent packing transactions.
    pub cpu_effort_percent: Option<u32>,
    /// Block production finish offset in microseconds (negative values lead the slot boundary,
    /// matching Spring `produce-time-offset-us`; clamped to `>= -450_000`).
    pub produce_time_offset_us: Option<i32>,
    /// Last block of round finish offset in microseconds (negative values lead the final handoff
    /// block so the next BP receives block #30 before its first slot; clamped to `>= -450_000`).
    pub last_block_time_offset_us: Option<i32>,
}

impl fmt::Debug for ProducerConfigSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProducerConfigSection")
            .field("names", &self.names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field(
                "allow_non_durable_safety_store",
                &self.allow_non_durable_safety_store,
            )
            .field("start_paused", &self.start_paused)
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .finish()
    }
}

/// Top-level TOML node configuration file loaded via `antelope-node run --config <PATH>`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeConfigFile {
    /// Chain specification and bootstrap snapshot configuration.
    pub chain: ChainConfigSection,
    /// Core node runtime storage and execution configuration.
    pub node: NodeConfigSection,
    /// Inbound/outbound Antelope P2P networking configuration.
    pub p2p: P2pConfigSection,
    /// Off-thread HTTP/1.1 Chain API configuration.
    pub http: HttpConfigSection,
    /// SHiP v1 WebSocket server configuration.
    pub ship: ShipConfigSection,
    /// Isolated read-only monitoring & profiling WebUI / SSE / Prometheus configuration.
    pub monitor: MonitorConfigSection,
    /// Periodic & on-demand atomic v8 snapshot export configuration.
    pub snapshots: SnapshotsConfigSection,
    /// Block producer and active Savanna finalizer configuration.
    pub producer: ProducerConfigSection,
}

impl NodeConfigFile {
    /// Parses a TOML node configuration document from a UTF-8 string.
    ///
    /// Parse error messages include the error reason and 1-based line number without echoing raw
    /// source lines, preventing accidental leakage of inline `signature_providers` secrets.
    pub fn from_toml_str(contents: &str) -> Result<Self> {
        toml::from_str::<Self>(contents).map_err(|err| {
            let location = err
                .span()
                .map(|span| {
                    let prefix = contents.get(..span.start).unwrap_or("");
                    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
                    format!(" (line {line})")
                })
                .unwrap_or_default();
            anyhow::anyhow!("invalid TOML node config{location}: {}", err.message())
        })
    }

    /// Reads and parses a TOML node configuration file from disk.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed reading node config file {}", path.display()))?;
        Self::from_toml_str(&contents)
            .with_context(|| format!("failed parsing node config file {}", path.display()))
    }
}

/// CLI override values supplied to `antelope-node run` before merging with [`NodeConfigFile`].
///
/// Any `Some(...)` scalar overrides the corresponding config file field; list fields
/// (`p2p_peers`, `producer_names`, `signature_providers`) append after config file entries
/// with order-preserving deduplication.
#[derive(Clone, Default)]
pub struct RunCliOverrides {
    pub spec: Option<PathBuf>,
    pub chain_id: Option<String>,
    pub snapshot: Option<String>,
    pub reset_from_snapshot: bool,
    pub snapshot_sha256: Option<String>,
    pub allow_insecure_http: Option<bool>,
    pub backend: Option<ConfigBackend>,
    pub data_dir: Option<PathBuf>,
    pub redb_path: Option<PathBuf>,
    pub mdbx_path: Option<PathBuf>,
    pub engine: Option<ConfigEngine>,
    pub p2p_listen: Option<SocketAddr>,
    pub p2p_peers: Vec<String>,
    pub p2p_pq_tls: Option<bool>,
    pub p2p_tls_cert: Option<PathBuf>,
    pub p2p_tls_key: Option<PathBuf>,
    pub http_listen: Option<SocketAddr>,
    pub ship_listen: Option<SocketAddr>,
    pub monitor_listen: Option<SocketAddr>,
    pub finality_data_history: Option<bool>,
    pub ship_retain_blocks: Option<usize>,
    pub snapshot_dir: Option<PathBuf>,
    pub snapshot_interval_blocks: Option<u64>,
    pub enable_admin_snapshot_api: Option<bool>,
    pub timeout_secs: Option<u64>,
    pub max_frame_bytes: Option<usize>,
    pub sync_batch_size: Option<u32>,
    pub contracts_console: Option<bool>,
    pub producer_names: Vec<String>,
    pub signature_providers: Vec<String>,
    pub signature_provider_file: Option<PathBuf>,
    pub safety_file: Option<PathBuf>,
    pub allow_non_durable_safety_store: Option<bool>,
    pub enable_producer_api: Option<bool>,
    pub start_paused: Option<bool>,
    pub max_mempool_trxs: Option<usize>,
    pub cpu_effort_percent: Option<u32>,
    pub produce_time_offset_us: Option<i32>,
    pub last_block_time_offset_us: Option<i32>,
}

impl fmt::Debug for RunCliOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunCliOverrides")
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("p2p_pq_tls", &self.p2p_pq_tls)
            .field("p2p_tls_cert", &self.p2p_tls_cert)
            .field("p2p_tls_key", &self.p2p_tls_key)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("monitor_listen", &self.monitor_listen)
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
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .finish()
    }
}

/// Fully resolved, validated run options after applying `CLI > TOML config > defaults`.
#[derive(Clone)]
pub struct ResolvedRunOptions {
    pub spec: PathBuf,
    pub chain_id: Option<String>,
    pub snapshot: Option<String>,
    pub reset_from_snapshot: bool,
    pub snapshot_sha256: Option<String>,
    pub allow_insecure_http: bool,
    pub backend: ConfigBackend,
    pub data_dir: PathBuf,
    pub redb_path: Option<PathBuf>,
    pub mdbx_path: Option<PathBuf>,
    pub engine: ConfigEngine,
    pub p2p_listen: Option<SocketAddr>,
    pub p2p_peers: Vec<String>,
    pub p2p_pq_tls: bool,
    pub p2p_tls_cert: Option<PathBuf>,
    pub p2p_tls_key: Option<PathBuf>,
    pub http_listen: Option<SocketAddr>,
    pub ship_listen: Option<SocketAddr>,
    pub monitor_listen: Option<SocketAddr>,
    pub finality_data_history: bool,
    pub ship_retain_blocks: usize,
    pub snapshot_dir: Option<PathBuf>,
    pub snapshot_interval_blocks: Option<u64>,
    pub enable_admin_snapshot_api: bool,
    pub timeout_secs: u64,
    pub max_frame_bytes: usize,
    pub sync_batch_size: u32,
    pub contracts_console: bool,
    pub producer_names: Vec<String>,
    pub signature_providers: Vec<String>,
    pub signature_provider_file: Option<PathBuf>,
    pub safety_file: Option<PathBuf>,
    pub allow_non_durable_safety_store: bool,
    pub enable_producer_api: bool,
    pub start_paused: bool,
    pub max_mempool_trxs: usize,
    pub cpu_effort_percent: u32,
    pub produce_time_offset_us: i32,
    pub last_block_time_offset_us: i32,
}

impl fmt::Debug for ResolvedRunOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedRunOptions")
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("p2p_pq_tls", &self.p2p_pq_tls)
            .field("p2p_tls_cert", &self.p2p_tls_cert)
            .field("p2p_tls_key", &self.p2p_tls_key)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("monitor_listen", &self.monitor_listen)
            .field("finality_data_history", &self.finality_data_history)
            .field("ship_retain_blocks", &self.ship_retain_blocks)
            .field("snapshot_dir", &self.snapshot_dir)
            .field("snapshot_interval_blocks", &self.snapshot_interval_blocks)
            .field("enable_admin_snapshot_api", &self.enable_admin_snapshot_api)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("sync_batch_size", &self.sync_batch_size)
            .field("contracts_console", &self.contracts_console)
            .field("producer_names", &self.producer_names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field(
                "allow_non_durable_safety_store",
                &self.allow_non_durable_safety_store,
            )
            .field("enable_producer_api", &self.enable_producer_api)
            .field("start_paused", &self.start_paused)
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .finish()
    }
}

/// Merges an optional TOML [`NodeConfigFile`] with explicit CLI overrides (`CLI > config > defaults`).
pub fn resolve_run_options(
    file: Option<NodeConfigFile>,
    cli: RunCliOverrides,
) -> Result<ResolvedRunOptions> {
    let cfg = file.unwrap_or_default();

    let spec = cli.spec.or(cfg.chain.spec).ok_or_else(|| {
        anyhow::anyhow!(
            "missing required chain spec: pass --spec <PATH> or set [chain].spec in --config"
        )
    })?;
    let snapshot = match cli.snapshot.or(cfg.chain.snapshot) {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                bail!("snapshot path/URL must not be empty");
            }
            Some(trimmed)
        }
        None => None,
    };
    if cli.reset_from_snapshot && snapshot.is_none() {
        bail!(
            "--reset-from-snapshot requires a snapshot: pass --snapshot <PATH_OR_URL> or set [chain].snapshot in --config"
        );
    }

    let p2p_peers = merge_trimmed_dedup(cfg.p2p.peers, cli.p2p_peers, "p2p peer")?;
    let producer_names =
        merge_trimmed_dedup(cfg.producer.names, cli.producer_names, "producer name")?;
    let signature_providers = merge_trimmed_dedup(
        cfg.producer.signature_providers,
        cli.signature_providers,
        "signature provider",
    )?;

    let timeout_secs = cli
        .timeout_secs
        .or(cfg.node.timeout_secs)
        .unwrap_or(DEFAULT_IO_TIMEOUT_SECS);
    anyhow::ensure!(timeout_secs >= 1, "timeout_secs must be >= 1");

    let max_frame_bytes = cli
        .max_frame_bytes
        .or(cfg.p2p.max_frame_bytes)
        .unwrap_or(DEFAULT_MAX_FRAME_BYTES);
    anyhow::ensure!(max_frame_bytes >= 1024, "max_frame_bytes must be >= 1024");

    let sync_batch_size = cli
        .sync_batch_size
        .or(cfg.p2p.sync_batch_size)
        .unwrap_or(DEFAULT_SYNC_BATCH_SIZE);
    anyhow::ensure!(sync_batch_size >= 1, "sync_batch_size must be >= 1");

    let p2p_pq_tls = cli.p2p_pq_tls.unwrap_or(cfg.p2p.pq_tls);
    let p2p_tls_cert = cli.p2p_tls_cert.or(cfg.p2p.tls_cert);
    let p2p_tls_key = cli.p2p_tls_key.or(cfg.p2p.tls_key);
    anyhow::ensure!(
        p2p_tls_cert.is_some() == p2p_tls_key.is_some(),
        "p2p tls_cert and tls_key must either both be set or both be omitted"
    );

    let cpu_effort_percent = cli
        .cpu_effort_percent
        .or(cfg.producer.cpu_effort_percent)
        .unwrap_or(DEFAULT_CPU_EFFORT_PERCENT);
    anyhow::ensure!(
        (1..=100).contains(&cpu_effort_percent),
        "cpu_effort_percent must be in 1..=100"
    );

    let produce_time_offset_us = cli
        .produce_time_offset_us
        .or(cfg.producer.produce_time_offset_us)
        .unwrap_or(0);
    let last_block_time_offset_us = cli
        .last_block_time_offset_us
        .or(cfg.producer.last_block_time_offset_us)
        .unwrap_or(0);
    anyhow::ensure!(
        produce_time_offset_us >= crate::producer::MAX_EARLY_PRODUCE_OFFSET_US,
        "produce_time_offset_us ({produce_time_offset_us}) must be >= {}",
        crate::producer::MAX_EARLY_PRODUCE_OFFSET_US
    );
    anyhow::ensure!(
        last_block_time_offset_us >= crate::producer::MAX_EARLY_PRODUCE_OFFSET_US,
        "last_block_time_offset_us ({last_block_time_offset_us}) must be >= {}",
        crate::producer::MAX_EARLY_PRODUCE_OFFSET_US
    );

    Ok(ResolvedRunOptions {
        spec,
        chain_id: cli.chain_id.or(cfg.chain.chain_id),
        snapshot,
        reset_from_snapshot: cli.reset_from_snapshot,
        snapshot_sha256: cli.snapshot_sha256.or(cfg.chain.snapshot_sha256),
        allow_insecure_http: cli
            .allow_insecure_http
            .or(cfg.chain.allow_insecure_http)
            .unwrap_or(false),
        backend: cli
            .backend
            .or(cfg.node.backend)
            .unwrap_or(ConfigBackend::Mdbx),
        data_dir: cli
            .data_dir
            .or(cfg.node.data_dir)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
        redb_path: cli.redb_path.or(cfg.node.redb_path),
        mdbx_path: cli.mdbx_path.or(cfg.node.mdbx_path),
        engine: cli
            .engine
            .or(cfg.node.engine)
            .unwrap_or(ConfigEngine::Winch),
        p2p_listen: cli.p2p_listen.or(cfg.p2p.listen),
        p2p_peers,
        p2p_pq_tls,
        p2p_tls_cert,
        p2p_tls_key,
        http_listen: cli.http_listen.or(cfg.http.listen),
        ship_listen: cli.ship_listen.or(cfg.ship.listen),
        monitor_listen: cli.monitor_listen.or(cfg.monitor.listen),
        finality_data_history: cli
            .finality_data_history
            .or(cfg.ship.finality_data_history)
            .unwrap_or(true),
        ship_retain_blocks: cli
            .ship_retain_blocks
            .or(cfg.ship.retain_blocks)
            .unwrap_or(DEFAULT_SHIP_ARCHIVE_CAPACITY),
        snapshot_dir: cli.snapshot_dir.or(cfg.snapshots.dir),
        snapshot_interval_blocks: cli
            .snapshot_interval_blocks
            .or(cfg.snapshots.interval_blocks),
        enable_admin_snapshot_api: cli
            .enable_admin_snapshot_api
            .or(cfg.http.enable_admin_snapshot_api)
            .unwrap_or(false),
        timeout_secs,
        max_frame_bytes,
        sync_batch_size,
        contracts_console: cli
            .contracts_console
            .or(cfg.node.contracts_console)
            .unwrap_or(false),
        producer_names,
        signature_providers,
        signature_provider_file: cli
            .signature_provider_file
            .or(cfg.producer.signature_provider_file),
        safety_file: cli.safety_file.or(cfg.producer.safety_file),
        allow_non_durable_safety_store: cli
            .allow_non_durable_safety_store
            .or(cfg.producer.allow_non_durable_safety_store)
            .unwrap_or(false),
        enable_producer_api: cli
            .enable_producer_api
            .or(cfg.http.enable_producer_api)
            .unwrap_or(false),
        start_paused: cli
            .start_paused
            .or(cfg.producer.start_paused)
            .unwrap_or(false),
        max_mempool_trxs: cli
            .max_mempool_trxs
            .or(cfg.producer.max_mempool_trxs)
            .unwrap_or(DEFAULT_MAX_MEMPOOL_TRXS),
        cpu_effort_percent,
        produce_time_offset_us,
        last_block_time_offset_us,
    })
}

fn merge_trimmed_dedup(
    from_file: Vec<String>,
    from_cli: Vec<String>,
    label: &str,
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(from_file.len() + from_cli.len());
    let mut seen = HashSet::new();
    for raw in from_file.into_iter().chain(from_cli) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty {label} entry is not allowed");
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml_node_config_and_redacts_secrets() {
        let toml_text = r#"
[chain]
spec = "specs/alcor-testnet.toml"
chain_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
snapshot = "data/bootstrap.bin"
snapshot_sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
allow_insecure_http = true

[node]
backend = "redb"
data_dir = "data/node-a"
redb_path = "data/custom.redb"
mdbx_path = "data/custom-mdbx"
engine = "cranelift"
timeout_secs = 25
contracts_console = true

[p2p]
listen = "127.0.0.1:19876"
peers = [
    "peer1.example.org:9876",
    "peer2.example.org:9876",
    "peer1.example.org:9876",
]
max_frame_bytes = 67108864
sync_batch_size = 100

[http]
listen = "127.0.0.1:18888"
enable_admin_snapshot_api = true
enable_producer_api = true

[ship]
listen = "127.0.0.1:18080"
finality_data_history = false
retain_blocks = 2048

[snapshots]
dir = "data/snaps"
interval_blocks = 5000

[producer]
names = ["proda", "prodb"]
signature_providers = ["PUB_K1_example=KEY:SECRET_DO_NOT_LOG_TOKEN"]
signature_provider_file = "keys.txt"
safety_file = "data/safety.dat"
allow_non_durable_safety_store = true
start_paused = true
max_mempool_trxs = 1024
cpu_effort_percent = 65
produce_time_offset_us = -120000
last_block_time_offset_us = -220000
"#;

        let cfg = NodeConfigFile::from_toml_str(toml_text).expect("valid full TOML config");
        let dbg_file = format!("{cfg:?}");
        assert!(
            !dbg_file.contains("SECRET_DO_NOT_LOG_TOKEN"),
            "NodeConfigFile Debug must redact signature_providers"
        );
        assert!(dbg_file.contains("[REDACTED; 1 entries]"));

        let resolved =
            resolve_run_options(Some(cfg), RunCliOverrides::default()).expect("resolves cleanly");
        assert_eq!(resolved.spec, PathBuf::from("specs/alcor-testnet.toml"));
        assert_eq!(resolved.snapshot.as_deref(), Some("data/bootstrap.bin"));
        assert!(!resolved.reset_from_snapshot);
        assert!(resolved.allow_insecure_http);
        assert_eq!(resolved.backend, ConfigBackend::Redb);
        assert_eq!(resolved.data_dir, PathBuf::from("data/node-a"));
        assert_eq!(resolved.redb_path, Some(PathBuf::from("data/custom.redb")));
        assert_eq!(resolved.mdbx_path, Some(PathBuf::from("data/custom-mdbx")));
        assert_eq!(resolved.engine, ConfigEngine::Cranelift);
        assert_eq!(resolved.timeout_secs, 25);
        assert!(resolved.contracts_console);
        assert_eq!(
            resolved.p2p_listen,
            Some("127.0.0.1:19876".parse().unwrap())
        );
        assert_eq!(
            resolved.p2p_peers,
            vec!["peer1.example.org:9876", "peer2.example.org:9876"]
        );
        assert_eq!(resolved.max_frame_bytes, 67_108_864);
        assert_eq!(resolved.sync_batch_size, 100);
        assert_eq!(
            resolved.http_listen,
            Some("127.0.0.1:18888".parse().unwrap())
        );
        assert!(resolved.enable_admin_snapshot_api);
        assert!(resolved.enable_producer_api);
        assert_eq!(
            resolved.ship_listen,
            Some("127.0.0.1:18080".parse().unwrap())
        );
        assert!(!resolved.finality_data_history);
        assert_eq!(resolved.ship_retain_blocks, 2048);
        assert_eq!(resolved.snapshot_dir, Some(PathBuf::from("data/snaps")));
        assert_eq!(resolved.snapshot_interval_blocks, Some(5000));
        assert_eq!(resolved.producer_names, vec!["proda", "prodb"]);
        assert_eq!(resolved.signature_providers.len(), 1);
        assert_eq!(
            resolved.signature_provider_file,
            Some(PathBuf::from("keys.txt"))
        );
        assert_eq!(resolved.safety_file, Some(PathBuf::from("data/safety.dat")));
        assert!(resolved.allow_non_durable_safety_store);
        assert!(resolved.start_paused);
        assert_eq!(resolved.max_mempool_trxs, 1024);
        assert_eq!(resolved.cpu_effort_percent, 65);
        assert_eq!(resolved.produce_time_offset_us, -120_000);
        assert_eq!(resolved.last_block_time_offset_us, -220_000);

        let dbg_resolved = format!("{resolved:?}");
        assert!(
            !dbg_resolved.contains("SECRET_DO_NOT_LOG_TOKEN"),
            "ResolvedRunOptions Debug must redact signature_providers"
        );
    }

    #[test]
    fn cli_overrides_config_scalars_and_appends_deduped_lists() {
        let toml_text = r#"
[chain]
spec = "specs/vaulta.toml"
snapshot = "snap-from-file.bin"

[node]
backend = "redb"
engine = "wasmi"
data_dir = "data/from-file"

[p2p]
peers = ["peer1.example.org:9876", "peer2.example.org:9876"]

[http]
listen = "127.0.0.1:8888"
enable_producer_api = true

[ship]
finality_data_history = false
"#;
        let file = NodeConfigFile::from_toml_str(toml_text).expect("valid config");
        let cli = RunCliOverrides {
            snapshot: Some("snap-from-cli.bin".to_owned()),
            backend: Some(ConfigBackend::Mdbx),
            p2p_peers: vec![
                "peer2.example.org:9876".to_owned(),
                "peer3.example.org:9876".to_owned(),
            ],
            enable_producer_api: Some(false),
            finality_data_history: Some(true),
            ..RunCliOverrides::default()
        };

        let resolved = resolve_run_options(Some(file), cli).expect("merge succeeds");
        assert_eq!(resolved.spec, PathBuf::from("specs/vaulta.toml"));
        assert_eq!(resolved.snapshot.as_deref(), Some("snap-from-cli.bin"));
        assert_eq!(resolved.backend, ConfigBackend::Mdbx);
        assert_eq!(resolved.engine, ConfigEngine::Wasmi);
        assert_eq!(resolved.data_dir, PathBuf::from("data/from-file"));
        assert_eq!(
            resolved.p2p_peers,
            vec![
                "peer1.example.org:9876",
                "peer2.example.org:9876",
                "peer3.example.org:9876",
            ]
        );
        assert!(!resolved.enable_producer_api);
        assert!(resolved.finality_data_history);
    }

    #[test]
    fn rejects_unknown_fields_and_omits_raw_secret_lines_from_parse_error() {
        let bad_toml = r#"
[p2p]
peer = "typo.example.org:9876"

[producer]
signature_providers = ["PUB_K1_x=KEY:SUPER_SECRET_NEVER_ECHO"]
"#;
        let err = NodeConfigFile::from_toml_str(bad_toml).expect_err("unknown field must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown field"), "unexpected error: {msg}");
        assert!(
            !msg.contains("SUPER_SECRET_NEVER_ECHO"),
            "parse error must never echo secrets"
        );
    }

    #[test]
    fn requires_spec_and_allows_omitting_snapshot_for_persistent_resume() {
        let missing_spec = resolve_run_options(
            Some(NodeConfigFile::default()),
            RunCliOverrides {
                snapshot: Some("snap.bin".to_owned()),
                ..RunCliOverrides::default()
            },
        )
        .expect_err("missing spec must fail");
        assert!(format!("{missing_spec:#}").contains("chain spec"));

        // Omitting snapshot is allowed at config-resolution time so persistent MDBX/Redb nodes
        // can resume without keeping a bootstrap snapshot around.
        let resume_ok = resolve_run_options(
            Some(NodeConfigFile::default()),
            RunCliOverrides {
                spec: Some(PathBuf::from("specs/vaulta.toml")),
                ..RunCliOverrides::default()
            },
        )
        .expect("omitting snapshot should resolve for persistent resume");
        assert!(resume_ok.snapshot.is_none());

        // Passing --reset-from-snapshot without a snapshot must fail fast.
        let reset_no_snap = resolve_run_options(
            Some(NodeConfigFile::default()),
            RunCliOverrides {
                spec: Some(PathBuf::from("specs/vaulta.toml")),
                reset_from_snapshot: true,
                ..RunCliOverrides::default()
            },
        )
        .expect_err("reset-from-snapshot without snapshot must fail");
        assert!(format!("{reset_no_snap:#}").contains("--reset-from-snapshot"));
    }

    #[test]
    fn parses_tiered_engine_in_toml_and_cli_override() {
        let toml_text = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[node]
engine = "tiered"
"#;
        let cfg = NodeConfigFile::from_toml_str(toml_text).expect("valid tiered TOML config");
        let resolved =
            resolve_run_options(Some(cfg), RunCliOverrides::default()).expect("resolves cleanly");
        assert_eq!(resolved.engine, ConfigEngine::Tiered);
        assert_eq!(resolved.engine.to_string(), "tiered");
        assert_eq!(ExecutionTier::from(resolved.engine), ExecutionTier::Tiered);

        // CLI override to `tiered` supersedes config file `wasmi`.
        let wasmi_cfg = NodeConfigFile::from_toml_str(
            r#"
[chain]
spec = "specs/alcor-testnet.toml"

[node]
engine = "wasmi"
"#,
        )
        .expect("valid wasmi TOML config");
        let overridden = resolve_run_options(
            Some(wasmi_cfg),
            RunCliOverrides {
                engine: Some(ConfigEngine::Tiered),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI override to tiered resolves cleanly");
        assert_eq!(overridden.engine, ConfigEngine::Tiered);
        assert_eq!(
            ExecutionTier::from(overridden.engine),
            ExecutionTier::Tiered
        );
    }
}
