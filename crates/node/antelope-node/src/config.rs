//! TOML node configuration file (`--config <PATH>`) for `antelope-node run`.
//!
//! All sections use `#[serde(deny_unknown_fields)]` so typos fail fast on startup instead of
//! silently falling back to defaults. Relative paths inside a config file resolve against the
//! current working directory (matching CLI flags verbatim).
//!
//! Zero `unsafe` code. Secret `signature_providers` entries are redacted in all `Debug` output
//! and TOML parse errors omit raw source lines so secrets are never echoed to logs.

pub use crate::topology::{AdvisorConfig, ReportSigner, TopologyConfig};

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::{
    DEFAULT_DISABLE_SUBJECTIVE_API_BILLING, DEFAULT_DISABLE_SUBJECTIVE_BILLING,
    DEFAULT_DISABLE_SUBJECTIVE_P2P_BILLING, DEFAULT_GREYLIST_LIMIT,
    DEFAULT_SUBJECTIVE_ACCOUNT_DECAY_TIME_MINUTES, DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES,
    DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES_WINDOW_SIZE, DEFAULT_SUBJECTIVE_CPU_LEEWAY_US,
    ExecutionTier, PriorityLaneLimits, ResourceGreylist, SubjectiveBillingConfig,
    TransactionFilterLists, parse_action_blacklist_entry, parse_filter_name,
    parse_filter_public_key,
};
#[cfg(test)]
use antelope_primitives::ChainSpec;
use antelope_primitives::{Checksum256, Name};
use antelope_state::{
    ChainbaseTable, DEFAULT_L1_MAX_ENTRY_BYTES, DEFAULT_L1_NEGATIVE_PCT, L1CacheConfig,
    MAX_L1_NEGATIVE_PCT, StorageSlot,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, de};

use crate::block_log::BlockLogFormat;
use crate::deep_api::{
    DEFAULT_DEEP_ARCHIVE_CAPACITY, DEFAULT_DEEP_IO_TIMEOUT_SECS, DEFAULT_DEEP_MAX_CLIENTS,
    DEFAULT_DEEP_MAX_FRAME_BYTES, DEFAULT_DEEP_MAX_SCAN_LIMIT, DEFAULT_DEEP_SEND_QUEUE_CAPACITY,
    DeepApiConfig, ScanSlotPolicy, check_deep_api_exposure,
};
pub use crate::disk_guard::{
    DEFAULT_DISK_CHECK_INTERVAL_SECS, DEFAULT_MAX_DISK_USAGE_PCT, DEFAULT_MIN_FREE_DISK_GB,
    DiskGuardConfig,
};
pub use crate::durability::{DurabilityCadence, DurabilityPolicy, NodeDurabilityConfig};
use crate::ha_mesh::HaMeshConfig;
use crate::logging::{
    DEFAULT_LOG_MAX_FILES, DEFAULT_LOG_MAX_SIZE_MB, DEFAULT_STATUS_INTERVAL_SECS, LogConfig,
    LogFormat, LogRotation, ProducedBlockLogMode,
};
use crate::node_runtime::{DEFAULT_LIGHT_PROOF_CACHE_BLOCKS, MAX_LIGHT_PROOF_CACHE_BLOCKS};
use crate::p2p::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE};
use crate::p2p_server::IpCidr;
pub use crate::page_cache::{
    DEFAULT_EVICT_SEALED_PAGE_CACHE, DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES,
    DEFAULT_KEEP_RECENT_SEALED_SEGMENTS, MIN_KEEP_RECENT_PAGE_CACHE_BYTES, SealedPageCachePolicy,
};
use crate::priority_lane::{
    DEFAULT_PRIORITY_CPU_SHARE_PCT, DEFAULT_PRIORITY_MAX_RULES, DEFAULT_PRIORITY_MAX_TRX_CPU_US,
    DEFAULT_PRIORITY_MAX_TRXS_PER_ACCOUNT, DEFAULT_PRIORITY_NET_SHARE_PCT, MAX_PRIORITY_MAX_RULES,
    PriorityLaneConfig,
};
use crate::producer::DEFAULT_MAX_MEMPOOL_TRXS;
use crate::replay::ReplayBackendKind;
use crate::reversible_wal::{
    DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS, DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES,
    DEFAULT_REVERSIBLE_WAL_DIR_NAME, MIN_REVERSIBLE_MAX_RESIDENT_BYTES, ReversibleWalSettings,
};
use crate::ship_server::{
    DEFAULT_SHIP_ARCHIVE_CAPACITY, DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS,
    DEFAULT_SHIP_MAX_CONCURRENT_READS, DEFAULT_SHIP_READ_BATCH_MAX_BLOCKS,
    DEFAULT_SHIP_READ_BATCH_MAX_BYTES,
};
use crate::ship_store::ShipStorageFormat;
use crate::ship_store_spring::{DEFAULT_SPRING_ZLIB_LEVEL, MAX_SPRING_ZLIB_LEVEL};
use crate::wormwire::{
    CMD_AUTH, DEFAULT_BLOCK_TIMEOUT_MS, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_INITIAL_BACKOFF_MS,
    DEFAULT_IO_TIMEOUT_MS, DEFAULT_MAX_BACKOFF_MS, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES,
    DEFAULT_WORMDB_KEY_PREFIX, MAX_WORMWIRE_FRAME_BYTES, WormDbGapPolicy, WormDbOverflowPolicy,
    WormDbPushConfig, WormDbPushMode,
};
use crate::zstd_segment::DEFAULT_STRIDE;

/// Default node data directory when neither CLI nor config specifies one.
pub const DEFAULT_DATA_DIR: &str = "node-data";

/// Default per-socket I/O timeout in seconds.
pub const DEFAULT_IO_TIMEOUT_SECS: u64 = 30;

/// Default P2P keepalive ping interval in milliseconds (Spring `p2p-keepalive-interval-ms`).
pub const DEFAULT_P2P_KEEPALIVE_INTERVAL_MS: u64 = 10_000;

/// Default inbound per-peer P2P message rate limit (`msg/s`; `0` disables the limit).
pub const DEFAULT_P2P_MAX_MESSAGES_PER_SEC_PER_PEER: u32 =
    crate::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER;

/// Default number of Savanna vote verification threads for producer and finalizer nodes
/// (Spring `vote-threads`, `config::default_vote_thread_pool_size`). Pure followers default to
/// [`DEFAULT_FOLLOWER_VOTE_THREADS`] (`0`) unless explicitly configured.
pub const DEFAULT_VOTE_THREADS: u16 = 4;

/// Default number of Savanna vote verification threads for pure follower nodes (no producer names,
/// signature providers, or active `[ha_mesh]` configured): `0` disables off-writer peer vote
/// verification and relay.
pub const DEFAULT_FOLLOWER_VOTE_THREADS: u16 = 0;

/// Default block production CPU effort percentage (`1..=100`).
pub const DEFAULT_CPU_EFFORT_PERCENT: u32 = 80;

/// Default block stride length for segmented `[blocks]` and `[ship]` stores (`1_000_000` blocks;
/// `0` disables automatic stride rotation).
pub const DEFAULT_STORAGE_STRIDE: u32 = DEFAULT_STRIDE;

/// Default RFC 1950 zlib compression level (`0..=9`) for Spring SHiP storage (`1` = fast ~5x).
pub const DEFAULT_SHIP_ZLIB_LEVEL: u32 = DEFAULT_SPRING_ZLIB_LEVEL as u32;

/// Default MDBX maximum virtual memory-map ceiling in GiB (`1024` GiB = `1 TiB` on 64-bit,
/// `1` GiB on 32-bit).
#[cfg(target_pointer_width = "64")]
pub const DEFAULT_MDBX_MAX_SIZE_GB: u64 = 1024;
#[cfg(not(target_pointer_width = "64"))]
pub const DEFAULT_MDBX_MAX_SIZE_GB: u64 = 1;

/// Default MDBX runtime incremental growth step in MiB (`64` MiB).
pub const DEFAULT_MDBX_GROWTH_STEP_MB: u64 = 64;

/// Default RAM budget in MiB for external sorting during Spring v8 snapshot import (`2048` MiB
/// on 64-bit, `256` MiB on 32-bit; configurable up to high-RAM hosts for zero-spill imports).
#[cfg(target_pointer_width = "64")]
pub const DEFAULT_SNAPSHOT_SORT_MEMORY_MB: u64 = 2048;
#[cfg(not(target_pointer_width = "64"))]
pub const DEFAULT_SNAPSHOT_SORT_MEMORY_MB: u64 = 256;

/// Minimum allowed RAM budget in MiB for `[node].snapshot_sort_memory_mb` (`16` MiB).
pub const MIN_SNAPSHOT_SORT_MEMORY_MB: u64 = 16;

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
    /// Spring-compatible `genesis.json` path. A `"savanna"` section or configured finalizer
    /// keys boots an empty `data_dir` into Savanna block `#1`. Plain Spring genesis is verified
    /// before reporting that legacy replay is unavailable. Mutually exclusive with `snapshot`
    /// and `--reset-from-snapshot`.
    pub genesis_json: Option<PathBuf>,
    /// Optional initial BLS12-381 finalizer public keys (`PUB_BLS_...`) used with `genesis_json`
    /// when `genesis.json` omits `savanna.initial_finalizers` (or to override them).
    pub genesis_finalizer_keys: Vec<String>,
    /// Optional expected SHA-256 hex digest pinning `snapshot`.
    pub snapshot_sha256: Option<String>,
    /// Explicitly allow plain `http://` URLs for `snapshot` (disabled by default).
    pub allow_insecure_http: Option<bool>,
    /// Per-call ABI (de)serialization deadline in milliseconds for the HTTP and Deep APIs
    /// (Spring `abi-serializer-max-time-ms`; default `15`, must be `>= 1`).
    pub abi_serializer_max_time_ms: Option<u64>,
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
    /// Maximum MDBX virtual memory-map ceiling in GiB (default `1024` GiB = `1 TiB` on 64-bit,
    /// `1` GiB on 32-bit; must be `>= 1`). Virtual address space costs zero RAM/disk until pages
    /// are allocated.
    pub mdbx_max_size_gb: Option<u64>,
    /// MDBX incremental growth step in MiB during normal runtime (default `64` MiB; must be `>= 1`).
    pub mdbx_growth_step_mb: Option<u64>,
    /// RAM budget in MiB for sorting/bucketing snapshot sections before spilling compressed runs
    /// during bulk snapshot import (default `2048` MiB on 64-bit, `256` MiB on 32-bit; must be `>= 16`).
    pub snapshot_sort_memory_mb: Option<u64>,
    /// Optional temporary directory for external-sort spill files during bulk snapshot import
    /// (defaults to `<state_dir>/.snapshot-sort-tmp`).
    pub snapshot_temp_dir: Option<PathBuf>,
    /// WASM contract execution engine (`"wasmi"`, `"winch"`, `"cranelift"`, `"tiered"`, or `"lockstep"`).
    pub engine: Option<ConfigEngine>,
    /// Per-socket I/O timeout in seconds (default: 30).
    pub timeout_secs: Option<u64>,
    /// Enable WASM contract console output capture (`prints*`).
    pub contracts_console: Option<bool>,
    /// Enable rolling SHA-256 finalized state commitment hook (`RollingSha256CommitmentHook`).
    pub state_commitment_hook: Option<bool>,
    /// Opt-in periodic/idle Linux/glibc `malloc_trim(0)` executed strictly off the chain writer
    /// thread after a `60s` quiet dwell following burst drain and rate-limited to `>= 60s`
    /// intervals (default `false`; off by default on producers because `malloc_trim(0)` acquires
    /// glibc arena locks).
    pub allocator_trim_enabled: Option<bool>,
    /// Directory for the unfinalized reversible-block WAL spillover (default:
    /// `<data_dir>/reversible-wal`). Must be private to this node.
    pub reversible_wal_dir: Option<PathBuf>,
    /// Maximum unfinalized reversible blocks kept hot in RAM before older ones spill to the WAL
    /// (default: `3600`, must be `>= 1`). Validation never stops at this limit.
    pub reversible_max_in_memory_blocks: Option<u32>,
    /// Optional resident RAM byte cap for hot reversible blocks before spilling to the WAL.
    ///
    /// Default (unset) and `0`: no byte cap, matching `ReversibleLimits::unlimited_validation`
    /// (hot blocks spill by count only and validation never stops on a memory bound). A
    /// non-zero value (minimum 16 MiB) is an opt-in bound that also re-enables the state
    /// layer's `4x` live-overlay guard: if unfinalized state in RAM outgrows four times this
    /// value, block commits fail and validation halts until finality resumes.
    pub reversible_max_resident_bytes: Option<u64>,
    /// Threads verifying peer Savanna votes (Spring `vote-threads`; defaults to `4` on producers
    /// and finalizers, `0` on pure followers). `0` disables vote processing: peer votes are
    /// dropped on arrival and never relayed, as in Spring.
    pub vote_threads: Option<u16>,
    /// Operator log output format (`"compact"`, `"json"`, or `"spring"`; default `"compact"`).
    pub log_format: Option<LogFormat>,
    /// Optional `tracing` `EnvFilter` directive string (e.g. `"info,libmdbx=warn"`). Overridden
    /// by `--log-filter` and `RUST_LOG`.
    pub log_filter: Option<String>,
    /// Optional path to a native rolling log file (teed alongside stderr with ANSI disabled).
    pub log_file: Option<PathBuf>,
    /// Time-based rolling schedule for `log_file` (`"daily"`, `"hourly"`, or `"never"`;
    /// default `"daily"`).
    pub log_rotation: Option<LogRotation>,
    /// Maximum active log file size in MiB before rolling (default `100`; `0` disables size
    /// rotation).
    pub log_max_size_mb: Option<u64>,
    /// Maximum rotated log archive files kept on disk (default `14`; `0` disables pruning).
    pub log_max_files: Option<usize>,
    /// Periodic live-status log interval in seconds (default `5`; `0` disables periodic
    /// heartbeats while keeping state transitions and lifecycle logs active).
    pub status_interval_secs: Option<u64>,
    /// Locally produced block log verbosity (`"round"` or `"block"`; defaults to `"block"`
    /// when `log_format = "spring"` and `"round"` otherwise).
    pub log_produced_blocks: Option<ProducedBlockLogMode>,
    /// Filesystem `fsync` durability cadence for block log, SHiP, `fork_db.dat`, and finalized
    /// state (`"strict"`, `"checkpoint"`, `"periodic"`, or `"none"`; default: `"strict"`).
    /// Savanna `FileSafetyStore` (`safety.dat`, `SB-04`) is NEVER relaxed by this setting.
    pub durability: Option<DurabilityCadence>,
    /// Finalized-block interval between durable `fsync` barriers when `durability = "periodic"`
    /// (default: `1000` when neither interval is set; `0` disables the block trigger if
    /// `sync_interval_ms >= 1`).
    pub sync_interval_blocks: Option<u32>,
    /// Elapsed-time interval in milliseconds between durable `fsync` barriers when
    /// `durability = "periodic"` (default: `5000` when neither interval is set; `0` disables the
    /// time trigger if `sync_interval_blocks >= 1`).
    pub sync_interval_ms: Option<u64>,
    /// Spring `actor-whitelist` (local policy only; speculative admission & local production).
    pub actor_whitelist: Vec<String>,
    /// Spring `actor-blacklist` (local policy only; speculative admission & local production).
    pub actor_blacklist: Vec<String>,
    /// Spring `contract-whitelist` (local policy only; speculative admission & local production).
    pub contract_whitelist: Vec<String>,
    /// Spring `contract-blacklist` (local policy only; speculative admission & local production).
    pub contract_blacklist: Vec<String>,
    /// Spring `action-blacklist` (`"contract::action"` pairs; local policy only).
    pub action_blacklist: Vec<String>,
    /// Spring `key-blacklist` (`EOS...`, `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, fork/PQ keys).
    pub key_blacklist: Vec<String>,
    /// Spring `resource-greylist` account names (local policy only).
    pub resource_greylist: Vec<String>,
    /// Spring `greylist-limit` (`1..=1000`, default `1000`).
    pub greylist_limit: Option<u32>,
    /// Spring `disable-subjective-billing` (master kill switch, default `false`).
    pub disable_subjective_billing: Option<bool>,
    /// Spring `disable-subjective-api-billing` (skip subjective failure billing on HTTP API lane, default `true`).
    pub disable_subjective_api_billing: Option<bool>,
    /// Spring `disable-subjective-p2p-billing` (skip subjective failure billing on P2P lane, default `true`).
    pub disable_subjective_p2p_billing: Option<bool>,
    /// Spring `disable-subjective-account-billing` (exempt accounts / subjective whitelist).
    pub disable_subjective_account_billing: Vec<String>,
    /// Spring `subjective-cpu-leeway-us` (`>= 0`, default `31_000` us = 31 ms).
    pub subjective_cpu_leeway_us: Option<i32>,
    /// Spring `subjective-account-max-failures` (default `3`; `0` disables failure throttling).
    pub subjective_account_max_failures: Option<u32>,
    /// Spring `subjective-account-max-failures-window-size` (blocks, `>= 1`, default `1`).
    pub subjective_account_max_failures_window_size: Option<u32>,
    /// Spring `subjective-account-decay-time-minutes` (`>= 1`, default `1440`).
    pub subjective_account_decay_time_minutes: Option<u32>,
}

/// `[p2p]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct P2pConfigSection {
    /// Mutual BP authentication on the ordinary P2P listener and operator-pinned peers.
    pub bp_auth_mode: crate::bp_peering::transport::Mode,
    /// Additional listener requiring mutual producer authentication.
    pub bp_listen: Option<SocketAddr>,
    /// Delegated credentials, publication and dynamic connection policy.
    pub bp_peering: crate::bp_peering::PeeringConfig,
    /// Optional local TCP address for inbound Antelope P2P server (e.g. `"0.0.0.0:9876"`).
    pub listen: Option<SocketAddr>,
    /// Outbound Antelope P2P peers (`"HOST:PORT"`) to sync and follow.
    pub peers: Vec<String>,
    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    pub max_frame_bytes: Option<usize>,
    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    pub sync_batch_size: Option<u32>,
    /// Interval in milliseconds of the `time_message` keepalive pings sent to every P2P peer
    /// (Spring `p2p-keepalive-interval-ms`, default 10000). A peer that sends nothing for twice
    /// this long is disconnected, as Spring's heartbeat timeout does.
    pub keepalive_interval_ms: Option<u64>,
    /// Inbound per-peer token-bucket rate limit in messages per second (default 500). Solicited
    /// sync blocks are exempt; relayed transactions, unsolicited blocks, and Savanna votes consume
    /// tokens. Raise the limit on busy chains with bursts above 500 messages/second per peer.
    /// `0` disables the limit for every inbound peer on the listener (only for private or trusted
    /// peering such as a sentry-to-producer link).
    pub max_messages_per_sec_per_peer: Option<u32>,
    /// Simultaneous inbound connections allowed from one host (an IPv4 address or an IPv6
    /// `/64`; default 8, `0` = no cap). Loopback is exempt. Raise it, or set `0`, when inbound
    /// peers reach this node through a proxy or NAT on another host.
    pub max_peers_per_host: Option<usize>,
    /// Seconds a host is refused new inbound connections after one of its connections is
    /// closed for misbehavior (default 10, `0` = no cooldown). Doubles with each further
    /// strike up to `misbehavior_cooldown_max_secs`.
    pub misbehavior_cooldown_secs: Option<u64>,
    /// Upper bound of the doubling cooldown in seconds (default 600). A host's strikes are
    /// forgotten once it has gone twice this long without a new one.
    pub misbehavior_cooldown_max_secs: Option<u64>,
    /// Milliseconds of chain-writer time one inbound host's gossiped transactions may use in
    /// a burst without being queued (default 250, `0` = no limit). While a host has none
    /// left, its transactions are dropped without being executed. Hosts that have had no
    /// transaction queued also share four times this between them.
    pub failed_trx_budget_ms: Option<u64>,
    /// Milliseconds of that budget returned per second (default 50, at least 1): the share of
    /// the chain writer one host's unqueued transactions can hold over time. The shared budget
    /// refills at five times this rate.
    pub failed_trx_refill_ms_per_sec: Option<u64>,
    /// Enable opt-in hybrid PQ TLS 1.3 (`X25519MLKEM768`) transport for P2P mesh links (default: `false`).
    pub pq_tls: bool,
    /// Optional PEM certificate chain path for P2P TLS listener/peer identity.
    pub tls_cert: Option<PathBuf>,
    /// Optional PEM private key path for P2P TLS listener/peer identity.
    pub tls_key: Option<PathBuf>,
    /// Suppress outbound `packed_transaction` gossip for all peers (e.g., private BP-only nodes),
    /// while blocks and Savanna votes continue flowing at full priority (default: `false`).
    pub suppress_tx_gossip: Option<bool>,
    /// Peer IPv4/IPv6 addresses or CIDR ranges isolated from outbound `packed_transaction` gossip
    /// (e.g. `["198.51.100.0/24", "203.0.113.10"]`).
    pub tx_isolated_peers: Vec<String>,
}

/// Environment variable supplying an optional Bearer token for `/v1/producer/*` and `/v1/ha/*`.
pub const PRODUCER_API_TOKEN_ENV: &str = "ANTELOPE_PRODUCER_API_TOKEN";

/// `[http]` section of an `antelope-node` TOML configuration file.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfigSection {
    /// Additional browser origin allowed for light stream connections and discovery.
    pub light_stream_allowed_origin: Option<String>,

    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (e.g. `"127.0.0.1:8888"`).
    pub listen: Option<SocketAddr>,
    /// Explicitly enable `POST /v1/producer/create_snapshot` over HTTP (disabled by default).
    pub enable_admin_snapshot_api: Option<bool>,
    /// Explicitly enable `/v1/producer/*` control endpoints over HTTP (disabled by default).
    pub enable_producer_api: Option<bool>,
    /// Explicitly allow `/v1/producer/*` and `/v1/ha/*` over non-loopback `listen` addresses and
    /// non-loopback peer sockets (default `false`, fail-closed).
    pub allow_remote_producer_api: Option<bool>,
    /// Optional Bearer token required on all `/v1/producer/*` and `/v1/ha/*` requests
    /// (can also be supplied via `ANTELOPE_PRODUCER_API_TOKEN`). Redacted in `Debug`.
    pub producer_api_token: Option<String>,
    /// Serve `POST /v1/chain/get_accounts_by_authorizers` (Spring `enable-account-queries`;
    /// disabled by default).
    pub enable_account_queries: Option<bool>,
    /// Spring `read-only-threads`: `0` disables `send_read_only_transaction` (`3100008`). Unset
    /// resolves to `3` on a non-producer node with `listen` set and to `0` otherwise; a non-zero
    /// value is rejected on a producer. Read-only transactions run serially on the chain writer.
    pub read_only_threads: Option<u32>,
    /// Spring `read-only-write-window-time-us` (default `200000`).
    pub read_only_write_window_time_us: Option<u32>,
    /// Spring `read-only-read-window-time-us` (default `60000`, must be `> 10000`).
    pub read_only_read_window_time_us: Option<u32>,
    /// Spring `http-max-response-time-ms`: row-walk time limit of `get_table_rows` and
    /// `get_producers` (default `15`, `-1` = unlimited; PRR-045). In `read_mode = "head"` it
    /// also limits the chain writer time of a `get_currency_balance` / `get_currency_stats`
    /// scan, never below 15 ms, so `0` still answers them as Spring does.
    pub max_response_time_ms: Option<i64>,
    /// Rows `get_currency_balance` and `get_currency_stats` may scan in one request (default
    /// `100000`, must be `>= 1`; PRR-045). `get_accounts_by_authorizers` uses an index (PRR-044).
    pub max_scanned_rows: Option<u64>,
    /// Where HTTP chain reads come from and whether accepted pending transaction writes stay
    /// applied: `"head"` (default, head state on the chain writer; rolls back speculative runs),
    /// `"speculative"` (strictly opt-in Spring `read-mode = speculative`: keeps accepted pending
    /// writes applied for dependent transactions and serves HTTP reads from the pending block), or
    /// `"irreversible"` (Spring `read-mode = irreversible` for API reads: finalized
    /// state, off the chain writer; needs the mdbx or redb backend; PRR-045).
    pub read_mode: Option<crate::read_view::HttpReadMode>,
    /// Reads that may hold a pinned finalized snapshot at once in `irreversible` read mode
    /// (default `8`, `1..=31`; PRR-045).
    pub read_view_concurrency: Option<u32>,
    /// Recent canonical blocks retained in the in-memory Savanna light-client bootstrap &
    /// action-proof cache (`GET/POST /v1/chain/get_light_bootstrap`,
    /// `POST /v1/chain/get_action_proof`; default `18000`, valid range `0..=100000`,
    /// `0` disables caching).
    pub light_proof_cache_blocks: Option<usize>,
    /// Maximum in-memory storage budget in GiB for `POST /v1/chain/send_transaction2`
    /// (`retry_trx = true`; Spring `transaction-retry-max-storage-size-gb`; default `0` = off).
    /// Refused at startup on producer nodes or when `read_mode = "irreversible"`.
    pub transaction_retry_max_storage_size_gb: Option<u64>,
    /// Minimum interval in seconds between P2P re-broadcasts of unseen retry transactions
    /// (Spring `transaction-retry-interval-sec`; default `20`, must be `>= 20`).
    pub transaction_retry_interval_sec: Option<u32>,
    /// Maximum transaction expiration horizon in seconds accepted by `retry_trx = true`
    /// (Spring `transaction-retry-max-expiration-sec`; default `120`, must be `> interval` when
    /// retry is enabled).
    pub transaction_retry_max_expiration_sec: Option<u32>,
    /// Finality-stall timeout in seconds for already-included retry transactions awaiting LIB or
    /// `retry_trx_num_blocks` confirmation (default `300`, must be `>= 30` when retry is enabled;
    /// emits HTTP `408` `deadline_exception`, never `3040005 expired_tx_exception`).
    pub transaction_retry_included_stall_timeout_sec: Option<u32>,
    /// Maximum concurrently held HTTP retry waiters / tracked retry transactions (default `1024`,
    /// must be `>= 1` when retry is enabled).
    pub transaction_retry_max_waiters: Option<usize>,
    /// Maximum concurrently held HTTP retry waiters per canonical socket client IP address
    /// (default `0` = disabled / bounded by `transaction_retry_max_waiters`; leave `0` behind a
    /// reverse proxy and set a positive cap only for direct client connections).
    pub transaction_retry_max_waiters_per_ip: Option<usize>,
}

impl fmt::Debug for HttpConfigSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfigSection")
            .field(
                "light_stream_allowed_origin",
                &self.light_stream_allowed_origin,
            )
            .field("listen", &self.listen)
            .field("enable_admin_snapshot_api", &self.enable_admin_snapshot_api)
            .field("enable_producer_api", &self.enable_producer_api)
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field(
                "producer_api_token",
                &self.producer_api_token.as_ref().map(|_| "<redacted>"),
            )
            .field("enable_account_queries", &self.enable_account_queries)
            .field("read_only_threads", &self.read_only_threads)
            .field(
                "read_only_write_window_time_us",
                &self.read_only_write_window_time_us,
            )
            .field(
                "read_only_read_window_time_us",
                &self.read_only_read_window_time_us,
            )
            .field("max_response_time_ms", &self.max_response_time_ms)
            .field("max_scanned_rows", &self.max_scanned_rows)
            .field("read_mode", &self.read_mode)
            .field("read_view_concurrency", &self.read_view_concurrency)
            .field("light_proof_cache_blocks", &self.light_proof_cache_blocks)
            .field(
                "transaction_retry_max_storage_size_gb",
                &self.transaction_retry_max_storage_size_gb,
            )
            .field(
                "transaction_retry_interval_sec",
                &self.transaction_retry_interval_sec,
            )
            .field(
                "transaction_retry_max_expiration_sec",
                &self.transaction_retry_max_expiration_sec,
            )
            .field(
                "transaction_retry_included_stall_timeout_sec",
                &self.transaction_retry_included_stall_timeout_sec,
            )
            .field(
                "transaction_retry_max_waiters",
                &self.transaction_retry_max_waiters,
            )
            .field(
                "transaction_retry_max_waiters_per_ip",
                &self.transaction_retry_max_waiters_per_ip,
            )
            .finish()
    }
}

/// Retention setting accepted in `[ship].retain_blocks` (TOML) and `--ship-retain-blocks` (CLI).
///
/// Accepts `"unlimited"`, `"all"`, `-1`, legacy `0` (all meaning unlimited on disk), or any
/// positive integer block window `N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipRetainBlocks {
    /// Retain full SHiP history without sliding eviction (`0` internally).
    Unlimited,
    /// Retain at most `N` recent blocks (`N >= 1`).
    Blocks(usize),
}

impl ShipRetainBlocks {
    /// Converts to the internal numeric `usize` representation (`0` = unlimited).
    #[must_use]
    pub const fn to_raw(self) -> usize {
        match self {
            Self::Unlimited => 0,
            Self::Blocks(n) => n,
        }
    }
}

impl fmt::Display for ShipRetainBlocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlimited => f.write_str("unlimited"),
            Self::Blocks(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for ShipRetainBlocks {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("unlimited")
            || trimmed.eq_ignore_ascii_case("all")
            || trimmed == "-1"
        {
            return Ok(Self::Unlimited);
        }
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let n = trimmed.parse::<usize>().map_err(|_| {
                format!(
                    "invalid retain_blocks value '{s}': integer overflows usize (expected \"unlimited\", \"all\", -1, 0, or a positive integer)"
                )
            })?;
            return Ok(if n == 0 {
                Self::Unlimited
            } else {
                Self::Blocks(n)
            });
        }
        Err(format!(
            "invalid retain_blocks value '{s}': expected \"unlimited\", \"all\", -1, 0, or a positive integer"
        ))
    }
}

impl<'de> Deserialize<'de> for ShipRetainBlocks {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ShipRetainBlocksVisitor;

        impl de::Visitor<'_> for ShipRetainBlocksVisitor {
            type Value = ShipRetainBlocks;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("\"unlimited\", \"all\", -1, 0, or a positive integer")
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v == -1 || v == 0 {
                    return Ok(ShipRetainBlocks::Unlimited);
                }
                if v < -1 {
                    return Err(E::custom(format!(
                        "invalid retain_blocks {v}: expected \"unlimited\", \"all\", -1, 0, or a positive integer"
                    )));
                }
                usize::try_from(v)
                    .map(ShipRetainBlocks::Blocks)
                    .map_err(|_| E::custom(format!("retain_blocks {v} overflows usize")))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v == 0 {
                    return Ok(ShipRetainBlocks::Unlimited);
                }
                usize::try_from(v)
                    .map(ShipRetainBlocks::Blocks)
                    .map_err(|_| E::custom(format!("retain_blocks {v} overflows usize")))
            }

            fn visit_str<E>(self, s: &str) -> std::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                let trimmed = s.trim();
                if trimmed.eq_ignore_ascii_case("unlimited") || trimmed.eq_ignore_ascii_case("all")
                {
                    Ok(ShipRetainBlocks::Unlimited)
                } else {
                    Err(E::custom(format!(
                        "invalid retain_blocks string '{s}': expected \"unlimited\", \"all\", -1, 0, or a positive integer"
                    )))
                }
            }
        }

        deserializer.deserialize_any(ShipRetainBlocksVisitor)
    }
}

/// `[ship].initial_state` / `--ship-initial-state` (PRR-061): whether the node writes the
/// initial full-state `chain_state_history` entry when it starts on an empty chain state log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShipInitialStateMode {
    /// Write every row of the committed state at the startup head as the first
    /// `chain_state_history` entry, as Spring does (default).
    #[default]
    Full,
    /// Write no initial entry: `chain_state_history` starts at the next block with only its
    /// changes (a WARN says so).
    None,
}

impl std::str::FromStr for ShipInitialStateMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid SHiP initial state mode `{other}` (expected `full` or `none`)"
            )),
        }
    }
}

/// Multi-format on-disk storage selector accepted in `[blocks].format` and `[ship].format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigStorageFormat {
    /// Auto-detect existing on-disk layout (`hybrid_cutoff.toml` -> `hybrid`,
    /// `ANTBLKZ2`/`ANTSHPZ2` -> `native-v2`, Spring logs -> `spring`, `ANTBLKLG`/`ANTSHIPL` ->
    /// `native-v1`), defaulting to `native-v2` on empty configured directories.
    #[default]
    Auto,
    /// Legacy single-file CRC-32 `antelope-rust` format (`ANTBLKLG` / `ANTSHIPL`).
    NativeV1,
    /// Multi-TB 64-block columnar Zstd stride-segment format (`ANTBLKZ2` / `ANTSHPZ2`).
    NativeV2,
    /// Drop-in `AntelopeIO/spring` format (`blocks.log` v1/v2/v3 or 3-catalog `state-history/`).
    Spring,
    /// Zero-copy hybrid migration: read-only Spring history `<= cutoff_block` + writable
    /// `native-v2` columnar Zstd stride segments `> cutoff_block`.
    Hybrid,
}

impl From<ConfigStorageFormat> for BlockLogFormat {
    fn from(value: ConfigStorageFormat) -> Self {
        match value {
            ConfigStorageFormat::Auto => Self::Auto,
            ConfigStorageFormat::NativeV1 => Self::NativeV1,
            ConfigStorageFormat::NativeV2 => Self::NativeV2,
            ConfigStorageFormat::Spring => Self::Spring,
            ConfigStorageFormat::Hybrid => Self::Hybrid,
        }
    }
}

impl From<ConfigStorageFormat> for ShipStorageFormat {
    fn from(value: ConfigStorageFormat) -> Self {
        match value {
            ConfigStorageFormat::Auto => Self::Auto,
            ConfigStorageFormat::NativeV1 => Self::NativeV1,
            ConfigStorageFormat::NativeV2 => Self::NativeV2,
            ConfigStorageFormat::Spring => Self::Spring,
            ConfigStorageFormat::Hybrid => Self::Hybrid,
        }
    }
}

impl fmt::Display for ConfigStorageFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::NativeV1 => f.write_str("native-v1"),
            Self::NativeV2 => f.write_str("native-v2"),
            Self::Spring => f.write_str("spring"),
            Self::Hybrid => f.write_str("hybrid"),
        }
    }
}

impl FromStr for ConfigStorageFormat {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "native-v1" => Ok(Self::NativeV1),
            "native-v2" => Ok(Self::NativeV2),
            "spring" => Ok(Self::Spring),
            "hybrid" => Ok(Self::Hybrid),
            other => Err(format!(
                "invalid storage format '{other}': expected one of auto, native-v1, native-v2, spring, hybrid"
            )),
        }
    }
}

/// `[blocks]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlocksConfigSection {
    /// Optional explicit directory for on-disk block log storage (Spring `blocks-dir`).
    /// Defaults to `<data_dir>/blocks` when omitted, allowing operators to place finalized
    /// state on SSD (`[node].data_dir` / `mdbx_path`) and block logs on separate storage.
    pub dir: Option<PathBuf>,
    /// On-disk block log format (`"auto"`, `"native-v1"`, `"native-v2"`, `"spring"`, or
    /// `"hybrid"`; default: `"auto"`).
    pub format: Option<ConfigStorageFormat>,
    /// Block stride length for segment rotation (default: `1_000_000`; `0` = single unrotated file).
    pub stride: Option<u32>,
    /// Optional cap on retained rotated block-log segments (`None` = unlimited).
    pub max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted rotated block-log segments.
    pub archive_dir: Option<PathBuf>,
    /// Read-only Spring archive directory or blocks.log for replay from plain genesis.
    pub genesis_block_log: Option<PathBuf>,
    /// Existing Spring `blocks/` directory mounted strictly read-only (`hybrid` only).
    pub spring_dir: Option<PathBuf>,
    /// Optional Spring `retained_dir` override for read-only Spring segments (`hybrid` only).
    pub spring_retained_dir: Option<PathBuf>,
    /// Optional explicit inclusive cutoff block for initial `hybrid` mount (`hybrid` only).
    pub hybrid_cutoff_block: Option<u32>,
    /// Optional per-store durability override for the block log (`"strict"`, `"checkpoint"`,
    /// `"periodic"`, or `"none"`; inherits `[node].durability` when omitted).
    pub durability: Option<DurabilityCadence>,
    /// Optional block-count `fsync` interval override for `[blocks]` when `durability = "periodic"`.
    pub sync_interval_blocks: Option<u32>,
    /// Optional millisecond `fsync` interval override for `[blocks]` when `durability = "periodic"`.
    pub sync_interval_ms: Option<u64>,
}

/// `[ship]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShipConfigSection {
    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server.
    pub listen: Option<SocketAddr>,
    /// Optional directory for persistent crash-safe indexed on-disk SHiP v1 history archive.
    /// When omitted, SHiP retains blocks only in memory.
    pub dir: Option<PathBuf>,
    /// On-disk SHiP storage format (`"auto"`, `"native-v1"`, `"native-v2"`, `"spring"`, or
    /// `"hybrid"`; default: `"auto"`).
    pub format: Option<ConfigStorageFormat>,
    /// Block stride length for segment rotation (default: `1_000_000`; `0` = single unrotated file).
    pub stride: Option<u32>,
    /// Optional cap on retained rotated SHiP segments (`None` = unlimited).
    pub max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted rotated SHiP segments.
    pub archive_dir: Option<PathBuf>,
    /// RFC 1950 zlib compression level (`0..=9`, default: `1`) for Spring SHiP output.
    pub zlib_level: Option<u32>,
    /// Capture and serve SHiP transaction/action traces (default: `true`).
    pub trace_history: Option<bool>,
    /// Spring `trace-history-debug-mode`: write measured `elapsed` times, action console
    /// output, full exception text and uncapped error codes into SHiP traces (default: `false`).
    pub trace_history_debug_mode: Option<bool>,
    /// Capture and serve SHiP chain state table deltas (default: `true`).
    pub chain_state_history: Option<bool>,
    /// Initial full-state `chain_state_history` entry on an empty log (`"full"` or `"none"`;
    /// default: `"full"`, as Spring).
    pub initial_state: Option<ShipInitialStateMode>,
    /// Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1` (default: `true`).
    pub finality_data_history: Option<bool>,
    /// Maximum recent blocks retained by SHiP (`"unlimited"`, `"all"`, `-1`, or legacy `0` =
    /// unlimited on disk when `dir` is set; defaults to unlimited on disk when `dir` is set,
    /// or `4096` in memory-only mode).
    pub retain_blocks: Option<ShipRetainBlocks>,
    /// Minimum seconds between two background `native-v1` retention compactions (default:
    /// `300`; `0` = compact as soon as the retention slack is reached).
    pub compaction_min_interval_secs: Option<u64>,
    /// SHiP session read batches running at once across all clients (default: `0` =
    /// `min(CPUs, 4)`, PRR-081).
    pub max_concurrent_reads: Option<usize>,
    /// Most `get_blocks_result` frames one SHiP session read batch builds (default: `16`).
    pub read_batch_max_blocks: Option<u32>,
    /// A SHiP session read batch stops once its frames reach this many bytes (default:
    /// `8388608`).
    pub read_batch_max_bytes: Option<usize>,
    /// Existing Spring `state-history/` directory mounted strictly read-only (`hybrid` only).
    pub spring_dir: Option<PathBuf>,
    /// Optional Spring `retained_dir` override for read-only Spring segments (`hybrid` only).
    pub spring_retained_dir: Option<PathBuf>,
    /// Optional explicit inclusive cutoff block for initial `hybrid` mount (`hybrid` only).
    pub hybrid_cutoff_block: Option<u32>,
    /// Optional per-store durability override for SHiP disk storage (`"strict"`, `"checkpoint"`,
    /// `"periodic"`, or `"none"`; inherits `[node].durability` when omitted).
    pub durability: Option<DurabilityCadence>,
    /// Optional block-count `fsync` interval override for `[ship]` when `durability = "periodic"`.
    pub sync_interval_blocks: Option<u32>,
    /// Optional millisecond `fsync` interval override for `[ship]` when `durability = "periodic"`.
    pub sync_interval_ms: Option<u64>,
}

/// Default L1 hot-row cache budget in MiB (`0` = disabled, zero wrapper allocation / zero overhead).
pub const DEFAULT_HOT_ROW_CACHE_MB: u64 = 0;

/// Deserializes an optional `f64` accepting both TOML floats (`97.5`) and TOML integers (`98`).
fn deserialize_opt_f64_or_int<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct F64OrIntVisitor;

    impl de::Visitor<'_> for F64OrIntVisitor {
        type Value = f64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a floating-point number or integer")
        }

        fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v)
        }

        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v as f64)
        }

        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v as f64)
        }
    }

    struct OptF64OrIntVisitor;

    impl<'de> de::Visitor<'de> for OptF64OrIntVisitor {
        type Value = Option<f64>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a floating-point number or integer")
        }

        fn visit_none<E>(self) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> std::result::Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(F64OrIntVisitor).map(Some)
        }

        fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(v))
        }

        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(v as f64))
        }

        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(v as f64))
        }
    }

    deserializer.deserialize_any(OptF64OrIntVisitor)
}

/// `[storage]` section of an `antelope-node` TOML configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfigSection {
    /// Byte budget in MiB for the scan-resistant 64-shard S3-FIFO L1 hot-row cache over
    /// finalized read-only state (`0` = disabled, zero overhead). Phase 1 is read-tier only and
    /// is refused at startup when producer or Savanna finalizer signing is configured.
    pub hot_row_cache_mb: Option<u64>,
    /// Maximum `key.len() + value.len()` in bytes eligible for L1 caching (default `65536` = 64 KiB).
    pub hot_row_cache_max_entry_bytes: Option<usize>,
    /// Maximum percentage (`0..=50`, default `15`) of the L1 shard data budget usable for
    /// Ghost-gated negative (`Absent`) entries (`0` disables negative caching).
    pub hot_row_cache_negative_pct: Option<u8>,
    /// Maximum filesystem usage percentage (`0.0..<100.0`, default `98.0`; `0` disables).
    /// When any monitored storage mount reaches or exceeds this percentage, the node initiates a
    /// clean flush and non-zero shutdown before hitting 100% full.
    #[serde(default, deserialize_with = "deserialize_opt_f64_or_int")]
    pub max_disk_usage_pct: Option<f64>,
    /// Minimum free filesystem space floor in GiB (`>= 0.0`, default `4.0`; `0` disables).
    /// When any monitored storage mount falls below this free-space floor, the node initiates a
    /// clean flush and non-zero shutdown.
    #[serde(default, deserialize_with = "deserialize_opt_f64_or_int")]
    pub min_free_disk_gb: Option<f64>,
    /// Background polling interval in seconds for the disk free-space guard (`1..=3600`,
    /// default `10`).
    pub disk_check_interval_secs: Option<u64>,
    /// Advise Linux `POSIX_FADV_DONTNEED` on durably synced block-log and SHiP data files
    /// (active synced prefix behind `keep_recent_page_cache_bytes`, sealed segments older than
    /// `keep_recent_sealed_segments`, and cold cross-filesystem archive copies; default `false`
    /// opt-in; compiled zero-syscall no-op on non-Linux targets).
    pub evict_sealed_page_cache: Option<bool>,
    /// Number of most recently sealed archive segments per store kept warm in Linux page cache
    /// before advising their remaining suffix (default `2`; `0` advises immediately upon seal
    /// after `sync_all()`).
    pub keep_recent_sealed_segments: Option<usize>,
    /// Trailing byte window at the tip of each active block-log or SHiP data file kept warm in
    /// Linux page cache before incrementally advising older durably synced pages (default
    /// `67108864` = `64 MiB`; minimum `1048576` = `1 MiB`).
    pub keep_recent_page_cache_bytes: Option<u64>,
}

/// Multi-format `[blocks]`, `[ship]`, and `[storage]` runtime storage configuration consumed by
/// [`crate::node_runtime::NodeRuntime::start_with_storage_options`] and
/// [`crate::node_runtime::NodeRuntime::start_with_producer_and_storage`].
#[derive(Debug, Clone, PartialEq)]
pub struct NodeStorageConfig {
    /// Optional explicit directory for on-disk block log storage (`None` = `<data_dir>/blocks`).
    pub blocks_dir: Option<PathBuf>,
    /// Block log storage format (`Auto`, `NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    pub blocks_format: BlockLogFormat,
    /// Block log stride in blocks (`0` = single unrotated file; default `1_000_000`).
    pub blocks_stride: u32,
    /// Optional cap on retained rotated block-log segments (`None` = unlimited).
    pub blocks_max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted block-log segments.
    pub blocks_archive_dir: Option<PathBuf>,
    /// Refuse plaintext peer sync when replaying from genesis.
    pub genesis_peer_requires_tls: bool,
    /// Existing Spring `blocks/` directory mounted strictly read-only (`Hybrid` only).
    pub blocks_spring_dir: Option<PathBuf>,
    /// Optional read-only Spring archive directory or blocks.log for plain genesis replay.
    pub genesis_block_log: Option<PathBuf>,
    /// Optional Spring `retained_dir` override (`Hybrid` only).
    pub blocks_spring_retained_dir: Option<PathBuf>,
    /// Optional explicit inclusive cutoff block for initial `Hybrid` block-log mount.
    pub blocks_hybrid_cutoff_block: Option<u32>,
    /// SHiP disk store format (`Auto`, `NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    pub ship_format: ShipStorageFormat,
    /// SHiP stride in blocks (`0` = single unrotated file; default `1_000_000`).
    pub ship_stride: u32,
    /// Optional cap on retained rotated SHiP segments (`None` = unlimited).
    pub ship_max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted SHiP segments.
    pub ship_archive_dir: Option<PathBuf>,
    /// RFC 1950 zlib compression level (`0..=9`, default `1`) for Spring SHiP output.
    pub ship_zlib_level: u32,
    /// Capture and serve SHiP transaction/action traces (default `true`).
    pub ship_trace_history: bool,
    /// Spring `trace-history-debug-mode` for SHiP traces (default `false`).
    pub ship_trace_history_debug_mode: bool,
    /// Capture and serve SHiP chain state table deltas (default `true`).
    pub ship_chain_state_history: bool,
    /// Initial full-state `chain_state_history` entry on an empty log (default
    /// [`ShipInitialStateMode::Full`], PRR-061).
    pub ship_initial_state: ShipInitialStateMode,
    /// Existing Spring `state-history/` directory mounted strictly read-only (`Hybrid` only).
    pub ship_spring_dir: Option<PathBuf>,
    /// Optional Spring `retained_dir` override (`Hybrid` only).
    pub ship_spring_retained_dir: Option<PathBuf>,
    /// Optional explicit inclusive cutoff block for initial `Hybrid` SHiP mount.
    pub ship_hybrid_cutoff_block: Option<u32>,
    /// Minimum seconds between two background `NativeV1` SHiP retention compactions
    /// (default `300`, PRR-081).
    pub ship_compaction_min_interval_secs: u64,
    /// SHiP session read batches running at once across all clients (`0` = `min(CPUs, 4)`,
    /// PRR-081).
    pub ship_max_concurrent_reads: usize,
    /// Most `get_blocks_result` frames one SHiP session read batch builds (PRR-081).
    pub ship_read_batch_max_blocks: u32,
    /// A SHiP session read batch stops once its frames reach this many bytes (PRR-081).
    pub ship_read_batch_max_bytes: usize,
    /// Spring `--delete-state-history`: delete the stored SHiP history at startup (PRR-074).
    /// It is the only full wipe; `--reset-from-snapshot` keeps the history through the
    /// snapshot head. Default `false`.
    pub ship_delete_state_history: bool,
    /// When `true` (used internally by legacy `NodeRuntime::start` / `start_with_producer`),
    /// empty directories opened under `Auto` default to `NativeV1` while existing directories
    /// still auto-detect `NativeV1` / `NativeV2` / `Spring` / `Hybrid`.
    pub legacy_v1_empty_default: bool,
    /// Reversible-block WAL spillover directory (`None` = `<data_dir>/reversible-wal`).
    pub reversible_wal_dir: Option<PathBuf>,
    /// Maximum unfinalized reversible blocks kept hot in RAM before spilling to the WAL.
    pub reversible_max_in_memory_blocks: u32,
    /// Resident RAM byte cap for hot reversible blocks before spilling to the WAL (`0` = no
    /// cap and no `4x` live-overlay hard error; non-zero re-enables that guard).
    pub reversible_max_resident_bytes: u64,
    /// Recent canonical blocks retained in the in-memory Savanna light-client bootstrap &
    /// action-proof cache (default `18_000`, valid range `0..=100_000`; `0` disables caching).
    pub light_proof_cache_blocks: usize,
    /// Opt-in off-writer Linux/glibc `malloc_trim(0)` maintenance task (default `false`).
    pub allocator_trim_enabled: bool,
    /// Maximum MDBX virtual memory-map ceiling in GiB (default `1024` on 64-bit; `>= 1`).
    pub mdbx_max_size_gb: u64,
    /// MDBX incremental runtime growth step in MiB (default `64`; `>= 1`).
    pub mdbx_growth_step_mb: u64,
    /// RAM budget in MiB for external sorting during bulk snapshot import (default `2048` on 64-bit; `>= 16`).
    pub snapshot_sort_memory_mb: u64,
    /// Optional temporary directory for external-sort spill files during bulk snapshot import
    /// (`None` = `<state_dir>/.snapshot-sort-tmp`).
    pub snapshot_temp_dir: Option<PathBuf>,
    /// Resolved filesystem `fsync` durability policy for node state/`fork_db`, block log, and SHiP.
    /// Savanna `FileSafetyStore` (`safety.dat`, `SB-04`) is NEVER relaxed by this setting.
    pub durability: NodeDurabilityConfig,
    /// Hard RAM budget in MiB for the read-tier S3-FIFO L1 hot-row cache (`0` = disabled).
    pub hot_row_cache_mb: u64,
    /// Maximum `key.len() + value.len()` in bytes eligible for L1 caching (default `65536`).
    pub hot_row_cache_max_entry_bytes: usize,
    /// Maximum percentage (`0..=50`, default `15`) of shard data budget usable for negative entries.
    pub hot_row_cache_negative_pct: u8,
    /// Proactive disk free-space shutdown guard settings. Defaults to [`DiskGuardConfig::disabled`]
    /// in [`Self::default`] (programmatic callers/unit tests); `antelope-node run` populates
    /// [`DiskGuardConfig::default`] (`98.0%`, `4.0` GiB, `10` s) via `resolve_run_options`.
    pub disk_guard: DiskGuardConfig,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed block-log
    /// and SHiP archive segments.
    pub sealed_page_cache: SealedPageCachePolicy,
}

impl Default for NodeStorageConfig {
    fn default() -> Self {
        Self {
            blocks_dir: None,
            blocks_format: BlockLogFormat::Auto,
            blocks_stride: DEFAULT_STORAGE_STRIDE,
            blocks_max_retained_files: None,
            blocks_archive_dir: None,
            blocks_spring_dir: None,
            genesis_block_log: None,
            genesis_peer_requires_tls: false,
            blocks_spring_retained_dir: None,
            blocks_hybrid_cutoff_block: None,
            ship_format: ShipStorageFormat::Auto,
            ship_stride: DEFAULT_STORAGE_STRIDE,
            ship_max_retained_files: None,
            ship_archive_dir: None,
            ship_zlib_level: DEFAULT_SHIP_ZLIB_LEVEL,
            ship_trace_history: true,
            ship_trace_history_debug_mode: false,
            ship_chain_state_history: true,
            ship_initial_state: ShipInitialStateMode::Full,
            ship_spring_dir: None,
            ship_spring_retained_dir: None,
            ship_hybrid_cutoff_block: None,
            ship_compaction_min_interval_secs: DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS,
            ship_max_concurrent_reads: DEFAULT_SHIP_MAX_CONCURRENT_READS,
            ship_read_batch_max_blocks: DEFAULT_SHIP_READ_BATCH_MAX_BLOCKS,
            ship_read_batch_max_bytes: DEFAULT_SHIP_READ_BATCH_MAX_BYTES,
            ship_delete_state_history: false,
            legacy_v1_empty_default: false,
            reversible_wal_dir: None,
            reversible_max_in_memory_blocks: DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS,
            reversible_max_resident_bytes: DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES,
            light_proof_cache_blocks: DEFAULT_LIGHT_PROOF_CACHE_BLOCKS,
            allocator_trim_enabled: false,
            mdbx_max_size_gb: DEFAULT_MDBX_MAX_SIZE_GB,
            mdbx_growth_step_mb: DEFAULT_MDBX_GROWTH_STEP_MB,
            snapshot_sort_memory_mb: DEFAULT_SNAPSHOT_SORT_MEMORY_MB,
            snapshot_temp_dir: None,
            durability: NodeDurabilityConfig::default(),
            hot_row_cache_mb: DEFAULT_HOT_ROW_CACHE_MB,
            hot_row_cache_max_entry_bytes: DEFAULT_L1_MAX_ENTRY_BYTES,
            hot_row_cache_negative_pct: DEFAULT_L1_NEGATIVE_PCT,
            disk_guard: DiskGuardConfig::disabled(),
            sealed_page_cache: SealedPageCachePolicy::default(),
        }
    }
}

fn select_genesis_archive_source<'a>(
    genesis_block_log: Option<&'a Path>,
    spring_dir: Option<&'a Path>,
) -> Result<Option<&'a Path>> {
    if let Some(path) = genesis_block_log {
        anyhow::ensure!(
            !path.as_os_str().is_empty(),
            "--genesis-block-log must not be empty"
        );
        anyhow::ensure!(
            spring_dir.is_none(),
            "select one Spring genesis archive using --genesis-block-log or hybrid [blocks].spring_dir"
        );
    }
    Ok(genesis_block_log.or(spring_dir))
}

impl NodeStorageConfig {
    /// Select one read-only source for plain genesis replay, including for caller-built options.
    pub(crate) fn genesis_archive_source(&self) -> Result<Option<&Path>> {
        select_genesis_archive_source(
            self.genesis_block_log.as_deref(),
            self.blocks_spring_dir.as_deref(),
        )
    }

    /// Default storage options preserving legacy `NativeV1` empty-directory creation semantics
    /// for callers invoking [`crate::node_runtime::NodeRuntime::start`] directly without explicit
    /// multi-format storage configuration.
    #[must_use]
    pub fn legacy_default() -> Self {
        Self {
            legacy_v1_empty_default: true,
            ..Self::default()
        }
    }

    /// Resolves the reversible WAL placement and in-memory limits for a node rooted at
    /// `data_dir`. WAL spillover is always enabled so a finality stall never halts validation.
    #[must_use]
    pub fn reversible_wal_settings(&self, data_dir: &Path) -> ReversibleWalSettings {
        ReversibleWalSettings {
            dir: self
                .reversible_wal_dir
                .clone()
                .unwrap_or_else(|| data_dir.join(DEFAULT_REVERSIBLE_WAL_DIR_NAME)),
            max_in_memory_blocks: self.reversible_max_in_memory_blocks,
            max_resident_bytes: self.reversible_max_resident_bytes,
        }
    }

    /// Validates and builds [`antelope_state::MdbxOptions`] from the configured MDBX geometry knobs.
    pub fn mdbx_options(&self) -> Result<antelope_state::MdbxOptions> {
        let (max_size_bytes, growth_step_bytes) =
            validate_mdbx_geometry_mb(self.mdbx_max_size_gb, self.mdbx_growth_step_mb)?;
        Ok(antelope_state::MdbxOptions {
            max_size_bytes,
            growth_step_bytes,
            ..antelope_state::MdbxOptions::default()
        })
    }

    /// Validates and builds [`antelope_state::SnapshotLoadOptions`] for bulk snapshot loading,
    /// defaulting `temp_dir` to `<state_dir>/.snapshot-sort-tmp`.
    pub fn snapshot_load_options(
        &self,
        state_dir: &Path,
    ) -> Result<antelope_state::SnapshotLoadOptions> {
        let sort_memory_bytes = validate_snapshot_sort_memory_mb(self.snapshot_sort_memory_mb)?;
        let temp_dir = self
            .snapshot_temp_dir
            .clone()
            .unwrap_or_else(|| state_dir.join(".snapshot-sort-tmp"));
        Ok(antelope_state::SnapshotLoadOptions {
            sort_memory_bytes,
            temp_dir: Some(temp_dir),
        })
    }

    /// Validates `[storage]` L1 hot-row cache settings and returns `Ok(None)` when disabled
    /// (`hot_row_cache_mb == 0`, zero overhead `FM-02`), or `Ok(Some(L1CacheConfig))` when enabled.
    pub fn l1_cache_config(&self) -> Result<Option<L1CacheConfig>> {
        validate_l1_cache_options(
            self.hot_row_cache_mb,
            self.hot_row_cache_max_entry_bytes,
            self.hot_row_cache_negative_pct,
        )
    }
}

/// Validates `[storage]` L1 hot-row cache knobs and converts MiB into a validated [`L1CacheConfig`].
pub fn validate_l1_cache_options(
    hot_row_cache_mb: u64,
    max_entry_bytes: usize,
    negative_pct: u8,
) -> Result<Option<L1CacheConfig>> {
    anyhow::ensure!(
        max_entry_bytes >= 1,
        "[storage].hot_row_cache_max_entry_bytes must be >= 1 (got {max_entry_bytes})"
    );
    anyhow::ensure!(
        negative_pct <= MAX_L1_NEGATIVE_PCT,
        "[storage].hot_row_cache_negative_pct ({negative_pct}) must be in 0..={MAX_L1_NEGATIVE_PCT}"
    );
    if hot_row_cache_mb == 0 {
        return Ok(None);
    }
    let cap_u64 = hot_row_cache_mb.checked_mul(1024 * 1024).ok_or_else(|| {
        anyhow::anyhow!("[storage].hot_row_cache_mb ({hot_row_cache_mb}) overflows u64")
    })?;
    let capacity_bytes = usize::try_from(cap_u64)
        .ok()
        .filter(|&b| isize::try_from(b).is_ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[storage].hot_row_cache_mb ({hot_row_cache_mb}) exceeds addressable memory on this platform"
            )
        })?;
    let cfg = L1CacheConfig {
        capacity_bytes,
        max_entry_bytes,
        negative_pct,
        serve_writer_reads: false,
        shadow_verify: false,
    };
    cfg.validate()
        .map_err(|e| anyhow::anyhow!("invalid [storage] L1 hot-row cache config: {e}"))?;
    Ok(Some(cfg))
}

/// Fail-closed Phase 1 guardrail refusing `[storage].hot_row_cache_mb > 0` on block producer or
/// Savanna finalizer nodes until Phase 1B consensus promotion completes.
pub fn ensure_l1_cache_not_enabled_on_producer(
    hot_row_cache_mb: u64,
    is_producer_or_finalizer: bool,
) -> Result<()> {
    if hot_row_cache_mb > 0 && is_producer_or_finalizer {
        bail!(
            "refusing to start with [storage].hot_row_cache_mb = {hot_row_cache_mb} while block \
             producer or Savanna finalizer signing is enabled: Phase 1 L1 hot-row cache is \
             read-tier only (off-producer) until Phase 1B consensus promotion completes"
        );
    }
    Ok(())
}

fn validate_mdbx_geometry_mb(max_size_gb: u64, growth_step_mb: u64) -> Result<(usize, usize)> {
    anyhow::ensure!(
        max_size_gb >= 1,
        "[node].mdbx_max_size_gb must be >= 1 (got {max_size_gb})"
    );
    anyhow::ensure!(
        growth_step_mb >= 1,
        "[node].mdbx_growth_step_mb must be >= 1 (got {growth_step_mb})"
    );
    let max_size_u64 = max_size_gb
        .checked_mul(1024 * 1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("[node].mdbx_max_size_gb ({max_size_gb}) overflows u64"))?;
    let max_size_bytes = usize::try_from(max_size_u64)
        .ok()
        .filter(|&b| isize::try_from(b).is_ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[node].mdbx_max_size_gb ({max_size_gb}) exceeds addressable memory on this platform"
            )
        })?;
    let growth_step_u64 = growth_step_mb.checked_mul(1024 * 1024).ok_or_else(|| {
        anyhow::anyhow!("[node].mdbx_growth_step_mb ({growth_step_mb}) overflows u64")
    })?;
    let growth_step_bytes = usize::try_from(growth_step_u64)
        .ok()
        .filter(|&b| isize::try_from(b).is_ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[node].mdbx_growth_step_mb ({growth_step_mb}) exceeds addressable memory on this platform"
            )
        })?;
    anyhow::ensure!(
        growth_step_bytes <= max_size_bytes,
        "[node].mdbx_growth_step_mb ({growth_step_mb} MiB) must not exceed mdbx_max_size_gb ({max_size_gb} GiB)"
    );
    Ok((max_size_bytes, growth_step_bytes))
}

fn validate_snapshot_sort_memory_mb(sort_memory_mb: u64) -> Result<usize> {
    anyhow::ensure!(
        sort_memory_mb >= MIN_SNAPSHOT_SORT_MEMORY_MB,
        "[node].snapshot_sort_memory_mb must be >= {MIN_SNAPSHOT_SORT_MEMORY_MB} (got {sort_memory_mb})"
    );
    let bytes_u64 = sort_memory_mb.checked_mul(1024 * 1024).ok_or_else(|| {
        anyhow::anyhow!("[node].snapshot_sort_memory_mb ({sort_memory_mb}) overflows u64")
    })?;
    usize::try_from(bytes_u64).map_err(|_| {
        anyhow::anyhow!(
            "[node].snapshot_sort_memory_mb ({sort_memory_mb}) exceeds addressable memory on this platform"
        )
    })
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

/// `[deep_api]` section of an `antelope-node` TOML configuration file (`ADEP` v1 binary TCP server).
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeepApiConfigSection {
    /// Optional local TCP address for the `ADEP` v1 Deep API server (e.g. `"127.0.0.1:9091"`).
    pub listen: Option<SocketAddr>,
    /// Optional bearer token required in the initial `AUTH` frame (redacted in `Debug`).
    pub auth_token: Option<String>,
    /// Maximum simultaneous connected Deep API clients (default: 64).
    pub max_clients: Option<usize>,
    /// Maximum accepted/emitted frame payload size in bytes (default: 16 MiB).
    pub max_frame_bytes: Option<usize>,
    /// Maximum canonical blocks retained in memory by the Deep delta archive (default: 4096).
    pub retain_blocks: Option<usize>,
    /// Handshake and per-frame I/O timeout in seconds (default: 15).
    pub io_timeout_secs: Option<u64>,
    /// Server-side upper bound on rows returned per scan page (default: 10000).
    pub max_scan_limit: Option<usize>,
    /// Upper bound on the encoded size of one scan page in bytes
    /// (default: min(4 MiB, max_frame_bytes)).
    pub scan_page_max_bytes: Option<usize>,
    /// Storage slots (besides contract-table slots, always allowed) that `SCAN_PREFIX` may read,
    /// by storage table name (e.g. `["account", "permission"]`), or `["*"]` for every slot.
    /// Default: contract-table slots only.
    pub scan_slots: Option<Vec<String>>,
    /// Outbound bytes one connection may have queued (default: 2 * scan_page_max_bytes).
    pub max_buffered_bytes_per_client: Option<usize>,
    /// Outbound bytes queued across all connections (default: max(256 MiB, max_frame_bytes)).
    pub max_total_buffered_bytes: Option<usize>,
    /// Allow a non-loopback `listen` without `auth_token` (default: false, startup refused).
    pub allow_unauthenticated_remote: Option<bool>,
}

impl fmt::Debug for DeepApiConfigSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeepApiConfigSection")
            .field("listen", &self.listen)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_clients", &self.max_clients)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("retain_blocks", &self.retain_blocks)
            .field("io_timeout_secs", &self.io_timeout_secs)
            .field("max_scan_limit", &self.max_scan_limit)
            .field("scan_page_max_bytes", &self.scan_page_max_bytes)
            .field("scan_slots", &self.scan_slots)
            .field(
                "max_buffered_bytes_per_client",
                &self.max_buffered_bytes_per_client,
            )
            .field("max_total_buffered_bytes", &self.max_total_buffered_bytes)
            .field(
                "allow_unauthenticated_remote",
                &self.allow_unauthenticated_remote,
            )
            .finish()
    }
}

/// Resolved runtime configuration for the opt-in `ADEP` v1 Deep API server (`[deep_api]`).
#[derive(Debug, Clone)]
pub struct DeepApiRuntimeConfig {
    /// Core `ADEP` v1 TCP listener, auth token (redacted in `Debug`), and framing limits.
    pub server: DeepApiConfig,
    /// Bounded number of canonical blocks retained by [`crate::deep_api::DeepDeltaArchive`].
    pub retain_blocks: usize,
}

impl DeepApiRuntimeConfig {
    /// Builds a hardened default [`DeepApiRuntimeConfig`] bound to `listen_addr`.
    #[must_use]
    pub fn new(listen_addr: SocketAddr) -> Self {
        Self {
            server: DeepApiConfig::new(listen_addr),
            retain_blocks: DEFAULT_DEEP_ARCHIVE_CAPACITY,
        }
    }
}

/// Push delivery mode selector accepted in `[wormdb].mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigWormDbMode {
    /// Direct key-value writes (`SET`/`DEL`), watermark keys (`meta:head`, `meta:lib`), and optional `PUB`.
    #[default]
    Kv,
    /// Stored procedure invocation (`EXEC <exec_proc>`) with canonical binary arguments.
    Exec,
    /// Both direct KV writes (plus optional `PUB`) and `EXEC <exec_proc>`.
    KvAndExec,
}

/// `[wormdb]` section of an `antelope-node` TOML configuration file (native WormWire v1 push sink).
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WormDbConfigSection {
    /// WormDB TCP endpoint (`"HOST:PORT"`). When set, enables the non-blocking WormDB push worker.
    pub endpoint: Option<String>,
    /// Optional WormWire authentication token (redacted in `Debug`).
    pub auth_token: Option<String>,
    /// Optional WormWire `AUTH` command opcode override (default: `0x0C`).
    pub auth_opcode: Option<u8>,
    /// Key namespace prefix for KV mode (default: `"antelope:"`).
    pub key_prefix: Option<String>,
    /// Delivery mode (`"kv"`, `"exec"`, or `"kv_and_exec"`, default: `"kv"`).
    pub mode: Option<ConfigWormDbMode>,
    /// Stored procedure name used when `mode` is `"exec"` or `"kv_and_exec"`.
    pub exec_proc: Option<String>,
    /// Optional WormWire `PUB` channel for lifecycle notifications in KV / KvAndExec modes.
    pub pub_channel: Option<String>,
    /// Optional table allowlist (canonical snake_case chainbase names, e.g. `"key_value"`, `"account"`).
    pub tables: Vec<String>,
    /// Optional contract code account allowlist (Antelope names, e.g. `"eosio.token"`).
    pub contract_codes: Vec<String>,
    /// Optional action filter allowlist (`"account::action"`, `"account::*"`, or `"*::action"`).
    pub action_filters: Vec<String>,
    /// Hold reversible blocks until confirmed irreversible before pushing (default: `true`).
    /// Set `false` explicitly to push reversible blocks; KV modes then keep an undo journal
    /// (`<prefix>undo:{n}` keys) to roll back forks, and EXEC procedures must undo reverts.
    pub irreversible_only: Option<bool>,
    /// Set the WORM immutable flag (`0x01`) on row and action `SET` commands (default: `false`;
    /// refused with `irreversible_only = false` in `kv` / `kv_and_exec` modes).
    pub set_worm_flag: Option<bool>,
    /// Bounded async push queue capacity in events (default: 65536).
    pub queue_capacity: Option<usize>,
    /// Approximate byte budget for queued, gated, and undelivered events (default: 256 MiB).
    pub queue_max_bytes: Option<usize>,
    /// Gap policy: `"halt"` (default in `kv` / `kv_and_exec`) stops pushing after any loss;
    /// `"continue"` (default in `exec`) records the gap in `meta:gaps` and resumes.
    pub on_gap: Option<WormDbGapPolicy>,
    /// Queue overflow behavior: `"latch"` (default, never blocks) or `"block"` (waits up to
    /// `block_timeout_ms`; refused on producing nodes).
    pub overflow: Option<WormDbOverflowPolicy>,
    /// Maximum wait for queue space when `overflow = "block"` (default: 2000 ms).
    pub block_timeout_ms: Option<u64>,
    /// Delete a persisted `<prefix>meta:gap` at startup instead of staying halted (default: `false`).
    pub clear_gap_on_start: Option<bool>,
    /// Also notify the `EXEC` procedure of gaps (event kind `0x04`, default: `false`).
    pub exec_notify_gap: Option<bool>,
    /// TCP connect + `"WW"` handshake timeout in milliseconds (default: 5000).
    pub connect_timeout_ms: Option<u64>,
    /// Per-frame socket read/write timeout in milliseconds (default: 5000).
    pub io_timeout_ms: Option<u64>,
    /// Initial exponential reconnect backoff in milliseconds (default: 100).
    pub initial_backoff_ms: Option<u64>,
    /// Maximum capped exponential reconnect backoff in milliseconds (default: 5000).
    pub max_backoff_ms: Option<u64>,
    /// Maximum WormWire frame payload size in bytes (default: 16 MiB).
    pub max_frame_bytes: Option<usize>,
}

impl fmt::Debug for WormDbConfigSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormDbConfigSection")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_opcode", &self.auth_opcode)
            .field("key_prefix", &self.key_prefix)
            .field("mode", &self.mode)
            .field("exec_proc", &self.exec_proc)
            .field("pub_channel", &self.pub_channel)
            .field("tables", &self.tables)
            .field("contract_codes", &self.contract_codes)
            .field("action_filters", &self.action_filters)
            .field("irreversible_only", &self.irreversible_only)
            .field("set_worm_flag", &self.set_worm_flag)
            .field("queue_capacity", &self.queue_capacity)
            .field("queue_max_bytes", &self.queue_max_bytes)
            .field("on_gap", &self.on_gap)
            .field("overflow", &self.overflow)
            .field("block_timeout_ms", &self.block_timeout_ms)
            .field("clear_gap_on_start", &self.clear_gap_on_start)
            .field("exec_notify_gap", &self.exec_notify_gap)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .field("initial_backoff_ms", &self.initial_backoff_ms)
            .field("max_backoff_ms", &self.max_backoff_ms)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish()
    }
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

/// `[producer.priority_lane]`: opt-in producer priority lane, Phase 1 (`docs/priority-lane.md`).
/// The section's presence turns the lane on; `contract` is then required.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PriorityLaneConfigSection {
    /// Account whose `priorules` table (scope = the account) holds the rules.
    pub contract: Option<String>,
    /// Most rows the table may hold (`1..=1000`, default `256`); a larger table is ignored.
    pub max_rules: Option<u32>,
    /// Share of each block's CPU budget the lane may take, in percent (`1..=50`, default `25`).
    pub cpu_share_pct: Option<u8>,
    /// Share of each block's NET limit the lane may take, in percent (`1..=50`, default `25`).
    pub net_share_pct: Option<u8>,
    /// CPU cap of one lane transaction in microseconds (`>= 500`, default `5000`). An attempt
    /// that runs into it is undone, charged to its accounts and goes back to FIFO.
    pub max_trx_cpu_us: Option<u64>,
    /// Lane transactions one account may have in one block (`>= 1`, default `16`).
    pub max_trxs_per_account: Option<u32>,
}

impl PriorityLaneConfigSection {
    /// Validates the section into the runtime configuration.
    pub fn resolve(&self) -> Result<PriorityLaneConfig> {
        let raw_contract = self
            .contract
            .as_deref()
            .context("[producer.priority_lane].contract is required")?;
        let contract = parse_filter_name("priority_lane.contract", raw_contract)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let max_rules = self.max_rules.unwrap_or(DEFAULT_PRIORITY_MAX_RULES);
        anyhow::ensure!(
            (1..=MAX_PRIORITY_MAX_RULES).contains(&max_rules),
            "[producer.priority_lane].max_rules ({max_rules}) must be in 1..={MAX_PRIORITY_MAX_RULES}"
        );
        let max_trxs_per_account = self
            .max_trxs_per_account
            .unwrap_or(DEFAULT_PRIORITY_MAX_TRXS_PER_ACCOUNT);
        anyhow::ensure!(
            max_trxs_per_account >= 1,
            "[producer.priority_lane].max_trxs_per_account must be >= 1"
        );
        let limits = PriorityLaneLimits::new(
            self.cpu_share_pct.unwrap_or(DEFAULT_PRIORITY_CPU_SHARE_PCT),
            self.net_share_pct.unwrap_or(DEFAULT_PRIORITY_NET_SHARE_PCT),
            self.max_trx_cpu_us
                .unwrap_or(DEFAULT_PRIORITY_MAX_TRX_CPU_US),
        )
        .map_err(|e| anyhow::anyhow!("[producer.priority_lane]: {e}"))?;
        Ok(PriorityLaneConfig {
            contract,
            max_rules,
            max_trxs_per_account,
            limits,
        })
    }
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
    /// Allow block production even when head is stale or trailing peers (Spring
    /// `enable-stale-production`; default `false`).
    pub enable_stale_production: Option<bool>,
    /// Keep accepted signed pending transaction writes strictly inside an active local production
    /// window so dependent pending transactions enter the pool even in default
    /// `[http].read_mode = "head"` (default `false`).
    pub speculative_pending_writes: Option<bool>,
    /// Maximum pending transactions retained in the mempool.
    pub max_mempool_trxs: Option<usize>,
    /// Spring `produce-block-offset-ms` (default `450`): the last block of a round is released
    /// this many milliseconds before its timestamp. Must be below one round
    /// (`blocks_per_round * block_interval_ms`), checked against the chain spec at startup.
    pub produce_block_offset_ms: Option<u32>,
    /// Spring `production-pause-vote-timeout-ms` (default `6000`, `0` disables): pause block
    /// production when no validated vote from the relevant finalizers arrived within this many
    /// milliseconds of a block received after the last vote.
    pub production_pause_vote_timeout_ms: Option<u32>,
    /// Deprecated (PRR-043): parsed (`1..=100`) with a startup warning, no effect on timing.
    pub cpu_effort_percent: Option<u32>,
    /// Deprecated (PRR-043): parsed (`>= -450_000`) with a startup warning, no effect on timing.
    pub produce_time_offset_us: Option<i32>,
    /// Deprecated (PRR-043): parsed (`>= -450_000`) with a startup warning, no effect on timing.
    pub last_block_time_offset_us: Option<i32>,
    /// Pause local block production (never validation) while `head - LIB` exceeds this many
    /// blocks (Spring `max-reversible-blocks`; default `3600`, `0` disables the check).
    pub max_reversible_blocks: Option<u32>,
    /// Spring `max-block-cpu-usage-threshold-us` (default `5000`, `0` disables): once a
    /// transaction could not fit in the block being produced and less than this much block CPU
    /// is left, no further transaction is started in that block. Must be below one block
    /// interval, checked against the chain spec at startup.
    pub max_block_cpu_usage_threshold_us: Option<u32>,
    /// Spring `max-block-net-usage-threshold-bytes` (default `1024`, `0` disables): the same
    /// for the block NET left.
    pub max_block_net_usage_threshold_bytes: Option<u32>,
    /// Spring `max-transaction-time` in milliseconds for speculative transactions (default `30`;
    /// a negative value means unlimited; `0` is rejected).
    pub max_transaction_time_ms: Option<i32>,
    /// Spring `actor-whitelist` (local policy only; speculative admission & local production).
    pub actor_whitelist: Vec<String>,
    /// Spring `actor-blacklist` (local policy only; speculative admission & local production).
    pub actor_blacklist: Vec<String>,
    /// Spring `contract-whitelist` (local policy only; speculative admission & local production).
    pub contract_whitelist: Vec<String>,
    /// Spring `contract-blacklist` (local policy only; speculative admission & local production).
    pub contract_blacklist: Vec<String>,
    /// Spring `action-blacklist` (`"contract::action"` pairs; local policy only).
    pub action_blacklist: Vec<String>,
    /// Spring `key-blacklist` (`EOS...`, `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, fork/PQ keys).
    pub key_blacklist: Vec<String>,
    /// Spring `resource-greylist` account names (local policy only).
    pub resource_greylist: Vec<String>,
    /// Spring `greylist-limit` (`1..=1000`, default `1000`).
    pub greylist_limit: Option<u32>,
    /// Spring `disable-subjective-billing` (master kill switch, default `false`).
    pub disable_subjective_billing: Option<bool>,
    /// Spring `disable-subjective-api-billing` (skip subjective failure billing on HTTP API lane, default `true`).
    pub disable_subjective_api_billing: Option<bool>,
    /// Spring `disable-subjective-p2p-billing` (skip subjective failure billing on P2P lane, default `true`).
    pub disable_subjective_p2p_billing: Option<bool>,
    /// Spring `disable-subjective-account-billing` (exempt accounts / subjective whitelist).
    pub disable_subjective_account_billing: Vec<String>,
    /// Spring `subjective-cpu-leeway-us` (`>= 0`, default `31_000` us = 31 ms).
    pub subjective_cpu_leeway_us: Option<i32>,
    /// Spring `subjective-account-max-failures` (default `3`; `0` disables failure throttling).
    pub subjective_account_max_failures: Option<u32>,
    /// Spring `subjective-account-max-failures-window-size` (blocks, `>= 1`, default `1`).
    pub subjective_account_max_failures_window_size: Option<u32>,
    /// Spring `subjective-account-decay-time-minutes` (`>= 1`, default `1440`).
    pub subjective_account_decay_time_minutes: Option<u32>,
    /// Opt-in producer priority lane (`[producer.priority_lane]`).
    pub priority_lane: Option<PriorityLaneConfigSection>,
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
            .field("enable_stale_production", &self.enable_stale_production)
            .field(
                "speculative_pending_writes",
                &self.speculative_pending_writes,
            )
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("produce_block_offset_ms", &self.produce_block_offset_ms)
            .field(
                "production_pause_vote_timeout_ms",
                &self.production_pause_vote_timeout_ms,
            )
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .field("max_reversible_blocks", &self.max_reversible_blocks)
            .field(
                "max_block_cpu_usage_threshold_us",
                &self.max_block_cpu_usage_threshold_us,
            )
            .field(
                "max_block_net_usage_threshold_bytes",
                &self.max_block_net_usage_threshold_bytes,
            )
            .field("max_transaction_time_ms", &self.max_transaction_time_ms)
            .field("actor_whitelist", &self.actor_whitelist)
            .field("actor_blacklist", &self.actor_blacklist)
            .field("contract_whitelist", &self.contract_whitelist)
            .field("contract_blacklist", &self.contract_blacklist)
            .field("action_blacklist", &self.action_blacklist)
            .field("key_blacklist", &self.key_blacklist)
            .field("resource_greylist", &self.resource_greylist)
            .field("greylist_limit", &self.greylist_limit)
            .field(
                "disable_subjective_billing",
                &self.disable_subjective_billing,
            )
            .field(
                "disable_subjective_api_billing",
                &self.disable_subjective_api_billing,
            )
            .field(
                "disable_subjective_p2p_billing",
                &self.disable_subjective_p2p_billing,
            )
            .field(
                "disable_subjective_account_billing",
                &self.disable_subjective_account_billing,
            )
            .field("subjective_cpu_leeway_us", &self.subjective_cpu_leeway_us)
            .field(
                "subjective_account_max_failures",
                &self.subjective_account_max_failures,
            )
            .field(
                "subjective_account_max_failures_window_size",
                &self.subjective_account_max_failures_window_size,
            )
            .field(
                "subjective_account_decay_time_minutes",
                &self.subjective_account_decay_time_minutes,
            )
            .field("priority_lane", &self.priority_lane)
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
    /// Optional finalized-state L1 hot-row cache configuration (`[storage]`).
    pub storage: StorageConfigSection,
    /// Multi-format block-log storage (`NativeV1`, `NativeV2`, `Spring`, `Hybrid`) configuration.
    pub blocks: BlocksConfigSection,
    /// Optional signed telemetry and read-only producer schedule recommendations.
    pub topology: TopologyConfig,
    /// Inbound/outbound Antelope P2P networking configuration.
    pub p2p: P2pConfigSection,
    /// Off-thread HTTP/1.1 Chain API configuration.
    pub http: HttpConfigSection,
    /// Optional HTTPS/3 listener that pushes Savanna headers to browser WebTransport clients.
    pub light_webtransport: Option<crate::light_webtransport::LightWebTransportConfig>,
    /// SHiP v1 WebSocket server configuration.
    pub ship: ShipConfigSection,
    /// Isolated read-only monitoring & profiling WebUI / SSE / Prometheus configuration.
    pub monitor: MonitorConfigSection,
    /// Opt-in `ADEP` v1 Deep API binary TCP server configuration.
    pub deep_api: DeepApiConfigSection,
    /// Opt-in native WormWire v1 asynchronous WormDB push sink configuration.
    pub wormdb: WormDbConfigSection,
    /// Periodic & on-demand atomic v8 snapshot export configuration.
    pub snapshots: SnapshotsConfigSection,
    /// Block producer and active Savanna finalizer configuration.
    pub producer: ProducerConfigSection,
    /// Optional Track P5 `[ha_mesh]` active/standby failover & witness configuration.
    pub ha_mesh: Option<HaMeshConfig>,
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
    pub genesis_json: Option<PathBuf>,
    pub genesis_finalizer_keys: Vec<String>,
    pub reset_from_snapshot: bool,
    /// `--delete-state-history` (PRR-074). Command line only, like Spring: a config file entry
    /// would delete the SHiP history on every restart.
    pub delete_state_history: bool,
    pub snapshot_sha256: Option<String>,
    pub allow_insecure_http: Option<bool>,
    pub backend: Option<ConfigBackend>,
    pub data_dir: Option<PathBuf>,
    pub redb_path: Option<PathBuf>,
    pub mdbx_path: Option<PathBuf>,
    pub snapshot_sort_memory_mb: Option<u64>,
    pub blocks_dir: Option<PathBuf>,
    pub blocks_format: Option<ConfigStorageFormat>,
    pub blocks_stride: Option<u32>,
    pub blocks_max_retained_files: Option<u32>,
    pub blocks_archive_dir: Option<PathBuf>,
    pub blocks_spring_dir: Option<PathBuf>,
    /// Optional read-only Spring archive directory or blocks.log for plain genesis replay.
    pub genesis_block_log: Option<PathBuf>,
    pub blocks_spring_retained_dir: Option<PathBuf>,
    pub blocks_hybrid_cutoff_block: Option<u32>,
    pub engine: Option<ConfigEngine>,
    pub p2p_listen: Option<SocketAddr>,
    pub p2p_peers: Vec<String>,
    pub p2p_pq_tls: Option<bool>,
    pub p2p_tls_cert: Option<PathBuf>,
    pub p2p_tls_key: Option<PathBuf>,
    pub p2p_suppress_tx_gossip: Option<bool>,
    pub p2p_tx_isolated_peers: Vec<String>,
    pub p2p_keepalive_interval_ms: Option<u64>,
    pub p2p_max_messages_per_sec_per_peer: Option<u32>,
    pub vote_threads: Option<u16>,
    pub http_listen: Option<SocketAddr>,
    pub ship_listen: Option<SocketAddr>,
    pub ship_dir: Option<PathBuf>,
    pub ship_format: Option<ConfigStorageFormat>,
    pub ship_stride: Option<u32>,
    pub ship_max_retained_files: Option<u32>,
    pub ship_archive_dir: Option<PathBuf>,
    pub ship_zlib_level: Option<u32>,
    pub ship_trace_history: Option<bool>,
    pub ship_trace_history_debug_mode: Option<bool>,
    pub ship_chain_state_history: Option<bool>,
    pub ship_initial_state: Option<ShipInitialStateMode>,
    pub ship_spring_dir: Option<PathBuf>,
    pub ship_spring_retained_dir: Option<PathBuf>,
    pub ship_hybrid_cutoff_block: Option<u32>,
    pub monitor_listen: Option<SocketAddr>,
    pub deep_api_listen: Option<SocketAddr>,
    pub wormdb_endpoint: Option<String>,
    pub state_commitment_hook: Option<bool>,
    pub finality_data_history: Option<bool>,
    pub ship_retain_blocks: Option<ShipRetainBlocks>,
    pub ship_compaction_min_interval_secs: Option<u64>,
    pub ship_max_concurrent_reads: Option<usize>,
    pub ship_read_batch_max_blocks: Option<u32>,
    pub ship_read_batch_max_bytes: Option<usize>,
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
    pub allow_remote_producer_api: Option<bool>,
    pub producer_api_token: Option<String>,
    pub start_paused: Option<bool>,
    pub enable_stale_production: Option<bool>,
    pub producer_speculative_pending_writes: Option<bool>,
    pub max_mempool_trxs: Option<usize>,
    pub produce_block_offset_ms: Option<u32>,
    pub production_pause_vote_timeout_ms: Option<u32>,
    pub cpu_effort_percent: Option<u32>,
    pub produce_time_offset_us: Option<i32>,
    pub last_block_time_offset_us: Option<i32>,
    pub enable_account_queries: Option<bool>,
    pub max_transaction_time_ms: Option<i32>,
    pub actor_whitelist: Vec<String>,
    pub actor_blacklist: Vec<String>,
    pub contract_whitelist: Vec<String>,
    pub contract_blacklist: Vec<String>,
    pub action_blacklist: Vec<String>,
    pub key_blacklist: Vec<String>,
    pub resource_greylist: Vec<String>,
    pub greylist_limit: Option<u32>,
    pub disable_subjective_billing: Option<bool>,
    pub disable_subjective_api_billing: Option<bool>,
    pub disable_subjective_p2p_billing: Option<bool>,
    pub disable_subjective_account_billing: Vec<String>,
    pub subjective_cpu_leeway_us: Option<i32>,
    pub subjective_account_max_failures: Option<u32>,
    pub subjective_account_max_failures_window_size: Option<u32>,
    pub subjective_account_decay_time_minutes: Option<u32>,
    pub abi_serializer_max_time_ms: Option<u64>,
    pub read_only_threads: Option<u32>,
    pub read_only_write_window_time_us: Option<u32>,
    pub read_only_read_window_time_us: Option<u32>,
    pub http_max_response_time_ms: Option<i64>,
    pub http_max_scanned_rows: Option<u64>,
    pub http_read_mode: Option<crate::read_view::HttpReadMode>,
    pub light_proof_cache_blocks: Option<usize>,
    pub transaction_retry_max_storage_size_gb: Option<u64>,
    pub transaction_retry_interval_sec: Option<u32>,
    pub transaction_retry_max_expiration_sec: Option<u32>,
    pub transaction_retry_included_stall_timeout_sec: Option<u32>,
    pub transaction_retry_max_waiters: Option<usize>,
    pub transaction_retry_max_waiters_per_ip: Option<usize>,
    pub allocator_trim_enabled: Option<bool>,
    pub log_format: Option<LogFormat>,
    pub log_filter: Option<String>,
    pub log_file: Option<PathBuf>,
    pub log_rotation: Option<LogRotation>,
    pub log_max_size_mb: Option<u64>,
    pub log_max_files: Option<usize>,
    pub status_interval_secs: Option<u64>,
    pub log_produced_blocks: Option<ProducedBlockLogMode>,
    pub durability: Option<DurabilityCadence>,
    pub sync_interval_blocks: Option<u32>,
    pub sync_interval_ms: Option<u64>,
    pub blocks_durability: Option<DurabilityCadence>,
    pub ship_durability: Option<DurabilityCadence>,
    pub hot_row_cache_mb: Option<u64>,
    pub hot_row_cache_max_entry_bytes: Option<usize>,
    pub hot_row_cache_negative_pct: Option<u8>,
    pub max_disk_usage_pct: Option<f64>,
    pub min_free_disk_gb: Option<f64>,
    pub disk_check_interval_secs: Option<u64>,
}

impl fmt::Debug for RunCliOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunCliOverrides")
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("genesis_json", &self.genesis_json)
            .field("genesis_finalizer_keys", &self.genesis_finalizer_keys)
            .field("delete_state_history", &self.delete_state_history)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("blocks_dir", &self.blocks_dir)
            .field("blocks_format", &self.blocks_format)
            .field("blocks_stride", &self.blocks_stride)
            .field("blocks_max_retained_files", &self.blocks_max_retained_files)
            .field("blocks_archive_dir", &self.blocks_archive_dir)
            .field("blocks_spring_dir", &self.blocks_spring_dir)
            .field("genesis_block_log", &self.genesis_block_log)
            .field(
                "blocks_spring_retained_dir",
                &self.blocks_spring_retained_dir,
            )
            .field(
                "blocks_hybrid_cutoff_block",
                &self.blocks_hybrid_cutoff_block,
            )
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("p2p_pq_tls", &self.p2p_pq_tls)
            .field("p2p_tls_cert", &self.p2p_tls_cert)
            .field("p2p_tls_key", &self.p2p_tls_key)
            .field("p2p_suppress_tx_gossip", &self.p2p_suppress_tx_gossip)
            .field("p2p_tx_isolated_peers", &self.p2p_tx_isolated_peers)
            .field("p2p_keepalive_interval_ms", &self.p2p_keepalive_interval_ms)
            .field(
                "p2p_max_messages_per_sec_per_peer",
                &self.p2p_max_messages_per_sec_per_peer,
            )
            .field("vote_threads", &self.vote_threads)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("ship_dir", &self.ship_dir)
            .field("ship_format", &self.ship_format)
            .field("ship_stride", &self.ship_stride)
            .field("ship_max_retained_files", &self.ship_max_retained_files)
            .field("ship_archive_dir", &self.ship_archive_dir)
            .field("ship_zlib_level", &self.ship_zlib_level)
            .field("ship_trace_history", &self.ship_trace_history)
            .field(
                "ship_trace_history_debug_mode",
                &self.ship_trace_history_debug_mode,
            )
            .field("ship_chain_state_history", &self.ship_chain_state_history)
            .field("ship_initial_state", &self.ship_initial_state)
            .field("ship_spring_dir", &self.ship_spring_dir)
            .field("ship_spring_retained_dir", &self.ship_spring_retained_dir)
            .field("ship_hybrid_cutoff_block", &self.ship_hybrid_cutoff_block)
            .field("monitor_listen", &self.monitor_listen)
            .field("deep_api_listen", &self.deep_api_listen)
            .field("wormdb_endpoint", &self.wormdb_endpoint)
            .field("state_commitment_hook", &self.state_commitment_hook)
            .field("producer_names", &self.producer_names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field("enable_producer_api", &self.enable_producer_api)
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field(
                "producer_api_token",
                &self.producer_api_token.as_ref().map(|_| "<redacted>"),
            )
            .field("start_paused", &self.start_paused)
            .field("enable_stale_production", &self.enable_stale_production)
            .field(
                "producer_speculative_pending_writes",
                &self.producer_speculative_pending_writes,
            )
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("produce_block_offset_ms", &self.produce_block_offset_ms)
            .field(
                "production_pause_vote_timeout_ms",
                &self.production_pause_vote_timeout_ms,
            )
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .field("enable_account_queries", &self.enable_account_queries)
            .field("max_transaction_time_ms", &self.max_transaction_time_ms)
            .field("actor_whitelist", &self.actor_whitelist)
            .field("actor_blacklist", &self.actor_blacklist)
            .field("contract_whitelist", &self.contract_whitelist)
            .field("contract_blacklist", &self.contract_blacklist)
            .field("action_blacklist", &self.action_blacklist)
            .field("key_blacklist", &self.key_blacklist)
            .field("resource_greylist", &self.resource_greylist)
            .field("greylist_limit", &self.greylist_limit)
            .field(
                "disable_subjective_billing",
                &self.disable_subjective_billing,
            )
            .field(
                "disable_subjective_api_billing",
                &self.disable_subjective_api_billing,
            )
            .field(
                "disable_subjective_p2p_billing",
                &self.disable_subjective_p2p_billing,
            )
            .field(
                "disable_subjective_account_billing",
                &self.disable_subjective_account_billing,
            )
            .field("subjective_cpu_leeway_us", &self.subjective_cpu_leeway_us)
            .field(
                "subjective_account_max_failures",
                &self.subjective_account_max_failures,
            )
            .field(
                "subjective_account_max_failures_window_size",
                &self.subjective_account_max_failures_window_size,
            )
            .field(
                "subjective_account_decay_time_minutes",
                &self.subjective_account_decay_time_minutes,
            )
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .field("read_only_threads", &self.read_only_threads)
            .field(
                "read_only_write_window_time_us",
                &self.read_only_write_window_time_us,
            )
            .field(
                "read_only_read_window_time_us",
                &self.read_only_read_window_time_us,
            )
            .field("http_max_response_time_ms", &self.http_max_response_time_ms)
            .field("http_max_scanned_rows", &self.http_max_scanned_rows)
            .field("http_read_mode", &self.http_read_mode)
            .field("light_proof_cache_blocks", &self.light_proof_cache_blocks)
            .field(
                "transaction_retry_max_storage_size_gb",
                &self.transaction_retry_max_storage_size_gb,
            )
            .field(
                "transaction_retry_interval_sec",
                &self.transaction_retry_interval_sec,
            )
            .field(
                "transaction_retry_max_expiration_sec",
                &self.transaction_retry_max_expiration_sec,
            )
            .field(
                "transaction_retry_included_stall_timeout_sec",
                &self.transaction_retry_included_stall_timeout_sec,
            )
            .field(
                "transaction_retry_max_waiters",
                &self.transaction_retry_max_waiters,
            )
            .field(
                "transaction_retry_max_waiters_per_ip",
                &self.transaction_retry_max_waiters_per_ip,
            )
            .field("allocator_trim_enabled", &self.allocator_trim_enabled)
            .field("log_format", &self.log_format)
            .field("log_filter", &self.log_filter)
            .field("log_file", &self.log_file)
            .field("log_rotation", &self.log_rotation)
            .field("log_max_size_mb", &self.log_max_size_mb)
            .field("log_max_files", &self.log_max_files)
            .field("status_interval_secs", &self.status_interval_secs)
            .field("log_produced_blocks", &self.log_produced_blocks)
            .field("durability", &self.durability)
            .field("sync_interval_blocks", &self.sync_interval_blocks)
            .field("sync_interval_ms", &self.sync_interval_ms)
            .field("blocks_durability", &self.blocks_durability)
            .field("ship_durability", &self.ship_durability)
            .field("hot_row_cache_mb", &self.hot_row_cache_mb)
            .field(
                "hot_row_cache_max_entry_bytes",
                &self.hot_row_cache_max_entry_bytes,
            )
            .field(
                "hot_row_cache_negative_pct",
                &self.hot_row_cache_negative_pct,
            )
            .field("max_disk_usage_pct", &self.max_disk_usage_pct)
            .field("min_free_disk_gb", &self.min_free_disk_gb)
            .field("disk_check_interval_secs", &self.disk_check_interval_secs)
            .finish()
    }
}

/// Fully resolved, validated run options after applying `CLI > TOML config > defaults`.
#[derive(Clone)]
pub struct ResolvedRunOptions {
    pub bp: crate::bp_peering::BpOptions,
    pub topology: TopologyConfig,
    pub spec: PathBuf,
    pub chain_id: Option<String>,
    pub snapshot: Option<String>,
    pub genesis_json: Option<PathBuf>,
    pub genesis_finalizer_keys: Vec<String>,
    pub reset_from_snapshot: bool,
    pub snapshot_sha256: Option<String>,
    pub allow_insecure_http: bool,
    pub backend: ConfigBackend,
    pub data_dir: PathBuf,
    pub redb_path: Option<PathBuf>,
    pub mdbx_path: Option<PathBuf>,
    pub mdbx_max_size_gb: u64,
    pub mdbx_growth_step_mb: u64,
    pub snapshot_sort_memory_mb: u64,
    pub snapshot_temp_dir: Option<PathBuf>,
    pub blocks_dir: Option<PathBuf>,
    pub blocks_format: ConfigStorageFormat,
    pub blocks_stride: u32,
    pub blocks_max_retained_files: Option<u32>,
    pub blocks_archive_dir: Option<PathBuf>,
    pub blocks_spring_dir: Option<PathBuf>,
    /// Optional read-only Spring archive directory or blocks.log for plain genesis replay.
    pub genesis_block_log: Option<PathBuf>,
    pub blocks_spring_retained_dir: Option<PathBuf>,
    pub blocks_hybrid_cutoff_block: Option<u32>,
    pub engine: ConfigEngine,
    pub p2p_listen: Option<SocketAddr>,
    pub p2p_peers: Vec<String>,
    pub p2p_pq_tls: bool,
    pub p2p_tls_cert: Option<PathBuf>,
    pub p2p_tls_key: Option<PathBuf>,
    pub p2p_suppress_tx_gossip: bool,
    pub p2p_tx_isolated_peers: Vec<String>,
    /// Spring `p2p-keepalive-interval-ms` (always > 0).
    pub p2p_keepalive_interval_ms: u64,
    /// Inbound per-peer token-bucket rate limit in messages per second (`0` = disabled).
    pub p2p_max_messages_per_sec_per_peer: u32,
    /// Per-host limits on inbound P2P connections (`[p2p].max_peers_per_host`,
    /// `misbehavior_cooldown_secs`, `misbehavior_cooldown_max_secs`).
    pub p2p_inbound_admission: crate::p2p_admission::InboundAdmissionConfig,
    /// Spring `vote-threads` (`0` = peer votes are neither accepted nor relayed).
    pub vote_threads: u16,
    pub http_listen: Option<SocketAddr>,
    pub ship_listen: Option<SocketAddr>,
    pub ship_dir: Option<PathBuf>,
    pub ship_format: ConfigStorageFormat,
    pub ship_stride: u32,
    pub ship_max_retained_files: Option<u32>,
    pub ship_archive_dir: Option<PathBuf>,
    pub ship_zlib_level: u32,
    pub ship_trace_history: bool,
    pub ship_trace_history_debug_mode: bool,
    pub ship_chain_state_history: bool,
    pub ship_initial_state: ShipInitialStateMode,
    pub ship_spring_dir: Option<PathBuf>,
    pub ship_spring_retained_dir: Option<PathBuf>,
    pub ship_hybrid_cutoff_block: Option<u32>,
    pub monitor_listen: Option<SocketAddr>,
    pub deep_api: Option<DeepApiRuntimeConfig>,
    pub wormdb: Option<WormDbPushConfig>,
    pub state_commitment_hook: bool,
    pub finality_data_history: bool,
    pub ship_retain_blocks: usize,
    pub ship_compaction_min_interval_secs: u64,
    pub ship_max_concurrent_reads: usize,
    pub ship_read_batch_max_blocks: u32,
    pub ship_read_batch_max_bytes: usize,
    /// `--delete-state-history` (PRR-074).
    pub ship_delete_state_history: bool,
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
    pub allow_remote_producer_api: bool,
    pub producer_api_token: Option<String>,
    pub start_paused: bool,
    pub enable_stale_production: bool,
    pub producer_speculative_pending_writes: bool,
    pub max_mempool_trxs: usize,
    pub produce_block_offset_ms: u32,
    pub production_pause_vote_timeout_ms: u32,
    pub cpu_effort_percent: u32,
    pub produce_time_offset_us: i32,
    pub last_block_time_offset_us: i32,
    pub max_reversible_blocks: u32,
    /// When block production treats the block being built as full (Spring
    /// `max-block-cpu-usage-threshold-us` / `max-block-net-usage-threshold-bytes`).
    pub block_exhausted_thresholds: antelope_chain::BlockExhaustedThresholds,
    /// Opt-in producer priority lane (`[producer.priority_lane]`).
    pub priority_lane: Option<PriorityLaneConfig>,
    pub reversible_wal_dir: Option<PathBuf>,
    pub reversible_max_in_memory_blocks: u32,
    pub reversible_max_resident_bytes: u64,
    pub ha_mesh: Option<HaMeshConfig>,
    pub enable_account_queries: bool,
    pub max_transaction_time_ms: i32,
    pub filter_lists: TransactionFilterLists,
    pub resource_greylist: ResourceGreylist,
    pub subjective_billing: SubjectiveBillingConfig,
    /// Spring `abi-serializer-max-time-ms` (`[chain] abi_serializer_max_time_ms`, PRR-045).
    pub abi_serializer_max_time_ms: u64,
    pub read_only_trx: crate::trx_time_limits::ResolvedReadOnlyTrx,
    /// Spring `http-max-response-time-ms` (`[http] max_response_time_ms`, `-1` = unlimited).
    pub http_max_response_time_ms: i64,
    /// `[http] max_scanned_rows`.
    pub http_max_scanned_rows: u64,
    /// `[http] read_mode` (PRR-045 phase 2).
    pub http_read_mode: crate::read_view::HttpReadMode,
    /// `[http] read_view_concurrency`.
    pub http_read_view_concurrency: u32,
    /// Optional HTTPS/3 listener that pushes Savanna headers to browser WebTransport clients.
    pub light_webtransport: Option<crate::light_webtransport::LightWebTransportConfig>,
    /// Additional browser origin allowed for light stream connections and discovery.
    pub light_stream_allowed_origin: Option<String>,
    /// `[http] light_proof_cache_blocks` (`0..=100000`, default `18000`; `0` disables caching).
    pub light_proof_cache_blocks: usize,
    /// Resolved `[http]` transaction retry settings (`send_transaction2` `retry_trx = true`).
    pub trx_retry: crate::trx_retry::TrxRetryConfig,
    /// `[node] allocator_trim_enabled` (default `false`; opt-in off-writer Linux/glibc arena trim).
    pub allocator_trim_enabled: bool,
    /// `[node] log_format` (`compact`, `json`, or `spring`).
    pub log_format: LogFormat,
    /// Explicit CLI `--log-filter` directive (highest precedence over `RUST_LOG` and TOML).
    pub cli_log_filter: Option<String>,
    /// Explicit TOML `[node].log_filter` directive (used when CLI and `RUST_LOG` are unset).
    pub toml_log_filter: Option<String>,
    /// `[node] log_file` path for native rolling file output.
    pub log_file: Option<PathBuf>,
    /// `[node] log_rotation` (`daily`, `hourly`, or `never`).
    pub log_rotation: LogRotation,
    /// `[node] log_max_size_mb` (`0` disables size-based rotation).
    pub log_max_size_mb: u64,
    /// `[node] log_max_files` (`0` disables pruning).
    pub log_max_files: usize,
    /// `[node] status_interval_secs` (`0` disables periodic heartbeats).
    pub status_interval_secs: u64,
    /// `[node] log_produced_blocks` (`round` or `block`).
    pub log_produced_blocks: ProducedBlockLogMode,
    /// Resolved filesystem `fsync` durability policies for `[node]`, `[blocks]`, and `[ship]`.
    pub durability: NodeDurabilityConfig,
    /// `[storage] hot_row_cache_mb` (`0` = disabled).
    pub hot_row_cache_mb: u64,
    /// `[storage] hot_row_cache_max_entry_bytes` (default `65536`).
    pub hot_row_cache_max_entry_bytes: usize,
    /// `[storage] hot_row_cache_negative_pct` (`0..=50`, default `15`).
    pub hot_row_cache_negative_pct: u8,
    /// Resolved `[storage]` proactive disk free-space shutdown guard configuration.
    pub disk_guard: DiskGuardConfig,
    /// Resolved `[storage]` sealed-segment Linux page-cache eviction policy.
    pub sealed_page_cache: SealedPageCachePolicy,
}

impl ResolvedRunOptions {
    /// Extracts the resolved multi-format `[blocks]` and `[ship]` storage options for
    /// [`crate::node_runtime::NodeRuntime::start_with_producer_and_storage`].
    #[must_use]
    pub fn storage_config(&self) -> NodeStorageConfig {
        NodeStorageConfig {
            blocks_dir: self.blocks_dir.clone(),
            blocks_format: self.blocks_format.into(),
            blocks_stride: self.blocks_stride,
            blocks_max_retained_files: self.blocks_max_retained_files,
            blocks_archive_dir: self.blocks_archive_dir.clone(),
            blocks_spring_dir: self.blocks_spring_dir.clone(),
            genesis_block_log: self.genesis_block_log.clone(),
            genesis_peer_requires_tls: self.p2p_pq_tls,
            blocks_spring_retained_dir: self.blocks_spring_retained_dir.clone(),
            blocks_hybrid_cutoff_block: self.blocks_hybrid_cutoff_block,
            ship_format: self.ship_format.into(),
            ship_stride: self.ship_stride,
            ship_max_retained_files: self.ship_max_retained_files,
            ship_archive_dir: self.ship_archive_dir.clone(),
            ship_zlib_level: self.ship_zlib_level,
            ship_trace_history: self.ship_trace_history,
            ship_trace_history_debug_mode: self.ship_trace_history_debug_mode,
            ship_chain_state_history: self.ship_chain_state_history,
            ship_initial_state: self.ship_initial_state,
            ship_spring_dir: self.ship_spring_dir.clone(),
            ship_spring_retained_dir: self.ship_spring_retained_dir.clone(),
            ship_hybrid_cutoff_block: self.ship_hybrid_cutoff_block,
            ship_compaction_min_interval_secs: self.ship_compaction_min_interval_secs,
            ship_max_concurrent_reads: self.ship_max_concurrent_reads,
            ship_read_batch_max_blocks: self.ship_read_batch_max_blocks,
            ship_read_batch_max_bytes: self.ship_read_batch_max_bytes,
            ship_delete_state_history: self.ship_delete_state_history,
            legacy_v1_empty_default: false,
            reversible_wal_dir: self.reversible_wal_dir.clone(),
            reversible_max_in_memory_blocks: self.reversible_max_in_memory_blocks,
            reversible_max_resident_bytes: self.reversible_max_resident_bytes,
            light_proof_cache_blocks: self.light_proof_cache_blocks,
            allocator_trim_enabled: self.allocator_trim_enabled,
            mdbx_max_size_gb: self.mdbx_max_size_gb,
            mdbx_growth_step_mb: self.mdbx_growth_step_mb,
            snapshot_sort_memory_mb: self.snapshot_sort_memory_mb,
            snapshot_temp_dir: self.snapshot_temp_dir.clone(),
            durability: self.durability,
            hot_row_cache_mb: self.hot_row_cache_mb,
            hot_row_cache_max_entry_bytes: self.hot_row_cache_max_entry_bytes,
            hot_row_cache_negative_pct: self.hot_row_cache_negative_pct,
            disk_guard: self.disk_guard,
            sealed_page_cache: self.sealed_page_cache,
        }
    }

    /// Extracts the resolved [`LogConfig`] for initializing the process-wide `tracing` subscriber.
    #[must_use]
    pub fn log_config(&self) -> LogConfig {
        LogConfig {
            format: self.log_format,
            filter: self
                .cli_log_filter
                .clone()
                .or_else(|| self.toml_log_filter.clone()),
            file: self.log_file.clone(),
            rotation: self.log_rotation,
            max_size_mb: self.log_max_size_mb,
            max_files: self.log_max_files,
            status_interval_secs: self.status_interval_secs,
            produced_blocks: self.log_produced_blocks,
        }
    }
}

impl fmt::Debug for ResolvedRunOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedRunOptions")
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("genesis_json", &self.genesis_json)
            .field("genesis_finalizer_keys", &self.genesis_finalizer_keys)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("blocks_dir", &self.blocks_dir)
            .field("blocks_format", &self.blocks_format)
            .field("blocks_stride", &self.blocks_stride)
            .field("blocks_max_retained_files", &self.blocks_max_retained_files)
            .field("blocks_archive_dir", &self.blocks_archive_dir)
            .field("blocks_spring_dir", &self.blocks_spring_dir)
            .field("genesis_block_log", &self.genesis_block_log)
            .field(
                "blocks_spring_retained_dir",
                &self.blocks_spring_retained_dir,
            )
            .field(
                "blocks_hybrid_cutoff_block",
                &self.blocks_hybrid_cutoff_block,
            )
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("p2p_pq_tls", &self.p2p_pq_tls)
            .field("p2p_tls_cert", &self.p2p_tls_cert)
            .field("p2p_tls_key", &self.p2p_tls_key)
            .field("p2p_suppress_tx_gossip", &self.p2p_suppress_tx_gossip)
            .field("p2p_tx_isolated_peers", &self.p2p_tx_isolated_peers)
            .field("p2p_keepalive_interval_ms", &self.p2p_keepalive_interval_ms)
            .field(
                "p2p_max_messages_per_sec_per_peer",
                &self.p2p_max_messages_per_sec_per_peer,
            )
            .field("vote_threads", &self.vote_threads)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("ship_dir", &self.ship_dir)
            .field("ship_format", &self.ship_format)
            .field("ship_stride", &self.ship_stride)
            .field("ship_max_retained_files", &self.ship_max_retained_files)
            .field("ship_archive_dir", &self.ship_archive_dir)
            .field("ship_zlib_level", &self.ship_zlib_level)
            .field("ship_trace_history", &self.ship_trace_history)
            .field(
                "ship_trace_history_debug_mode",
                &self.ship_trace_history_debug_mode,
            )
            .field("ship_chain_state_history", &self.ship_chain_state_history)
            .field("ship_initial_state", &self.ship_initial_state)
            .field("ship_spring_dir", &self.ship_spring_dir)
            .field("ship_spring_retained_dir", &self.ship_spring_retained_dir)
            .field("ship_hybrid_cutoff_block", &self.ship_hybrid_cutoff_block)
            .field("monitor_listen", &self.monitor_listen)
            .field("deep_api", &self.deep_api)
            .field("wormdb", &self.wormdb)
            .field("ha_mesh", &self.ha_mesh)
            .field("state_commitment_hook", &self.state_commitment_hook)
            .field("finality_data_history", &self.finality_data_history)
            .field("ship_retain_blocks", &self.ship_retain_blocks)
            .field(
                "ship_compaction_min_interval_secs",
                &self.ship_compaction_min_interval_secs,
            )
            .field("ship_max_concurrent_reads", &self.ship_max_concurrent_reads)
            .field(
                "ship_read_batch_max_blocks",
                &self.ship_read_batch_max_blocks,
            )
            .field("ship_read_batch_max_bytes", &self.ship_read_batch_max_bytes)
            .field("ship_delete_state_history", &self.ship_delete_state_history)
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
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field(
                "producer_api_token",
                &self.producer_api_token.as_ref().map(|_| "<redacted>"),
            )
            .field("start_paused", &self.start_paused)
            .field("enable_stale_production", &self.enable_stale_production)
            .field(
                "producer_speculative_pending_writes",
                &self.producer_speculative_pending_writes,
            )
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("produce_block_offset_ms", &self.produce_block_offset_ms)
            .field(
                "production_pause_vote_timeout_ms",
                &self.production_pause_vote_timeout_ms,
            )
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .field("max_reversible_blocks", &self.max_reversible_blocks)
            .field(
                "block_exhausted_thresholds",
                &self.block_exhausted_thresholds,
            )
            .field("priority_lane", &self.priority_lane)
            .field("reversible_wal_dir", &self.reversible_wal_dir)
            .field(
                "reversible_max_in_memory_blocks",
                &self.reversible_max_in_memory_blocks,
            )
            .field(
                "reversible_max_resident_bytes",
                &self.reversible_max_resident_bytes,
            )
            .field("enable_account_queries", &self.enable_account_queries)
            .field("max_transaction_time_ms", &self.max_transaction_time_ms)
            .field("filter_lists", &self.filter_lists)
            .field("resource_greylist", &self.resource_greylist)
            .field("subjective_billing", &self.subjective_billing)
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .field("read_only_trx", &self.read_only_trx)
            .field("http_max_response_time_ms", &self.http_max_response_time_ms)
            .field("http_max_scanned_rows", &self.http_max_scanned_rows)
            .field("http_read_mode", &self.http_read_mode)
            .field(
                "http_read_view_concurrency",
                &self.http_read_view_concurrency,
            )
            .field("light_proof_cache_blocks", &self.light_proof_cache_blocks)
            .field("trx_retry", &self.trx_retry)
            .field("allocator_trim_enabled", &self.allocator_trim_enabled)
            .field("log_format", &self.log_format)
            .field("cli_log_filter", &self.cli_log_filter)
            .field("toml_log_filter", &self.toml_log_filter)
            .field("log_file", &self.log_file)
            .field("log_rotation", &self.log_rotation)
            .field("log_max_size_mb", &self.log_max_size_mb)
            .field("log_max_files", &self.log_max_files)
            .field("status_interval_secs", &self.status_interval_secs)
            .field("log_produced_blocks", &self.log_produced_blocks)
            .field("durability", &self.durability)
            .field("hot_row_cache_mb", &self.hot_row_cache_mb)
            .field(
                "hot_row_cache_max_entry_bytes",
                &self.hot_row_cache_max_entry_bytes,
            )
            .field(
                "hot_row_cache_negative_pct",
                &self.hot_row_cache_negative_pct,
            )
            .field("disk_guard", &self.disk_guard)
            .field("sealed_page_cache", &self.sealed_page_cache)
            .finish()
    }
}

/// Returns true for a validated plain legacy genesis and false for a Savanna extension.
fn check_legacy_spring_genesis_for_run(
    path: &Path,
    spec_path: &Path,
    explicit_chain_id: Option<&str>,
    registry: &crate::profile_registry::ProfileRegistry<'_>,
) -> Result<bool> {
    let json = fs::read_to_string(path)
        .with_context(|| format!("failed reading genesis.json from {}", path.display()))?;
    let document: serde_json::Value =
        serde_json::from_str(&json).context("invalid genesis.json schema")?;
    // Presence of the extension selects Savanna, including an empty object. The existing
    // Savanna resolver validates the section and its finalizers.
    if document.get("savanna").is_some() {
        return Ok(false);
    }
    let (spec, resolved_profile) = registry.load_and_resolve_spec(spec_path)?;
    if !resolved_profile.is_spring() {
        bail!(
            "plain legacy Spring genesis.json is only supported for the built-in 'spring' profile (got '{}')",
            resolved_profile.profile_id()
        );
    }
    let explicit_chain_id = explicit_chain_id
        .map(|id| {
            Checksum256::from_str(id).with_context(|| format!("invalid --chain-id hex '{id}'"))
        })
        .transpose()?;
    crate::genesis::resolve_legacy_spring_genesis(&json, &spec, explicit_chain_id)
        .with_context(|| format!("failed parsing genesis.json {}", path.display()))?;
    Ok(true)
}

/// Merges an optional TOML [`NodeConfigFile`] with explicit CLI overrides (`CLI > config > defaults`)
/// using the stock built-in Spring-only profile registry.
pub fn resolve_run_options(
    file: Option<NodeConfigFile>,
    cli: RunCliOverrides,
) -> Result<ResolvedRunOptions> {
    resolve_run_options_with_registry(
        file,
        cli,
        &crate::profile_registry::ProfileRegistry::builtin_spring_only(),
    )
}

/// Merges an optional TOML [`NodeConfigFile`] with explicit CLI overrides (`CLI > config > defaults`),
/// resolving any chain spec touched during validation strictly through `registry`.
pub fn resolve_run_options_with_registry(
    file: Option<NodeConfigFile>,
    cli: RunCliOverrides,
    registry: &crate::profile_registry::ProfileRegistry<'_>,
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
    let genesis_json = match cli.genesis_json.or(cfg.chain.genesis_json) {
        Some(path) => {
            if path.to_string_lossy().trim().is_empty() {
                bail!("genesis_json path must not be empty");
            }
            Some(path)
        }
        None => None,
    };
    let genesis_finalizer_keys = merge_trimmed_dedup(
        cfg.chain.genesis_finalizer_keys,
        cli.genesis_finalizer_keys,
        "genesis finalizer key",
    )?;
    if genesis_json.is_some() && snapshot.is_some() {
        bail!(
            "--genesis-json / [chain].genesis_json is mutually exclusive with --snapshot / [chain].snapshot"
        );
    }
    if genesis_json.is_some() && cli.reset_from_snapshot {
        bail!(
            "--genesis-json / [chain].genesis_json is mutually exclusive with --reset-from-snapshot"
        );
    }
    let snapshot_sha256 = cli.snapshot_sha256.or(cfg.chain.snapshot_sha256);
    if genesis_json.is_some() && snapshot_sha256.is_some() {
        bail!(
            "--snapshot-sha256 / [chain].snapshot_sha256 cannot be combined with --genesis-json / [chain].genesis_json"
        );
    }
    if !genesis_finalizer_keys.is_empty() && genesis_json.is_none() {
        bail!(
            "--finalizer-key / [chain].genesis_finalizer_keys requires --genesis-json / [chain].genesis_json"
        );
    }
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
    let p2p_suppress_tx_gossip = cli
        .p2p_suppress_tx_gossip
        .or(cfg.p2p.suppress_tx_gossip)
        .unwrap_or(false);
    let p2p_tx_isolated_peers = merge_trimmed_dedup(
        cfg.p2p.tx_isolated_peers,
        cli.p2p_tx_isolated_peers,
        "p2p tx_isolated_peer",
    )?;
    for entry in &p2p_tx_isolated_peers {
        parse_p2p_tx_isolated_peer(entry)?;
    }
    let signature_provider_file = cli
        .signature_provider_file
        .or(cfg.producer.signature_provider_file);
    let p2p_keepalive_interval_ms = cli
        .p2p_keepalive_interval_ms
        .or(cfg.p2p.keepalive_interval_ms)
        .unwrap_or(DEFAULT_P2P_KEEPALIVE_INTERVAL_MS);
    let p2p_max_messages_per_sec_per_peer = cli
        .p2p_max_messages_per_sec_per_peer
        .or(cfg.p2p.max_messages_per_sec_per_peer)
        .unwrap_or(DEFAULT_P2P_MAX_MESSAGES_PER_SEC_PER_PEER);
    let ha_mesh_enabled = cfg.ha_mesh.as_ref().is_some_and(|hm| hm.enabled);
    let is_producer_or_finalizer = !producer_names.is_empty()
        || !signature_providers.is_empty()
        || signature_provider_file.is_some()
        || ha_mesh_enabled;
    let default_vote_threads = if is_producer_or_finalizer {
        DEFAULT_VOTE_THREADS
    } else {
        DEFAULT_FOLLOWER_VOTE_THREADS
    };
    let vote_threads = cli
        .vote_threads
        .or(cfg.node.vote_threads)
        .unwrap_or(default_vote_threads);
    let admission_defaults = crate::p2p_admission::InboundAdmissionConfig::default();
    let p2p_inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
        max_peers_per_host: cfg
            .p2p
            .max_peers_per_host
            .unwrap_or(admission_defaults.max_peers_per_host),
        cooldown: cfg
            .p2p
            .misbehavior_cooldown_secs
            .map_or(admission_defaults.cooldown, Duration::from_secs),
        cooldown_max: cfg
            .p2p
            .misbehavior_cooldown_max_secs
            .map_or(admission_defaults.cooldown_max, Duration::from_secs),
        failed_trx_burst: cfg
            .p2p
            .failed_trx_budget_ms
            .map_or(admission_defaults.failed_trx_burst, Duration::from_millis),
        failed_trx_refill_per_sec: cfg.p2p.failed_trx_refill_ms_per_sec.map_or(
            admission_defaults.failed_trx_refill_per_sec,
            Duration::from_millis,
        ),
        ..admission_defaults
    };
    anyhow::ensure!(
        !p2p_inbound_admission.failed_trx_refill_per_sec.is_zero(),
        "p2p failed_trx_refill_ms_per_sec must be at least 1; set failed_trx_budget_ms = 0 to turn the limit off"
    );
    for (name, value) in [
        (
            "failed_trx_budget_ms",
            p2p_inbound_admission.failed_trx_burst,
        ),
        (
            "failed_trx_refill_ms_per_sec",
            p2p_inbound_admission.failed_trx_refill_per_sec,
        ),
    ] {
        anyhow::ensure!(
            value <= crate::p2p_admission::MAX_FAILED_TRX_BUDGET,
            "p2p {name} must not exceed {} (one hour)",
            crate::p2p_admission::MAX_FAILED_TRX_BUDGET.as_millis()
        );
    }
    anyhow::ensure!(
        p2p_inbound_admission.cooldown_max >= p2p_inbound_admission.cooldown,
        "p2p misbehavior_cooldown_max_secs must not be less than misbehavior_cooldown_secs"
    );
    anyhow::ensure!(
        p2p_inbound_admission.cooldown_max <= crate::p2p_admission::MAX_MISBEHAVIOR_COOLDOWN,
        "p2p misbehavior_cooldown_max_secs must not exceed {} (30 days)",
        crate::p2p_admission::MAX_MISBEHAVIOR_COOLDOWN.as_secs()
    );
    // Spring: "p2p-keepalive_interval-ms must be greater than 0".
    anyhow::ensure!(
        p2p_keepalive_interval_ms > 0,
        "p2p keepalive_interval_ms must be greater than 0"
    );

    let blocks_dir = non_empty_path(cli.blocks_dir.or(cfg.blocks.dir));
    let blocks_format = cli
        .blocks_format
        .or(cfg.blocks.format)
        .unwrap_or(ConfigStorageFormat::Auto);
    let blocks_stride = cli
        .blocks_stride
        .or(cfg.blocks.stride)
        .unwrap_or(DEFAULT_STORAGE_STRIDE);
    let blocks_max_retained_files = cli
        .blocks_max_retained_files
        .or(cfg.blocks.max_retained_files);
    let blocks_archive_dir = non_empty_path(cli.blocks_archive_dir.or(cfg.blocks.archive_dir));
    let blocks_spring_dir = non_empty_path(cli.blocks_spring_dir.or(cfg.blocks.spring_dir));
    let genesis_block_log = cli.genesis_block_log.or(cfg.blocks.genesis_block_log);
    select_genesis_archive_source(genesis_block_log.as_deref(), blocks_spring_dir.as_deref())?;
    let blocks_spring_retained_dir = non_empty_path(
        cli.blocks_spring_retained_dir
            .or(cfg.blocks.spring_retained_dir),
    );
    let blocks_hybrid_cutoff_block = cli
        .blocks_hybrid_cutoff_block
        .or(cfg.blocks.hybrid_cutoff_block);
    validate_hybrid_storage_options(
        "[blocks]",
        blocks_format,
        blocks_spring_dir.as_deref(),
        blocks_spring_retained_dir.as_deref(),
        blocks_hybrid_cutoff_block,
    )?;

    let ship_dir = non_empty_path(cli.ship_dir.or(cfg.ship.dir));
    let ship_format = cli
        .ship_format
        .or(cfg.ship.format)
        .unwrap_or(ConfigStorageFormat::Auto);
    let ship_stride = cli
        .ship_stride
        .or(cfg.ship.stride)
        .unwrap_or(DEFAULT_STORAGE_STRIDE);
    let ship_max_retained_files = cli.ship_max_retained_files.or(cfg.ship.max_retained_files);
    let ship_archive_dir = non_empty_path(cli.ship_archive_dir.or(cfg.ship.archive_dir));
    let ship_zlib_level = cli
        .ship_zlib_level
        .or(cfg.ship.zlib_level)
        .unwrap_or(DEFAULT_SHIP_ZLIB_LEVEL);
    anyhow::ensure!(
        ship_zlib_level <= u32::from(MAX_SPRING_ZLIB_LEVEL),
        "[ship].zlib_level ({ship_zlib_level}) must be in 0..={MAX_SPRING_ZLIB_LEVEL}"
    );
    let ship_trace_history = cli
        .ship_trace_history
        .or(cfg.ship.trace_history)
        .unwrap_or(true);
    let ship_trace_history_debug_mode = cli
        .ship_trace_history_debug_mode
        .or(cfg.ship.trace_history_debug_mode)
        .unwrap_or(false);
    let ship_chain_state_history = cli
        .ship_chain_state_history
        .or(cfg.ship.chain_state_history)
        .unwrap_or(true);
    let ship_initial_state = cli
        .ship_initial_state
        .or(cfg.ship.initial_state)
        .unwrap_or_default();
    let ship_spring_dir = non_empty_path(cli.ship_spring_dir.or(cfg.ship.spring_dir));
    let ship_spring_retained_dir = non_empty_path(
        cli.ship_spring_retained_dir
            .or(cfg.ship.spring_retained_dir),
    );
    let ship_hybrid_cutoff_block = cli
        .ship_hybrid_cutoff_block
        .or(cfg.ship.hybrid_cutoff_block);
    validate_hybrid_storage_options(
        "[ship]",
        ship_format,
        ship_spring_dir.as_deref(),
        ship_spring_retained_dir.as_deref(),
        ship_hybrid_cutoff_block,
    )?;

    let ship_retain_blocks = cli
        .ship_retain_blocks
        .or(cfg.ship.retain_blocks)
        .map(ShipRetainBlocks::to_raw)
        .unwrap_or_else(|| {
            if ship_dir.is_some() {
                0
            } else {
                DEFAULT_SHIP_ARCHIVE_CAPACITY
            }
        });
    if ship_dir.is_some() {
        anyhow::ensure!(
            ship_retain_blocks <= u32::MAX as usize,
            "[ship].retain_blocks ({ship_retain_blocks}) exceeds u32::MAX for on-disk SHiP archive"
        );
    }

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

    let deep_api = resolve_deep_api_config(cfg.deep_api, cli.deep_api_listen)?;
    let wormdb =
        resolve_wormdb_config(cfg.wormdb, cli.wormdb_endpoint, !producer_names.is_empty())?;
    let ha_mesh = match cfg.ha_mesh {
        Some(hm) if hm.enabled => {
            hm.validate()?;
            Some(hm)
        }
        _ => None,
    };
    let state_commitment_hook = cli
        .state_commitment_hook
        .or(cfg.node.state_commitment_hook)
        .unwrap_or(false);
    let reversible_wal_dir = non_empty_path(cfg.node.reversible_wal_dir);
    let reversible_max_in_memory_blocks = cfg
        .node
        .reversible_max_in_memory_blocks
        .unwrap_or(DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS);
    anyhow::ensure!(
        reversible_max_in_memory_blocks >= 1,
        "[node].reversible_max_in_memory_blocks must be >= 1"
    );
    let reversible_max_resident_bytes = cfg
        .node
        .reversible_max_resident_bytes
        .unwrap_or(DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES);
    // `0` (the default) means no byte cap; a non-zero cap is an opt-in bound that re-enables
    // the state layer's 4x live-overlay guard, so it must leave reasonable headroom.
    anyhow::ensure!(
        reversible_max_resident_bytes == 0
            || reversible_max_resident_bytes >= MIN_REVERSIBLE_MAX_RESIDENT_BYTES,
        "[node].reversible_max_resident_bytes ({reversible_max_resident_bytes}) must be 0 (no byte cap) or >= {MIN_REVERSIBLE_MAX_RESIDENT_BYTES}"
    );
    let max_reversible_blocks = cfg
        .producer
        .max_reversible_blocks
        .unwrap_or(crate::producer::DEFAULT_MAX_REVERSIBLE_BLOCKS);
    // Spring's defaults. Its range check of the CPU threshold needs the chain's block interval,
    // so it runs at startup, against the chain spec.
    let spring_thresholds = antelope_chain::BlockExhaustedThresholds::SPRING_DEFAULT;
    let block_exhausted_thresholds = antelope_chain::BlockExhaustedThresholds {
        max_block_cpu_usage_threshold_us: cfg
            .producer
            .max_block_cpu_usage_threshold_us
            .unwrap_or(spring_thresholds.max_block_cpu_usage_threshold_us),
        max_block_net_usage_threshold_bytes: cfg
            .producer
            .max_block_net_usage_threshold_bytes
            .unwrap_or(spring_thresholds.max_block_net_usage_threshold_bytes),
    };
    let priority_lane = cfg
        .producer
        .priority_lane
        .as_ref()
        .map(PriorityLaneConfigSection::resolve)
        .transpose()?;
    let ship_max_concurrent_reads = cli
        .ship_max_concurrent_reads
        .or(cfg.ship.max_concurrent_reads)
        .unwrap_or(DEFAULT_SHIP_MAX_CONCURRENT_READS);
    let ship_read_batch_max_blocks = cli
        .ship_read_batch_max_blocks
        .or(cfg.ship.read_batch_max_blocks)
        .unwrap_or(DEFAULT_SHIP_READ_BATCH_MAX_BLOCKS);
    anyhow::ensure!(
        ship_read_batch_max_blocks >= 1,
        "[ship].read_batch_max_blocks must be >= 1"
    );
    let ship_read_batch_max_bytes = cli
        .ship_read_batch_max_bytes
        .or(cfg.ship.read_batch_max_bytes)
        .unwrap_or(DEFAULT_SHIP_READ_BATCH_MAX_BYTES);
    anyhow::ensure!(
        ship_read_batch_max_bytes >= 1,
        "[ship].read_batch_max_bytes must be >= 1"
    );

    // PRR-012: Spring `max-transaction-time` and `read-only-threads` resolution.
    let max_transaction_time_ms = cli
        .max_transaction_time_ms
        .or(cfg.producer.max_transaction_time_ms)
        .unwrap_or(crate::trx_time_limits::DEFAULT_MAX_TRANSACTION_TIME_MS);
    crate::trx_time_limits::validate_max_transaction_time_ms(max_transaction_time_ms)
        .map_err(|e| anyhow::anyhow!("[producer] max_transaction_time_ms: {e}"))?;
    // PRR-045: Spring `abi-serializer-max-time-ms`.
    let abi_serializer_max_time_ms = cli
        .abi_serializer_max_time_ms
        .or(cfg.chain.abi_serializer_max_time_ms)
        .unwrap_or(crate::http_api::DEFAULT_ABI_SERIALIZER_MAX_TIME_MS);
    anyhow::ensure!(
        abi_serializer_max_time_ms >= 1,
        "[chain] abi_serializer_max_time_ms must be >= 1 (got {abi_serializer_max_time_ms})"
    );
    let http_listen = cli.http_listen.or(cfg.http.listen);
    let enable_admin_snapshot_api = cli
        .enable_admin_snapshot_api
        .or(cfg.http.enable_admin_snapshot_api)
        .unwrap_or(false);
    let enable_producer_api = cli
        .enable_producer_api
        .or(cfg.http.enable_producer_api)
        .unwrap_or(false);
    let allow_remote_producer_api = cli
        .allow_remote_producer_api
        .or(cfg.http.allow_remote_producer_api)
        .unwrap_or(false);
    let producer_api_token = cli.producer_api_token.or(cfg.http.producer_api_token);
    if let Some(ref token) = producer_api_token
        && (token.is_empty() || token.chars().any(char::is_whitespace))
    {
        bail!("[http] producer_api_token must not be empty or contain whitespace");
    }
    if (enable_producer_api || enable_admin_snapshot_api)
        && let Some(addr) = http_listen
        && !addr.ip().to_canonical().is_loopback()
        && !allow_remote_producer_api
    {
        let flag_name = if enable_producer_api && enable_admin_snapshot_api {
            "enable_producer_api = true / enable_admin_snapshot_api = true"
        } else if enable_producer_api {
            "enable_producer_api = true"
        } else {
            "enable_admin_snapshot_api = true"
        };
        bail!(
            "refusing to start with {flag_name} on non-loopback http_listen {addr}: \
             bind [http].listen to a loopback address (127.0.0.1 / [::1]) or explicitly set \
             [http].allow_remote_producer_api = true (--allow-remote-producer-api); configure \
             [http].producer_api_token (or {PRODUCER_API_TOKEN_ENV}) for defense-in-depth behind \
             reverse proxies"
        );
    }

    let parse_name_list = |field: &'static str,
                           node_items: &[String],
                           prod_items: &[String],
                           cli_items: &[String]|
     -> Result<BTreeSet<Name>> {
        let mut out = BTreeSet::new();
        for raw in node_items.iter().chain(prod_items).chain(cli_items) {
            out.insert(parse_filter_name(field, raw).map_err(|e| anyhow::anyhow!("{e}"))?);
        }
        Ok(out)
    };
    let mut action_blacklist = BTreeSet::new();
    for raw in cfg
        .node
        .action_blacklist
        .iter()
        .chain(&cfg.producer.action_blacklist)
        .chain(&cli.action_blacklist)
    {
        action_blacklist
            .insert(parse_action_blacklist_entry(raw).map_err(|e| anyhow::anyhow!("{e}"))?);
    }
    let mut key_blacklist = BTreeSet::new();
    for raw in cfg
        .node
        .key_blacklist
        .iter()
        .chain(&cfg.producer.key_blacklist)
        .chain(&cli.key_blacklist)
    {
        key_blacklist.insert(parse_filter_public_key(raw).map_err(|e| anyhow::anyhow!("{e}"))?);
    }
    let filter_lists = TransactionFilterLists {
        actor_whitelist: parse_name_list(
            "actor_whitelist",
            &cfg.node.actor_whitelist,
            &cfg.producer.actor_whitelist,
            &cli.actor_whitelist,
        )?,
        actor_blacklist: parse_name_list(
            "actor_blacklist",
            &cfg.node.actor_blacklist,
            &cfg.producer.actor_blacklist,
            &cli.actor_blacklist,
        )?,
        contract_whitelist: parse_name_list(
            "contract_whitelist",
            &cfg.node.contract_whitelist,
            &cfg.producer.contract_whitelist,
            &cli.contract_whitelist,
        )?,
        contract_blacklist: parse_name_list(
            "contract_blacklist",
            &cfg.node.contract_blacklist,
            &cfg.producer.contract_blacklist,
            &cli.contract_blacklist,
        )?,
        action_blacklist,
        key_blacklist,
    };
    filter_lists
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid filter list configuration: {e}"))?;
    let greylist_accounts = parse_name_list(
        "resource_greylist",
        &cfg.node.resource_greylist,
        &cfg.producer.resource_greylist,
        &cli.resource_greylist,
    )?;
    let greylist_limit = cli
        .greylist_limit
        .or(cfg.producer.greylist_limit)
        .or(cfg.node.greylist_limit)
        .unwrap_or(DEFAULT_GREYLIST_LIMIT);
    let resource_greylist = ResourceGreylist::new(greylist_accounts, greylist_limit)
        .map_err(|e| anyhow::anyhow!("invalid resource greylist configuration: {e}"))?;
    let subjective_exempt_accounts = parse_name_list(
        "disable_subjective_account_billing",
        &cfg.node.disable_subjective_account_billing,
        &cfg.producer.disable_subjective_account_billing,
        &cli.disable_subjective_account_billing,
    )?;
    let subjective_billing = SubjectiveBillingConfig {
        disable_subjective_billing: cli
            .disable_subjective_billing
            .or(cfg.producer.disable_subjective_billing)
            .or(cfg.node.disable_subjective_billing)
            .unwrap_or(DEFAULT_DISABLE_SUBJECTIVE_BILLING),
        disable_subjective_api_billing: cli
            .disable_subjective_api_billing
            .or(cfg.producer.disable_subjective_api_billing)
            .or(cfg.node.disable_subjective_api_billing)
            .unwrap_or(DEFAULT_DISABLE_SUBJECTIVE_API_BILLING),
        disable_subjective_p2p_billing: cli
            .disable_subjective_p2p_billing
            .or(cfg.producer.disable_subjective_p2p_billing)
            .or(cfg.node.disable_subjective_p2p_billing)
            .unwrap_or(DEFAULT_DISABLE_SUBJECTIVE_P2P_BILLING),
        disable_subjective_account_billing: subjective_exempt_accounts,
        subjective_cpu_leeway_us: cli
            .subjective_cpu_leeway_us
            .or(cfg.producer.subjective_cpu_leeway_us)
            .or(cfg.node.subjective_cpu_leeway_us)
            .unwrap_or(DEFAULT_SUBJECTIVE_CPU_LEEWAY_US),
        subjective_account_max_failures: cli
            .subjective_account_max_failures
            .or(cfg.producer.subjective_account_max_failures)
            .or(cfg.node.subjective_account_max_failures)
            .unwrap_or(DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES),
        subjective_account_max_failures_window_size: cli
            .subjective_account_max_failures_window_size
            .or(cfg.producer.subjective_account_max_failures_window_size)
            .or(cfg.node.subjective_account_max_failures_window_size)
            .unwrap_or(DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES_WINDOW_SIZE),
        subjective_account_decay_time_minutes: cli
            .subjective_account_decay_time_minutes
            .or(cfg.producer.subjective_account_decay_time_minutes)
            .or(cfg.node.subjective_account_decay_time_minutes)
            .unwrap_or(DEFAULT_SUBJECTIVE_ACCOUNT_DECAY_TIME_MINUTES),
    };
    subjective_billing
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid subjective billing configuration: {e}"))?;
    let read_only_defaults = crate::trx_time_limits::ReadOnlyTrxOptions::default();
    let read_only_trx = crate::trx_time_limits::ReadOnlyTrxOptions {
        threads: cli.read_only_threads.or(cfg.http.read_only_threads),
        write_window_time_us: cli
            .read_only_write_window_time_us
            .or(cfg.http.read_only_write_window_time_us)
            .unwrap_or(read_only_defaults.write_window_time_us),
        read_window_time_us: cli
            .read_only_read_window_time_us
            .or(cfg.http.read_only_read_window_time_us)
            .unwrap_or(read_only_defaults.read_window_time_us),
    }
    .resolve(http_listen.is_some(), !producer_names.is_empty())
    .map_err(|e| anyhow::anyhow!("[http] {e}"))?;
    // PRR-045: Spring `http-max-response-time-ms` and the whole-scope scan cap.
    let http_max_response_time_ms = cli
        .http_max_response_time_ms
        .or(cfg.http.max_response_time_ms)
        .unwrap_or(crate::http_api::DEFAULT_HTTP_MAX_RESPONSE_TIME_MS);
    crate::http_api::validate_http_max_response_time_ms(http_max_response_time_ms)
        .map_err(|e| anyhow::anyhow!("[http] max_response_time_ms: {e}"))?;
    let http_max_scanned_rows = cli
        .http_max_scanned_rows
        .or(cfg.http.max_scanned_rows)
        .unwrap_or(crate::http_api::DEFAULT_HTTP_MAX_SCANNED_ROWS);
    anyhow::ensure!(
        http_max_scanned_rows >= 1,
        "[http] max_scanned_rows must be >= 1 (got {http_max_scanned_rows})"
    );
    // PRR-045 phase 2: the finalized read view of `read_mode = irreversible`.
    let http_read_mode = cli
        .http_read_mode
        .or(cfg.http.read_mode)
        .unwrap_or_default();
    let http_read_view_concurrency = cfg
        .http
        .read_view_concurrency
        .unwrap_or(crate::read_view::DEFAULT_READ_VIEW_CONCURRENCY);
    crate::read_view::validate_read_view_concurrency(http_read_view_concurrency)
        .map_err(|e| anyhow::anyhow!("[http] {e}"))?;
    let light_proof_cache_blocks = cli
        .light_proof_cache_blocks
        .or(cfg.http.light_proof_cache_blocks)
        .unwrap_or(DEFAULT_LIGHT_PROOF_CACHE_BLOCKS);
    anyhow::ensure!(
        light_proof_cache_blocks <= MAX_LIGHT_PROOF_CACHE_BLOCKS,
        "[http] light_proof_cache_blocks ({light_proof_cache_blocks}) must be in 0..={MAX_LIGHT_PROOF_CACHE_BLOCKS}"
    );
    anyhow::ensure!(
        !(light_proof_cache_blocks == 0 && cfg.light_webtransport.is_some()),
        "[light_webtransport] cannot be enabled when [http] light_proof_cache_blocks = 0"
    );
    let trx_retry = crate::trx_retry::TrxRetryConfig::resolve(
        cli.transaction_retry_max_storage_size_gb
            .or(cfg.http.transaction_retry_max_storage_size_gb)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_MAX_STORAGE_SIZE_GB),
        cli.transaction_retry_interval_sec
            .or(cfg.http.transaction_retry_interval_sec)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_INTERVAL_SEC),
        cli.transaction_retry_max_expiration_sec
            .or(cfg.http.transaction_retry_max_expiration_sec)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_MAX_EXPIRATION_SEC),
        cli.transaction_retry_included_stall_timeout_sec
            .or(cfg.http.transaction_retry_included_stall_timeout_sec)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC),
        cli.transaction_retry_max_waiters
            .or(cfg.http.transaction_retry_max_waiters)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_MAX_WAITERS),
        cli.transaction_retry_max_waiters_per_ip
            .or(cfg.http.transaction_retry_max_waiters_per_ip)
            .unwrap_or(crate::trx_retry::DEFAULT_TRX_RETRY_MAX_WAITERS_PER_IP),
        !producer_names.is_empty(),
        http_read_mode,
    )
    .map_err(|e| anyhow::anyhow!("[http] {e}"))?;
    let allocator_trim_enabled = cli
        .allocator_trim_enabled
        .or(cfg.node.allocator_trim_enabled)
        .unwrap_or(false);

    let chain_id = cli.chain_id.or(cfg.chain.chain_id);
    let plain_genesis = match &genesis_json {
        Some(path) if genesis_finalizer_keys.is_empty() => {
            check_legacy_spring_genesis_for_run(path, &spec, chain_id.as_deref(), registry)?
        }
        _ => false,
    };
    anyhow::ensure!(
        genesis_block_log.is_none() || plain_genesis,
        "--genesis-block-log / [blocks].genesis_block_log requires a plain Spring genesis without Savanna finalizer keys"
    );

    let node_cadence = cli
        .durability
        .or(cfg.node.durability)
        .unwrap_or(DurabilityCadence::Strict);
    let node_sync_interval_blocks = cli.sync_interval_blocks.or(cfg.node.sync_interval_blocks);
    let node_sync_interval_ms = cli.sync_interval_ms.or(cfg.node.sync_interval_ms);
    let node_durability = DurabilityPolicy::resolve(
        "[node]",
        node_cadence,
        node_sync_interval_blocks,
        node_sync_interval_ms,
    )?;
    let resolve_store_cadence = |cli_store: Option<DurabilityCadence>,
                                 toml_store: Option<DurabilityCadence>|
     -> DurabilityCadence {
        if let Some(c) = cli_store {
            return c;
        }
        if let Some(cli_n) = cli.durability {
            // An explicit CLI `--durability` flag tightens any weaker TOML per-store override
            // cleanly while keeping any stricter TOML override intact.
            return match toml_store {
                Some(toml_s) if toml_s.strength() >= cli_n.strength() => toml_s,
                _ => cli_n,
            };
        }
        toml_store.unwrap_or(node_cadence)
    };
    let blocks_cadence = resolve_store_cadence(cli.blocks_durability, cfg.blocks.durability);
    let blocks_durability = DurabilityPolicy::resolve(
        "[blocks]",
        blocks_cadence,
        cfg.blocks
            .sync_interval_blocks
            .or(node_sync_interval_blocks),
        cfg.blocks.sync_interval_ms.or(node_sync_interval_ms),
    )?;
    let ship_cadence = resolve_store_cadence(cli.ship_durability, cfg.ship.durability);
    let ship_durability = DurabilityPolicy::resolve(
        "[ship]",
        ship_cadence,
        cfg.ship.sync_interval_blocks.or(node_sync_interval_blocks),
        cfg.ship.sync_interval_ms.or(node_sync_interval_ms),
    )?;
    let durability = NodeDurabilityConfig {
        node: node_durability,
        blocks: blocks_durability,
        ship: ship_durability,
    };
    durability.validate()?;

    let hot_row_cache_mb = cli
        .hot_row_cache_mb
        .or(cfg.storage.hot_row_cache_mb)
        .unwrap_or(DEFAULT_HOT_ROW_CACHE_MB);
    let hot_row_cache_max_entry_bytes = cli
        .hot_row_cache_max_entry_bytes
        .or(cfg.storage.hot_row_cache_max_entry_bytes)
        .unwrap_or(DEFAULT_L1_MAX_ENTRY_BYTES);
    let hot_row_cache_negative_pct = cli
        .hot_row_cache_negative_pct
        .or(cfg.storage.hot_row_cache_negative_pct)
        .unwrap_or(DEFAULT_L1_NEGATIVE_PCT);
    let _ = validate_l1_cache_options(
        hot_row_cache_mb,
        hot_row_cache_max_entry_bytes,
        hot_row_cache_negative_pct,
    )?;
    ensure_l1_cache_not_enabled_on_producer(hot_row_cache_mb, is_producer_or_finalizer)?;

    let normalize_zero = |v: f64| if v == 0.0 { 0.0 } else { v };
    let disk_guard = DiskGuardConfig {
        max_disk_usage_pct: normalize_zero(
            cli.max_disk_usage_pct
                .or(cfg.storage.max_disk_usage_pct)
                .unwrap_or(DEFAULT_MAX_DISK_USAGE_PCT),
        ),
        min_free_disk_gb: normalize_zero(
            cli.min_free_disk_gb
                .or(cfg.storage.min_free_disk_gb)
                .unwrap_or(DEFAULT_MIN_FREE_DISK_GB),
        ),
        check_interval_secs: cli
            .disk_check_interval_secs
            .or(cfg.storage.disk_check_interval_secs)
            .unwrap_or(DEFAULT_DISK_CHECK_INTERVAL_SECS),
    };
    disk_guard.validate()?;

    let keep_recent_page_cache_bytes = cfg
        .storage
        .keep_recent_page_cache_bytes
        .unwrap_or(DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES);
    if keep_recent_page_cache_bytes < MIN_KEEP_RECENT_PAGE_CACHE_BYTES {
        anyhow::bail!(
            "[storage].keep_recent_page_cache_bytes must be >= {MIN_KEEP_RECENT_PAGE_CACHE_BYTES} \
             (1 MiB); got {keep_recent_page_cache_bytes}"
        );
    }
    let sealed_page_cache = SealedPageCachePolicy {
        evict_sealed_page_cache: cfg
            .storage
            .evict_sealed_page_cache
            .unwrap_or(DEFAULT_EVICT_SEALED_PAGE_CACHE),
        keep_recent_sealed_segments: cfg
            .storage
            .keep_recent_sealed_segments
            .unwrap_or(DEFAULT_KEEP_RECENT_SEALED_SEGMENTS),
        keep_recent_page_cache_bytes,
    };

    cfg.topology.validate()?;
    let bp = crate::bp_peering::BpOptions {
        mode: cfg.p2p.bp_auth_mode,
        listen: cfg.p2p.bp_listen,
        peering: cfg.p2p.bp_peering,
    };
    bp.validate(cfg.p2p.listen)?;
    Ok(ResolvedRunOptions {
        bp,
        topology: cfg.topology,
        spec,
        chain_id,
        snapshot,
        genesis_json,
        genesis_finalizer_keys,
        reset_from_snapshot: cli.reset_from_snapshot,
        snapshot_sha256,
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
        mdbx_max_size_gb: {
            let max_gb = cfg
                .node
                .mdbx_max_size_gb
                .unwrap_or(DEFAULT_MDBX_MAX_SIZE_GB);
            let grow_mb = cfg
                .node
                .mdbx_growth_step_mb
                .unwrap_or(DEFAULT_MDBX_GROWTH_STEP_MB);
            let _ = validate_mdbx_geometry_mb(max_gb, grow_mb)?;
            max_gb
        },
        mdbx_growth_step_mb: cfg
            .node
            .mdbx_growth_step_mb
            .unwrap_or(DEFAULT_MDBX_GROWTH_STEP_MB),
        snapshot_sort_memory_mb: {
            let mem_mb = cli
                .snapshot_sort_memory_mb
                .or(cfg.node.snapshot_sort_memory_mb)
                .unwrap_or(DEFAULT_SNAPSHOT_SORT_MEMORY_MB);
            let _ = validate_snapshot_sort_memory_mb(mem_mb)?;
            mem_mb
        },
        snapshot_temp_dir: non_empty_path(cfg.node.snapshot_temp_dir),
        blocks_dir,
        blocks_format,
        blocks_stride,
        blocks_max_retained_files,
        blocks_archive_dir,
        blocks_spring_dir,
        genesis_block_log,
        blocks_spring_retained_dir,
        blocks_hybrid_cutoff_block,
        engine: cli
            .engine
            .or(cfg.node.engine)
            .unwrap_or(ConfigEngine::Winch),
        p2p_listen: cli.p2p_listen.or(cfg.p2p.listen),
        p2p_peers,
        p2p_pq_tls,
        p2p_tls_cert,
        p2p_tls_key,
        p2p_suppress_tx_gossip,
        p2p_tx_isolated_peers,
        p2p_keepalive_interval_ms,
        p2p_max_messages_per_sec_per_peer,
        p2p_inbound_admission,
        vote_threads,
        http_listen,
        ship_listen: cli.ship_listen.or(cfg.ship.listen),
        ship_dir,
        ship_format,
        ship_stride,
        ship_max_retained_files,
        ship_archive_dir,
        ship_zlib_level,
        ship_trace_history,
        ship_trace_history_debug_mode,
        ship_chain_state_history,
        ship_initial_state,
        ship_spring_dir,
        ship_spring_retained_dir,
        ship_hybrid_cutoff_block,
        monitor_listen: cli.monitor_listen.or(cfg.monitor.listen),
        deep_api,
        wormdb,
        state_commitment_hook,
        finality_data_history: cli
            .finality_data_history
            .or(cfg.ship.finality_data_history)
            .unwrap_or(true),
        ship_retain_blocks,
        ship_compaction_min_interval_secs: cli
            .ship_compaction_min_interval_secs
            .or(cfg.ship.compaction_min_interval_secs)
            .unwrap_or(DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS),
        ship_max_concurrent_reads,
        ship_read_batch_max_blocks,
        ship_read_batch_max_bytes,
        ship_delete_state_history: cli.delete_state_history,
        snapshot_dir: cli.snapshot_dir.or(cfg.snapshots.dir),
        snapshot_interval_blocks: cli
            .snapshot_interval_blocks
            .or(cfg.snapshots.interval_blocks),
        enable_admin_snapshot_api,
        timeout_secs,
        max_frame_bytes,
        sync_batch_size,
        contracts_console: cli
            .contracts_console
            .or(cfg.node.contracts_console)
            .unwrap_or(false),
        producer_names,
        signature_providers,
        signature_provider_file,
        safety_file: cli.safety_file.or(cfg.producer.safety_file),
        allow_non_durable_safety_store: cli
            .allow_non_durable_safety_store
            .or(cfg.producer.allow_non_durable_safety_store)
            .unwrap_or(false),
        enable_producer_api,
        allow_remote_producer_api,
        producer_api_token,
        start_paused: cli
            .start_paused
            .or(cfg.producer.start_paused)
            .unwrap_or(false),
        enable_stale_production: cli
            .enable_stale_production
            .or(cfg.producer.enable_stale_production)
            .unwrap_or(false),
        producer_speculative_pending_writes: cli
            .producer_speculative_pending_writes
            .or(cfg.producer.speculative_pending_writes)
            .unwrap_or(false),
        max_mempool_trxs: cli
            .max_mempool_trxs
            .or(cfg.producer.max_mempool_trxs)
            .unwrap_or(DEFAULT_MAX_MEMPOOL_TRXS),
        produce_block_offset_ms: cli
            .produce_block_offset_ms
            .or(cfg.producer.produce_block_offset_ms)
            .unwrap_or(crate::producer::DEFAULT_PRODUCE_BLOCK_OFFSET_MS),
        production_pause_vote_timeout_ms: cli
            .production_pause_vote_timeout_ms
            .or(cfg.producer.production_pause_vote_timeout_ms)
            .unwrap_or(crate::producer::DEFAULT_PRODUCTION_PAUSE_VOTE_TIMEOUT_MS),
        cpu_effort_percent,
        produce_time_offset_us,
        last_block_time_offset_us,
        max_reversible_blocks,
        block_exhausted_thresholds,
        priority_lane,
        reversible_wal_dir,
        reversible_max_in_memory_blocks,
        reversible_max_resident_bytes,
        ha_mesh,
        enable_account_queries: cli
            .enable_account_queries
            .or(cfg.http.enable_account_queries)
            .unwrap_or(false),
        max_transaction_time_ms,
        filter_lists,
        resource_greylist,
        subjective_billing,
        abi_serializer_max_time_ms,
        read_only_trx,
        http_max_response_time_ms,
        http_max_scanned_rows,
        http_read_mode,
        http_read_view_concurrency,
        light_webtransport: cfg.light_webtransport,
        light_stream_allowed_origin: cfg.http.light_stream_allowed_origin,
        light_proof_cache_blocks,
        trx_retry,
        allocator_trim_enabled,
        log_format: {
            cli.log_format
                .or(cfg.node.log_format)
                .unwrap_or(LogFormat::Compact)
        },
        cli_log_filter: cli
            .log_filter
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        toml_log_filter: cfg
            .node
            .log_filter
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        log_file: non_empty_path(cli.log_file.or(cfg.node.log_file)),
        log_rotation: cli
            .log_rotation
            .or(cfg.node.log_rotation)
            .unwrap_or(LogRotation::Daily),
        log_max_size_mb: cli
            .log_max_size_mb
            .or(cfg.node.log_max_size_mb)
            .unwrap_or(DEFAULT_LOG_MAX_SIZE_MB),
        log_max_files: cli
            .log_max_files
            .or(cfg.node.log_max_files)
            .unwrap_or(DEFAULT_LOG_MAX_FILES),
        status_interval_secs: cli
            .status_interval_secs
            .or(cfg.node.status_interval_secs)
            .unwrap_or(DEFAULT_STATUS_INTERVAL_SECS),
        log_produced_blocks: {
            let resolved_fmt = cli
                .log_format
                .or(cfg.node.log_format)
                .unwrap_or(LogFormat::Compact);
            cli.log_produced_blocks
                .or(cfg.node.log_produced_blocks)
                .unwrap_or_else(|| ProducedBlockLogMode::default_for(resolved_fmt))
        },
        durability,
        hot_row_cache_mb,
        hot_row_cache_max_entry_bytes,
        hot_row_cache_negative_pct,
        disk_guard,
        sealed_page_cache,
    })
}

fn non_empty_path(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| !p.as_os_str().is_empty())
}

fn validate_hybrid_storage_options(
    section: &str,
    format: ConfigStorageFormat,
    spring_dir: Option<&Path>,
    spring_retained_dir: Option<&Path>,
    hybrid_cutoff_block: Option<u32>,
) -> Result<()> {
    if hybrid_cutoff_block == Some(0) {
        bail!("{section}.hybrid_cutoff_block must be >= 1");
    }
    let explicitly_non_hybrid = matches!(
        format,
        ConfigStorageFormat::NativeV1 | ConfigStorageFormat::NativeV2 | ConfigStorageFormat::Spring
    );
    if explicitly_non_hybrid {
        if spring_dir.is_some() {
            bail!("{section}.spring_dir is only valid when format = \"hybrid\" (got \"{format}\")");
        }
        if spring_retained_dir.is_some() {
            bail!(
                "{section}.spring_retained_dir is only valid when format = \"hybrid\" (got \"{format}\")"
            );
        }
        if hybrid_cutoff_block.is_some() {
            bail!(
                "{section}.hybrid_cutoff_block is only valid when format = \"hybrid\" (got \"{format}\")"
            );
        }
    }
    Ok(())
}

fn resolve_deep_api_config(
    sec: DeepApiConfigSection,
    cli_listen: Option<SocketAddr>,
) -> Result<Option<DeepApiRuntimeConfig>> {
    if let Some(ref tok) = sec.auth_token
        && tok.is_empty()
    {
        bail!("[deep_api].auth_token cannot be an empty string (omit to disable auth)");
    }
    let Some(listen_addr) = cli_listen.or(sec.listen) else {
        return Ok(None);
    };

    let max_clients = sec.max_clients.unwrap_or(DEFAULT_DEEP_MAX_CLIENTS);
    anyhow::ensure!(max_clients >= 1, "[deep_api].max_clients must be >= 1");

    let max_frame_bytes = sec.max_frame_bytes.unwrap_or(DEFAULT_DEEP_MAX_FRAME_BYTES);
    anyhow::ensure!(
        max_frame_bytes >= 1,
        "[deep_api].max_frame_bytes must be >= 1"
    );

    let retain_blocks = sec.retain_blocks.unwrap_or(DEFAULT_DEEP_ARCHIVE_CAPACITY);
    anyhow::ensure!(retain_blocks >= 1, "[deep_api].retain_blocks must be >= 1");

    let io_timeout_secs = sec.io_timeout_secs.unwrap_or(DEFAULT_DEEP_IO_TIMEOUT_SECS);
    anyhow::ensure!(
        io_timeout_secs >= 1,
        "[deep_api].io_timeout_secs must be >= 1"
    );

    let max_scan_limit = sec.max_scan_limit.unwrap_or(DEFAULT_DEEP_MAX_SCAN_LIMIT);
    anyhow::ensure!(
        max_scan_limit >= 1,
        "[deep_api].max_scan_limit must be >= 1"
    );

    let allow_unauthenticated_remote = sec.allow_unauthenticated_remote.unwrap_or(false);
    if let Err(msg) = check_deep_api_exposure(
        listen_addr,
        sec.auth_token.is_some(),
        allow_unauthenticated_remote,
    ) {
        bail!("{msg}");
    }

    let scan_slots = match sec.scan_slots {
        None => ScanSlotPolicy::default(),
        Some(names) => parse_deep_scan_slots(&names)?,
    };

    let server = DeepApiConfig {
        listen_addr,
        auth_token: sec.auth_token,
        max_frame_bytes,
        max_clients,
        io_timeout: Duration::from_secs(io_timeout_secs),
        send_queue_capacity: DEFAULT_DEEP_SEND_QUEUE_CAPACITY,
        max_scan_limit,
        scan_page_max_bytes: sec.scan_page_max_bytes,
        scan_slots,
        max_buffered_bytes_per_client: sec.max_buffered_bytes_per_client,
        max_total_buffered_bytes: sec.max_total_buffered_bytes,
        allow_unauthenticated_remote,
        // Set from `[chain] abi_serializer_max_time_ms` when the runtime binds the server.
        abi_serializer_max_time_ms: Some(crate::http_api::DEFAULT_ABI_SERIALIZER_MAX_TIME_MS),
        slot_map: antelope_state::SlotMap::spring(),
    };

    let scan_page_max_bytes = server.effective_scan_page_max_bytes();
    anyhow::ensure!(
        (1..=max_frame_bytes).contains(&scan_page_max_bytes),
        "[deep_api].scan_page_max_bytes ({scan_page_max_bytes}) must be in 1..=max_frame_bytes ({max_frame_bytes})"
    );
    let per_client = server.effective_max_buffered_bytes_per_client();
    anyhow::ensure!(
        per_client >= scan_page_max_bytes,
        "[deep_api].max_buffered_bytes_per_client ({per_client}) must be >= scan_page_max_bytes ({scan_page_max_bytes})"
    );
    let total = server.effective_max_total_buffered_bytes();
    anyhow::ensure!(
        total >= max_frame_bytes && u32::try_from(total).is_ok(),
        "[deep_api].max_total_buffered_bytes ({total}) must be >= max_frame_bytes ({max_frame_bytes}) and <= {}",
        u32::MAX
    );

    Ok(Some(DeepApiRuntimeConfig {
        server,
        retain_blocks,
    }))
}

/// Parses `[deep_api].scan_slots`: storage table names (or SHiP table aliases), or `"*"` alone.
fn parse_deep_scan_slots(names: &[String]) -> Result<ScanSlotPolicy> {
    if names.iter().any(|n| n.trim() == "*") {
        anyhow::ensure!(
            names.len() == 1,
            "[deep_api].scan_slots: \"*\" must be the only entry"
        );
        return Ok(ScanSlotPolicy::All);
    }
    let mut slots = Vec::with_capacity(names.len());
    for raw in names {
        let norm = raw.trim().to_ascii_lowercase();
        let by_name = StorageSlot::ALL
            .iter()
            .copied()
            .find(|slot| slot.table_name() == norm);
        let by_ship_alias = || {
            ChainbaseTable::ALL
                .iter()
                .find(|t| t.ship_table_name() == Some(norm.as_str()))
                .map(|t| StorageSlot::from_chainbase_table(*t))
        };
        let Some(slot) = by_name.or_else(by_ship_alias) else {
            let valid: Vec<&str> = StorageSlot::ALL.iter().map(|s| s.table_name()).collect();
            bail!(
                "unknown storage slot '{raw}' in [deep_api].scan_slots (expected \"*\" or one of: {})",
                valid.join(", ")
            );
        };
        slots.push(slot);
    }
    Ok(ScanSlotPolicy::with_slots(slots))
}

/// Parses a canonical chainbase table name (or SHiP alias) into its numeric [`StorageSlot`] ID.
pub fn parse_chainbase_table_slot_id(raw: &str) -> Result<u8> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() {
        bail!("empty table name in [wormdb].tables");
    }
    for table in ChainbaseTable::ALL {
        let slot = StorageSlot::from_chainbase_table(table);
        if slot.table_name() == norm || table.ship_table_name() == Some(norm.as_str()) {
            return Ok(slot as u8);
        }
    }
    let valid: Vec<&str> = ChainbaseTable::ALL
        .iter()
        .map(|t| StorageSlot::from_chainbase_table(*t).table_name())
        .collect();
    bail!(
        "unknown table name '{raw}' in [wormdb].tables (expected one of: {})",
        valid.join(", ")
    );
}

/// Parses an action filter expression (`"account::action"`, `"account::*"`, `"*::action"`, or `"*::*"`)
/// into `(account_u64, action_u64)` where `0` acts as wildcard.
pub fn parse_action_filter_spec(raw: &str) -> Result<(u64, u64)> {
    let trimmed = raw.trim();
    let Some((acct_raw, act_raw)) = trimmed.split_once("::") else {
        bail!(
            "invalid action filter '{raw}' in [wormdb].action_filters: expected 'account::action', 'account::*', or '*::action'"
        );
    };
    if act_raw.contains("::") {
        bail!(
            "invalid action filter '{raw}' in [wormdb].action_filters: unexpected extra '::' separator"
        );
    }
    let acct_part = acct_raw.trim();
    let act_part = act_raw.trim();
    if acct_part.is_empty() || act_part.is_empty() {
        bail!(
            "invalid action filter '{raw}' in [wormdb].action_filters: account and action must be non-empty (use '*' as wildcard)"
        );
    }
    let acct = if acct_part == "*" {
        0u64
    } else {
        Name::from_str(acct_part)
            .with_context(|| {
                format!("invalid account name '{acct_part}' in [wormdb].action_filters '{raw}'")
            })?
            .as_u64()
    };
    let act = if act_part == "*" {
        0u64
    } else {
        Name::from_str(act_part)
            .with_context(|| {
                format!("invalid action name '{act_part}' in [wormdb].action_filters '{raw}'")
            })?
            .as_u64()
    };
    Ok((acct, act))
}

fn resolve_wormdb_config(
    sec: WormDbConfigSection,
    cli_endpoint: Option<String>,
    producing: bool,
) -> Result<Option<WormDbPushConfig>> {
    if let Some(ref tok) = sec.auth_token
        && tok.is_empty()
    {
        bail!("[wormdb].auth_token cannot be an empty string (omit to disable auth)");
    }

    let mut tables = Vec::with_capacity(sec.tables.len());
    let mut seen_tables = HashSet::new();
    for raw in &sec.tables {
        let slot_id = parse_chainbase_table_slot_id(raw)?;
        if seen_tables.insert(slot_id) {
            tables.push(slot_id);
        }
    }

    let mut contract_codes = Vec::with_capacity(sec.contract_codes.len());
    let mut seen_codes = HashSet::new();
    for raw in &sec.contract_codes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty contract name in [wormdb].contract_codes");
        }
        let code = Name::from_str(trimmed)
            .with_context(|| format!("invalid contract name '{raw}' in [wormdb].contract_codes"))?
            .as_u64();
        if seen_codes.insert(code) {
            contract_codes.push(code);
        }
    }

    let mut action_filters = Vec::with_capacity(sec.action_filters.len());
    let mut seen_filters = HashSet::new();
    for raw in &sec.action_filters {
        let pair = parse_action_filter_spec(raw)?;
        if seen_filters.insert(pair) {
            action_filters.push(pair);
        }
    }

    let Some(raw_endpoint) = cli_endpoint.or(sec.endpoint) else {
        return Ok(None);
    };
    let endpoint = raw_endpoint.trim().to_owned();
    if endpoint.is_empty() {
        bail!("[wormdb].endpoint must not be empty");
    }

    let mode = match sec.mode.unwrap_or_default() {
        ConfigWormDbMode::Kv => WormDbPushMode::Kv,
        ConfigWormDbMode::Exec => {
            let procedure = sec
                .exec_proc
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "[wormdb].exec_proc is required and must be non-empty when mode = \"exec\""
                    )
                })?
                .to_owned();
            WormDbPushMode::Exec { procedure }
        }
        ConfigWormDbMode::KvAndExec => {
            let procedure = sec
                .exec_proc
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "[wormdb].exec_proc is required and must be non-empty when mode = \"kv_and_exec\""
                    )
                })?
                .to_owned();
            WormDbPushMode::KvAndExec { procedure }
        }
    };

    let pub_channel = match sec.pub_channel {
        Some(ch) => {
            let trimmed = ch.trim().to_owned();
            if trimmed.is_empty() {
                bail!("[wormdb].pub_channel must not be empty (omit to disable PUB)");
            }
            Some(trimmed)
        }
        None => None,
    };

    let cfg = WormDbPushConfig {
        endpoint,
        auth_token: sec.auth_token,
        auth_opcode: sec.auth_opcode.unwrap_or(CMD_AUTH),
        key_prefix: sec
            .key_prefix
            .unwrap_or_else(|| DEFAULT_WORMDB_KEY_PREFIX.to_owned()),
        connect_timeout_ms: sec.connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
        io_timeout_ms: sec.io_timeout_ms.unwrap_or(DEFAULT_IO_TIMEOUT_MS),
        queue_capacity: sec.queue_capacity.unwrap_or(DEFAULT_QUEUE_CAPACITY),
        queue_max_bytes: sec.queue_max_bytes.unwrap_or(DEFAULT_QUEUE_MAX_BYTES),
        on_gap: sec.on_gap,
        overflow: sec.overflow.unwrap_or_default(),
        block_timeout_ms: sec.block_timeout_ms.unwrap_or(DEFAULT_BLOCK_TIMEOUT_MS),
        clear_gap_on_start: sec.clear_gap_on_start.unwrap_or(false),
        exec_notify_gap: sec.exec_notify_gap.unwrap_or(false),
        // Irreversible-only is the safe operator default: reversible delivery must be opted into.
        irreversible_only: sec.irreversible_only.unwrap_or(true),
        set_worm_flag: sec.set_worm_flag.unwrap_or(false),
        tables,
        contract_codes,
        action_filters,
        mode,
        pub_channel,
        max_frame_bytes: sec.max_frame_bytes.unwrap_or(MAX_WORMWIRE_FRAME_BYTES),
        initial_backoff_ms: sec.initial_backoff_ms.unwrap_or(DEFAULT_INITIAL_BACKOFF_MS),
        max_backoff_ms: sec.max_backoff_ms.unwrap_or(DEFAULT_MAX_BACKOFF_MS),
        slot_map: antelope_state::SlotMap::spring(),
    };
    cfg.validate()
        .map_err(|e| anyhow::anyhow!("invalid [wormdb] config: {e}"))?;
    if cfg.overflow == WormDbOverflowPolicy::Block && producing {
        bail!(
            "[wormdb].overflow = \"block\" can stall block application while WormDB is slow and is refused on a producing node (producer names are configured); use \"latch\""
        );
    }
    Ok(Some(cfg))
}

/// Parses a `[p2p].tx_isolated_peers` entry (bare IPv4/IPv6 address or CIDR prefix such as
/// `"198.51.100.0/24"`, `"203.0.113.10"`, or `"2001:db8::/32"`) into a normalized [`IpCidr`].
pub fn parse_p2p_tx_isolated_peer(raw: &str) -> Result<IpCidr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty entry in [p2p].tx_isolated_peers is not allowed");
    }
    if trimmed.contains('/') {
        IpCidr::from_str(trimmed)
            .map_err(|e| anyhow::anyhow!("invalid [p2p].tx_isolated_peers entry '{raw}': {e}"))
    } else {
        let ip: IpAddr = trimmed.parse().map_err(|e| {
            anyhow::anyhow!(
                "invalid [p2p].tx_isolated_peers entry '{raw}': expected IPv4/IPv6 address or CIDR ({e})"
            )
        })?;
        let prefix_len = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        IpCidr::new(ip, prefix_len).ok_or_else(|| {
            anyhow::anyhow!("invalid [p2p].tx_isolated_peers entry '{raw}': invalid prefix length")
        })
    }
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
    fn prr043_produce_block_offset_and_vote_timeout_config() {
        // Defaults: Spring produce-block-offset-ms = 450, production-pause-vote-timeout-ms = 6000.
        let base = "[chain]
spec = \"specs/x.toml\"
";
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.produce_block_offset_ms, 450);
        assert_eq!(resolved.production_pause_vote_timeout_ms, 6_000);
        // Spring's `max-block-cpu-usage-threshold-us` / `max-block-net-usage-threshold-bytes`.
        assert_eq!(
            resolved.block_exhausted_thresholds,
            antelope_chain::BlockExhaustedThresholds {
                max_block_cpu_usage_threshold_us: 5_000,
                max_block_net_usage_threshold_bytes: 1_024,
            }
        );

        // TOML keys, with the legacy timing keys still parsing.
        let custom = "[chain]
spec = \"specs/x.toml\"
[producer]
produce_block_offset_ms = 300
production_pause_vote_timeout_ms = 0
max_block_cpu_usage_threshold_us = 0
max_block_net_usage_threshold_bytes = 2048
cpu_effort_percent = 65
produce_time_offset_us = -120000
";
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.produce_block_offset_ms, 300);
        assert_eq!(resolved.production_pause_vote_timeout_ms, 0);
        assert_eq!(
            resolved.block_exhausted_thresholds,
            antelope_chain::BlockExhaustedThresholds {
                max_block_cpu_usage_threshold_us: 0,
                max_block_net_usage_threshold_bytes: 2_048,
            }
        );
        assert_eq!(resolved.cpu_effort_percent, 65);
        assert_eq!(resolved.produce_time_offset_us, -120_000);

        // CLI wins over the file.
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom).unwrap()),
            RunCliOverrides {
                produce_block_offset_ms: Some(0),
                production_pause_vote_timeout_ms: Some(2_500),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(resolved.produce_block_offset_ms, 0);
        assert_eq!(resolved.production_pause_vote_timeout_ms, 2_500);

        // A negative offset is not a valid TOML value for the key.
        assert!(
            NodeConfigFile::from_toml_str(
                "[chain]
spec = \"specs/x.toml\"
[producer]
produce_block_offset_ms = -1
"
            )
            .is_err()
        );
    }

    #[test]
    fn prr061_ship_initial_state_defaults_to_full_and_is_overridable() {
        let base = "[chain]
spec = \"specs/x.toml\"
";
        let resolve = |toml: &str, cli: Option<ShipInitialStateMode>| {
            resolve_run_options(
                Some(NodeConfigFile::from_toml_str(toml).unwrap()),
                RunCliOverrides {
                    ship_initial_state: cli,
                    ..RunCliOverrides::default()
                },
            )
            .unwrap()
        };
        let default = resolve(base, None);
        assert_eq!(default.ship_initial_state, ShipInitialStateMode::Full);
        assert_eq!(
            default.storage_config().ship_initial_state,
            ShipInitialStateMode::Full
        );
        assert_eq!(
            NodeStorageConfig::default().ship_initial_state,
            ShipInitialStateMode::Full
        );

        let none = format!(
            "{base}[ship]
initial_state = \"none\"
"
        );
        let resolved = resolve(&none, None);
        assert_eq!(resolved.ship_initial_state, ShipInitialStateMode::None);
        assert_eq!(
            resolved.storage_config().ship_initial_state,
            ShipInitialStateMode::None
        );
        // The CLI wins over the file.
        assert_eq!(
            resolve(&none, Some(ShipInitialStateMode::Full)).ship_initial_state,
            ShipInitialStateMode::Full
        );
        assert_eq!("none".parse(), Ok(ShipInitialStateMode::None));
        assert_eq!("full".parse(), Ok(ShipInitialStateMode::Full));
        assert!("partial".parse::<ShipInitialStateMode>().is_err());
        let bad = format!(
            "{base}[ship]
initial_state = \"partial\"
"
        );
        assert!(NodeConfigFile::from_toml_str(&bad).is_err());
    }

    #[test]
    fn priority_lane_is_off_by_default_and_validated_when_on() {
        let resolve = |extra: &str| {
            let toml = format!("[chain]\nspec = \"specs/x.toml\"\n{extra}");
            resolve_run_options(
                Some(NodeConfigFile::from_toml_str(&toml)?),
                RunCliOverrides::default(),
            )
        };
        assert_eq!(resolve("").unwrap().priority_lane, None);

        let lane = resolve("[producer.priority_lane]\ncontract = \"prio.rules\"\n")
            .unwrap()
            .priority_lane
            .expect("section turns the lane on");
        assert_eq!(lane.contract, Name::from_str("prio.rules").unwrap());
        assert_eq!(lane.max_rules, DEFAULT_PRIORITY_MAX_RULES);
        assert_eq!(
            lane.max_trxs_per_account,
            DEFAULT_PRIORITY_MAX_TRXS_PER_ACCOUNT
        );
        assert_eq!(lane.limits.cpu_share_pct(), DEFAULT_PRIORITY_CPU_SHARE_PCT);
        assert_eq!(lane.limits.net_share_pct(), DEFAULT_PRIORITY_NET_SHARE_PCT);
        assert_eq!(
            lane.limits.max_trx_cpu_us(),
            DEFAULT_PRIORITY_MAX_TRX_CPU_US
        );

        let custom = resolve(
            "[producer.priority_lane]\ncontract = \"prio.rules\"\nmax_rules = 1000\n\
             cpu_share_pct = 50\nnet_share_pct = 10\nmax_trx_cpu_us = 800\n\
             max_trxs_per_account = 1\n",
        )
        .unwrap()
        .priority_lane
        .unwrap();
        assert_eq!(custom.max_rules, 1_000);
        assert_eq!(custom.max_trxs_per_account, 1);
        assert_eq!(custom.limits, PriorityLaneLimits::new(50, 10, 800).unwrap());

        for (extra, needle) in [
            ("", "contract is required"),
            ("contract = \"Not.A.Name\"\n", "priority_lane.contract"),
            ("contract = \"prio.rules\"\nmax_rules = 0\n", "max_rules"),
            ("contract = \"prio.rules\"\nmax_rules = 1001\n", "max_rules"),
            (
                "contract = \"prio.rules\"\ncpu_share_pct = 51\n",
                "cpu share",
            ),
            (
                "contract = \"prio.rules\"\nnet_share_pct = 0\n",
                "net share",
            ),
            (
                "contract = \"prio.rules\"\nmax_trx_cpu_us = 499\n",
                "max_trx_cpu_us 499 must be >= 500",
            ),
            (
                "contract = \"prio.rules\"\nmax_trxs_per_account = 0\n",
                "max_trxs_per_account",
            ),
            (
                "contract = \"prio.rules\"\nmatch = \"any\"\n",
                "unknown field",
            ),
        ] {
            let err = resolve(&format!("[producer.priority_lane]\n{extra}"))
                .expect_err(extra)
                .to_string();
            assert!(err.contains(needle), "{extra:?}: {err}");
        }
    }

    #[test]
    fn prr052_reversible_wal_and_max_reversible_blocks_config() {
        // Defaults: WAL always enabled under data_dir, Spring max-reversible-blocks = 3600.
        let base = "[chain]
spec = \"specs/x.toml\"
[node]
data_dir = \"nd\"
";
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.max_reversible_blocks, 3_600);
        let storage = resolved.storage_config();
        let settings = storage.reversible_wal_settings(&resolved.data_dir);
        assert_eq!(settings.dir, PathBuf::from("nd").join("reversible-wal"));
        assert_eq!(
            settings.max_in_memory_blocks,
            DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS
        );
        assert_eq!(
            settings.max_resident_bytes,
            DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES
        );
        assert_eq!(
            settings.max_resident_bytes, 0,
            "unset byte cap means unlimited (no 4x live-overlay hard error)"
        );
        assert_eq!(
            settings.limits(),
            antelope_state::ReversibleLimits::unlimited_validation(Some(settings.dir.clone()))
        );
        assert!(settings.limits().wal_spill_dir.is_some());

        // Explicit 0 is accepted and means unlimited.
        let zero = "[chain]
spec = \"specs/x.toml\"
[node]
data_dir = \"nd\"
reversible_max_resident_bytes = 0
";
        let resolved_zero = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(zero).unwrap()),
            RunCliOverrides::default(),
        )
        .expect("explicit 0 byte cap means unlimited");
        let zero_settings = resolved_zero
            .storage_config()
            .reversible_wal_settings(&resolved_zero.data_dir);
        assert_eq!(zero_settings.max_resident_bytes, 0);
        assert_eq!(zero_settings.limits(), settings.limits());

        // Explicit overrides.
        let custom = "[chain]
spec = \"specs/x.toml\"
[node]
data_dir = \"nd\"
reversible_wal_dir = \"wal\"
reversible_max_in_memory_blocks = 8
reversible_max_resident_bytes = 16777216
[producer]
max_reversible_blocks = 0
";
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.max_reversible_blocks, 0);
        let settings = resolved
            .storage_config()
            .reversible_wal_settings(&resolved.data_dir);
        assert_eq!(settings.dir, PathBuf::from("wal"));
        assert_eq!(settings.max_in_memory_blocks, 8);
        assert_eq!(settings.max_resident_bytes, 16 * 1024 * 1024);

        // Invalid limits fail closed.
        for bad in [
            "[chain]
spec = \"s\"
[node]
reversible_max_in_memory_blocks = 0
",
            "[chain]
spec = \"s\"
[node]
reversible_max_resident_bytes = 1024
",
            "[chain]
spec = \"s\"
[node]
reversible_max_resident_bytes = 16777215
",
        ] {
            let err = resolve_run_options(
                Some(NodeConfigFile::from_toml_str(bad).unwrap()),
                RunCliOverrides::default(),
            )
            .expect_err("invalid reversible limits must be rejected");
            assert!(err.to_string().contains("reversible_max"));
        }
        // Strict TOML: typos are rejected.
        assert!(
            NodeConfigFile::from_toml_str(
                "[node]
reversible_wal_directory = \"x\"
"
            )
            .is_err()
        );
    }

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

    /// PRR-048: Spring's `p2p-keepalive-interval-ms` is configurable from the config file and
    /// the CLI (CLI wins), defaults to Spring's 10000, and must be greater than 0.
    #[test]
    fn p2p_keepalive_interval_resolves_from_config_and_cli() {
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            ..RunCliOverrides::default()
        };
        let default = resolve_run_options(None, base()).expect("defaults");
        assert_eq!(
            default.p2p_keepalive_interval_ms,
            DEFAULT_P2P_KEEPALIVE_INTERVAL_MS
        );
        assert_eq!(DEFAULT_P2P_KEEPALIVE_INTERVAL_MS, 10_000);
        assert_eq!(
            Duration::from_millis(DEFAULT_P2P_KEEPALIVE_INTERVAL_MS),
            crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL
        );

        let file = NodeConfigFile::from_toml_str("[p2p]\nkeepalive_interval_ms = 30000\n")
            .expect("valid config");
        let from_file = resolve_run_options(Some(file.clone()), base()).expect("file value");
        assert_eq!(from_file.p2p_keepalive_interval_ms, 30_000);

        let from_cli = resolve_run_options(
            Some(file),
            RunCliOverrides {
                p2p_keepalive_interval_ms: Some(5_000),
                ..base()
            },
        )
        .expect("cli value");
        assert_eq!(from_cli.p2p_keepalive_interval_ms, 5_000);

        let zero = resolve_run_options(
            None,
            RunCliOverrides {
                p2p_keepalive_interval_ms: Some(0),
                ..base()
            },
        )
        .expect_err("0 is rejected, as in Spring");
        assert!(format!("{zero:#}").contains("keepalive"), "{zero:#}");
    }

    /// `[p2p].max_messages_per_sec_per_peer` defaults to `500`, can be set via TOML or CLI
    /// (CLI wins), and accepts `0` to disable the inbound per-peer rate limit.
    #[test]
    fn p2p_max_messages_per_sec_resolves_from_config_and_cli() {
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            ..RunCliOverrides::default()
        };
        let default = resolve_run_options(None, base()).expect("defaults");
        assert_eq!(
            default.p2p_max_messages_per_sec_per_peer,
            DEFAULT_P2P_MAX_MESSAGES_PER_SEC_PER_PEER
        );
        assert_eq!(DEFAULT_P2P_MAX_MESSAGES_PER_SEC_PER_PEER, 500);

        let file = NodeConfigFile::from_toml_str("[p2p]\nmax_messages_per_sec_per_peer = 5000\n")
            .expect("valid config");
        let from_file = resolve_run_options(Some(file.clone()), base()).expect("file value");
        assert_eq!(from_file.p2p_max_messages_per_sec_per_peer, 5_000);

        let from_cli = resolve_run_options(
            Some(file.clone()),
            RunCliOverrides {
                p2p_max_messages_per_sec_per_peer: Some(20_000),
                ..base()
            },
        )
        .expect("cli wins");
        assert_eq!(from_cli.p2p_max_messages_per_sec_per_peer, 20_000);

        let disabled = resolve_run_options(
            Some(file),
            RunCliOverrides {
                p2p_max_messages_per_sec_per_peer: Some(0),
                ..base()
            },
        )
        .expect("0 disables limit");
        assert_eq!(disabled.p2p_max_messages_per_sec_per_peer, 0);
    }

    /// The per-host inbound limits default to the listener's own defaults, are read from
    /// `[p2p]`, accept `0` to switch either limit off, and reject a maximum below the base.
    #[test]
    fn p2p_inbound_admission_resolves_from_config() {
        use crate::p2p_admission::InboundAdmissionConfig;
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            ..RunCliOverrides::default()
        };
        let default = resolve_run_options(None, base()).expect("defaults");
        assert_eq!(
            default.p2p_inbound_admission,
            InboundAdmissionConfig::default()
        );
        assert_eq!(
            crate::p2p_server::P2pServerConfig::for_chain(
                "127.0.0.1:0".parse().unwrap(),
                Checksum256::default()
            )
            .inbound_admission,
            InboundAdmissionConfig::default()
        );

        let file = NodeConfigFile::from_toml_str(
            "[p2p]\nmax_peers_per_host = 32\nmisbehavior_cooldown_secs = 5\nmisbehavior_cooldown_max_secs = 60\n",
        )
        .expect("valid config");
        let from_file = resolve_run_options(Some(file), base()).expect("file values");
        assert_eq!(
            from_file.p2p_inbound_admission,
            InboundAdmissionConfig {
                max_peers_per_host: 32,
                cooldown: Duration::from_secs(5),
                cooldown_max: Duration::from_secs(60),
                limit_loopback: false,
                ..InboundAdmissionConfig::default()
            }
        );

        let budget = NodeConfigFile::from_toml_str(
            "[p2p]\nfailed_trx_budget_ms = 400\nfailed_trx_refill_ms_per_sec = 20\n",
        )
        .expect("valid config");
        let budget = resolve_run_options(Some(budget), base()).expect("budget values");
        assert_eq!(
            budget.p2p_inbound_admission.failed_trx_burst,
            Duration::from_millis(400)
        );
        assert_eq!(
            budget.p2p_inbound_admission.failed_trx_refill_per_sec,
            Duration::from_millis(20)
        );
        let budget_off = NodeConfigFile::from_toml_str("[p2p]\nfailed_trx_budget_ms = 0\n")
            .expect("valid config");
        let budget_off = resolve_run_options(Some(budget_off), base()).expect("limit off");
        assert!(budget_off.p2p_inbound_admission.failed_trx_burst.is_zero());
        for bad in [
            "[p2p]\nfailed_trx_refill_ms_per_sec = 0\n",
            "[p2p]\nfailed_trx_budget_ms = 3600001\n",
            "[p2p]\nfailed_trx_refill_ms_per_sec = 3600001\n",
        ] {
            let file = NodeConfigFile::from_toml_str(bad).expect("valid config");
            resolve_run_options(Some(file), base()).expect_err(bad);
        }

        let off = NodeConfigFile::from_toml_str(
            "[p2p]\nmax_peers_per_host = 0\nmisbehavior_cooldown_secs = 0\n",
        )
        .expect("valid config");
        let off = resolve_run_options(Some(off), base()).expect("zero switches a limit off");
        assert_eq!(off.p2p_inbound_admission.max_peers_per_host, 0);
        assert!(off.p2p_inbound_admission.cooldown.is_zero());

        let inverted = NodeConfigFile::from_toml_str(
            "[p2p]\nmisbehavior_cooldown_secs = 120\nmisbehavior_cooldown_max_secs = 60\n",
        )
        .expect("valid config");
        let err = resolve_run_options(Some(inverted), base()).expect_err("max below base");
        assert!(
            format!("{err:#}").contains("misbehavior_cooldown"),
            "{err:#}"
        );

        let longest = crate::p2p_admission::MAX_MISBEHAVIOR_COOLDOWN.as_secs();
        for (secs, accepted) in [(longest, true), (longest + 1, false), (u64::MAX, false)] {
            // A value TOML cannot hold as an integer is refused when the file is read.
            let resolved = NodeConfigFile::from_toml_str(&format!(
                "[p2p]\nmisbehavior_cooldown_secs = {secs}\nmisbehavior_cooldown_max_secs = {secs}\n"
            ))
            .and_then(|f| resolve_run_options(Some(f), base()));
            assert_eq!(resolved.is_ok(), accepted, "{secs}");
        }
    }

    /// PRR-046 / Issue #1: Spring's `vote-threads` is configurable from `[node]` and the CLI
    /// (CLI wins), defaults to `0` on pure followers and `4` on producers/finalizers, and always
    /// respects explicit overrides on either role.
    #[test]
    fn vote_threads_resolve_from_config_and_cli() {
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            ..RunCliOverrides::default()
        };
        assert_eq!(DEFAULT_VOTE_THREADS, 4);
        assert_eq!(DEFAULT_FOLLOWER_VOTE_THREADS, 0);

        // Pure follower defaults to 0 (avoids wasting CPU verifying votes on non-voting nodes).
        let follower_default = resolve_run_options(None, base()).expect("follower defaults");
        assert_eq!(follower_default.vote_threads, 0);

        // Producer node (via TOML or CLI) defaults to 4.
        let producer_toml = NodeConfigFile::from_toml_str("[producer]\nnames = [\"proda\"]\n")
            .expect("valid producer config");
        let producer_default =
            resolve_run_options(Some(producer_toml.clone()), base()).expect("producer defaults");
        assert_eq!(producer_default.vote_threads, 4);

        let producer_cli = resolve_run_options(
            None,
            RunCliOverrides {
                producer_names: vec!["proda".to_owned()],
                ..base()
            },
        )
        .expect("cli producer defaults");
        assert_eq!(producer_cli.vote_threads, 4);

        // Standalone finalizer node (via inline BLS signature_providers or signature_provider_file)
        // defaults to 4.
        let finalizer_inline = NodeConfigFile::from_toml_str(
            "[producer]\nsignature_providers = [\"PUB_BLS_example=KEY:PVT_BLS_example\"]\n",
        )
        .expect("valid finalizer inline config");
        assert_eq!(
            resolve_run_options(Some(finalizer_inline), base())
                .expect("finalizer inline defaults")
                .vote_threads,
            4
        );

        let finalizer_file = NodeConfigFile::from_toml_str(
            "[producer]\nsignature_provider_file = \"finalizer.keys\"\n",
        )
        .expect("valid finalizer file config");
        assert_eq!(
            resolve_run_options(Some(finalizer_file), base())
                .expect("finalizer file defaults")
                .vote_threads,
            4
        );

        // HA standby / threshold-BLS validating cosigner (`[ha_mesh] enabled = true`, no local
        // full `[producer]` keys) must still default to 4 vote verification threads.
        let ha_standby_toml = format!(
            "[ha_mesh]\n\
             enabled = true\n\
             cluster_id = \"bp-ha\"\n\
             node_id = \"standby-1\"\n\
             listen = \"127.0.0.1:19443\"\n\
             identity_key_file = \"id.key\"\n\
             state_file = \"ha_state.dat\"\n\
             threshold_bls_share_file = \"share-1.json\"\n\
             [[ha_mesh.peers]]\n\
             id = \"primary\"\n\
             address = \"127.0.0.1:19444\"\n\
             public_key = \"ed25519:{}\"\n\
             [[ha_mesh.peers]]\n\
             id = \"witness-1\"\n\
             address = \"127.0.0.1:19445\"\n\
             public_key = \"ed25519:{}\"\n\
             role = \"witness\"\n",
            "11".repeat(32),
            "22".repeat(32),
        );
        let ha_standby =
            NodeConfigFile::from_toml_str(&ha_standby_toml).expect("valid ha_mesh standby config");
        assert_eq!(
            resolve_run_options(Some(ha_standby.clone()), base())
                .expect("ha_mesh standby defaults")
                .vote_threads,
            4
        );
        assert_eq!(
            resolve_run_options(
                Some(ha_standby),
                RunCliOverrides {
                    vote_threads: Some(0),
                    ..base()
                },
            )
            .expect("explicit 0 on ha_mesh standby")
            .vote_threads,
            0
        );

        // Explicit override on a pure follower (TOML or CLI) is respected.
        let file =
            NodeConfigFile::from_toml_str("[node]\nvote_threads = 8\n").expect("valid config");
        let from_file = resolve_run_options(Some(file.clone()), base()).expect("file value");
        assert_eq!(from_file.vote_threads, 8);

        let follower_cli_4 = resolve_run_options(
            None,
            RunCliOverrides {
                vote_threads: Some(4),
                ..base()
            },
        )
        .expect("explicit follower override");
        assert_eq!(follower_cli_4.vote_threads, 4);

        // Explicit CLI `0` overrides both TOML and producer/finalizer default.
        let from_cli = resolve_run_options(
            Some(file),
            RunCliOverrides {
                vote_threads: Some(0),
                ..base()
            },
        )
        .expect("0 disables vote processing");
        assert_eq!(from_cli.vote_threads, 0);

        let producer_disabled = resolve_run_options(
            Some(producer_toml),
            RunCliOverrides {
                vote_threads: Some(0),
                ..base()
            },
        )
        .expect("explicit 0 on producer");
        assert_eq!(producer_disabled.vote_threads, 0);
    }

    #[test]
    fn timeout_secs_defaults_to_30_and_honors_overrides() {
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            ..RunCliOverrides::default()
        };
        assert_eq!(DEFAULT_IO_TIMEOUT_SECS, 30);

        let default = resolve_run_options(None, base()).expect("default timeout");
        assert_eq!(default.timeout_secs, 30);

        let from_toml = resolve_toml("[node]\ntimeout_secs = 45\n", RunCliOverrides::default())
            .expect("toml timeout");
        assert_eq!(from_toml.timeout_secs, 45);

        let from_cli = resolve_toml(
            "[node]\ntimeout_secs = 45\n",
            RunCliOverrides {
                timeout_secs: Some(60),
                ..RunCliOverrides::default()
            },
        )
        .expect("cli timeout override");
        assert_eq!(from_cli.timeout_secs, 60);
    }

    fn resolve_toml(toml_text: &str, cli: RunCliOverrides) -> Result<ResolvedRunOptions> {
        let file = NodeConfigFile::from_toml_str(toml_text)?;
        resolve_run_options(
            Some(file),
            RunCliOverrides {
                spec: Some(PathBuf::from("specs/vaulta.toml")),
                ..cli
            },
        )
    }

    #[test]
    fn prr044_account_queries_default_off_and_opt_in_via_toml_or_cli() {
        let api_node = "[http]\nlisten = \"127.0.0.1:8888\"\n";
        let resolved = resolve_toml(api_node, RunCliOverrides::default()).unwrap();
        assert!(!resolved.enable_account_queries);

        let toml_on = "[http]\nlisten = \"127.0.0.1:8888\"\nenable_account_queries = true\n";
        assert!(
            resolve_toml(toml_on, RunCliOverrides::default())
                .unwrap()
                .enable_account_queries
        );
        let cli_off = RunCliOverrides {
            enable_account_queries: Some(false),
            ..RunCliOverrides::default()
        };
        assert!(
            !resolve_toml(toml_on, cli_off)
                .unwrap()
                .enable_account_queries
        );
    }

    #[test]
    fn prr012_read_only_threads_and_max_transaction_time_resolution() {
        // API node (HTTP listen, no producer names): Spring defaults to 3 read-only threads.
        let api_node = "[http]\nlisten = \"127.0.0.1:8888\"\n";
        let resolved = resolve_toml(api_node, RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.read_only_trx.threads, 3);
        assert_eq!(resolved.read_only_trx.write_window_time_us, 200_000);
        assert_eq!(resolved.read_only_trx.read_window_time_us, 60_000);
        assert_eq!(resolved.max_transaction_time_ms, 30);

        // No HTTP API: read-only execution disabled.
        let resolved = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.read_only_trx.threads, 0);

        // Producer: defaults to 0, and an explicit non-zero value is a config error.
        let producer = "[http]\nlisten = \"127.0.0.1:8888\"\n[producer]\nnames = [\"proda\"]\n";
        assert_eq!(
            resolve_toml(producer, RunCliOverrides::default())
                .unwrap()
                .read_only_trx
                .threads,
            0
        );
        let producer_ro = "[http]\nlisten = \"127.0.0.1:8888\"\nread_only_threads = 2\n[producer]\nnames = [\"proda\"]\n";
        let err = resolve_toml(producer_ro, RunCliOverrides::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("read-only-threads not allowed on producer node"),
            "{err:#}"
        );

        // CLI overrides the TOML values; the read window must exceed 10 ms when enabled.
        let cli = RunCliOverrides {
            read_only_threads: Some(0),
            max_transaction_time_ms: Some(-1),
            ..RunCliOverrides::default()
        };
        let resolved = resolve_toml(producer_ro, cli).unwrap();
        assert_eq!(resolved.read_only_trx.threads, 0);
        assert_eq!(resolved.max_transaction_time_ms, -1);
        let tiny_window =
            "[http]\nlisten = \"127.0.0.1:8888\"\nread_only_read_window_time_us = 10000\n";
        assert!(resolve_toml(tiny_window, RunCliOverrides::default()).is_err());

        // max_transaction_time_ms: negative is unlimited, 0 is rejected.
        let unlimited = "[producer]\nmax_transaction_time_ms = -1\n";
        assert_eq!(
            resolve_toml(unlimited, RunCliOverrides::default())
                .unwrap()
                .max_transaction_time_ms,
            -1
        );
        let zero = "[producer]\nmax_transaction_time_ms = 0\n";
        let err = resolve_toml(zero, RunCliOverrides::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("max_transaction_time_ms"),
            "{err:#}"
        );
    }

    #[test]
    fn prr045_abi_serializer_max_time_ms_defaults_to_spring_and_resolves_cli_over_toml() {
        let resolved = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.abi_serializer_max_time_ms, 15);

        let toml = "[chain]\nabi_serializer_max_time_ms = 40\n";
        let resolved = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.abi_serializer_max_time_ms, 40);
        let cli = RunCliOverrides {
            abi_serializer_max_time_ms: Some(7),
            ..RunCliOverrides::default()
        };
        assert_eq!(
            resolve_toml(toml, cli).unwrap().abi_serializer_max_time_ms,
            7
        );

        // 0 would fail every decode at its first deadline poll.
        let zero = "[chain]\nabi_serializer_max_time_ms = 0\n";
        let err = resolve_toml(zero, RunCliOverrides::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("abi_serializer_max_time_ms"),
            "{err:#}"
        );
    }

    /// PRR-045: Spring `http-max-response-time-ms` (default 15, -1 unlimited, < -1 rejected)
    /// and the whole-scope scan cap (default 100000, 0 rejected); CLI wins over TOML.
    /// PRR-045 phase 2: `[http] read_mode` defaults to `head`, takes Spring's `irreversible`
    /// from TOML or `--http-read-mode`, and `read_view_concurrency` is bounded.
    #[test]
    fn producer_speculative_pending_writes_defaults_false_and_cli_overrides_toml() {
        let resolved = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert!(!resolved.producer_speculative_pending_writes);

        let toml = "[producer]\nspeculative_pending_writes = true\n";
        let resolved = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert!(resolved.producer_speculative_pending_writes);

        let cli_off = RunCliOverrides {
            producer_speculative_pending_writes: Some(false),
            ..RunCliOverrides::default()
        };
        assert!(
            !resolve_toml(toml, cli_off)
                .unwrap()
                .producer_speculative_pending_writes
        );

        let cli_on = RunCliOverrides {
            producer_speculative_pending_writes: Some(true),
            ..RunCliOverrides::default()
        };
        assert!(
            resolve_toml("", cli_on)
                .unwrap()
                .producer_speculative_pending_writes
        );
    }

    #[test]
    fn prr045_read_mode_and_read_view_concurrency_resolution() {
        use crate::read_view::HttpReadMode;
        let resolved = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.http_read_mode, HttpReadMode::Head);
        assert_eq!(resolved.http_read_view_concurrency, 8);

        let toml = "[http]\nread_mode = \"irreversible\"\nread_view_concurrency = 4\n";
        let resolved = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.http_read_mode, HttpReadMode::Irreversible);
        assert_eq!(resolved.http_read_view_concurrency, 4);
        let cli = RunCliOverrides {
            http_read_mode: Some(HttpReadMode::Head),
            ..RunCliOverrides::default()
        };
        assert_eq!(
            resolve_toml(toml, cli).unwrap().http_read_mode,
            HttpReadMode::Head
        );

        assert_eq!(
            resolve_toml(
                "[http]\nread_mode = \"speculative\"\n",
                RunCliOverrides::default()
            )
            .unwrap()
            .http_read_mode,
            HttpReadMode::Speculative
        );
        assert!(
            resolve_toml(
                "[http]\nread_mode = \"unknown\"\n",
                RunCliOverrides::default()
            )
            .is_err()
        );
        for bad in [0, 32] {
            let err = resolve_toml(
                &format!("[http]\nread_view_concurrency = {bad}\n"),
                RunCliOverrides::default(),
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("read_view_concurrency"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn prr045_http_max_response_time_and_scan_cap_resolution() {
        let resolved = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.http_max_response_time_ms, 15);
        assert_eq!(resolved.http_max_scanned_rows, 100_000);

        let toml = "[http]\nmax_response_time_ms = -1\nmax_scanned_rows = 500\n";
        let resolved = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert_eq!(resolved.http_max_response_time_ms, -1);
        assert_eq!(resolved.http_max_scanned_rows, 500);
        let cli = RunCliOverrides {
            http_max_response_time_ms: Some(30),
            http_max_scanned_rows: Some(7),
            ..RunCliOverrides::default()
        };
        let resolved = resolve_toml(toml, cli).unwrap();
        assert_eq!(resolved.http_max_response_time_ms, 30);
        assert_eq!(resolved.http_max_scanned_rows, 7);

        let err = resolve_toml(
            "[http]\nmax_response_time_ms = -2\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("max_response_time_ms"),
            "{err:#}"
        );
        let err =
            resolve_toml("[http]\nmax_scanned_rows = 0\n", RunCliOverrides::default()).unwrap_err();
        assert!(format!("{err:#}").contains("max_scanned_rows"), "{err:#}");
    }

    #[test]
    fn light_proof_cache_blocks_resolution_and_bounds() {
        let defaults = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert_eq!(defaults.light_proof_cache_blocks, 18_000);
        assert_eq!(defaults.storage_config().light_proof_cache_blocks, 18_000);

        let toml = "[http]\nlight_proof_cache_blocks = 25000\n";
        let from_toml = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert_eq!(from_toml.light_proof_cache_blocks, 25_000);
        assert_eq!(from_toml.storage_config().light_proof_cache_blocks, 25_000);

        let cli = RunCliOverrides {
            light_proof_cache_blocks: Some(4_096),
            ..RunCliOverrides::default()
        };
        let from_cli = resolve_toml(toml, cli).unwrap();
        assert_eq!(from_cli.light_proof_cache_blocks, 4_096);
        assert_eq!(from_cli.storage_config().light_proof_cache_blocks, 4_096);

        let disabled = resolve_toml(
            "[http]\nlight_proof_cache_blocks = 0\n",
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(disabled.light_proof_cache_blocks, 0);
        assert_eq!(disabled.storage_config().light_proof_cache_blocks, 0);

        let cli_disabled = resolve_toml(
            toml,
            RunCliOverrides {
                light_proof_cache_blocks: Some(0),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(cli_disabled.light_proof_cache_blocks, 0);
        assert_eq!(cli_disabled.storage_config().light_proof_cache_blocks, 0);

        let at_cap = resolve_toml(
            "[http]\nlight_proof_cache_blocks = 100000\n",
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(at_cap.light_proof_cache_blocks, 100_000);

        let err = resolve_toml(
            "[http]\nlight_proof_cache_blocks = 100001\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("light_proof_cache_blocks"),
            "{err:#}"
        );

        let wt_err = resolve_toml(
            "[http]\nlight_proof_cache_blocks = 0\n\
             [light_webtransport]\nlisten = \"127.0.0.1:4433\"\npublic_url = \"https://127.0.0.1:4433/v1/chain/light_stream\"\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{wt_err:#}").contains("light_webtransport"),
            "{wt_err:#}"
        );
        assert!(
            format!("{wt_err:#}").contains("light_proof_cache_blocks"),
            "{wt_err:#}"
        );
    }

    #[test]
    fn transaction_retry_config_resolution_and_validation() {
        let defaults = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert!(!defaults.trx_retry.is_enabled());
        assert_eq!(defaults.trx_retry.max_storage_bytes, 0);
        assert_eq!(defaults.trx_retry.retry_interval, Duration::from_secs(20));
        assert_eq!(defaults.trx_retry.max_expiration, Duration::from_secs(120));
        assert_eq!(
            defaults.trx_retry.included_stall_timeout,
            Duration::from_secs(300)
        );
        assert_eq!(defaults.trx_retry.max_tracked_transactions, 1_024);
        assert_eq!(defaults.trx_retry.max_waiters_per_ip, 0);

        // Disabled (storage = 0) ignores companion bounds (matching Spring) and allows producer/irreversible.
        let disabled_loose = resolve_toml(
            "[http]\nread_mode = \"irreversible\"\n\
             transaction_retry_max_storage_size_gb = 0\n\
             transaction_retry_interval_sec = 10\n\
             transaction_retry_included_stall_timeout_sec = 5\n\
             transaction_retry_max_waiters = 0\n\
             [producer]\nnames = [\"proda\"]\n",
            RunCliOverrides::default(),
        )
        .unwrap();
        assert!(!disabled_loose.trx_retry.is_enabled());

        // TOML enables retry on non-producer head/speculative node.
        let toml = "[http]\ntransaction_retry_max_storage_size_gb = 2\n\
                    transaction_retry_interval_sec = 25\n\
                    transaction_retry_max_expiration_sec = 180\n\
                    transaction_retry_included_stall_timeout_sec = 420\n\
                    transaction_retry_max_waiters = 2048\n\
                    transaction_retry_max_waiters_per_ip = 32\n";
        let from_toml = resolve_toml(toml, RunCliOverrides::default()).unwrap();
        assert!(from_toml.trx_retry.is_enabled());
        assert_eq!(
            from_toml.trx_retry.max_storage_bytes,
            2 * 1024 * 1024 * 1024
        );
        assert_eq!(from_toml.trx_retry.retry_interval, Duration::from_secs(25));
        assert_eq!(from_toml.trx_retry.max_expiration, Duration::from_secs(180));
        assert_eq!(
            from_toml.trx_retry.included_stall_timeout,
            Duration::from_secs(420)
        );
        assert_eq!(from_toml.trx_retry.max_tracked_transactions, 2_048);
        assert_eq!(from_toml.trx_retry.max_waiters_per_ip, 32);

        // CLI overrides TOML (including max_waiters_per_ip = 0 for unlimited).
        let from_cli = resolve_toml(
            toml,
            RunCliOverrides {
                transaction_retry_max_storage_size_gb: Some(1),
                transaction_retry_interval_sec: Some(30),
                transaction_retry_max_expiration_sec: Some(90),
                transaction_retry_included_stall_timeout_sec: Some(60),
                transaction_retry_max_waiters: Some(512),
                transaction_retry_max_waiters_per_ip: Some(0),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(from_cli.trx_retry.max_storage_bytes, 1024 * 1024 * 1024);
        assert_eq!(from_cli.trx_retry.retry_interval, Duration::from_secs(30));
        assert_eq!(from_cli.trx_retry.max_expiration, Duration::from_secs(90));
        assert_eq!(
            from_cli.trx_retry.included_stall_timeout,
            Duration::from_secs(60)
        );
        assert_eq!(from_cli.trx_retry.max_tracked_transactions, 512);
        assert_eq!(from_cli.trx_retry.max_waiters_per_ip, 0);

        // Producer + storage > 0 rejected.
        let prod_err = resolve_toml(
            "[http]\ntransaction_retry_max_storage_size_gb = 1\n\
             [producer]\nnames = [\"proda\"]\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(format!("{prod_err:#}").contains("producer"), "{prod_err:#}");

        // Irreversible read_mode + storage > 0 rejected.
        let irr_err = resolve_toml(
            "[http]\nread_mode = \"irreversible\"\ntransaction_retry_max_storage_size_gb = 1\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(format!("{irr_err:#}").contains("read_mode"), "{irr_err:#}");

        // Interval < 20 rejected when storage > 0.
        let int_err = resolve_toml(
            "[http]\ntransaction_retry_max_storage_size_gb = 1\ntransaction_retry_interval_sec = 10\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{int_err:#}").contains("transaction_retry_interval_sec"),
            "{int_err:#}"
        );

        // Max expiration <= interval rejected when storage > 0.
        let exp_err = resolve_toml(
            "[http]\ntransaction_retry_max_storage_size_gb = 1\n\
             transaction_retry_interval_sec = 30\ntransaction_retry_max_expiration_sec = 30\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{exp_err:#}").contains("transaction_retry_max_expiration_sec"),
            "{exp_err:#}"
        );

        // Included stall timeout < 30 rejected when storage > 0.
        let stall_err = resolve_toml(
            "[http]\ntransaction_retry_max_storage_size_gb = 1\n\
             transaction_retry_included_stall_timeout_sec = 29\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{stall_err:#}").contains("transaction_retry_included_stall_timeout_sec"),
            "{stall_err:#}"
        );

        // max_waiters == 0 rejected when storage > 0.
        let waiters_err = resolve_toml(
            "[http]\ntransaction_retry_max_storage_size_gb = 1\n\
             transaction_retry_max_waiters = 0\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{waiters_err:#}").contains("transaction_retry_max_waiters"),
            "{waiters_err:#}"
        );
    }

    #[test]
    fn allocator_trim_enabled_defaults_false_and_respects_toml_and_cli() {
        let defaults = resolve_toml("", RunCliOverrides::default()).unwrap();
        assert!(!defaults.allocator_trim_enabled);
        assert!(!defaults.storage_config().allocator_trim_enabled);

        let from_toml = resolve_toml(
            "[node]\nallocator_trim_enabled = true\n",
            RunCliOverrides::default(),
        )
        .unwrap();
        assert!(from_toml.allocator_trim_enabled);
        assert!(from_toml.storage_config().allocator_trim_enabled);

        let cli_off = resolve_toml(
            "[node]\nallocator_trim_enabled = true\n",
            RunCliOverrides {
                allocator_trim_enabled: Some(false),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert!(!cli_off.allocator_trim_enabled);
        assert!(!cli_off.storage_config().allocator_trim_enabled);

        let cli_on = resolve_toml(
            "",
            RunCliOverrides {
                allocator_trim_enabled: Some(true),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert!(cli_on.allocator_trim_enabled);
        assert!(cli_on.storage_config().allocator_trim_enabled);

        // `allocator_trim_enabled` belongs under `[node]`, not `[http]`.
        let wrong_section = resolve_toml(
            "[http]\nallocator_trim_enabled = true\n",
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            format!("{wrong_section:#}").contains("allocator_trim_enabled"),
            "{wrong_section:#}"
        );
    }

    /// PRR-074: `--delete-state-history` is the only SHiP wipe and is command line only;
    /// `--reset-from-snapshot` no longer implies it.
    #[test]
    fn delete_state_history_flag_parses_and_reset_from_snapshot_no_longer_implies_wipe() {
        let base = || RunCliOverrides {
            spec: Some(PathBuf::from("specs/vaulta.toml")),
            snapshot: Some("snap.bin".to_owned()),
            ..RunCliOverrides::default()
        };
        let defaults = resolve_run_options(Some(NodeConfigFile::default()), base()).unwrap();
        assert!(!defaults.ship_delete_state_history);
        assert!(!defaults.storage_config().ship_delete_state_history);
        assert!(!NodeStorageConfig::default().ship_delete_state_history);

        let reset = resolve_run_options(
            Some(NodeConfigFile::default()),
            RunCliOverrides {
                reset_from_snapshot: true,
                ..base()
            },
        )
        .unwrap();
        assert!(reset.reset_from_snapshot);
        assert!(!reset.storage_config().ship_delete_state_history);

        let delete = resolve_run_options(
            Some(NodeConfigFile::default()),
            RunCliOverrides {
                delete_state_history: true,
                ..base()
            },
        )
        .unwrap();
        assert!(delete.ship_delete_state_history);
        assert!(delete.storage_config().ship_delete_state_history);
        assert!(!delete.reset_from_snapshot);

        let toml_err = NodeConfigFile::from_toml_str("[ship]\ndelete_state_history = true\n")
            .expect_err("delete_state_history is not a config file option");
        assert!(
            format!("{toml_err:#}").contains("unknown field"),
            "{toml_err:#}"
        );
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

    #[test]
    fn parses_deep_api_wormdb_and_commitment_config_and_redacts_auth_tokens() {
        let toml_text = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[node]
state_commitment_hook = true

[deep_api]
listen = "127.0.0.1:9091"
auth_token = "DEEP_API_SUPER_SECRET_TOKEN_123"
max_clients = 32
max_frame_bytes = 8388608
retain_blocks = 2048
io_timeout_secs = 20
max_scan_limit = 5000

[wormdb]
endpoint = "127.0.0.1:6389"
auth_token = "WORMDB_SUPER_SECRET_TOKEN_456"
auth_opcode = 12
key_prefix = "chain1:"
mode = "kv_and_exec"
exec_proc = "apply_antelope_delta"
pub_channel = "antelope.events"
tables = ["key_value", "account", "contract_row", "index64"]
contract_codes = ["eosio.token", "mycontract", "eosio.token"]
action_filters = ["eosio.token::transfer", "mycontract::*", "*::onblock"]
irreversible_only = true
set_worm_flag = true
queue_capacity = 256
connect_timeout_ms = 2500
io_timeout_ms = 3000
initial_backoff_ms = 50
max_backoff_ms = 2000
"#;

        let cfg = NodeConfigFile::from_toml_str(toml_text).expect("valid P4 TOML config");
        let dbg_file = format!("{cfg:?}");
        assert!(
            !dbg_file.contains("DEEP_API_SUPER_SECRET_TOKEN_123"),
            "NodeConfigFile Debug must redact [deep_api].auth_token"
        );
        assert!(
            !dbg_file.contains("WORMDB_SUPER_SECRET_TOKEN_456"),
            "NodeConfigFile Debug must redact [wormdb].auth_token"
        );
        assert!(dbg_file.contains("[REDACTED]"));

        let dbg_deep = format!("{:?}", cfg.deep_api);
        assert!(!dbg_deep.contains("DEEP_API_SUPER_SECRET_TOKEN_123"));
        assert!(dbg_deep.contains("[REDACTED]"));

        let dbg_worm = format!("{:?}", cfg.wormdb);
        assert!(!dbg_worm.contains("WORMDB_SUPER_SECRET_TOKEN_456"));
        assert!(dbg_worm.contains("[REDACTED]"));

        let resolved =
            resolve_run_options(Some(cfg), RunCliOverrides::default()).expect("resolves cleanly");
        assert!(resolved.state_commitment_hook);

        let deep = resolved.deep_api.as_ref().expect("deep_api enabled");
        assert_eq!(deep.server.listen_addr, "127.0.0.1:9091".parse().unwrap());
        assert_eq!(
            deep.server.auth_token.as_deref(),
            Some("DEEP_API_SUPER_SECRET_TOKEN_123")
        );
        assert_eq!(deep.server.max_clients, 32);
        assert_eq!(deep.server.max_frame_bytes, 8_388_608);
        assert_eq!(deep.retain_blocks, 2048);
        assert_eq!(deep.server.io_timeout, Duration::from_secs(20));
        assert_eq!(deep.server.max_scan_limit, 5000);

        let worm = resolved.wormdb.as_ref().expect("wormdb enabled");
        assert_eq!(worm.endpoint, "127.0.0.1:6389");
        assert_eq!(
            worm.auth_token.as_deref(),
            Some("WORMDB_SUPER_SECRET_TOKEN_456")
        );
        assert_eq!(worm.auth_opcode, 12);
        assert_eq!(worm.key_prefix, "chain1:");
        assert_eq!(
            worm.mode,
            WormDbPushMode::KvAndExec {
                procedure: "apply_antelope_delta".to_owned(),
            }
        );
        assert_eq!(worm.pub_channel.as_deref(), Some("antelope.events"));
        assert_eq!(
            worm.tables,
            vec![
                StorageSlot::KeyValue as u8,
                StorageSlot::Account as u8,
                StorageSlot::Index64 as u8,
            ]
        );
        assert_eq!(
            worm.contract_codes,
            vec![
                Name::from_str("eosio.token").unwrap().as_u64(),
                Name::from_str("mycontract").unwrap().as_u64(),
            ]
        );
        assert_eq!(
            worm.action_filters,
            vec![
                (
                    Name::from_str("eosio.token").unwrap().as_u64(),
                    Name::from_str("transfer").unwrap().as_u64(),
                ),
                (Name::from_str("mycontract").unwrap().as_u64(), 0),
                (0, Name::from_str("onblock").unwrap().as_u64()),
            ]
        );
        assert!(worm.irreversible_only);
        assert!(worm.set_worm_flag);
        assert_eq!(worm.queue_capacity, 256);
        assert_eq!(worm.connect_timeout_ms, 2500);
        assert_eq!(worm.io_timeout_ms, 3000);
        assert_eq!(worm.initial_backoff_ms, 50);
        assert_eq!(worm.max_backoff_ms, 2000);

        let dbg_resolved = format!("{resolved:?}");
        assert!(
            !dbg_resolved.contains("DEEP_API_SUPER_SECRET_TOKEN_123"),
            "ResolvedRunOptions Debug must never leak deep_api auth_token"
        );
        assert!(
            !dbg_resolved.contains("WORMDB_SUPER_SECRET_TOKEN_456"),
            "ResolvedRunOptions Debug must never leak wormdb auth_token"
        );
    }

    #[test]
    fn rejects_invalid_wormdb_tables_action_filters_and_exec_proc() {
        let base_spec = |extra: &str| {
            format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[wormdb]\nendpoint = \"127.0.0.1:6389\"\n{extra}"
            )
        };

        let bad_table = NodeConfigFile::from_toml_str(&base_spec(r#"tables = ["not_a_table"]"#))
            .expect("parses TOML");
        let err = resolve_run_options(Some(bad_table), RunCliOverrides::default())
            .expect_err("unknown table must fail fast");
        assert!(format!("{err:#}").contains("unknown table name"));

        let bad_filter =
            NodeConfigFile::from_toml_str(&base_spec(r#"action_filters = ["missing_sep"]"#))
                .expect("parses TOML");
        let err = resolve_run_options(Some(bad_filter), RunCliOverrides::default())
            .expect_err("missing :: separator must fail fast");
        assert!(format!("{err:#}").contains("invalid action filter"));

        let bad_filter_empty =
            NodeConfigFile::from_toml_str(&base_spec(r#"action_filters = ["::transfer"]"#))
                .expect("parses TOML");
        assert!(resolve_run_options(Some(bad_filter_empty), RunCliOverrides::default()).is_err());

        let missing_exec_proc =
            NodeConfigFile::from_toml_str(&base_spec(r#"mode = "exec""#)).expect("parses TOML");
        let err = resolve_run_options(Some(missing_exec_proc), RunCliOverrides::default())
            .expect_err("exec mode without exec_proc must fail fast");
        assert!(format!("{err:#}").contains("exec_proc"));

        let unknown_deep_field = NodeConfigFile::from_toml_str(
            r#"
[deep_api]
auth_token = "DO_NOT_LEAK_ON_PARSE_ERR"
bad_typo = true
"#,
        )
        .expect_err("deny_unknown_fields must reject unknown [deep_api] field");
        assert!(!format!("{unknown_deep_field:#}").contains("DO_NOT_LEAK_ON_PARSE_ERR"));
    }

    fn wormdb_toml(producer: &str, wormdb_extra: &str) -> NodeConfigFile {
        NodeConfigFile::from_toml_str(&format!(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n{producer}\n[wormdb]\nendpoint = \"127.0.0.1:6389\"\n{wormdb_extra}\n"
        ))
        .expect("parses TOML")
    }

    const PRODUCER_SECTION: &str = "[producer]\nnames = [\"proda\"]";

    #[test]
    fn wormdb_overflow_block_refused_when_producing() {
        let producing = wormdb_toml(PRODUCER_SECTION, r#"overflow = "block""#);
        let err = resolve_run_options(Some(producing), RunCliOverrides::default())
            .expect_err("blocking WormDB backpressure must be refused on a producer");
        assert!(format!("{err:#}").contains("overflow"), "{err:#}");

        // A non-producing node may opt in.
        let observer = wormdb_toml(
            "",
            "overflow = \"block\"\nblock_timeout_ms = 500\nqueue_max_bytes = 1048576",
        );
        let resolved = resolve_run_options(Some(observer), RunCliOverrides::default())
            .expect("observer may block");
        let worm = resolved.wormdb.expect("wormdb enabled");
        assert_eq!(worm.overflow, WormDbOverflowPolicy::Block);
        assert_eq!(worm.block_timeout_ms, 500);
        assert_eq!(worm.queue_max_bytes, 1_048_576);

        // The default never blocks the writer, even on a producer.
        let default_producer = wormdb_toml(PRODUCER_SECTION, "");
        let resolved = resolve_run_options(Some(default_producer), RunCliOverrides::default())
            .expect("latch default is fine on a producer");
        assert_eq!(
            resolved.wormdb.expect("wormdb").overflow,
            WormDbOverflowPolicy::Latch
        );
    }

    #[test]
    fn wormdb_on_gap_defaults_and_new_key_defaults() {
        let resolve = |extra: &str| {
            resolve_run_options(Some(wormdb_toml("", extra)), RunCliOverrides::default())
        };
        let kv = resolve("").expect("kv resolves").wormdb.expect("wormdb");
        assert_eq!(kv.on_gap, None);
        assert_eq!(kv.effective_on_gap(), WormDbGapPolicy::Halt);
        assert_eq!(kv.queue_capacity, DEFAULT_QUEUE_CAPACITY);
        assert_eq!(kv.queue_max_bytes, DEFAULT_QUEUE_MAX_BYTES);
        assert_eq!(kv.overflow, WormDbOverflowPolicy::Latch);
        assert_eq!(kv.block_timeout_ms, DEFAULT_BLOCK_TIMEOUT_MS);
        assert!(!kv.clear_gap_on_start);
        assert!(!kv.exec_notify_gap);

        let kv_and_exec = resolve("mode = \"kv_and_exec\"\nexec_proc = \"apply\"")
            .expect("kv_and_exec resolves")
            .wormdb
            .expect("wormdb");
        assert_eq!(kv_and_exec.effective_on_gap(), WormDbGapPolicy::Halt);

        let exec = resolve("mode = \"exec\"\nexec_proc = \"apply\"\nexec_notify_gap = true")
            .expect("exec resolves")
            .wormdb
            .expect("wormdb");
        assert_eq!(exec.effective_on_gap(), WormDbGapPolicy::Continue);
        assert!(exec.exec_notify_gap);

        let explicit = resolve("on_gap = \"continue\"\nclear_gap_on_start = true")
            .expect("explicit on_gap resolves")
            .wormdb
            .expect("wormdb");
        assert_eq!(explicit.effective_on_gap(), WormDbGapPolicy::Continue);
        assert!(explicit.clear_gap_on_start);

        // `exec_notify_gap` needs an EXEC procedure; a zero byte budget is invalid.
        let err = resolve("exec_notify_gap = true").expect_err("exec_notify_gap in kv mode");
        assert!(format!("{err:#}").contains("exec_notify_gap"));
        let err = resolve("queue_max_bytes = 0").expect_err("zero byte budget");
        assert!(format!("{err:#}").contains("queue_max_bytes"));
    }

    #[test]
    fn wormdb_irreversible_only_defaults_true() {
        let resolve = |extra: &str| {
            resolve_run_options(Some(wormdb_toml("", extra)), RunCliOverrides::default())
                .expect("resolves")
                .wormdb
                .expect("wormdb")
        };
        let default_kv = resolve("");
        assert!(default_kv.irreversible_only);
        assert!(!default_kv.keeps_undo_journal());
        let reversible = resolve("irreversible_only = false");
        assert!(!reversible.irreversible_only);
        assert!(reversible.keeps_undo_journal());
        // The library struct default is unchanged.
        assert!(!WormDbPushConfig::default().irreversible_only);
    }

    #[test]
    fn wormdb_set_worm_flag_with_reversible_kv_rejected() {
        let resolve = |extra: &str| {
            resolve_run_options(Some(wormdb_toml("", extra)), RunCliOverrides::default())
        };
        for extra in [
            "set_worm_flag = true
irreversible_only = false",
            "set_worm_flag = true
irreversible_only = false
mode = \"kv_and_exec\"
exec_proc = \"apply\"",
        ] {
            let err = resolve(extra).expect_err("WORM rows cannot be rolled back");
            assert!(format!("{err:#}").contains("irreversible_only"), "{err:#}");
        }
        // With the (default) irreversible gate the flag is fine.
        let gated = resolve("set_worm_flag = true")
            .expect("gated WORM resolves")
            .wormdb
            .expect("wormdb");
        assert!(gated.set_worm_flag && gated.irreversible_only);
    }

    #[test]
    fn wormdb_set_worm_flag_with_exec_only_reversible_ok() {
        let worm = resolve_run_options(
            Some(wormdb_toml(
                "",
                "mode = \"exec\"
exec_proc = \"apply\"
set_worm_flag = true
irreversible_only = false",
            )),
            RunCliOverrides::default(),
        )
        .expect("exec-only mode writes no KV rows")
        .wormdb
        .expect("wormdb");
        assert!(worm.set_worm_flag && !worm.irreversible_only);
    }

    fn deep_section(listen: &str) -> DeepApiConfigSection {
        DeepApiConfigSection {
            listen: Some(listen.parse().expect("listen addr")),
            ..DeepApiConfigSection::default()
        }
    }

    #[test]
    fn deep_api_non_loopback_without_auth_is_rejected() {
        for listen in ["0.0.0.0:9090", "[::]:9090", "192.0.2.10:9090"] {
            let err = resolve_deep_api_config(deep_section(listen), None)
                .expect_err("unauthenticated non-loopback Deep API must be refused");
            assert!(
                err.to_string().contains("allow_unauthenticated_remote"),
                "{listen}: {err}"
            );
        }
        // The CLI listen override goes through the same check.
        let err = resolve_deep_api_config(
            DeepApiConfigSection::default(),
            Some("0.0.0.0:9090".parse().unwrap()),
        )
        .expect_err("CLI wildcard listen without auth");
        assert!(err.to_string().contains("allow_unauthenticated_remote"));
    }

    #[test]
    fn deep_api_loopback_and_ipv4_mapped_loopback_without_auth_are_accepted() {
        for listen in ["127.0.0.1:9090", "[::1]:9090", "[::ffff:127.0.0.1]:9090"] {
            let resolved = resolve_deep_api_config(deep_section(listen), None)
                .unwrap_or_else(|e| panic!("{listen}: {e}"))
                .expect("enabled");
            assert!(!resolved.server.allow_unauthenticated_remote);
        }
    }

    #[test]
    fn deep_api_non_loopback_with_auth_or_opt_in_is_accepted() {
        let mut with_auth = deep_section("0.0.0.0:9090");
        with_auth.auth_token = Some("token".to_owned());
        assert!(resolve_deep_api_config(with_auth, None).is_ok());

        let mut opted_in = deep_section("0.0.0.0:9090");
        opted_in.allow_unauthenticated_remote = Some(true);
        let resolved = resolve_deep_api_config(opted_in, None)
            .expect("explicit opt-in")
            .expect("enabled");
        assert!(resolved.server.allow_unauthenticated_remote);
    }

    #[test]
    fn deep_api_scan_slots_and_byte_budgets_parse_and_validate() {
        let cfg = NodeConfigFile::from_toml_str(
            r#"
[chain]
spec = "specs/alcor-testnet.toml"

[deep_api]
listen = "127.0.0.1:9091"
max_frame_bytes = 8388608
scan_page_max_bytes = 1048576
scan_slots = ["account", "Code", "permission_link"]
max_buffered_bytes_per_client = 4194304
max_total_buffered_bytes = 67108864
"#,
        )
        .expect("valid [deep_api] budgets");
        let deep = resolve_run_options(Some(cfg), RunCliOverrides::default())
            .expect("resolves")
            .deep_api
            .expect("enabled");
        let server = &deep.server;
        assert_eq!(server.effective_scan_page_max_bytes(), 1_048_576);
        assert_eq!(server.effective_max_buffered_bytes_per_client(), 4_194_304);
        assert_eq!(server.effective_max_total_buffered_bytes(), 67_108_864);
        for allowed in [
            StorageSlot::Account,
            StorageSlot::Code,
            StorageSlot::PermissionLink,
            StorageSlot::KeyValue,
            StorageSlot::Index64,
        ] {
            assert!(server.scan_slots.allows(allowed), "{allowed:?}");
        }
        assert!(!server.scan_slots.allows(StorageSlot::Permission));

        // Defaults: contract tables only, 4 MiB pages capped at max_frame_bytes.
        let defaults = resolve_deep_api_config(deep_section("127.0.0.1:9091"), None)
            .unwrap()
            .unwrap();
        assert_eq!(defaults.server.scan_slots, ScanSlotPolicy::ContractTables);
        assert!(!defaults.server.scan_slots.allows(StorageSlot::Code));
        assert_eq!(
            defaults.server.effective_scan_page_max_bytes(),
            4 * 1024 * 1024
        );
        assert_eq!(
            defaults.server.effective_max_buffered_bytes_per_client(),
            8 * 1024 * 1024
        );
        assert_eq!(
            defaults.server.effective_max_total_buffered_bytes(),
            256 * 1024 * 1024
        );

        let mut all = deep_section("127.0.0.1:9091");
        all.scan_slots = Some(vec!["*".to_owned()]);
        let all = resolve_deep_api_config(all, None).unwrap().unwrap();
        assert_eq!(all.server.scan_slots, ScanSlotPolicy::All);

        let mut mixed = deep_section("127.0.0.1:9091");
        mixed.scan_slots = Some(vec!["*".to_owned(), "account".to_owned()]);
        assert!(resolve_deep_api_config(mixed, None).is_err());

        let mut unknown = deep_section("127.0.0.1:9091");
        unknown.scan_slots = Some(vec!["not_a_slot".to_owned()]);
        let err = resolve_deep_api_config(unknown, None).unwrap_err();
        assert!(err.to_string().contains("[deep_api].scan_slots"), "{err}");

        let mut page_too_big = deep_section("127.0.0.1:9091");
        page_too_big.max_frame_bytes = Some(1024);
        page_too_big.scan_page_max_bytes = Some(2048);
        assert!(resolve_deep_api_config(page_too_big, None).is_err());

        let mut client_budget_too_small = deep_section("127.0.0.1:9091");
        client_budget_too_small.scan_page_max_bytes = Some(1024 * 1024);
        client_budget_too_small.max_buffered_bytes_per_client = Some(1024);
        assert!(resolve_deep_api_config(client_budget_too_small, None).is_err());

        let mut total_too_small = deep_section("127.0.0.1:9091");
        total_too_small.max_total_buffered_bytes = Some(1024);
        assert!(resolve_deep_api_config(total_too_small, None).is_err());
    }

    #[test]
    fn cli_flags_enable_and_override_deep_api_wormdb_and_commitment_hook() {
        let cfg = NodeConfigFile::from_toml_str(
            r#"
[chain]
spec = "specs/alcor-testnet.toml"
"#,
        )
        .expect("valid minimal config");

        let resolved = resolve_run_options(
            Some(cfg),
            RunCliOverrides {
                deep_api_listen: Some("127.0.0.1:19091".parse().unwrap()),
                wormdb_endpoint: Some("127.0.0.1:16389".to_owned()),
                state_commitment_hook: Some(true),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI overrides resolve cleanly");

        assert!(resolved.state_commitment_hook);
        assert_eq!(
            resolved.deep_api.as_ref().unwrap().server.listen_addr,
            "127.0.0.1:19091".parse().unwrap()
        );
        assert_eq!(
            resolved.wormdb.as_ref().unwrap().endpoint,
            "127.0.0.1:16389"
        );
    }

    #[test]
    fn parses_ship_dir_and_p2p_isolation_fields_with_cli_overrides() {
        let toml_text = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[p2p]
listen = "127.0.0.1:9876"
suppress_tx_gossip = true
tx_isolated_peers = ["203.0.113.10", "198.51.100.0/24", "2001:db8::/32"]

[ship]
listen = "127.0.0.1:8080"
dir = "data/ship-history"
finality_data_history = true
"#;
        let cfg = NodeConfigFile::from_toml_str(toml_text).expect("valid hardening TOML config");
        let resolved =
            resolve_run_options(Some(cfg.clone()), RunCliOverrides::default()).expect("resolves");
        assert!(resolved.p2p_suppress_tx_gossip);
        assert_eq!(
            resolved.p2p_tx_isolated_peers,
            vec!["203.0.113.10", "198.51.100.0/24", "2001:db8::/32"]
        );
        assert_eq!(resolved.ship_dir, Some(PathBuf::from("data/ship-history")));
        // When `[ship].dir` is set without `retain_blocks`, default to unlimited (`0`) on disk.
        assert_eq!(resolved.ship_retain_blocks, 0);

        // CLI overrides scalar flags (`--ship-dir`, `--ship-retain-blocks`, `--p2p-suppress-tx-gossip`)
        // and appends/dedups `--p2p-tx-isolated-peer`.
        let cli = RunCliOverrides {
            p2p_suppress_tx_gossip: Some(false),
            p2p_tx_isolated_peers: vec!["198.51.100.0/24".to_owned(), "2001:db8::1".to_owned()],
            ship_dir: Some(PathBuf::from("data/ship-cli")),
            ship_retain_blocks: Some(ShipRetainBlocks::Blocks(50_000)),
            ..RunCliOverrides::default()
        };
        let overridden = resolve_run_options(Some(cfg), cli).expect("CLI overrides resolve");
        assert!(!overridden.p2p_suppress_tx_gossip);
        assert_eq!(
            overridden.p2p_tx_isolated_peers,
            vec![
                "203.0.113.10",
                "198.51.100.0/24",
                "2001:db8::/32",
                "2001:db8::1",
            ]
        );
        assert_eq!(overridden.ship_dir, Some(PathBuf::from("data/ship-cli")));
        assert_eq!(overridden.ship_retain_blocks, 50_000);
    }

    #[test]
    fn rejects_invalid_p2p_tx_isolated_peers_entries() {
        for bad in [
            "not-an-ip",
            "203.0.113.1/33",
            "2001:db8::/129",
            "198.51.100.1/",
            "",
        ] {
            let toml_text = format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[p2p]\ntx_isolated_peers = [\"{bad}\"]\n"
            );
            let cfg = NodeConfigFile::from_toml_str(&toml_text).expect("valid TOML syntax");
            assert!(
                resolve_run_options(Some(cfg), RunCliOverrides::default()).is_err(),
                "expected invalid tx_isolated_peers entry '{bad}' to fail validation"
            );
        }
    }

    /// PRR-081: `[ship].compaction_min_interval_secs` defaults to 300 s, reaches the storage
    /// config, and `--ship-compaction-min-interval-secs` overrides it.
    #[test]
    fn resolves_ship_compaction_min_interval_secs() {
        let base = "[chain]
spec = \"specs/alcor-testnet.toml\"
[ship]
dir = \"data/ship\"
";
        let default_cfg = NodeConfigFile::from_toml_str(base).expect("valid TOML");
        let resolved = resolve_run_options(Some(default_cfg), RunCliOverrides::default())
            .expect("default resolves");
        assert_eq!(
            resolved.ship_compaction_min_interval_secs,
            DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS
        );
        assert_eq!(
            resolved.storage_config().ship_compaction_min_interval_secs,
            DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS
        );
        assert_eq!(
            NodeStorageConfig::default().ship_compaction_min_interval_secs,
            DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS
        );

        let toml_cfg = NodeConfigFile::from_toml_str(&format!(
            "{base}compaction_min_interval_secs = 60
"
        ))
        .expect("valid TOML");
        let resolved = resolve_run_options(Some(toml_cfg.clone()), RunCliOverrides::default())
            .expect("toml resolves");
        assert_eq!(
            resolved.storage_config().ship_compaction_min_interval_secs,
            60
        );

        let resolved = resolve_run_options(
            Some(toml_cfg),
            RunCliOverrides {
                ship_compaction_min_interval_secs: Some(0),
                ..RunCliOverrides::default()
            },
        )
        .expect("cli resolves");
        assert_eq!(resolved.ship_compaction_min_interval_secs, 0);
    }

    /// PRR-081 phase B: the SHiP session read tunables default, come from `[ship]`, are
    /// overridden by the command line, reach the storage config, and reject zero batch sizes.
    #[test]
    fn resolves_ship_session_read_tunables() {
        let base = "[chain]
spec = \"specs/alcor-testnet.toml\"
[ship]
dir = \"data/ship\"
";
        let resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).expect("valid TOML")),
            RunCliOverrides::default(),
        )
        .expect("default resolves");
        let storage = resolved.storage_config();
        assert_eq!(storage.ship_max_concurrent_reads, 0);
        assert_eq!(storage.ship_read_batch_max_blocks, 16);
        assert_eq!(storage.ship_read_batch_max_bytes, 8 * 1024 * 1024);
        let defaults = NodeStorageConfig::default();
        assert_eq!(defaults.ship_max_concurrent_reads, 0);
        assert_eq!(defaults.ship_read_batch_max_blocks, 16);
        assert_eq!(defaults.ship_read_batch_max_bytes, 8 * 1024 * 1024);

        let toml_cfg = NodeConfigFile::from_toml_str(&format!(
            "{base}max_concurrent_reads = 2
read_batch_max_blocks = 4
read_batch_max_bytes = 65536
"
        ))
        .expect("valid TOML");
        let storage = resolve_run_options(Some(toml_cfg.clone()), RunCliOverrides::default())
            .expect("toml resolves")
            .storage_config();
        assert_eq!(storage.ship_max_concurrent_reads, 2);
        assert_eq!(storage.ship_read_batch_max_blocks, 4);
        assert_eq!(storage.ship_read_batch_max_bytes, 65_536);

        let storage = resolve_run_options(
            Some(toml_cfg.clone()),
            RunCliOverrides {
                ship_max_concurrent_reads: Some(8),
                ship_read_batch_max_blocks: Some(1),
                ship_read_batch_max_bytes: Some(1024),
                ..RunCliOverrides::default()
            },
        )
        .expect("cli resolves")
        .storage_config();
        assert_eq!(storage.ship_max_concurrent_reads, 8);
        assert_eq!(storage.ship_read_batch_max_blocks, 1);
        assert_eq!(storage.ship_read_batch_max_bytes, 1024);

        for cli in [
            RunCliOverrides {
                ship_read_batch_max_blocks: Some(0),
                ..RunCliOverrides::default()
            },
            RunCliOverrides {
                ship_read_batch_max_bytes: Some(0),
                ..RunCliOverrides::default()
            },
        ] {
            assert!(resolve_run_options(Some(toml_cfg.clone()), cli).is_err());
        }
    }

    #[test]
    fn parses_ship_retain_blocks_unlimited_all_minus_one_zero_numeric_and_rejects_invalid() {
        // 1. `"unlimited"` (case-insensitive) in TOML -> unlimited (`0`).
        for raw in [
            r#""unlimited""#,
            r#""UNLIMITED""#,
            r#""all""#,
            r#""ALL""#,
            "-1",
            "0",
        ] {
            let toml_text = format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\ndir = \"data/ship\"\nretain_blocks = {raw}\n"
            );
            let cfg = NodeConfigFile::from_toml_str(&toml_text)
                .unwrap_or_else(|e| panic!("expected retain_blocks = {raw} to parse: {e:#}"));
            assert_eq!(cfg.ship.retain_blocks, Some(ShipRetainBlocks::Unlimited));
            let resolved = resolve_run_options(Some(cfg), RunCliOverrides::default())
                .expect("unlimited retain_blocks resolves");
            assert_eq!(
                resolved.ship_retain_blocks, 0,
                "retain_blocks = {raw} must resolve to 0 (unlimited)"
            );
        }

        // 2. Omitted `retain_blocks` with `[ship].dir` set -> defaults to unlimited (`0`) on disk.
        let omitted_with_dir = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\ndir = \"data/ship\"\n",
        )
        .expect("valid TOML");
        let resolved_disk = resolve_run_options(Some(omitted_with_dir), RunCliOverrides::default())
            .expect("omitted with dir resolves");
        assert_eq!(resolved_disk.ship_retain_blocks, 0);

        // 3. Omitted `retain_blocks` WITHOUT `[ship].dir` -> defaults to DEFAULT_SHIP_ARCHIVE_CAPACITY (4096).
        let omitted_mem = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nlisten = \"127.0.0.1:8080\"\n",
        )
        .expect("valid TOML");
        let resolved_mem = resolve_run_options(Some(omitted_mem), RunCliOverrides::default())
            .expect("omitted without dir resolves");
        assert_eq!(
            resolved_mem.ship_retain_blocks,
            DEFAULT_SHIP_ARCHIVE_CAPACITY
        );

        // 4. Positive numeric `N` in TOML.
        let numeric = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\ndir = \"data/ship\"\nretain_blocks = 25000\n",
        )
        .expect("valid numeric retain_blocks");
        assert_eq!(
            numeric.ship.retain_blocks,
            Some(ShipRetainBlocks::Blocks(25_000))
        );
        let resolved_num = resolve_run_options(Some(numeric.clone()), RunCliOverrides::default())
            .expect("numeric resolves");
        assert_eq!(resolved_num.ship_retain_blocks, 25_000);

        // 5. CLI `--ship-retain-blocks unlimited|all|-1|0|<N>` via `FromStr` overrides TOML.
        assert_eq!(
            ShipRetainBlocks::from_str("unlimited").unwrap(),
            ShipRetainBlocks::Unlimited
        );
        assert_eq!(
            ShipRetainBlocks::from_str("ALL").unwrap(),
            ShipRetainBlocks::Unlimited
        );
        assert_eq!(
            ShipRetainBlocks::from_str("-1").unwrap(),
            ShipRetainBlocks::Unlimited
        );
        assert_eq!(
            ShipRetainBlocks::from_str("0").unwrap(),
            ShipRetainBlocks::Unlimited
        );
        assert_eq!(
            ShipRetainBlocks::from_str("12345").unwrap(),
            ShipRetainBlocks::Blocks(12_345)
        );
        assert_eq!(ShipRetainBlocks::Unlimited.to_string(), "unlimited");
        assert_eq!(ShipRetainBlocks::Blocks(42).to_string(), "42");

        let cli_unlimited = resolve_run_options(
            Some(numeric),
            RunCliOverrides {
                ship_retain_blocks: Some(ShipRetainBlocks::from_str("unlimited").unwrap()),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI unlimited overrides TOML numeric");
        assert_eq!(cli_unlimited.ship_retain_blocks, 0);

        // 6. Reject invalid strings and invalid negative integers in TOML & FromStr.
        for bad_str in [
            "forever", "infinite", "none", "", "abc", "-2", "12.5", "10_000",
        ] {
            assert!(
                ShipRetainBlocks::from_str(bad_str).is_err(),
                "FromStr must reject invalid '{bad_str}'"
            );
            let bad_toml = format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nretain_blocks = \"{bad_str}\"\n"
            );
            assert!(
                NodeConfigFile::from_toml_str(&bad_toml).is_err(),
                "TOML must reject invalid retain_blocks string '{bad_str}'"
            );
        }
        for bad_int in ["-2", "-100"] {
            let bad_toml = format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nretain_blocks = {bad_int}\n"
            );
            assert!(
                NodeConfigFile::from_toml_str(&bad_toml).is_err(),
                "TOML must reject negative retain_blocks integer {bad_int}"
            );
        }
    }

    #[test]
    fn parses_blocks_and_extended_ship_storage_config_and_validates_constraints() {
        // 1. Defaults when `[blocks]` and extended `[ship]` keys are omitted.
        let minimal =
            NodeConfigFile::from_toml_str("[chain]\nspec = \"specs/alcor-testnet.toml\"\n")
                .expect("minimal config parses");
        let resolved_defaults =
            resolve_run_options(Some(minimal), RunCliOverrides::default()).expect("resolves");
        assert_eq!(resolved_defaults.blocks_dir, None);
        assert_eq!(resolved_defaults.storage_config().blocks_dir, None);
        assert_eq!(resolved_defaults.blocks_format, ConfigStorageFormat::Auto);
        assert_eq!(resolved_defaults.blocks_stride, 1_000_000);
        assert_eq!(resolved_defaults.blocks_max_retained_files, None);
        assert_eq!(resolved_defaults.blocks_archive_dir, None);
        assert_eq!(resolved_defaults.blocks_spring_dir, None);
        assert_eq!(resolved_defaults.blocks_spring_retained_dir, None);
        assert_eq!(resolved_defaults.blocks_hybrid_cutoff_block, None);
        assert_eq!(resolved_defaults.ship_format, ConfigStorageFormat::Auto);
        assert_eq!(resolved_defaults.ship_stride, 1_000_000);
        assert_eq!(resolved_defaults.ship_max_retained_files, None);
        assert_eq!(resolved_defaults.ship_archive_dir, None);
        assert_eq!(resolved_defaults.ship_zlib_level, 1);
        assert!(resolved_defaults.ship_trace_history);
        assert!(resolved_defaults.ship_chain_state_history);
        assert!(resolved_defaults.finality_data_history);
        assert_eq!(resolved_defaults.ship_spring_dir, None);
        assert_eq!(resolved_defaults.ship_spring_retained_dir, None);
        assert_eq!(resolved_defaults.ship_hybrid_cutoff_block, None);

        // 2. All 5 storage format variants roundtrip via TOML, FromStr, Display, and engine enums.
        for (raw, expected, blk_fmt, ship_fmt) in [
            (
                "auto",
                ConfigStorageFormat::Auto,
                BlockLogFormat::Auto,
                ShipStorageFormat::Auto,
            ),
            (
                "native-v1",
                ConfigStorageFormat::NativeV1,
                BlockLogFormat::NativeV1,
                ShipStorageFormat::NativeV1,
            ),
            (
                "native-v2",
                ConfigStorageFormat::NativeV2,
                BlockLogFormat::NativeV2,
                ShipStorageFormat::NativeV2,
            ),
            (
                "spring",
                ConfigStorageFormat::Spring,
                BlockLogFormat::Spring,
                ShipStorageFormat::Spring,
            ),
            (
                "hybrid",
                ConfigStorageFormat::Hybrid,
                BlockLogFormat::Hybrid,
                ShipStorageFormat::Hybrid,
            ),
        ] {
            let toml_text = format!(
                "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[blocks]\nformat = \"{raw}\"\n[ship]\nformat = \"{raw}\"\n"
            );
            let parsed = NodeConfigFile::from_toml_str(&toml_text)
                .unwrap_or_else(|e| panic!("format {raw} must parse: {e:#}"));
            let res = resolve_run_options(Some(parsed), RunCliOverrides::default())
                .unwrap_or_else(|e| panic!("format {raw} must resolve: {e:#}"));
            assert_eq!(res.blocks_format, expected);
            assert_eq!(res.ship_format, expected);
            assert_eq!(expected.to_string(), raw);
            assert_eq!(ConfigStorageFormat::from_str(raw).unwrap(), expected);
            let sc = res.storage_config();
            assert_eq!(sc.blocks_format, blk_fmt);
            assert_eq!(sc.ship_format, ship_fmt);
            assert!(!sc.legacy_v1_empty_default);
        }

        // 3. Full Hybrid `[blocks]` + `[ship]` TOML plus CLI overrides.
        let hybrid_toml = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[blocks]
dir = "sas/blocks"
format = "hybrid"
stride = 500000
max_retained_files = 12
archive_dir = "cold/blocks-archive"
spring_dir = "legacy/blocks"
spring_retained_dir = "legacy/blocks-retained"
hybrid_cutoff_block = 420000000

[ship]
listen = "127.0.0.1:8080"
dir = "data/ship"
format = "hybrid"
stride = 250000
max_retained_files = 8
archive_dir = "cold/ship-archive"
zlib_level = 6
trace_history = true
chain_state_history = false
finality_data_history = true
retain_blocks = "unlimited"
spring_dir = "legacy/state-history"
spring_retained_dir = "retained"
hybrid_cutoff_block = 420000000
"#;
        let hybrid_cfg = NodeConfigFile::from_toml_str(hybrid_toml).expect("valid hybrid config");
        let resolved = resolve_run_options(Some(hybrid_cfg.clone()), RunCliOverrides::default())
            .expect("hybrid config resolves");
        assert_eq!(resolved.blocks_dir, Some(PathBuf::from("sas/blocks")));
        assert_eq!(
            resolved.storage_config().blocks_dir,
            Some(PathBuf::from("sas/blocks"))
        );
        assert_eq!(resolved.blocks_format, ConfigStorageFormat::Hybrid);
        assert_eq!(resolved.blocks_stride, 500_000);
        assert_eq!(resolved.blocks_max_retained_files, Some(12));
        assert_eq!(
            resolved.blocks_archive_dir,
            Some(PathBuf::from("cold/blocks-archive"))
        );
        assert_eq!(
            resolved.blocks_spring_dir,
            Some(PathBuf::from("legacy/blocks"))
        );
        assert_eq!(
            resolved.blocks_spring_retained_dir,
            Some(PathBuf::from("legacy/blocks-retained"))
        );
        assert_eq!(resolved.blocks_hybrid_cutoff_block, Some(420_000_000));

        assert_eq!(resolved.ship_format, ConfigStorageFormat::Hybrid);
        assert_eq!(resolved.ship_stride, 250_000);
        assert_eq!(resolved.ship_max_retained_files, Some(8));
        assert_eq!(
            resolved.ship_archive_dir,
            Some(PathBuf::from("cold/ship-archive"))
        );
        assert_eq!(resolved.ship_zlib_level, 6);
        assert!(resolved.ship_trace_history);
        assert!(!resolved.ship_chain_state_history);
        assert!(resolved.finality_data_history);
        assert_eq!(
            resolved.ship_spring_dir,
            Some(PathBuf::from("legacy/state-history"))
        );
        assert_eq!(
            resolved.ship_spring_retained_dir,
            Some(PathBuf::from("retained"))
        );
        assert_eq!(resolved.ship_hybrid_cutoff_block, Some(420_000_000));

        // CLI overrides supersede TOML scalars.
        let overridden = resolve_run_options(
            Some(hybrid_cfg),
            RunCliOverrides {
                blocks_dir: Some(PathBuf::from("cli/blocks")),
                blocks_stride: Some(0),
                blocks_max_retained_files: Some(4),
                ship_stride: Some(100_000),
                ship_zlib_level: Some(9),
                ship_trace_history: Some(false),
                ship_chain_state_history: Some(true),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI overrides resolve");
        assert_eq!(overridden.blocks_dir, Some(PathBuf::from("cli/blocks")));
        assert_eq!(
            overridden.storage_config().blocks_dir,
            Some(PathBuf::from("cli/blocks"))
        );
        assert_eq!(overridden.blocks_stride, 0);
        assert_eq!(overridden.blocks_max_retained_files, Some(4));
        assert_eq!(overridden.ship_stride, 100_000);
        assert_eq!(overridden.ship_zlib_level, 9);
        assert!(!overridden.ship_trace_history);
        assert!(overridden.ship_chain_state_history);

        // Empty `[blocks].dir` normalizes to `None` via `non_empty_path`.
        let empty_blocks_dir = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[blocks]\ndir = \"\"\n",
        )
        .expect("empty [blocks].dir TOML parses");
        let resolved_empty_dir =
            resolve_run_options(Some(empty_blocks_dir), RunCliOverrides::default())
                .expect("empty [blocks].dir resolves");
        assert_eq!(resolved_empty_dir.blocks_dir, None);
        assert_eq!(resolved_empty_dir.storage_config().blocks_dir, None);

        // 4. Validation failures: zlib_level > 9, hybrid_cutoff_block == 0, Hybrid-only keys on
        //    non-Hybrid formats, and unknown keys under `[blocks]` / `[ship]`.
        let bad_zlib = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nzlib_level = 10\n",
        )
        .expect("parses TOML");
        assert!(
            format!(
                "{:#}",
                resolve_run_options(Some(bad_zlib), RunCliOverrides::default())
                    .expect_err("zlib_level=10 must fail")
            )
            .contains("zlib_level")
        );

        let zero_cutoff_blocks = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[blocks]\nformat = \"hybrid\"\nhybrid_cutoff_block = 0\n",
        )
        .expect("parses TOML");
        assert!(resolve_run_options(Some(zero_cutoff_blocks), RunCliOverrides::default()).is_err());

        let zero_cutoff_ship = NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nformat = \"hybrid\"\nhybrid_cutoff_block = 0\n",
        )
        .expect("parses TOML");
        assert!(resolve_run_options(Some(zero_cutoff_ship), RunCliOverrides::default()).is_err());

        for non_hybrid in ["native-v1", "native-v2", "spring"] {
            for field in [
                r#"spring_dir = "legacy/dir""#,
                r#"spring_retained_dir = "retained""#,
                "hybrid_cutoff_block = 100",
            ] {
                let bad_blocks = NodeConfigFile::from_toml_str(&format!(
                    "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[blocks]\nformat = \"{non_hybrid}\"\n{field}\n"
                ))
                .expect("parses TOML");
                assert!(
                    resolve_run_options(Some(bad_blocks), RunCliOverrides::default()).is_err(),
                    "expected [blocks] {non_hybrid} + {field} to fail"
                );
                let bad_ship = NodeConfigFile::from_toml_str(&format!(
                    "[chain]\nspec = \"specs/alcor-testnet.toml\"\n[ship]\nformat = \"{non_hybrid}\"\n{field}\n"
                ))
                .expect("parses TOML");
                assert!(
                    resolve_run_options(Some(bad_ship), RunCliOverrides::default()).is_err(),
                    "expected [ship] {non_hybrid} + {field} to fail"
                );
            }
        }

        assert!(
            NodeConfigFile::from_toml_str("[blocks]\nunknown_key = 123\n").is_err(),
            "[blocks] must enforce deny_unknown_fields"
        );
        assert!(
            NodeConfigFile::from_toml_str("[ship]\nunknown_ship_key = 123\n").is_err(),
            "[ship] must enforce deny_unknown_fields"
        );
    }

    #[test]
    fn prr059_trace_history_debug_mode_defaults_off_and_resolves_from_toml_and_cli() {
        let base = "[chain]
spec = \"specs/alcor-testnet.toml\"
";
        let defaults = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).expect("parses TOML")),
            RunCliOverrides::default(),
        )
        .expect("defaults resolve");
        assert!(!defaults.ship_trace_history_debug_mode);
        assert!(!defaults.storage_config().ship_trace_history_debug_mode);
        assert!(!NodeStorageConfig::default().ship_trace_history_debug_mode);

        let toml_on = format!(
            "{base}[ship]
trace_history_debug_mode = true
"
        );
        let from_toml = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(&toml_on).expect("parses TOML")),
            RunCliOverrides::default(),
        )
        .expect("TOML resolves");
        assert!(from_toml.ship_trace_history_debug_mode);
        assert!(from_toml.storage_config().ship_trace_history_debug_mode);

        let from_cli = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).expect("parses TOML")),
            RunCliOverrides {
                ship_trace_history_debug_mode: Some(true),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI resolves");
        assert!(from_cli.ship_trace_history_debug_mode);
    }

    #[test]
    fn node_logging_options_resolve_defaults_toml_spring_mode_and_cli_overrides() {
        let base = "[chain]\nspec = \"specs/alcor-testnet.toml\"\n";
        let defaults = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base).expect("parses TOML")),
            RunCliOverrides::default(),
        )
        .expect("defaults resolve");
        assert_eq!(defaults.log_format, LogFormat::Compact);
        assert_eq!(defaults.log_rotation, LogRotation::Daily);
        assert_eq!(defaults.log_max_size_mb, DEFAULT_LOG_MAX_SIZE_MB);
        assert_eq!(defaults.log_max_files, DEFAULT_LOG_MAX_FILES);
        assert_eq!(defaults.status_interval_secs, DEFAULT_STATUS_INTERVAL_SECS);
        assert_eq!(defaults.log_produced_blocks, ProducedBlockLogMode::Round);
        assert!(defaults.log_file.is_none());

        let spring_toml = format!(
            "{base}[node]\nlog_format = \"spring\"\nlog_filter = \"info,ha_mesh=debug\"\nlog_file = \"logs/node.log\"\nlog_rotation = \"hourly\"\nlog_max_size_mb = 50\nlog_max_files = 7\nstatus_interval_secs = 15\n"
        );
        let from_toml = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(&spring_toml).expect("parses TOML")),
            RunCliOverrides::default(),
        )
        .expect("spring TOML resolves");
        assert_eq!(from_toml.log_format, LogFormat::Spring);
        assert_eq!(
            from_toml.toml_log_filter.as_deref(),
            Some("info,ha_mesh=debug")
        );
        assert_eq!(from_toml.log_file, Some(PathBuf::from("logs/node.log")));
        assert_eq!(from_toml.log_rotation, LogRotation::Hourly);
        assert_eq!(from_toml.log_max_size_mb, 50);
        assert_eq!(from_toml.log_max_files, 7);
        assert_eq!(from_toml.status_interval_secs, 15);
        assert_eq!(
            from_toml.log_produced_blocks,
            ProducedBlockLogMode::Block,
            "spring format must default log_produced_blocks to block"
        );

        let from_cli = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(&spring_toml).expect("parses TOML")),
            RunCliOverrides {
                log_format: Some(LogFormat::Json),
                log_filter: Some("warn".to_owned()),
                status_interval_secs: Some(0),
                log_produced_blocks: Some(ProducedBlockLogMode::Round),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI overrides resolve");
        assert_eq!(from_cli.log_format, LogFormat::Json);
        assert_eq!(from_cli.cli_log_filter.as_deref(), Some("warn"));
        assert_eq!(from_cli.status_interval_secs, 0);
        assert_eq!(from_cli.log_produced_blocks, ProducedBlockLogMode::Round);
        assert_eq!(from_cli.log_config().format, LogFormat::Json);
    }

    #[test]
    fn plain_spring_genesis_run_reports_verified_chain_id_and_rejects_mismatches() {
        let temp = tempfile::tempdir().unwrap();
        let genesis_path = temp.path().join("genesis.json");
        let spec_path = temp.path().join("chain.toml");
        let spec_toml = include_str!("../../../../specs/alcor-testnet.toml");
        fs::write(&spec_path, spec_toml).unwrap();
        fs::write(
            &genesis_path,
            crate::genesis::ALCOR_TESTNET_LEGACY_GENESIS_JSON,
        )
        .unwrap();

        let chain_id = ChainSpec::from_toml_str(spec_toml)
            .unwrap()
            .network
            .chain_id;
        let wrong = Checksum256::from_bytes([0xaa; 32]).to_string();
        let options = |chain_id| RunCliOverrides {
            spec: Some(spec_path.clone()),
            genesis_json: Some(genesis_path.clone()),
            chain_id,
            ..RunCliOverrides::default()
        };
        for explicit in [None, Some(chain_id.to_string())] {
            let resolved = resolve_run_options(None, options(explicit.clone())).unwrap();
            assert_eq!(
                resolved.genesis_json.as_deref(),
                Some(genesis_path.as_path())
            );
            assert_eq!(resolved.chain_id, explicit);
        }
        let err = resolve_run_options(None, options(Some(wrong.clone()))).unwrap_err();
        assert!(format!("{err:#}").contains("explicit --chain-id"));

        fs::write(&spec_path, spec_toml.replace(&chain_id.to_string(), &wrong)).unwrap();
        let err = resolve_run_options(None, options(Some(chain_id.to_string()))).unwrap_err();
        assert!(format!("{err:#}").contains("spec.chain_id"));
    }

    #[test]
    fn genesis_archive_cli_and_toml_require_plain_genesis_and_one_source() {
        let temp = tempfile::tempdir().unwrap();
        let genesis_path = temp.path().join("genesis.json");
        let spec_path = temp.path().join("chain.toml");
        let plain = crate::genesis::ALCOR_TESTNET_LEGACY_GENESIS_JSON;
        fs::write(&genesis_path, plain).unwrap();
        fs::write(
            &spec_path,
            include_str!("../../../../specs/alcor-testnet.toml"),
        )
        .unwrap();
        let cli = || RunCliOverrides {
            spec: Some(spec_path.clone()),
            genesis_json: Some(genesis_path.clone()),
            ..RunCliOverrides::default()
        };
        let file = || {
            toml::from_str::<NodeConfigFile>(
                "[blocks]\ngenesis_block_log = 'from-toml'\n[p2p]\npq_tls = true",
            )
            .unwrap()
        };
        let via_toml = resolve_run_options(Some(file()), cli())
            .unwrap()
            .storage_config();
        assert_eq!(
            via_toml.genesis_block_log.as_deref(),
            Some(Path::new("from-toml"))
        );
        assert!(via_toml.genesis_peer_requires_tls);
        let mut options = cli();
        options.genesis_block_log = Some("from-cli/blocks.log".into());
        options.p2p_pq_tls = Some(false);
        let via_cli = resolve_run_options(Some(file()), options)
            .unwrap()
            .storage_config();
        assert_eq!(
            via_cli.genesis_block_log.as_deref(),
            Some(Path::new("from-cli/blocks.log"))
        );
        assert!(!via_cli.genesis_peer_requires_tls);
        let mut hybrid = cli();
        hybrid.blocks_spring_dir = Some("hybrid-source".into());
        hybrid.blocks_format = Some(ConfigStorageFormat::Hybrid);
        let resolved = resolve_run_options(None, hybrid.clone())
            .unwrap()
            .storage_config();
        assert_eq!(
            resolved.blocks_spring_dir.as_deref(),
            Some(Path::new("hybrid-source"))
        );
        assert!(
            resolve_run_options(Some(file()), hybrid)
                .unwrap_err()
                .to_string()
                .contains("select one")
        );
        let invalid_runtime = NodeStorageConfig {
            genesis_block_log: Some("first".into()),
            blocks_spring_dir: Some("second".into()),
            ..NodeStorageConfig::default()
        };
        assert!(invalid_runtime.genesis_archive_source().is_err());
        let mut missing = cli();
        missing.genesis_json = None;
        assert!(
            resolve_run_options(Some(file()), missing)
                .unwrap_err()
                .to_string()
                .contains("requires a plain Spring genesis")
        );
        let mut savanna_keys = cli();
        savanna_keys.genesis_finalizer_keys = vec!["key".into()];
        assert!(
            resolve_run_options(Some(file()), savanna_keys)
                .unwrap_err()
                .to_string()
                .contains("requires a plain Spring genesis")
        );
        let mut extended: serde_json::Value = serde_json::from_str(plain).unwrap();
        extended["savanna"] = serde_json::json!({});
        fs::write(&genesis_path, extended.to_string()).unwrap();
        assert!(
            resolve_run_options(Some(file()), cli())
                .unwrap_err()
                .to_string()
                .contains("requires a plain Spring genesis")
        );
    }

    #[test]
    fn savanna_genesis_run_dispatch_preserves_section_and_finalizer_keys() {
        use antelope_crypto::{
            bls_public_key_from_secret, bls_public_key_to_str, bls_secret_key_from_seed,
        };

        let temp = tempfile::tempdir().unwrap();
        let genesis_path = temp.path().join("genesis.json");
        let spec_toml = include_str!("../../../../specs/alcor-testnet.toml");
        let spec = ChainSpec::from_toml_str(spec_toml).unwrap();
        let spec_path = temp.path().join("chain.toml");
        fs::write(&spec_path, spec_toml).unwrap();
        let plain = crate::genesis::ALCOR_TESTNET_LEGACY_GENESIS_JSON;
        let mut doc: serde_json::Value = serde_json::from_str(plain).unwrap();
        let key = bls_public_key_to_str(
            &bls_public_key_from_secret(&bls_secret_key_from_seed(&[21; 32]).unwrap()).unwrap(),
        );
        let options = |genesis_finalizer_keys| RunCliOverrides {
            spec: Some(spec_path.clone()),
            genesis_json: Some(genesis_path.clone()),
            genesis_finalizer_keys,
            ..RunCliOverrides::default()
        };
        let resolve_savanna = |keys| {
            let resolved = resolve_run_options(None, options(keys)).unwrap();
            crate::genesis::load_and_resolve_genesis(
                resolved.genesis_json.unwrap(),
                &spec,
                &resolved.genesis_finalizer_keys,
            )
        };

        fs::write(&genesis_path, plain).unwrap();
        let from_key = resolve_savanna(vec![key.clone()]).unwrap();
        doc["savanna"] = serde_json::json!({"initial_finalizers": [{"public_key": key}]});
        fs::write(&genesis_path, doc.to_string()).unwrap();
        let from_section = resolve_savanna(Vec::new()).unwrap();
        assert_eq!(from_section.chain_id, spec.network.chain_id);
        assert_eq!(from_section.genesis_block_id(), from_key.genesis_block_id());
        assert_eq!(
            from_section.active_finalizer_policy,
            from_key.active_finalizer_policy
        );

        doc["savanna"]["initial_finalizers"] = serde_json::json!([]);
        fs::write(&genesis_path, doc.to_string()).unwrap();
        let err = resolve_savanna(Vec::new()).unwrap_err();
        assert!(format!("{err:#}").contains("Savanna genesis requires at least one BLS12-381"));
    }

    #[test]
    fn resolves_genesis_json_and_enforces_mutual_exclusions() {
        let toml_cfg = r#"
[chain]
spec = "specs/vaulta.toml"
genesis_json = "genesis.json"
genesis_finalizer_keys = ["PUB_BLS_from_toml"]
"#;
        let parsed = NodeConfigFile::from_toml_str(toml_cfg).expect("genesis TOML parses");
        let resolved = resolve_run_options(
            Some(parsed.clone()),
            RunCliOverrides {
                genesis_finalizer_keys: vec![
                    "PUB_BLS_from_toml".to_owned(),
                    "PUB_BLS_from_cli".to_owned(),
                ],
                ..RunCliOverrides::default()
            },
        )
        .expect("genesis options resolve");
        assert_eq!(resolved.genesis_json, Some(PathBuf::from("genesis.json")));
        assert_eq!(
            resolved.genesis_finalizer_keys,
            vec![
                "PUB_BLS_from_toml".to_owned(),
                "PUB_BLS_from_cli".to_owned()
            ]
        );
        assert!(resolved.snapshot.is_none());

        // Mutually exclusive with `--snapshot` / `[chain].snapshot`.
        let err = resolve_run_options(
            Some(parsed.clone()),
            RunCliOverrides {
                snapshot: Some("bootstrap.bin".to_owned()),
                ..RunCliOverrides::default()
            },
        )
        .expect_err("genesis_json + snapshot must be rejected");
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");

        // Mutually exclusive with `--reset-from-snapshot`.
        let err = resolve_run_options(
            Some(parsed.clone()),
            RunCliOverrides {
                reset_from_snapshot: true,
                ..RunCliOverrides::default()
            },
        )
        .expect_err("genesis_json + reset_from_snapshot must be rejected");
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");

        // Mutually exclusive with `--snapshot-sha256`.
        let err = resolve_run_options(
            Some(parsed),
            RunCliOverrides {
                snapshot_sha256: Some("00".repeat(32)),
                ..RunCliOverrides::default()
            },
        )
        .expect_err("genesis_json + snapshot_sha256 must be rejected");
        assert!(err.to_string().contains("snapshot_sha256"), "got: {err}");

        // `--finalizer-key` without `--genesis-json` rejected.
        let err = resolve_run_options(
            None,
            RunCliOverrides {
                spec: Some(PathBuf::from("specs/vaulta.toml")),
                genesis_finalizer_keys: vec!["PUB_BLS_orphan".to_owned()],
                ..RunCliOverrides::default()
            },
        )
        .expect_err("finalizer keys without genesis_json must be rejected");
        assert!(err.to_string().contains("requires"), "got: {err}");
    }

    #[test]
    fn mdbx_geometry_and_snapshot_sort_node_config_defaults_parsing_and_validation() {
        let base_toml = "[chain]\nspec = \"specs/vaulta.toml\"\n";
        let default_opts = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(base_toml).expect("parses")),
            RunCliOverrides::default(),
        )
        .expect("defaults resolve");
        assert_eq!(default_opts.mdbx_max_size_gb, DEFAULT_MDBX_MAX_SIZE_GB);
        assert_eq!(
            default_opts.mdbx_growth_step_mb,
            DEFAULT_MDBX_GROWTH_STEP_MB
        );
        assert_eq!(
            default_opts.snapshot_sort_memory_mb,
            DEFAULT_SNAPSHOT_SORT_MEMORY_MB
        );
        assert_eq!(default_opts.snapshot_temp_dir, None);

        let storage_default = default_opts.storage_config();
        let mdbx_default = storage_default.mdbx_options().expect("valid default mdbx");
        assert_eq!(
            mdbx_default.max_size_bytes,
            (DEFAULT_MDBX_MAX_SIZE_GB as usize) * 1024 * 1024 * 1024
        );
        assert_eq!(
            mdbx_default.growth_step_bytes,
            (DEFAULT_MDBX_GROWTH_STEP_MB as usize) * 1024 * 1024
        );
        let snap_default = storage_default
            .snapshot_load_options(Path::new("state-mdbx"))
            .expect("valid default snapshot opts");
        assert_eq!(
            snap_default.sort_memory_bytes,
            (DEFAULT_SNAPSHOT_SORT_MEMORY_MB as usize) * 1024 * 1024
        );
        assert_eq!(
            snap_default.temp_dir,
            Some(PathBuf::from("state-mdbx").join(".snapshot-sort-tmp"))
        );

        // Explicit custom TOML values parse and forward cleanly.
        let custom_toml = r#"
[chain]
spec = "specs/vaulta.toml"

[node]
mdbx_max_size_gb = 512
mdbx_growth_step_mb = 128
snapshot_sort_memory_mb = 2048
snapshot_temp_dir = "custom-sort-spill"
"#;
        let custom_opts = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom_toml).expect("parses custom")),
            RunCliOverrides::default(),
        )
        .expect("custom resolves");
        assert_eq!(custom_opts.mdbx_max_size_gb, 512);
        assert_eq!(custom_opts.mdbx_growth_step_mb, 128);
        assert_eq!(custom_opts.snapshot_sort_memory_mb, 2048);
        assert_eq!(
            custom_opts.snapshot_temp_dir,
            Some(PathBuf::from("custom-sort-spill"))
        );
        let custom_storage = custom_opts.storage_config();
        let custom_mdbx = custom_storage.mdbx_options().expect("custom mdbx opts");
        assert_eq!(custom_mdbx.max_size_bytes, 512 * 1024 * 1024 * 1024);
        assert_eq!(custom_mdbx.growth_step_bytes, 128 * 1024 * 1024);
        let custom_snap = custom_storage
            .snapshot_load_options(Path::new("ignored-state-dir"))
            .expect("custom snap opts");
        assert_eq!(custom_snap.sort_memory_bytes, 2048 * 1024 * 1024);
        assert_eq!(
            custom_snap.temp_dir,
            Some(PathBuf::from("custom-sort-spill"))
        );

        // CLI `--snapshot-sort-memory-mb` overrides TOML and supports high-RAM hosts (e.g. 64 GiB).
        let cli_high_ram = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom_toml).expect("parses custom")),
            RunCliOverrides {
                snapshot_sort_memory_mb: Some(65_536),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI 64 GiB sort RAM resolves");
        assert_eq!(cli_high_ram.snapshot_sort_memory_mb, 65_536);

        // Validation failures.
        for (bad_node_lines, expected_substr) in [
            ("mdbx_max_size_gb = 0", "mdbx_max_size_gb"),
            ("mdbx_growth_step_mb = 0", "mdbx_growth_step_mb"),
            (
                "mdbx_max_size_gb = 1\nmdbx_growth_step_mb = 2048",
                "must not exceed mdbx_max_size_gb",
            ),
            ("snapshot_sort_memory_mb = 15", "snapshot_sort_memory_mb"),
        ] {
            let bad_toml =
                format!("[chain]\nspec = \"specs/vaulta.toml\"\n[node]\n{bad_node_lines}\n");
            let err = resolve_run_options(
                Some(NodeConfigFile::from_toml_str(&bad_toml).expect("valid TOML syntax")),
                RunCliOverrides::default(),
            )
            .expect_err("invalid config must be rejected");
            assert!(
                err.to_string().contains(expected_substr),
                "expected '{expected_substr}' in error: {err}"
            );
        }

        // Unknown `[node]` field must still fail under `#[serde(deny_unknown_fields)]`.
        let unknown_toml = "[chain]\nspec = \"specs/vaulta.toml\"\n[node]\nmdbx_unknown_knob = 1\n";
        assert!(NodeConfigFile::from_toml_str(unknown_toml).is_err());
    }

    #[test]
    fn durability_cadence_toml_cli_overrides_and_validation() {
        // Default for both followers and producers is `strict`.
        let default_toml = r#"
[chain]
spec = "specs/vaulta.toml"
[producer]
names = ["proda"]
"#;
        let parsed = NodeConfigFile::from_toml_str(default_toml).expect("default parses");
        let resolved =
            resolve_run_options(Some(parsed), RunCliOverrides::default()).expect("resolves");
        assert_eq!(resolved.durability, NodeDurabilityConfig::default());
        assert!(!resolved.durability.is_any_relaxed());

        // All four modes parse cleanly (case-insensitive in TOML); per-store overrides may be
        // equal or stricter than `[node]`.
        let mixed_toml = r#"
[chain]
spec = "specs/vaulta.toml"

[node]
durability = "NONE"

[blocks]
durability = "Checkpoint"

[ship]
durability = "periodic"
sync_interval_blocks = 2000
sync_interval_ms = 10000
"#;
        let parsed = NodeConfigFile::from_toml_str(mixed_toml).expect("mixed TOML parses");
        let resolved = resolve_run_options(Some(parsed.clone()), RunCliOverrides::default())
            .expect("equal/stricter per-store overrides resolve");
        assert_eq!(resolved.durability.node, DurabilityPolicy::none());
        assert_eq!(resolved.durability.blocks, DurabilityPolicy::checkpoint());
        assert_eq!(
            resolved.durability.ship.cadence,
            DurabilityCadence::Periodic
        );
        assert_eq!(resolved.durability.ship.sync_interval_blocks, Some(2000));
        assert_eq!(resolved.durability.ship.sync_interval_ms, Some(10_000));
        assert_eq!(resolved.storage_config().durability, resolved.durability);

        // CLI `--durability strict` cleanly tightens weaker TOML per-store overrides without failing.
        let cli_tightened = resolve_run_options(
            Some(parsed.clone()),
            RunCliOverrides {
                durability: Some(DurabilityCadence::Strict),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI --durability strict tightens relaxed TOML");
        assert_eq!(cli_tightened.durability, NodeDurabilityConfig::default());

        // CLI `--durability periodic` keeps stricter TOML `[blocks] = checkpoint` intact and
        // applies CLI periodic interval overrides.
        let cli_periodic = resolve_run_options(
            Some(parsed),
            RunCliOverrides {
                durability: Some(DurabilityCadence::Periodic),
                sync_interval_blocks: Some(500),
                sync_interval_ms: Some(0),
                ..RunCliOverrides::default()
            },
        )
        .expect("CLI --durability periodic resolves");
        assert_eq!(
            cli_periodic.durability.node.cadence,
            DurabilityCadence::Periodic
        );
        assert_eq!(cli_periodic.durability.node.sync_interval_blocks, Some(500));
        assert_eq!(cli_periodic.durability.node.sync_interval_ms, None);
        assert_eq!(
            cli_periodic.durability.blocks,
            DurabilityPolicy::checkpoint()
        );
        assert_eq!(
            cli_periodic.durability.ship.cadence,
            DurabilityCadence::Periodic
        );

        // Rejects `[blocks]` or `[ship]` weaker than `[node]` (both in TOML and via CLI).
        for weaker_toml in [
            "[chain]\nspec = \"specs/vaulta.toml\"\n[node]\ndurability = \"strict\"\n[blocks]\ndurability = \"checkpoint\"\n",
            "[chain]\nspec = \"specs/vaulta.toml\"\n[node]\ndurability = \"strict\"\n[ship]\ndurability = \"none\"\n",
            "[chain]\nspec = \"specs/vaulta.toml\"\n[node]\ndurability = \"checkpoint\"\n[blocks]\ndurability = \"periodic\"\n",
            "[chain]\nspec = \"specs/vaulta.toml\"\n[node]\ndurability = \"periodic\"\n[ship]\ndurability = \"none\"\n",
        ] {
            let cfg = NodeConfigFile::from_toml_str(weaker_toml).expect("syntax valid");
            let err = resolve_run_options(Some(cfg), RunCliOverrides::default())
                .expect_err("store weaker than [node] must be rejected");
            assert!(
                err.to_string()
                    .contains("cannot be weaker than [node].durability"),
                "got: {err}"
            );
        }
        let err = resolve_run_options(
            None,
            RunCliOverrides {
                spec: Some(PathBuf::from("specs/vaulta.toml")),
                durability: Some(DurabilityCadence::Strict),
                ship_durability: Some(DurabilityCadence::None),
                ..RunCliOverrides::default()
            },
        )
        .expect_err("explicit CLI weaker store override must be rejected");
        assert!(
            err.to_string()
                .contains("cannot be weaker than [node].durability"),
            "got: {err}"
        );

        // `[node]` periodic inherits defaults (1000 blocks / 5000 ms) into `[blocks]` and `[ship]`.
        let periodic_default_toml = r#"
[chain]
spec = "specs/vaulta.toml"
[node]
durability = "periodic"
"#;
        let parsed =
            NodeConfigFile::from_toml_str(periodic_default_toml).expect("periodic default parses");
        let resolved =
            resolve_run_options(Some(parsed), RunCliOverrides::default()).expect("resolves");
        for policy in [
            resolved.durability.node,
            resolved.durability.blocks,
            resolved.durability.ship,
        ] {
            assert_eq!(policy.cadence, DurabilityCadence::Periodic);
            assert_eq!(
                policy.sync_interval_blocks,
                Some(crate::durability::DEFAULT_PERIODIC_SYNC_INTERVAL_BLOCKS)
            );
            assert_eq!(
                policy.sync_interval_ms,
                Some(crate::durability::DEFAULT_PERIODIC_SYNC_INTERVAL_MS)
            );
        }

        // Validation rejects `periodic` with both intervals disabled (`0`).
        let zero_periodic = r#"
[chain]
spec = "specs/vaulta.toml"
[node]
durability = "periodic"
sync_interval_blocks = 0
sync_interval_ms = 0
"#;
        let parsed = NodeConfigFile::from_toml_str(zero_periodic).expect("syntax valid");
        let err = resolve_run_options(Some(parsed), RunCliOverrides::default())
            .expect_err("both zero intervals must be rejected");
        assert!(
            err.to_string().contains("sync_interval_blocks >= 1"),
            "got: {err}"
        );

        // Invalid mode string rejected.
        let bad_mode = r#"
[chain]
spec = "specs/vaulta.toml"
[node]
durability = "unsafe-fast"
"#;
        assert!(NodeConfigFile::from_toml_str(bad_mode).is_err());

        // Unknown fields rejected under `#[serde(deny_unknown_fields)]`.
        for bad_unknown in [
            "[node]\ndurability_mode = \"none\"\n",
            "[blocks]\nfsync_cadence = \"none\"\n",
            "[ship]\nsync_every_ms = 1000\n",
        ] {
            assert!(
                NodeConfigFile::from_toml_str(bad_unknown).is_err(),
                "unknown field must be rejected: {bad_unknown}"
            );
        }
    }

    #[test]
    fn producer_api_remote_exposure_refused_unless_opted_in_and_token_redacted() {
        // 1. Non-loopback bind (0.0.0.0 and [::]) with enable_producer_api = true MUST fail startup.
        for addr in ["0.0.0.0:8888", "[::]:8888", "192.0.2.10:8888"] {
            let toml = format!(
                r#"
[chain]
spec = "specs/vaulta.toml"
[http]
listen = "{addr}"
enable_producer_api = true
"#
            );
            let parsed = NodeConfigFile::from_toml_str(&toml).unwrap();
            let err = resolve_run_options(Some(parsed), RunCliOverrides::default())
                .expect_err("non-loopback producer API must fail closed");
            let err_msg = err.to_string();
            assert!(
                err_msg.contains("[http].allow_remote_producer_api = true")
                    && err_msg.contains("--allow-remote-producer-api")
                    && err_msg.contains("producer_api_token"),
                "expected clear error naming TOML/CLI flag and producer_api_token, got: {err_msg}"
            );
        }

        // 1b. Non-loopback bind with enable_admin_snapshot_api = true also fails closed at startup.
        let snap_remote_toml = r#"
[chain]
spec = "specs/vaulta.toml"
[http]
listen = "0.0.0.0:8888"
enable_admin_snapshot_api = true
"#;
        let parsed = NodeConfigFile::from_toml_str(snap_remote_toml).unwrap();
        let err_msg = resolve_run_options(Some(parsed), RunCliOverrides::default())
            .expect_err("non-loopback enable_admin_snapshot_api must fail closed")
            .to_string();
        assert!(
            err_msg.contains("[http].allow_remote_producer_api = true")
                && err_msg.contains("--allow-remote-producer-api")
                && err_msg.contains("producer_api_token"),
            "unexpected admin snapshot startup refusal: {err_msg}"
        );

        // 2. Loopback binds (127.0.0.1 and [::1]) are allowed without allow_remote_producer_api.
        for addr in ["127.0.0.1:8888", "[::1]:8888"] {
            let toml = format!(
                r#"
[chain]
spec = "specs/vaulta.toml"
[http]
listen = "{addr}"
enable_producer_api = true
"#
            );
            let parsed = NodeConfigFile::from_toml_str(&toml).unwrap();
            let resolved = resolve_run_options(Some(parsed), RunCliOverrides::default())
                .expect("loopback producer API allowed");
            assert!(resolved.enable_producer_api);
            assert!(!resolved.allow_remote_producer_api);
        }

        // 3. Explicit allow_remote_producer_api = true (TOML or CLI) allows non-loopback bind.
        let remote_toml = r#"
[chain]
spec = "specs/vaulta.toml"
[http]
listen = "0.0.0.0:8888"
enable_producer_api = true
allow_remote_producer_api = true
producer_api_token = "super-secret-bp-token-93"
"#;
        let parsed = NodeConfigFile::from_toml_str(remote_toml).unwrap();
        let dbg_http = format!("{:?}", parsed.http);
        assert!(
            !dbg_http.contains("super-secret-bp-token-93"),
            "HttpConfigSection Debug leaked token: {dbg_http}"
        );
        assert!(dbg_http.contains("<redacted>"));

        let resolved = resolve_run_options(Some(parsed), RunCliOverrides::default())
            .expect("explicit remote opt-in allowed");
        assert!(resolved.allow_remote_producer_api);
        assert_eq!(
            resolved.producer_api_token.as_deref(),
            Some("super-secret-bp-token-93")
        );
        let dbg_resolved = format!("{resolved:?}");
        assert!(
            !dbg_resolved.contains("super-secret-bp-token-93"),
            "ResolvedRunOptions Debug leaked token: {dbg_resolved}"
        );

        // 4. Empty or whitespace-containing tokens are rejected fail-closed.
        for bad_tok in ["", "   ", "has space", "line\nbreak"] {
            let parsed = NodeConfigFile::from_toml_str(
                r#"
[chain]
spec = "specs/vaulta.toml"
[http]
listen = "127.0.0.1:8888"
enable_producer_api = true
"#,
            )
            .unwrap();
            let cli = RunCliOverrides {
                producer_api_token: Some(bad_tok.to_owned()),
                ..RunCliOverrides::default()
            };
            let dbg_cli = format!("{cli:?}");
            assert!(!dbg_cli.contains("has space"));
            let err = resolve_run_options(Some(parsed), cli)
                .expect_err("empty/whitespace token must be rejected");
            assert!(err.to_string().contains("producer_api_token"), "got: {err}");
        }
    }

    #[test]
    fn filter_lists_and_greylist_parse_merge_and_reject_conflicts() {
        let eos_key = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV";
        let toml = format!(
            r#"
[chain]
spec = "specs/vaulta.toml"
[node]
actor_blacklist = ["badactor1"]
resource_greylist = ["spammer1"]
[producer]
actor_blacklist = ["badactor2"]
contract_blacklist = ["badcontract"]
action_blacklist = ["eosio.token::transfer"]
key_blacklist = ["{eos_key}"]
resource_greylist = ["spammer2"]
greylist_limit = 50
"#
        );
        let parsed = NodeConfigFile::from_toml_str(&toml).unwrap();
        let resolved = resolve_run_options(
            Some(parsed),
            RunCliOverrides {
                actor_blacklist: vec!["badactor3".into()],
                resource_greylist: vec!["spammer3".into()],
                ..RunCliOverrides::default()
            },
        )
        .expect("valid filter lists + greylist");

        assert_eq!(
            resolved.filter_lists.actor_blacklist,
            BTreeSet::from([
                Name::from_str("badactor1").unwrap(),
                Name::from_str("badactor2").unwrap(),
                Name::from_str("badactor3").unwrap(),
            ])
        );
        assert_eq!(
            resolved.filter_lists.contract_blacklist,
            BTreeSet::from([Name::from_str("badcontract").unwrap()])
        );
        assert_eq!(
            resolved.filter_lists.action_blacklist,
            BTreeSet::from([(
                Name::from_str("eosio.token").unwrap(),
                Name::from_str("transfer").unwrap()
            )])
        );
        assert_eq!(
            resolved.filter_lists.key_blacklist,
            BTreeSet::from([parse_filter_public_key(eos_key).unwrap()])
        );
        assert_eq!(
            resolved.resource_greylist.accounts,
            BTreeSet::from([
                Name::from_str("spammer1").unwrap(),
                Name::from_str("spammer2").unwrap(),
                Name::from_str("spammer3").unwrap(),
            ])
        );
        assert_eq!(resolved.resource_greylist.limit, 50);

        // Simultaneous whitelist + blacklist is permitted (Spring controller.cpp: whitelist wins).
        let both_lists_toml = r#"
[chain]
spec = "specs/vaulta.toml"
[producer]
actor_whitelist = ["alice"]
actor_blacklist = ["bob"]
contract_whitelist = ["good"]
contract_blacklist = ["bad"]
"#;
        let parsed = NodeConfigFile::from_toml_str(both_lists_toml).unwrap();
        let resolved_both = resolve_run_options(Some(parsed), RunCliOverrides::default())
            .expect("Spring permits simultaneous whitelist + blacklist with whitelist precedence");
        assert_eq!(
            resolved_both.filter_lists.actor_whitelist,
            BTreeSet::from([Name::from_str("alice").unwrap()])
        );
        assert_eq!(
            resolved_both.filter_lists.actor_blacklist,
            BTreeSet::from([Name::from_str("bob").unwrap()])
        );
        assert_eq!(
            resolved_both.filter_lists.contract_whitelist,
            BTreeSet::from([Name::from_str("good").unwrap()])
        );
        assert_eq!(
            resolved_both.filter_lists.contract_blacklist,
            BTreeSet::from([Name::from_str("bad").unwrap()])
        );

        // Out-of-range greylist_limit (0 or 1001) rejected at startup.
        for bad_limit in [0u32, 1001u32] {
            let parsed = NodeConfigFile::from_toml_str(
                r#"
[chain]
spec = "specs/vaulta.toml"
"#,
            )
            .unwrap();
            assert!(
                resolve_run_options(
                    Some(parsed),
                    RunCliOverrides {
                        greylist_limit: Some(bad_limit),
                        ..RunCliOverrides::default()
                    },
                )
                .is_err()
            );
        }
    }

    #[test]
    fn subjective_billing_config_toml_cli_defaults_and_validation() {
        // 1. Defaults match Spring producer_plugin.cpp.
        let minimal = NodeConfigFile::from_toml_str(
            r#"
[chain]
spec = "specs/vaulta.toml"
"#,
        )
        .unwrap();
        let resolved_default =
            resolve_run_options(Some(minimal), RunCliOverrides::default()).unwrap();
        let sb = &resolved_default.subjective_billing;
        assert!(!sb.disable_subjective_billing);
        assert!(sb.disable_subjective_api_billing);
        assert!(sb.disable_subjective_p2p_billing);
        assert!(sb.disable_subjective_account_billing.is_empty());
        assert_eq!(sb.subjective_cpu_leeway_us, 31_000);
        assert_eq!(sb.subjective_account_max_failures, 3);
        assert_eq!(sb.subjective_account_max_failures_window_size, 1);
        assert_eq!(sb.subjective_account_decay_time_minutes, 1_440);

        // 2. Full [producer] TOML parsing + CLI overrides.
        let toml = r#"
[chain]
spec = "specs/vaulta.toml"
[producer]
disable_subjective_billing = false
disable_subjective_api_billing = false
disable_subjective_p2p_billing = false
disable_subjective_account_billing = ["alice"]
subjective_cpu_leeway_us = 25000
subjective_account_max_failures = 5
subjective_account_max_failures_window_size = 4
subjective_account_decay_time_minutes = 60
"#;
        let parsed = NodeConfigFile::from_toml_str(toml).unwrap();
        let resolved = resolve_run_options(
            Some(parsed),
            RunCliOverrides {
                disable_subjective_account_billing: vec!["bob".into()],
                subjective_cpu_leeway_us: Some(40_000),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert!(!resolved.subjective_billing.disable_subjective_billing);
        assert!(!resolved.subjective_billing.disable_subjective_api_billing);
        assert!(!resolved.subjective_billing.disable_subjective_p2p_billing);
        assert_eq!(
            resolved
                .subjective_billing
                .disable_subjective_account_billing,
            BTreeSet::from([
                Name::from_str("alice").unwrap(),
                Name::from_str("bob").unwrap()
            ])
        );
        assert_eq!(resolved.subjective_billing.subjective_cpu_leeway_us, 40_000);
        assert_eq!(
            resolved.subjective_billing.subjective_account_max_failures,
            5
        );
        assert_eq!(
            resolved
                .subjective_billing
                .subjective_account_max_failures_window_size,
            4
        );
        assert_eq!(
            resolved
                .subjective_billing
                .subjective_account_decay_time_minutes,
            60
        );

        // 3. Startup validation rejects negative leeway, zero window, zero decay, and invalid account names.
        for bad_cli in [
            RunCliOverrides {
                subjective_cpu_leeway_us: Some(-1),
                ..RunCliOverrides::default()
            },
            RunCliOverrides {
                subjective_account_max_failures_window_size: Some(0),
                ..RunCliOverrides::default()
            },
            RunCliOverrides {
                subjective_account_decay_time_minutes: Some(0),
                ..RunCliOverrides::default()
            },
            RunCliOverrides {
                disable_subjective_account_billing: vec!["INVALID_NAME!".into()],
                ..RunCliOverrides::default()
            },
        ] {
            let parsed = NodeConfigFile::from_toml_str(
                r#"
[chain]
spec = "specs/vaulta.toml"
"#,
            )
            .unwrap();
            assert!(resolve_run_options(Some(parsed), bad_cli).is_err());
        }
    }

    #[test]
    fn storage_l1_hot_row_cache_defaults_overrides_validation_and_bp_guard() {
        let base_toml = r#"
[chain]
spec = "specs/vaulta.toml"
"#;
        // 1. Default is disabled (`0` = zero overhead, `l1_cache_config() == None`).
        let parsed = NodeConfigFile::from_toml_str(base_toml).unwrap();
        let default = resolve_run_options(Some(parsed), RunCliOverrides::default()).unwrap();
        assert_eq!(default.hot_row_cache_mb, 0);
        assert_eq!(default.hot_row_cache_max_entry_bytes, 65_536);
        assert_eq!(default.hot_row_cache_negative_pct, 15);
        assert!(
            default
                .storage_config()
                .l1_cache_config()
                .unwrap()
                .is_none()
        );

        // 2. `[storage]` section parses and CLI overrides take precedence.
        let with_storage = r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
hot_row_cache_mb = 256
hot_row_cache_max_entry_bytes = 32768
hot_row_cache_negative_pct = 20
"#;
        let parsed = NodeConfigFile::from_toml_str(with_storage).unwrap();
        let resolved = resolve_run_options(
            Some(parsed.clone()),
            RunCliOverrides {
                hot_row_cache_mb: Some(512),
                hot_row_cache_negative_pct: Some(10),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(resolved.hot_row_cache_mb, 512);
        assert_eq!(resolved.hot_row_cache_max_entry_bytes, 32_768);
        assert_eq!(resolved.hot_row_cache_negative_pct, 10);
        let l1_cfg = resolved
            .storage_config()
            .l1_cache_config()
            .unwrap()
            .expect("enabled L1 cache config");
        assert_eq!(l1_cfg.capacity_bytes, 512 * 1024 * 1024);
        assert_eq!(l1_cfg.max_entry_bytes, 32_768);
        assert_eq!(l1_cfg.negative_pct, 10);
        assert!(!l1_cfg.serve_writer_reads);
        assert!(!l1_cfg.shadow_verify);

        // 3. Unknown field in `[storage]` is rejected (`deny_unknown_fields`).
        let bad_field = r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
hot_row_cache_mbs = 128
"#;
        assert!(NodeConfigFile::from_toml_str(bad_field).is_err());

        // 4. Bounds validation: negative_pct > 50 or max_entry_bytes == 0 rejected.
        assert!(
            resolve_run_options(
                Some(parsed.clone()),
                RunCliOverrides {
                    hot_row_cache_negative_pct: Some(51),
                    ..RunCliOverrides::default()
                },
            )
            .is_err()
        );
        assert!(
            resolve_run_options(
                Some(parsed),
                RunCliOverrides {
                    hot_row_cache_max_entry_bytes: Some(0),
                    ..RunCliOverrides::default()
                },
            )
            .is_err()
        );

        // 5. Fail-closed BP/finalizer guardrail: refuse `hot_row_cache_mb > 0` whenever
        //    producer names, signature providers, signature_provider_file, or `[ha_mesh]` are set.
        let bp_name_err = resolve_run_options(
            Some(
                NodeConfigFile::from_toml_str(
                    r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
hot_row_cache_mb = 128

[producer]
names = ["alice"]
"#,
                )
                .unwrap(),
            ),
            RunCliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            bp_name_err.to_string().contains("read-tier only"),
            "unexpected error: {bp_name_err}"
        );

        let sig_prov_err = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(with_storage).unwrap()),
            RunCliOverrides {
                signature_providers: vec!["PUB_BLS_dummy=KEY:PVT_BLS_dummy".into()],
                ..RunCliOverrides::default()
            },
        )
        .unwrap_err();
        assert!(
            sig_prov_err.to_string().contains("Phase 1B"),
            "unexpected error: {sig_prov_err}"
        );

        let sig_file_err = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(with_storage).unwrap()),
            RunCliOverrides {
                signature_provider_file: Some(PathBuf::from("keys.txt")),
                ..RunCliOverrides::default()
            },
        )
        .unwrap_err();
        assert!(
            sig_file_err.to_string().contains("read-tier only"),
            "unexpected error: {sig_file_err}"
        );

        // Disabled (`hot_row_cache_mb = 0`) remains 100% allowed on producers/finalizers!
        let bp_disabled = resolve_run_options(
            Some(
                NodeConfigFile::from_toml_str(
                    r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
hot_row_cache_mb = 0

[producer]
names = ["alice"]
"#,
                )
                .unwrap(),
            ),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(bp_disabled.hot_row_cache_mb, 0);
    }

    #[test]
    fn disk_guard_config_defaults_toml_int_float_cli_validation_and_producers() {
        let base_toml = r#"
[chain]
spec = "specs/vaulta.toml"
"#;
        // 1. Default separation:
        //    - `NodeStorageConfig::default()` disables disk guard (`0.0`, `0.0`, `10s`) so
        //      programmatic unit tests on tight dev disks never spuriously fail.
        //    - `resolve_run_options()` defaults to `98.0%`, `4.0 GiB`, `10s` and forwards it
        //      into `storage_config()`.
        let prog_default = NodeStorageConfig::default();
        assert_eq!(prog_default.disk_guard.max_disk_usage_pct, 0.0);
        assert_eq!(prog_default.disk_guard.min_free_disk_gb, 0.0);
        assert_eq!(prog_default.disk_guard.check_interval_secs, 10);
        assert!(!prog_default.disk_guard.is_enabled());

        let parsed_base = NodeConfigFile::from_toml_str(base_toml).unwrap();
        let default_run =
            resolve_run_options(Some(parsed_base.clone()), RunCliOverrides::default()).unwrap();
        assert_eq!(default_run.disk_guard.max_disk_usage_pct, 98.0);
        assert_eq!(default_run.disk_guard.min_free_disk_gb, 4.0);
        assert_eq!(default_run.disk_guard.check_interval_secs, 10);
        assert!(default_run.disk_guard.is_enabled());
        assert_eq!(
            default_run.storage_config().disk_guard,
            default_run.disk_guard
        );

        // Explicit `0` for both disables the guard cleanly.
        let disabled_run = resolve_run_options(
            Some(parsed_base),
            RunCliOverrides {
                max_disk_usage_pct: Some(0.0),
                min_free_disk_gb: Some(0.0),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert!(!disabled_run.disk_guard.is_enabled());

        // 2. TOML integers (`95`, `10`) deserialize cleanly into `Option<f64>`.
        let int_toml = r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
max_disk_usage_pct = 95
min_free_disk_gb = 10
disk_check_interval_secs = 15
"#;
        let parsed_int = NodeConfigFile::from_toml_str(int_toml).unwrap();
        let resolved_int =
            resolve_run_options(Some(parsed_int.clone()), RunCliOverrides::default()).unwrap();
        assert_eq!(resolved_int.disk_guard.max_disk_usage_pct, 95.0);
        assert_eq!(resolved_int.disk_guard.min_free_disk_gb, 10.0);
        assert_eq!(resolved_int.disk_guard.check_interval_secs, 15);

        // 3. TOML floats (`97.5`, `2.5`) deserialize cleanly and CLI overrides take precedence.
        let float_toml = r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
max_disk_usage_pct = 97.5
min_free_disk_gb = 2.5
disk_check_interval_secs = 20
"#;
        let parsed_float = NodeConfigFile::from_toml_str(float_toml).unwrap();
        let resolved_float =
            resolve_run_options(Some(parsed_float.clone()), RunCliOverrides::default()).unwrap();
        assert_eq!(resolved_float.disk_guard.max_disk_usage_pct, 97.5);
        assert_eq!(resolved_float.disk_guard.min_free_disk_gb, 2.5);
        assert_eq!(resolved_float.disk_guard.check_interval_secs, 20);

        let cli_overridden = resolve_run_options(
            Some(parsed_float),
            RunCliOverrides {
                max_disk_usage_pct: Some(0.0),
                min_free_disk_gb: Some(5.5),
                disk_check_interval_secs: Some(3),
                ..RunCliOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(cli_overridden.disk_guard.max_disk_usage_pct, 0.0);
        assert_eq!(cli_overridden.disk_guard.min_free_disk_gb, 5.5);
        assert_eq!(cli_overridden.disk_guard.check_interval_secs, 3);
        assert!(cli_overridden.disk_guard.is_enabled());

        // 4. Validation rejects invalid percentages, GiB values, and check intervals.
        for bad_pct in [f64::NAN, f64::INFINITY, -1.0, 100.0, 101.0] {
            assert!(
                resolve_run_options(
                    Some(parsed_int.clone()),
                    RunCliOverrides {
                        max_disk_usage_pct: Some(bad_pct),
                        ..RunCliOverrides::default()
                    },
                )
                .is_err(),
                "expected rejection for max_disk_usage_pct={bad_pct}"
            );
        }
        for bad_gb in [f64::NAN, f64::INFINITY, -0.5, 1e30] {
            assert!(
                resolve_run_options(
                    Some(parsed_int.clone()),
                    RunCliOverrides {
                        min_free_disk_gb: Some(bad_gb),
                        ..RunCliOverrides::default()
                    },
                )
                .is_err(),
                "expected rejection for min_free_disk_gb={bad_gb}"
            );
        }
        for bad_interval in [0, 3601] {
            assert!(
                resolve_run_options(
                    Some(parsed_int.clone()),
                    RunCliOverrides {
                        disk_check_interval_secs: Some(bad_interval),
                        ..RunCliOverrides::default()
                    },
                )
                .is_err(),
                "expected rejection for disk_check_interval_secs={bad_interval}"
            );
        }

        // 5. Disk guard is explicitly allowed on block producers and Savanna finalizers!
        let producer_toml = r#"
[chain]
spec = "specs/vaulta.toml"

[storage]
max_disk_usage_pct = 96.5
min_free_disk_gb = 25
disk_check_interval_secs = 5

[producer]
names = ["alice"]
signature_providers = ["PUB_BLS_dummy=KEY:PVT_BLS_dummy"]
"#;
        let bp_ok = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(producer_toml).unwrap()),
            RunCliOverrides::default(),
        )
        .expect("disk guard must be allowed on producers and finalizers");
        assert_eq!(bp_ok.disk_guard.max_disk_usage_pct, 96.5);
        assert_eq!(bp_ok.disk_guard.min_free_disk_gb, 25.0);
        assert_eq!(bp_ok.disk_guard.check_interval_secs, 5);
    }

    #[test]
    fn storage_sealed_page_cache_defaults_parsing_and_wiring() {
        // 1. Default when `[storage]` is omitted: disabled (`false`) with recency windows
        //    `2` sealed segments and `64 MiB` active tail.
        let minimal = r#"
[chain]
spec = "specs/example.toml"
"#;
        let default_resolved = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(minimal).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            default_resolved.sealed_page_cache,
            SealedPageCachePolicy {
                evict_sealed_page_cache: false,
                keep_recent_sealed_segments: 2,
                keep_recent_page_cache_bytes: 64 * 1024 * 1024,
            }
        );
        assert_eq!(
            default_resolved.storage_config().sealed_page_cache,
            default_resolved.sealed_page_cache
        );
        assert!(
            !NodeStorageConfig::default()
                .sealed_page_cache
                .evict_sealed_page_cache
        );

        // 2. Explicit opt-in with custom recency windows (including 0 = immediate).
        let custom_enabled = r#"
[chain]
spec = "specs/example.toml"

[storage]
evict_sealed_page_cache = true
keep_recent_sealed_segments = 0
keep_recent_page_cache_bytes = 16777216
"#;
        let resolved_enabled = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(custom_enabled).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert!(resolved_enabled.sealed_page_cache.evict_sealed_page_cache);
        assert_eq!(
            resolved_enabled
                .sealed_page_cache
                .keep_recent_sealed_segments,
            0
        );
        assert_eq!(
            resolved_enabled
                .sealed_page_cache
                .keep_recent_page_cache_bytes,
            16 * 1024 * 1024
        );
        assert_eq!(
            resolved_enabled.storage_config().sealed_page_cache,
            resolved_enabled.sealed_page_cache
        );

        // 3. Custom recency windows allowed on producer/finalizer nodes as well.
        let producer_custom = r#"
[chain]
spec = "specs/example.toml"

[storage]
evict_sealed_page_cache = true
keep_recent_sealed_segments = 5
keep_recent_page_cache_bytes = 134217728

[producer]
names = ["alice"]
signature_providers = ["PUB_BLS_dummy=KEY:PVT_BLS_dummy"]
"#;
        let resolved_prod = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(producer_custom).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert!(resolved_prod.sealed_page_cache.evict_sealed_page_cache);
        assert_eq!(
            resolved_prod.sealed_page_cache.keep_recent_sealed_segments,
            5
        );
        assert_eq!(
            resolved_prod.sealed_page_cache.keep_recent_page_cache_bytes,
            128 * 1024 * 1024
        );

        // 4. Reject `keep_recent_page_cache_bytes` below the 1 MiB floor (`0` and `1 MiB - 1`),
        //    and accept exact `1 MiB` (`1_048_576`).
        for bad_bytes in [0u64, MIN_KEEP_RECENT_PAGE_CACHE_BYTES - 1] {
            let bad_toml = format!(
                "[chain]\nspec = \"specs/example.toml\"\n\n[storage]\nkeep_recent_page_cache_bytes = {bad_bytes}\n"
            );
            let err = resolve_run_options(
                Some(NodeConfigFile::from_toml_str(&bad_toml).unwrap()),
                RunCliOverrides::default(),
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("keep_recent_page_cache_bytes"),
                "expected floor validation error for {bad_bytes}, got: {err}"
            );
        }
        let exact_floor = format!(
            "[chain]\nspec = \"specs/example.toml\"\n\n[storage]\nevict_sealed_page_cache = true\nkeep_recent_page_cache_bytes = {MIN_KEEP_RECENT_PAGE_CACHE_BYTES}\n"
        );
        let resolved_floor = resolve_run_options(
            Some(NodeConfigFile::from_toml_str(&exact_floor).unwrap()),
            RunCliOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            resolved_floor
                .sealed_page_cache
                .keep_recent_page_cache_bytes,
            MIN_KEEP_RECENT_PAGE_CACHE_BYTES
        );

        // 5. Unknown keys in `[storage]` fail fast under `deny_unknown_fields`.
        let unknown_key = r#"
[chain]
spec = "specs/example.toml"

[storage]
evict_sealed_page_cache_typo = true
"#;
        assert!(NodeConfigFile::from_toml_str(unknown_key).is_err());
    }
}
