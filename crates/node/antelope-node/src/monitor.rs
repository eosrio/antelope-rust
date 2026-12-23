//! Isolated read-only operator monitoring & profiling server (`--monitor-listen`).
//!
//! Architecture & safety guarantees:
//! - **Zero consensus contention:** All telemetry updates from the single-writer chain thread
//!   take a sub-microsecond in-memory mutex with zero filesystem or network I/O; disk-size
//!   sampling (`mdbx.dat`, `blocks.log`, `fork_db.dat`) runs strictly off-thread at 1 Hz.
//! - **Strictly read-only:** Only `GET` and `HEAD` requests are accepted (`405 Method Not Allowed`
//!   for every mutating verb). Zero state mutation or admin control paths exist on this listener.
//! - **Network isolation:** Bound to its own opt-in `--monitor-listen` / `[monitor].listen` TCP
//!   socket (separate from `--http-listen`), with bounded concurrent connections and strict CSP.
//! - **Zero external dependencies:** Serves the embedded single-file HTML/CSS/JS dashboard at `/`,
//!   point-in-time JSON at `/api/snapshot`, live Server-Sent Events at `/api/stream`, and
//!   Prometheus text exposition at `/metrics`.
//! - **Zero `unsafe` code.**

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_chain::{BlockExecutionProfile, WasmCacheStats};
use antelope_primitives::{BlockSlot, Checksum256, TimingSpec};
use anyhow::{Context, Result};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::deep_api::{DeepApiStats, DeepApiStatsSnapshot};
use crate::disk_guard::{DiskGuardMetrics, DiskGuardRole, DiskGuardSnapshot};
use crate::ha_mesh::{HaMeshHandle, HaMetricsSnapshot};
use crate::node_runtime::{
    MAX_ACTION_PROOF_CACHE_BYTES, MAX_BOOTSTRAP_CACHE_BYTES, MAX_RECENT_BLOCK_CACHE_BYTES,
};
use crate::p2p_server::{P2pServerHandle, P2pServerStats, PeerRegistry};
use crate::ship_server::{ShipArchive, ShipWriterProgress};
use crate::wormwire::{WormDbDropReason, WormDbSinkStats, WormDbSinkStatsSnapshot};

/// Lock-minimal shared `(lib_block_num, commitment_digest)` slot updated on finalized commitments.
pub type SharedStateCommitment = Arc<RwLock<Option<(u32, Checksum256)>>>;

/// Embedded zero-dependency operator WebUI (`GET /`).
const MONITOR_UI_HTML: &str = include_str!("monitor_ui.html");

/// Default maximum simultaneous HTTP/SSE connections on the monitor listener.
pub const DEFAULT_MONITOR_MAX_CONNECTIONS: usize = 32;

/// Default SSE stream cadence in milliseconds.
pub const DEFAULT_MONITOR_STREAM_INTERVAL_MS: u64 = 1_000;

/// Maximum incoming HTTP request header bytes accepted by the monitor server.
const MAX_MONITOR_REQ_BYTES: usize = 8 * 1024;

/// Every reason label of the `antelope_production_gate` gauge (PRR-042):
/// - `paused`: production paused through the producer API;
/// - `max_reversible`: `head - LIB` exceeds `[producer].max_reversible_blocks`;
/// - `replaying_fork_db`: startup replay of the fork database is still running;
/// - `stale_not_enabled`: no live block from the network applied yet (Spring "stale production
///   not enabled");
/// - `irreversible_age`: the last irreversible block is older than
///   `max_irreversible_block_age`;
/// - `vote_timeout`: no recent vote from the checked finalizers within
///   `production_pause_vote_timeout_ms` (Spring `production-pause-vote-timeout-ms`).
pub const PRODUCTION_GATE_REASONS: [&str; 6] = [
    "paused",
    "max_reversible",
    "replaying_fork_db",
    "stale_not_enabled",
    "irreversible_age",
    "vote_timeout",
];

/// Bounded ring capacities (strict O(1) memory ceiling).
const MAX_RECENT_BLOCKS: usize = 120;
const MAX_TIMESERIES_POINTS: usize = 300;
const MAX_LATENCY_WINDOW: usize = 1_000;
const MAX_ACTION_PROFILES: usize = 512;
const MAX_RECENT_EVENTS: usize = 100;

const SECURITY_HEADERS: &str = concat!(
    "X-Content-Type-Options: nosniff\r\n",
    "X-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'\r\n",
);

/// Configuration for [`MonitorServer::bind`].
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    /// Local TCP bind address (e.g. `127.0.0.1:9090`).
    pub listen_addr: SocketAddr,
    /// Maximum simultaneous HTTP + SSE monitor connections.
    pub max_connections: usize,
    /// SSE push interval in milliseconds (clamped to `250..=10_000`).
    pub stream_interval_ms: u64,
}

impl MonitorConfig {
    /// Creates a default [`MonitorConfig`] bound to `listen_addr`.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_connections: DEFAULT_MONITOR_MAX_CONNECTIONS,
            stream_interval_ms: DEFAULT_MONITOR_STREAM_INTERVAL_MS,
        }
    }
}

/// Static node identity & storage paths passed once when constructing [`TelemetryHub`].
#[derive(Debug, Clone)]
pub struct TelemetryInit {
    pub network: String,
    pub chain_id: Checksum256,
    pub backend: &'static str,
    pub engine: &'static str,
    pub timing: TimingSpec,
    pub boot_mode_label: String,
    pub data_dir: PathBuf,
    pub state_path: Option<PathBuf>,
    pub blocks_dir: PathBuf,
    pub fork_db_path: PathBuf,
    pub configured_peers: Vec<String>,
    pub http_listen: Option<SocketAddr>,
    pub ship_listen: Option<SocketAddr>,
    pub p2p_listen: Option<SocketAddr>,
    pub monitor_listen: Option<SocketAddr>,
    pub deep_api_listen: Option<SocketAddr>,
    pub wormdb_endpoint: Option<String>,
    pub producer_names: Vec<String>,
    pub finalizer_keys_count: usize,
}

/// One action timing sample extracted from `ActionTrace`.
#[derive(Debug, Clone)]
pub struct ActionSample {
    pub contract: String,
    pub action: String,
    pub elapsed_us: u64,
    pub executed_wasm: bool,
}

/// Per-block telemetry payload recorded by the single chain writer after applying/producing a block.
#[derive(Debug, Clone)]
pub struct BlockTelemetryInput {
    pub block_num: u32,
    pub block_id: Checksum256,
    pub producer: String,
    pub slot: BlockSlot,
    pub lib_num: u32,
    pub transactions: u32,
    pub actions: u32,
    pub qc_verified: bool,
    pub strong_qc: bool,
    pub finalizer_policy_gen: u32,
    pub reversible_depth: u32,
    pub raw_bytes: usize,
    pub profile: BlockExecutionProfile,
    pub wasm_cache: WasmCacheStats,
    pub live_overlay_bytes: usize,
    pub peak_live_overlay_bytes: usize,
    pub spilled_blocks: usize,
    pub fork_db_entries: usize,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub produced_locally: bool,
    pub action_samples: Vec<ActionSample>,
}

/// Recent block row exposed to the operator WebUI.
#[derive(Debug, Clone, Serialize)]
pub struct RecentBlockView {
    pub block_num: u32,
    pub block_id: String,
    pub producer: String,
    pub timestamp_ms: i64,
    pub lib_num: u32,
    pub transactions: u32,
    pub actions: u32,
    pub raw_bytes: usize,
    pub qc_kind: &'static str,
    pub produced_locally: bool,
    pub total_us: u64,
    pub header_qc_us: u64,
    pub trx_exec_us: u64,
    pub wasm_exec_us: u64,
    pub wasm_compile_us: u64,
    pub state_commit_us: u64,
    pub lib_flush_us: u64,
}

/// Aggregated per-contract/action execution profile entry.
#[derive(Debug, Clone, Serialize)]
pub struct ActionProfileView {
    pub contract: String,
    pub action: String,
    pub calls: u64,
    pub wasm_calls: u64,
    pub total_us: u64,
    pub avg_us: u64,
    pub max_us: u64,
}

/// Per-second time-series point for live Canvas charts (last 5 minutes).
#[derive(Debug, Clone, Serialize)]
pub struct TimeseriesPoint {
    pub unix_ms: u64,
    pub blocks_per_sec: u32,
    pub txs_per_sec: u32,
    pub actions_per_sec: u32,
    pub apply_p50_us: u64,
    pub apply_p95_us: u64,
    pub apply_max_us: u64,
    pub header_qc_avg_us: u64,
    pub wasm_avg_us: u64,
    pub state_commit_avg_us: u64,
    pub lib_flush_avg_us: u64,
    pub finality_lag: u32,
    /// Scheduled producer whose slots were missed when `blocks_per_sec == 0` while live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missed_producer: Option<String>,
}

/// Per-producer schedule & liveness telemetry entry.
#[derive(Debug, Clone, Serialize)]
pub struct ProducerHealthView {
    pub name: String,
    pub schedule_index: usize,
    /// `"producing"`, `"healthy"`, `"degraded"`, `"missing"`, or `"pending"`.
    pub status: &'static str,
    pub produced_blocks: u64,
    pub missed_blocks: u64,
    pub last_round_produced: u32,
    pub last_round_missed: u32,
    pub last_block_num: u32,
    pub last_seen_ms: i64,
    pub currently_missing_slots: u32,
    pub is_expected_now: bool,
}

/// Active producer schedule health & real-time missing-BP summary.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScheduleHealthView {
    pub schedule_version: u32,
    pub blocks_per_round: u32,
    pub round_duration_ms: u64,
    pub rotation_duration_ms: u64,
    pub total_producers: usize,
    pub healthy_count: usize,
    pub degraded_count: usize,
    pub missing_count: usize,
    pub pending_count: usize,
    pub expected_producer_now: Option<String>,
    pub currently_missing_producer: Option<String>,
    pub currently_missing_ms: i64,
    pub missing_producers: Vec<String>,
    pub producers: Vec<ProducerHealthView>,
}

/// Live P2P peer telemetry row.
#[derive(Debug, Clone, Serialize)]
pub struct PeerTelemetryView {
    pub addr: String,
    pub direction: &'static str,
    pub state: &'static str,
    pub peer_head: u32,
    pub peer_lib: u32,
    pub blocks_received: u64,
    pub bytes_received: u64,
    pub reconnects: u64,
    pub last_rtt_ms: Option<u64>,
    pub last_error: Option<String>,
    pub connected_secs: Option<u64>,
}

/// Recent operational event entry.
#[derive(Debug, Clone, Serialize)]
pub struct NodeEventView {
    pub unix_ms: u64,
    pub level: &'static str,
    pub category: &'static str,
    pub message: String,
}

/// Latency percentile summary over the recent rolling window.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct LatencySummaryView {
    pub sample_count: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub avg_total_us: u64,
    pub avg_header_qc_us: u64,
    pub avg_trx_exec_us: u64,
    pub avg_wasm_exec_us: u64,
    pub avg_wasm_compile_us: u64,
    pub avg_state_commit_us: u64,
    pub avg_lib_flush_us: u64,
}

/// Storage & memory telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StorageView {
    pub backend: String,
    pub state_bytes: u64,
    pub block_log_bytes: u64,
    pub block_index_bytes: u64,
    pub ship_log_bytes: u64,
    pub ship_index_bytes: u64,
    pub fork_db_bytes: u64,
    pub block_log_first: u32,
    pub block_log_last: u32,
    pub fork_db_entries: usize,
    pub reversible_depth: u32,
    pub live_overlay_bytes: usize,
    pub peak_live_overlay_bytes: usize,
    pub spilled_blocks: usize,
}

/// Reversible Savanna fork tree size: the canonical chain (never capped) and the competing
/// non-canonical branches (capped against fork floods, PRR-053).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ForkTreeView {
    pub canonical_blocks: usize,
    pub noncanonical_blocks: usize,
    pub noncanonical_bytes: usize,
    pub evicted_total: u64,
    pub rejected_total: u64,
}

/// Highest block signed for one local producer (PRR-041 double-sign watermark).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProducerWatermarkView {
    pub producer: String,
    pub block_num: u32,
    pub slot: u32,
    pub qc_claim_slot: u32,
}

/// Production attempts refused for one local producer and reason (PRR-041): `watermark` (the
/// producer already signed this slot or a later one), `qc_claim` (it already signed a block
/// claiming a newer QC) or `restart_ceiling` (a slot it may have signed before a restart).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProducerWatermarkSkipView {
    pub producer: String,
    pub reason: &'static str,
    pub count: u64,
}

/// Live Savanna P2P BLS12-381 vote ingestion and local QC aggregation telemetry.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SavannaVotesView {
    pub received: u64,
    pub accepted: u64,
    pub buffered: u64,
    pub rejected: u64,
    pub emitted: u64,
    pub qcs_formed: u64,
    pub strong_qcs_formed: u64,
    pub last_qc_block: u32,
    /// Local finalizer keys that cast no vote on a block, by cause (PRR-069).
    pub vote_failures: FinalizerVoteFailuresView,
    /// Standby / fenced finalizer safety fast-forwards merged without the `[ha_mesh]` signing
    /// gate (PRR-069).
    pub ha_fsi_ungated_fast_forwards: u64,
    /// Local vote jobs dropped because the off-writer finalizer worker queue was full
    /// (PRR-069 phase 2).
    pub vote_jobs_dropped: u64,
    /// Jobs waiting in the off-writer finalizer worker queue.
    pub vote_queue: u64,
    /// Latency of the last local vote round, from finalizer job enqueue to signed votes (ms).
    pub last_vote_latency_ms: u64,
}

/// Local finalizer vote failures by cause (`antelope_finalizer_vote_failures_total{kind}`).
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct FinalizerVoteFailuresView {
    /// The `[ha_mesh]` signing gate was closed (standby, fenced), or local voting was paused
    /// while the round ran.
    pub gate: u64,
    /// `[ha_mesh]` quorum `safety.dat` replication failed or timed out.
    pub quorum_timeout: u64,
    /// Threshold BLS cosigning failed or timed out.
    pub cosign_timeout: u64,
    /// The safety store rejected a regressing record.
    pub monotonicity: u64,
    /// Any other persist or signing failure.
    pub io: u64,
}

/// Producer priority lane activity (`[producer.priority_lane]`), once the producer has produced a
/// block with the lane configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PriorityLaneTelemetry {
    /// Rows of the rules table at the last produced block, or `None` while the table is
    /// unusable and blocks are produced in FIFO order.
    pub rules: Option<usize>,
    /// Produced blocks that had a non-empty lane.
    pub blocks_total: u64,
    /// Lane transactions included in produced blocks.
    pub included_total: u64,
    /// Lane transactions sent back to FIFO.
    pub demoted_total: u64,
    /// Lane transactions the block itself turned away before the lane looked at them.
    pub deferred_total: u64,
    /// Lane transactions never lifted again: their lane attempt hit the per-transaction cap or
    /// failed, or they need more NET than the whole lane share.
    pub stopped_total: u64,
    /// CPU the lane used, undone attempts included.
    pub cpu_us_total: u64,
}

/// Complete read-only monitoring & profiling snapshot served at `/api/snapshot` & `/api/stream`.
#[derive(Debug, Clone, Serialize)]
pub struct MonitorSnapshot {
    pub unix_ms: u64,
    pub uptime_secs: u64,
    pub status: &'static str,
    pub network: String,
    pub chain_id: String,
    pub backend: String,
    pub engine: String,
    pub boot_mode: String,
    pub block_interval_ms: u64,
    pub endpoints: EndpointsView,
    pub head_block_num: u32,
    pub head_block_id: String,
    pub head_timestamp_ms: i64,
    pub head_producer: String,
    pub lib_block_num: u32,
    /// Highest block committed to the finalized state backend (PRR-054). Trails the consensus
    /// `lib_block_num` by the batched commit window and never passes the durable block log tip.
    pub committed_lib_block_num: u32,
    pub finality_lag: u32,
    pub block_age_ms: i64,
    pub blocks_per_sec: u32,
    pub txs_per_sec: u32,
    pub actions_per_sec: u32,
    pub total_blocks_applied: u64,
    pub total_txs_applied: u64,
    pub total_actions_executed: u64,
    pub total_strong_qcs: u64,
    pub total_weak_qcs: u64,
    pub total_fork_switches: u64,
    pub total_blocks_produced: u64,
    pub finalizer_policy_gen: u32,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub producer_names: Vec<String>,
    pub finalizer_keys_count: usize,
    /// `true` while local block production is paused because `head - LIB` exceeds
    /// `[producer].max_reversible_blocks` (validation continues).
    pub production_paused_max_reversible: bool,
    /// Reason currently holding back wall-clock block production (one of
    /// [`PRODUCTION_GATE_REASONS`]), or `None` when nothing does (PRR-042).
    pub production_gate: Option<&'static str>,
    /// Spring `_production_enabled`: `true` once a live block from the network was applied (or
    /// `[producer].enable_stale_production` is set). Never cleared while the node runs.
    pub production_enabled: bool,
    /// Producer priority lane activity; absent on a node without `[producer.priority_lane]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority_lane: Option<PriorityLaneTelemetry>,
    /// Locally produced blocks whose implicit `eosio::onblock` was rejected and rolled back
    /// (PRR-087); the blocks were still produced, as in Spring.
    pub producer_onblock_failures_total: u64,
    /// Chain writer queue wait of the last block production request, in microseconds (PRR-043).
    pub producer_writer_queue_wait_us: u64,
    /// Largest chain writer queue wait of a block production request since start (PRR-043).
    pub producer_writer_queue_wait_max_us: u64,
    /// Wall-clock blocks that started after their production deadline and so packed no
    /// candidate transactions (PRR-043).
    pub produced_blocks_past_deadline_total: u64,
    /// Lead of the last wall-clock block: its slot timestamp minus its signing time, in
    /// milliseconds (positive when released early, as in Spring; PRR-043).
    pub produced_block_lead_ms: i64,
    /// Fork switches deferred because this node was producing its round (PRR-043).
    pub deferred_fork_switches_total: u64,
    /// Last watermark per local producer (PRR-041).
    pub producer_watermarks: Vec<ProducerWatermarkView>,
    /// Production attempts refused by a watermark or the restart signing ceiling (PRR-041).
    pub producer_watermark_skips: Vec<ProducerWatermarkSkipView>,
    /// Blocks a producer node rejected because their timestamp is at least 15 s ahead of its
    /// clock (Spring `block_from_the_future`, PRR-041).
    pub blocks_from_future_rejected_total: u64,
    /// Validated local-producer blocks too far in the future to be recorded as a watermark.
    pub producer_watermark_unrecorded_future_total: u64,
    /// `true` while `head - LIB` is at or above the reversible-depth warning threshold
    /// (finality is stalled; the node keeps following the canonical chain).
    pub reversible_depth_alert: bool,
    pub fork_tree: ForkTreeView,
    pub tls_hybrid_pq_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finalizer_pq_leaves_remaining: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finalizer_pq_leaves_max: Option<u64>,
    pub outbound_connected_peers: usize,
    pub outbound_configured_peers: usize,
    pub inbound_connected_peers: usize,
    pub latency: LatencySummaryView,
    pub wasm_cache: WasmCacheStats,
    /// Retained payload only, excluding cache bookkeeping. Exported on Prometheus `/metrics`.
    #[serde(skip_serializing)]
    pub bootstrap_cache_bytes: usize,
    #[serde(skip_serializing)]
    pub action_proof_cache_bytes: usize,
    #[serde(skip_serializing)]
    pub recent_block_cache_bytes: usize,
    #[serde(skip_serializing)]
    pub recent_block_borrowed_bytes: usize,
    #[serde(skip_serializing)]
    pub missing_reversible_backing: usize,
    #[serde(skip_serializing)]
    pub allocator_trim_runs_total: u64,
    #[serde(skip_serializing)]
    pub allocator_trim_last_duration_us: u64,
    #[serde(skip_serializing)]
    pub allocator_trim_max_duration_us: u64,
    #[serde(skip_serializing)]
    pub allocator_trim_slow_total: u64,
    pub storage: StorageView,
    pub schedule: ScheduleHealthView,
    pub savanna_votes: SavannaVotesView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deep_api: Option<DeepApiStatsSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wormdb: Option<WormDbSinkStatsSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_commitment_lib_block: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_commitment_digest: Option<String>,
    #[serde(skip_serializing)]
    pub ha_metrics: Option<HaMetricsSnapshot>,
    /// P2P inbound budget / outbound pending buffer / misbehavior counters (PRR-050, PRR-051),
    /// exported on Prometheus `/metrics` once the runtime attaches its peer registry.
    #[serde(skip_serializing)]
    pub p2p_guard: Option<P2pServerStats>,
    /// HTTP API writer queue counters (PRR-012, PRR-045), exported on Prometheus `/metrics`
    /// once the runtime attaches its queue.
    #[serde(skip_serializing)]
    pub api_queue: Option<crate::api_queue::ApiQueueStatsSnapshot>,
    /// `get_accounts_by_authorizers` index gauges and counters (PRR-044), exported on
    /// Prometheus `/metrics` when account queries are enabled.
    #[serde(skip_serializing)]
    pub account_query_index: Option<crate::account_query_index::AccountQueryIndexStats>,
    /// Finalized read view counters (`[http] read_mode = "irreversible"`, PRR-045), exported
    /// on Prometheus `/metrics` when that mode is on.
    #[serde(skip_serializing)]
    pub read_view: Option<crate::read_view::ReadViewStatsSnapshot>,
    /// Transaction retry tracker counters (`[http] transaction_retry_max_storage_size_gb > 0`),
    /// exported on Prometheus `/metrics` when enabled.
    #[serde(skip_serializing)]
    pub trx_retry: Option<crate::trx_retry::TrxRetryMetricsSnapshot>,
    /// Finalized-state L1 hot-row cache telemetry (`[storage].hot_row_cache_mb > 0`), exported on
    /// both `/api/snapshot` and Prometheus `/metrics`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l1_cache: Option<antelope_state::L1CacheStats>,
    /// Proactive disk free-space shutdown guard telemetry (`[storage]`), exported on both
    /// `/api/snapshot` and Prometheus `/metrics` when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_guard: Option<DiskGuardSnapshot>,
    /// Scheduled-transaction SHiP traces written without a `partial_transaction` (PRR-059).
    #[serde(skip_serializing)]
    pub ship_trace_partial_unavailable_total: u64,
    /// First critical runtime thread failure; the node is stopping (PRR-062).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical_failure: Option<CriticalFailureView>,
    /// SHiP writer progress when SHiP is enabled (PRR-062), exported on Prometheus `/metrics`.
    #[serde(skip_serializing)]
    pub ship: Option<ShipWriterProgress>,
    pub peers: Vec<PeerTelemetryView>,
    pub top_actions: Vec<ActionProfileView>,
    pub timeseries: Vec<TimeseriesPoint>,
    pub recent_blocks: Vec<RecentBlockView>,
    pub events: Vec<NodeEventView>,
}

/// A critical runtime thread failure (chain writer, SHiP writer) reported by `/healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CriticalFailureView {
    pub thread: String,
    pub message: String,
}

/// Bound listener addresses reported to the WebUI.
#[derive(Debug, Clone, Serialize)]
pub struct EndpointsView {
    pub http: Option<String>,
    pub ship: Option<String>,
    pub p2p: Option<String>,
    pub monitor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deep_api: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wormdb: Option<String>,
}

#[derive(Debug, Clone)]
struct PeerStateInternal {
    addr: String,
    direction: &'static str,
    state: &'static str,
    peer_head: u32,
    peer_lib: u32,
    blocks_received: u64,
    bytes_received: u64,
    reconnects: u64,
    last_rtt_ms: Option<u64>,
    last_error: Option<String>,
    connected_at: Option<Instant>,
}

#[derive(Debug, Default, Clone)]
struct ActionProfileInternal {
    calls: u64,
    wasm_calls: u64,
    total_us: u64,
    max_us: u64,
}

#[derive(Debug, Clone)]
struct ProducerTrackerInternal {
    name: String,
    produced_blocks: u64,
    missed_blocks: u64,
    last_round_id: Option<u32>,
    last_round_produced: u32,
    last_round_missed: u32,
    last_block_num: u32,
    last_seen_ms: i64,
}

#[derive(Debug, Default, Clone)]
struct DiskSizes {
    state_bytes: u64,
    block_log_bytes: u64,
    block_index_bytes: u64,
    ship_log_bytes: u64,
    ship_index_bytes: u64,
    fork_db_bytes: u64,
}

#[derive(Debug, Default)]
struct SecondAccumulator {
    blocks: u32,
    txs: u32,
    actions: u32,
    totals_us: Vec<u64>,
    header_qc_sum: u64,
    wasm_sum: u64,
    state_commit_sum: u64,
    lib_flush_sum: u64,
}

struct TelemetryInner {
    started_at: Instant,
    boot_mode_label: String,
    endpoints: EndpointsView,
    head_block_num: u32,
    head_block_id: Checksum256,
    head_slot: BlockSlot,
    head_producer: String,
    lib_block_num: u32,
    committed_lib_block_num: u32,
    finalizer_policy_gen: u32,
    reversible_depth: u32,
    live_overlay_bytes: usize,
    peak_live_overlay_bytes: usize,
    spilled_blocks: usize,
    production_paused_max_reversible: bool,
    production_gate: Option<&'static str>,
    production_enabled: bool,
    priority_lane: Option<PriorityLaneTelemetry>,
    producer_onblock_failures_total: u64,
    producer_writer_queue_wait_us: u64,
    producer_writer_queue_wait_max_us: u64,
    produced_blocks_past_deadline_total: u64,
    produced_block_lead_ms: i64,
    deferred_fork_switches_total: u64,
    producer_watermarks: Vec<ProducerWatermarkView>,
    producer_watermark_skips: BTreeMap<(String, &'static str), u64>,
    blocks_from_future_rejected_total: u64,
    producer_watermark_unrecorded_future_total: u64,
    reversible_depth_alert: bool,
    fork_tree: ForkTreeView,
    fork_db_entries: usize,
    mempool_len: usize,
    mempool_bytes: usize,
    total_blocks_applied: u64,
    total_txs_applied: u64,
    total_actions_executed: u64,
    total_strong_qcs: u64,
    total_weak_qcs: u64,
    total_fork_switches: u64,
    total_blocks_produced: u64,
    savanna_votes: SavannaVotesView,
    wasm_cache: WasmCacheStats,
    last_bps: u32,
    last_tps: u32,
    last_aps: u32,
    second_acc: SecondAccumulator,
    latency_window: VecDeque<BlockExecutionProfile>,
    recent_blocks: VecDeque<RecentBlockView>,
    timeseries: VecDeque<TimeseriesPoint>,
    action_profiles: HashMap<(String, String), ActionProfileInternal>,
    schedule_version: u32,
    schedule_trackers: Vec<ProducerTrackerInternal>,
    last_applied_slot: Option<u32>,
    peers: BTreeMap<String, PeerStateInternal>,
    events: VecDeque<NodeEventView>,
    disk_sizes: DiskSizes,
    ship_dir: Option<PathBuf>,
    blocks_extra_dirs: Vec<PathBuf>,
    ship_extra_dirs: Vec<PathBuf>,
    last_block_wall: Instant,
    tls_hybrid_pq_enabled: bool,
    finalizer_pq_leaves_remaining: Option<u64>,
    finalizer_pq_leaves_max: Option<u64>,
    deep_api_stats: Option<Arc<DeepApiStats>>,
    wormdb_stats: Option<Arc<WormDbSinkStats>>,
    state_commitment: Option<SharedStateCommitment>,
    ha_handle: Option<HaMeshHandle>,
    peer_registry: Option<Arc<PeerRegistry>>,
    api_queue: Option<Arc<crate::api_queue::ApiQueueMetrics>>,
    account_query_index: Option<Arc<crate::account_query_index::AccountQueryIndex>>,
    read_view: Option<Arc<crate::read_view::ReadViewMetrics>>,
    trx_retry: Option<Arc<crate::trx_retry::TrxRetryMetrics>>,
    l1_cache: Option<antelope_state::L1CacheStatsHandle>,
    disk_guard: Option<Arc<DiskGuardMetrics>>,
    critical_failure: Option<CriticalFailureView>,
    ship_archive: Option<ShipArchive>,
}

/// Lock-minimal shared node telemetry & profiling hub.
pub struct TelemetryHub {
    pub(crate) bp_peering: std::sync::OnceLock<Arc<crate::bp_peering::Service>>,
    pub(crate) topology: std::sync::OnceLock<Arc<crate::topology::TopologyService>>,
    init: TelemetryInit,
    inner: Mutex<TelemetryInner>,
    bootstrap_cache_bytes: AtomicUsize,
    action_proof_cache_bytes: AtomicUsize,
    recent_block_cache_bytes: AtomicUsize,
    recent_block_borrowed_bytes: AtomicUsize,
    missing_reversible_backing: AtomicUsize,
    /// Lock-free monotonic transaction/admission activity counter sampled by the off-writer
    /// periodic allocator-trim maintenance task.
    tx_activity_total: AtomicU64,
    /// Lock-free mirror of the latest observed mempool length for off-writer idle detection.
    mempool_len_atomic: AtomicUsize,
    allocator_trim_runs_total: AtomicU64,
    allocator_trim_last_duration_us: AtomicU64,
    allocator_trim_max_duration_us: AtomicU64,
    allocator_trim_slow_total: AtomicU64,
}

impl TelemetryHub {
    /// Creates a new [`TelemetryHub`] with pre-registered outbound peer slots.
    #[must_use]
    pub fn new(init: TelemetryInit) -> Arc<Self> {
        let mut peers = BTreeMap::new();
        for addr in &init.configured_peers {
            peers.insert(
                addr.clone(),
                PeerStateInternal {
                    addr: addr.clone(),
                    direction: "outbound",
                    state: "connecting",
                    peer_head: 0,
                    peer_lib: 0,
                    blocks_received: 0,
                    bytes_received: 0,
                    reconnects: 0,
                    last_rtt_ms: None,
                    last_error: None,
                    connected_at: None,
                },
            );
        }
        let now = Instant::now();
        let mut events = VecDeque::with_capacity(MAX_RECENT_EVENTS);
        events.push_back(NodeEventView {
            unix_ms: current_unix_ms(),
            level: "info",
            category: "runtime",
            message: format!(
                "Node started on {} ({}/{}, {})",
                init.network, init.backend, init.engine, init.boot_mode_label
            ),
        });
        let init_boot_label = init.boot_mode_label.clone();
        let init_endpoints = EndpointsView {
            http: init.http_listen.map(|a| a.to_string()),
            ship: init.ship_listen.map(|a| a.to_string()),
            p2p: init.p2p_listen.map(|a| a.to_string()),
            monitor: init.monitor_listen.map(|a| a.to_string()),
            deep_api: init.deep_api_listen.map(|a| a.to_string()),
            wormdb: init.wormdb_endpoint.clone(),
        };
        Arc::new(Self {
            bp_peering: Default::default(),
            topology: Default::default(),
            init,
            bootstrap_cache_bytes: AtomicUsize::new(0),
            action_proof_cache_bytes: AtomicUsize::new(0),
            recent_block_cache_bytes: AtomicUsize::new(0),
            recent_block_borrowed_bytes: AtomicUsize::new(0),
            missing_reversible_backing: AtomicUsize::new(0),
            tx_activity_total: AtomicU64::new(0),
            mempool_len_atomic: AtomicUsize::new(0),
            allocator_trim_runs_total: AtomicU64::new(0),
            allocator_trim_last_duration_us: AtomicU64::new(0),
            allocator_trim_max_duration_us: AtomicU64::new(0),
            allocator_trim_slow_total: AtomicU64::new(0),
            inner: Mutex::new(TelemetryInner {
                started_at: now,
                boot_mode_label: init_boot_label,
                endpoints: init_endpoints,
                head_block_num: 0,
                head_block_id: Checksum256::ZERO,
                head_slot: BlockSlot::new(0),
                head_producer: String::new(),
                lib_block_num: 0,
                committed_lib_block_num: 0,
                finalizer_policy_gen: 0,
                reversible_depth: 0,
                live_overlay_bytes: 0,
                peak_live_overlay_bytes: 0,
                spilled_blocks: 0,
                production_paused_max_reversible: false,
                production_gate: None,
                production_enabled: false,
                priority_lane: None,
                producer_onblock_failures_total: 0,
                producer_writer_queue_wait_us: 0,
                producer_writer_queue_wait_max_us: 0,
                produced_blocks_past_deadline_total: 0,
                produced_block_lead_ms: 0,
                deferred_fork_switches_total: 0,
                producer_watermarks: Vec::new(),
                producer_watermark_skips: BTreeMap::new(),
                blocks_from_future_rejected_total: 0,
                producer_watermark_unrecorded_future_total: 0,
                reversible_depth_alert: false,
                fork_tree: ForkTreeView::default(),
                fork_db_entries: 0,
                mempool_len: 0,
                mempool_bytes: 0,
                total_blocks_applied: 0,
                total_txs_applied: 0,
                total_actions_executed: 0,
                total_strong_qcs: 0,
                total_weak_qcs: 0,
                total_fork_switches: 0,
                total_blocks_produced: 0,
                savanna_votes: SavannaVotesView::default(),
                wasm_cache: WasmCacheStats::default(),
                last_bps: 0,
                last_tps: 0,
                last_aps: 0,
                second_acc: SecondAccumulator::default(),
                latency_window: VecDeque::with_capacity(MAX_LATENCY_WINDOW),
                recent_blocks: VecDeque::with_capacity(MAX_RECENT_BLOCKS),
                timeseries: VecDeque::with_capacity(MAX_TIMESERIES_POINTS),
                action_profiles: HashMap::new(),
                schedule_version: 0,
                schedule_trackers: Vec::new(),
                last_applied_slot: None,
                peers,
                events,
                disk_sizes: DiskSizes::default(),
                ship_dir: None,
                blocks_extra_dirs: Vec::new(),
                ship_extra_dirs: Vec::new(),
                last_block_wall: now,
                tls_hybrid_pq_enabled: crate::pq_tls::is_hybrid_pq_tls_active(),
                finalizer_pq_leaves_remaining: None,
                finalizer_pq_leaves_max: None,
                deep_api_stats: None,
                wormdb_stats: None,
                state_commitment: None,
                ha_handle: None,
                peer_registry: None,
                api_queue: None,
                account_query_index: None,
                read_view: None,
                trx_retry: None,
                l1_cache: None,
                disk_guard: None,
                critical_failure: None,
                ship_archive: None,
            }),
        })
    }

    /// Independent gauges: the writer need not take the snapshot mutex or publish cache contents.
    pub(crate) fn record_cache_bytes(
        &self,
        bootstrap: usize,
        proofs: usize,
        recent: usize,
        borrowed: usize,
        missing: usize,
    ) {
        self.bootstrap_cache_bytes
            .store(bootstrap, Ordering::Relaxed);
        self.action_proof_cache_bytes
            .store(proofs, Ordering::Relaxed);
        self.recent_block_cache_bytes
            .store(recent, Ordering::Relaxed);
        self.missing_reversible_backing
            .store(missing, Ordering::Relaxed);
        self.record_borrowed_bytes(borrowed);
    }

    pub(crate) fn record_borrowed_bytes(&self, borrowed: usize) {
        self.recent_block_borrowed_bytes
            .store(borrowed, Ordering::Relaxed);
    }

    /// Records whether local block production is paused by `[producer].max_reversible_blocks`
    /// (Spring `max-reversible-blocks`); exported as
    /// `antelope_production_paused_max_reversible_blocks`.
    pub fn set_production_paused_max_reversible(&self, paused: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.production_paused_max_reversible = paused;
    }

    /// Records the reason currently holding back wall-clock block production (`None` when
    /// nothing does); exported as `antelope_production_gate{reason=...}` (PRR-042).
    pub fn set_production_gate(&self, reason: Option<&'static str>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.production_gate = reason;
    }

    /// Records Spring's `_production_enabled` latch; exported as `antelope_production_enabled`
    /// (PRR-042).
    pub fn set_production_enabled(&self, enabled: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.production_enabled = enabled;
    }

    /// Records the priority lane rules the last produced block was ordered by: their row count,
    /// or `None` while the table is unusable. Exported as `antelope_priority_lane_rules`.
    pub fn set_priority_lane_rules(&self, rows: Option<usize>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.priority_lane.get_or_insert_default().rules = rows;
    }

    /// Adds what the priority lane of one produced block did to the
    /// `antelope_priority_lane_*_total` counters.
    pub fn record_priority_lane(&self, lane: &antelope_chain::PriorityLaneOutcome) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = g.priority_lane.get_or_insert_default();
        t.blocks_total = t.blocks_total.saturating_add(1);
        t.included_total = t.included_total.saturating_add(u64::from(lane.included));
        t.demoted_total = t.demoted_total.saturating_add(u64::from(lane.demoted));
        t.deferred_total = t.deferred_total.saturating_add(u64::from(lane.deferred));
        t.stopped_total = t
            .stopped_total
            .saturating_add(lane.stopped_trx_ids.len() as u64);
        t.cpu_us_total = t.cpu_us_total.saturating_add(lane.cpu_us);
    }

    /// Counts a locally produced block whose implicit `eosio::onblock` was rejected (PRR-087);
    /// exported as `antelope_producer_onblock_failures_total`.
    pub fn record_producer_onblock_failure(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.producer_onblock_failures_total = g.producer_onblock_failures_total.saturating_add(1);
    }

    /// Records how long a block production request waited in the chain writer queue (PRR-043);
    /// exported as `antelope_producer_writer_queue_wait_us` (last) and
    /// `antelope_producer_writer_queue_wait_max_us`.
    pub fn record_producer_writer_queue_wait(&self, wait_us: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.producer_writer_queue_wait_us = wait_us;
        g.producer_writer_queue_wait_max_us = g.producer_writer_queue_wait_max_us.max(wait_us);
    }

    /// Chain writer queue wait of the last block production request, in microseconds.
    pub fn producer_writer_queue_wait_us(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .producer_writer_queue_wait_us
    }

    /// Records the timing of a wall-clock block (PRR-043): its lead in milliseconds (exported as
    /// `antelope_produced_block_lead_ms`) and whether it started after its production deadline
    /// (counted in `antelope_produced_blocks_past_deadline_total`).
    pub fn record_produced_block_timing(&self, lead_ms: i64, started_past_deadline: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.produced_block_lead_ms = lead_ms;
        if started_past_deadline {
            g.produced_blocks_past_deadline_total =
                g.produced_blocks_past_deadline_total.saturating_add(1);
        }
    }

    /// Counts a fork switch deferred while this node produced its round (PRR-043); exported as
    /// `antelope_deferred_fork_switches_total`.
    pub fn record_deferred_fork_switch(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.deferred_fork_switches_total = g.deferred_fork_switches_total.saturating_add(1);
    }

    /// Replaces the per-producer watermarks; exported as
    /// `antelope_producer_watermark_slot{producer=...}` (PRR-041).
    pub fn set_producer_watermarks(&self, watermarks: Vec<ProducerWatermarkView>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.producer_watermarks = watermarks;
    }

    /// Counts a production attempt refused for `producer` (`reason`: `watermark`, `qc_claim` or
    /// `restart_ceiling`); exported as `antelope_producer_watermark_skips_total` (PRR-041).
    pub fn record_producer_watermark_skip(&self, producer: &str, reason: &'static str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = g
            .producer_watermark_skips
            .entry((producer.to_owned(), reason))
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Counts a block rejected for a timestamp too far ahead of this producer node's clock;
    /// exported as `antelope_blocks_from_future_rejected_total` (PRR-041).
    pub fn record_block_from_future_rejected(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.blocks_from_future_rejected_total = g.blocks_from_future_rejected_total.saturating_add(1);
    }

    /// Counts a validated local-producer block not recorded as a watermark because it is too far
    /// in the future; exported as `antelope_producer_watermark_unrecorded_future_total`.
    pub fn record_producer_watermark_unrecorded_future(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.producer_watermark_unrecorded_future_total = g
            .producer_watermark_unrecorded_future_total
            .saturating_add(1);
    }

    /// Records whether `head - LIB` is at or above the reversible-depth warning threshold;
    /// exported as `antelope_reversible_depth_alert`.
    pub fn set_reversible_depth_alert(&self, alert: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.reversible_depth_alert = alert;
    }

    /// Records the current reversible fork tree size (canonical vs. non-canonical branches).
    pub fn set_fork_tree(&self, view: ForkTreeView) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fork_tree = view;
    }

    /// Updates whether the pure-Rust hybrid PQ TLS 1.3 (`X25519MLKEM768`) provider is active.
    pub fn set_tls_hybrid_pq_enabled(&self, enabled: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.tls_hybrid_pq_enabled = enabled;
    }

    /// Updates stateful PQ Savanna finalizer one-time signature leaf capacity telemetry
    /// (`antelope_finalizer_pq_leaves_remaining` and `antelope_finalizer_pq_leaves_max`).
    pub fn set_finalizer_pq_leaves(&self, remaining: u64, max: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.finalizer_pq_leaves_remaining = Some(remaining);
        g.finalizer_pq_leaves_max = Some(max);
    }

    /// Clears optional stateful PQ Savanna finalizer leaf gauges.
    pub fn clear_finalizer_pq_leaves(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.finalizer_pq_leaves_remaining = None;
        g.finalizer_pq_leaves_max = None;
    }

    /// Attaches optional lock-free Deep API, WormDB push sink, and state-commitment
    /// telemetry handles for `/api/snapshot` and Prometheus `/metrics` (never exposes tokens).
    pub fn attach_deep_telemetry(
        &self,
        deep_api_stats: Option<Arc<DeepApiStats>>,
        wormdb_stats: Option<Arc<WormDbSinkStats>>,
        state_commitment: Option<SharedStateCommitment>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.deep_api_stats = deep_api_stats;
        g.wormdb_stats = wormdb_stats;
        g.state_commitment = state_commitment;
    }

    /// Attaches the shared P2P [`PeerRegistry`] so Prometheus `/metrics` exports its inbound
    /// budget, outbound pending buffer, and misbehavior-disconnect counters (PRR-050, PRR-051).
    pub fn attach_peer_registry(&self, registry: Arc<PeerRegistry>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.peer_registry = Some(registry);
    }

    /// Attaches the HTTP API writer queue counters so Prometheus `/metrics` exports them
    /// (PRR-012, PRR-045).
    pub fn attach_api_queue_metrics(&self, metrics: Arc<crate::api_queue::ApiQueueMetrics>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.api_queue = Some(metrics);
    }

    /// Attaches the `get_accounts_by_authorizers` index so Prometheus `/metrics` exports its
    /// size, finalized block and query counters (PRR-044).
    pub fn attach_account_query_index(
        &self,
        index: Arc<crate::account_query_index::AccountQueryIndex>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.account_query_index = Some(index);
    }

    /// Attaches the finalized read view counters so Prometheus `/metrics` exports them
    /// (`[http] read_mode = "irreversible"`, PRR-045).
    pub fn attach_read_view_metrics(&self, metrics: Arc<crate::read_view::ReadViewMetrics>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.read_view = Some(metrics);
    }

    /// Attaches the transaction retry tracker counters so Prometheus `/metrics` exports them
    /// (`[http] transaction_retry_max_storage_size_gb > 0`).
    pub fn attach_trx_retry_metrics(&self, metrics: Arc<crate::trx_retry::TrxRetryMetrics>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.trx_retry = Some(metrics);
    }

    /// Attaches the finalized-state L1 hot-row cache telemetry handle so `/api/snapshot` and
    /// Prometheus `/metrics` export `antelope_state_l1_*` series.
    pub fn attach_l1_cache_stats(&self, handle: antelope_state::L1CacheStatsHandle) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.l1_cache = Some(handle);
    }

    /// Attaches the proactive disk free-space shutdown guard metrics handle so `/api/snapshot`
    /// and Prometheus `/metrics` export `antelope_storage_disk_*` series.
    pub fn attach_disk_guard_metrics(&self, metrics: Arc<DiskGuardMetrics>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.disk_guard = Some(metrics);
    }

    /// Returns all disk free-space guard storage roles currently in degraded probe state
    /// (`consecutive_probe_errors >= DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS`), in deterministic
    /// [`DiskGuardRole`] order (empty when healthy or disabled).
    #[must_use]
    pub fn disk_guard_degraded_roles(&self) -> Vec<DiskGuardRole> {
        let dg = {
            let g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.disk_guard.as_ref().map(Arc::clone)
        };
        dg.map(|m| m.degraded_roles()).unwrap_or_default()
    }

    /// Attaches the node's SHiP archive so Prometheus `/metrics` exports its writer progress
    /// (`antelope_ship_*`, PRR-062). Reading it never waits for the SHiP writer.
    pub fn attach_ship_archive(&self, archive: ShipArchive) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.ship_archive = Some(archive);
    }

    /// Records the first critical runtime thread failure (PRR-062): `/healthz` then answers
    /// `503` and `antelope_critical_failure` is `1`. Later failures are ignored.
    pub fn record_critical_failure(&self, thread: &str, message: &str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.critical_failure.is_none() {
            g.critical_failure = Some(CriticalFailureView {
                thread: thread.to_owned(),
                message: message.to_owned(),
            });
        }
    }

    /// First critical runtime thread failure recorded so far, if any.
    #[must_use]
    pub fn critical_failure(&self) -> Option<CriticalFailureView> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .critical_failure
            .clone()
    }

    /// Attaches the live `[ha_mesh]` handle so Prometheus `/metrics` exports HA lease/quorum series.
    pub fn set_ha_handle(&self, ha_handle: Option<HaMeshHandle>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.ha_handle = ha_handle;
    }

    /// Attaches optional persistent SHiP and Hybrid read-only Spring directories for off-thread
    /// 1 Hz multi-segment disk byte telemetry (`.zseg`/`.zblk`/`.zidx`/`.log`/`.index`/`*tip.wal`).
    pub fn set_storage_dirs(
        &self,
        ship_dir: Option<PathBuf>,
        blocks_extra_dirs: Vec<PathBuf>,
        ship_extra_dirs: Vec<PathBuf>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.ship_dir = ship_dir;
        g.blocks_extra_dirs = blocks_extra_dirs;
        g.ship_extra_dirs = ship_extra_dirs;
    }

    /// Updates boot description and resolved bound listener addresses once startup finishes.
    #[allow(clippy::too_many_arguments)]
    pub fn set_runtime_metadata(
        &self,
        boot_mode_label: String,
        http: Option<SocketAddr>,
        ship: Option<SocketAddr>,
        p2p: Option<SocketAddr>,
        monitor: Option<SocketAddr>,
        deep_api: Option<SocketAddr>,
        wormdb: Option<String>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.boot_mode_label = boot_mode_label;
        g.endpoints = EndpointsView {
            http: http.map(|a| a.to_string()),
            ship: ship.map(|a| a.to_string()),
            p2p: p2p.map(|a| a.to_string()),
            monitor: monitor.map(|a| a.to_string()),
            deep_api: deep_api.map(|a| a.to_string()),
            wormdb,
        };
    }

    /// Records the highest block committed to the finalized state backend (PRR-054). It is
    /// reported separately from the consensus LIB carried by [`BlockTelemetryInput::lib_num`].
    pub fn record_committed_lib(&self, block_num: u32) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.committed_lib_block_num = block_num;
    }

    /// Updates the active proposer schedule tracked for live missing-producer attribution.
    ///
    /// Preserves existing per-producer session counters across schedule updates for any
    /// producer that remains in the new schedule.
    pub fn set_active_schedule(&self, version: u32, producers: Vec<String>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.schedule_version == version
            && g.schedule_trackers.len() == producers.len()
            && g.schedule_trackers
                .iter()
                .zip(producers.iter())
                .all(|(t, name)| t.name == *name)
        {
            return;
        }
        let mut prev_by_name: HashMap<String, ProducerTrackerInternal> = g
            .schedule_trackers
            .drain(..)
            .map(|t| (t.name.clone(), t))
            .collect();
        g.schedule_version = version;
        g.schedule_trackers = producers
            .into_iter()
            .map(|name| {
                prev_by_name
                    .remove(&name)
                    .unwrap_or(ProducerTrackerInternal {
                        name,
                        produced_blocks: 0,
                        missed_blocks: 0,
                        last_round_id: None,
                        last_round_produced: 0,
                        last_round_missed: 0,
                        last_block_num: 0,
                        last_seen_ms: 0,
                    })
            })
            .collect();
    }

    /// Initializes head & finality gauges right after bootstrap or persistent resume.
    #[allow(clippy::too_many_arguments)]
    pub fn record_initial_head(
        &self,
        block_num: u32,
        block_id: Checksum256,
        lib_num: u32,
        slot: BlockSlot,
        producer: String,
        finalizer_policy_gen: u32,
        reversible_depth: u32,
        live_overlay_bytes: usize,
        fork_db_entries: usize,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.head_block_num = block_num;
        g.head_block_id = block_id;
        g.lib_block_num = lib_num;
        g.head_slot = slot;
        g.head_producer = producer;
        g.finalizer_policy_gen = finalizer_policy_gen;
        g.reversible_depth = reversible_depth;
        g.live_overlay_bytes = live_overlay_bytes;
        g.peak_live_overlay_bytes = g.peak_live_overlay_bytes.max(live_overlay_bytes);
        g.fork_db_entries = fork_db_entries;
    }

    /// Records one applied or locally produced canonical block (strictly in-memory, zero I/O).
    pub fn record_block(&self, input: BlockTelemetryInput) {
        self.record_block_with_billing(input, None);
    }

    /// Lock-free activity snapshot `(tx_activity_total, mempool_len)` used by the off-writer
    /// periodic allocator-trim maintenance task.
    #[must_use]
    pub(crate) fn allocator_trim_activity(&self) -> (u64, usize) {
        (
            self.tx_activity_total.load(Ordering::Relaxed),
            self.mempool_len_atomic.load(Ordering::Relaxed),
        )
    }

    /// Records non-block transaction intake activity (e.g. HTTP/P2P transaction push) so bursts
    /// of transactions that do not enter canonical blocks still schedule an off-writer idle trim.
    pub(crate) fn record_tx_intake_activity(&self) {
        self.tx_activity_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one completed off-writer allocator arena trim (`malloc_trim(0)`) duration in
    /// microseconds, incrementing the slow-trim counter when `duration_us > warn_threshold_us`.
    pub(crate) fn record_allocator_trim(&self, duration_us: u64, warn_threshold_us: u64) {
        self.allocator_trim_runs_total
            .fetch_add(1, Ordering::Relaxed);
        self.allocator_trim_last_duration_us
            .store(duration_us, Ordering::Relaxed);
        self.allocator_trim_max_duration_us
            .fetch_max(duration_us, Ordering::Relaxed);
        if duration_us > warn_threshold_us {
            self.allocator_trim_slow_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_block_with_billing(
        &self,
        input: BlockTelemetryInput,
        billed_cpu_us: Option<u64>,
    ) {
        if input.transactions > 0 {
            self.tx_activity_total
                .fetch_add(u64::from(input.transactions), Ordering::Relaxed);
        }
        self.mempool_len_atomic
            .store(input.mempool_len, Ordering::Relaxed);
        if let Some(topology) = self.topology.get() {
            topology.record_apply(input.profile.total_us, billed_cpu_us);
        }
        let timestamp_ms = self
            .init
            .timing
            .slot_to_timestamp_us(input.slot)
            .map_or(0, |us| us / 1_000);
        let qc_kind = if !input.qc_verified {
            "none"
        } else if input.strong_qc {
            "strong"
        } else {
            "weak"
        };

        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.head_block_num = input.block_num;
        g.head_block_id = input.block_id;
        g.head_slot = input.slot;
        g.head_producer.clone_from(&input.producer);
        g.lib_block_num = input.lib_num;
        g.finalizer_policy_gen = input.finalizer_policy_gen;
        g.reversible_depth = input.reversible_depth;
        g.live_overlay_bytes = input.live_overlay_bytes;
        g.peak_live_overlay_bytes = input.peak_live_overlay_bytes;
        g.spilled_blocks = input.spilled_blocks;
        g.fork_db_entries = input.fork_db_entries;
        g.mempool_len = input.mempool_len;
        g.mempool_bytes = input.mempool_bytes;
        g.wasm_cache = input.wasm_cache;
        g.last_block_wall = Instant::now();

        g.total_blocks_applied = g.total_blocks_applied.saturating_add(1);
        g.total_txs_applied = g
            .total_txs_applied
            .saturating_add(u64::from(input.transactions));
        g.total_actions_executed = g
            .total_actions_executed
            .saturating_add(u64::from(input.actions));
        if input.qc_verified {
            if input.strong_qc {
                g.total_strong_qcs = g.total_strong_qcs.saturating_add(1);
            } else {
                g.total_weak_qcs = g.total_weak_qcs.saturating_add(1);
            }
        }
        if input.produced_locally {
            g.total_blocks_produced = g.total_blocks_produced.saturating_add(1);
        }

        // Per-second chart accumulator
        g.second_acc.blocks = g.second_acc.blocks.saturating_add(1);
        g.second_acc.txs = g.second_acc.txs.saturating_add(input.transactions);
        g.second_acc.actions = g.second_acc.actions.saturating_add(input.actions);
        g.second_acc.totals_us.push(input.profile.total_us);
        g.second_acc.header_qc_sum = g
            .second_acc
            .header_qc_sum
            .saturating_add(input.profile.header_qc_us);
        g.second_acc.wasm_sum = g.second_acc.wasm_sum.saturating_add(
            input
                .profile
                .wasm_exec_us
                .saturating_add(input.profile.wasm_compile_us),
        );
        g.second_acc.state_commit_sum = g
            .second_acc
            .state_commit_sum
            .saturating_add(input.profile.state_commit_us);
        g.second_acc.lib_flush_sum = g
            .second_acc
            .lib_flush_sum
            .saturating_add(input.profile.lib_flush_us);

        // Rolling latency window
        if g.latency_window.len() >= MAX_LATENCY_WINDOW {
            g.latency_window.pop_front();
        }
        g.latency_window.push_back(input.profile);

        // Per-contract/action profile aggregation (strictly bounded)
        for sample in input.action_samples {
            let key = (sample.contract, sample.action);
            if let Some(agg) = g.action_profiles.get_mut(&key) {
                agg.calls = agg.calls.saturating_add(1);
                if sample.executed_wasm {
                    agg.wasm_calls = agg.wasm_calls.saturating_add(1);
                }
                agg.total_us = agg.total_us.saturating_add(sample.elapsed_us);
                agg.max_us = agg.max_us.max(sample.elapsed_us);
            } else if g.action_profiles.len() < MAX_ACTION_PROFILES {
                g.action_profiles.insert(
                    key,
                    ActionProfileInternal {
                        calls: 1,
                        wasm_calls: u64::from(sample.executed_wasm),
                        total_us: sample.elapsed_us,
                        max_us: sample.elapsed_us,
                    },
                );
            }
        }

        // Active schedule produced/missed-slot accounting (strictly bounded O(1) per block).
        let bpr = self.init.timing.blocks_per_round.max(1);
        let sched_len = g.schedule_trackers.len();
        if sched_len > 0 {
            let cur_slot = input.slot.as_u32();
            let max_walk = (sched_len as u32).saturating_mul(bpr).saturating_mul(2);
            if let Some(prev_slot) = g.last_applied_slot
                && cur_slot > prev_slot.saturating_add(1)
                && cur_slot.saturating_sub(prev_slot) <= max_walk
            {
                for missed_slot in prev_slot.saturating_add(1)..cur_slot {
                    if let Some(idx) = scheduled_producer_index(missed_slot, bpr, sched_len) {
                        let round_id = missed_slot / bpr;
                        let tr = &mut g.schedule_trackers[idx];
                        if tr.last_round_id != Some(round_id) {
                            tr.last_round_id = Some(round_id);
                            tr.last_round_produced = 0;
                            tr.last_round_missed = 0;
                        }
                        tr.missed_blocks = tr.missed_blocks.saturating_add(1);
                        tr.last_round_missed = tr.last_round_missed.saturating_add(1);
                    }
                }
            }
            let cur_round = cur_slot / bpr;
            let prod_idx = scheduled_producer_index(cur_slot, bpr, sched_len)
                .filter(|&i| g.schedule_trackers[i].name == input.producer)
                .or_else(|| {
                    g.schedule_trackers
                        .iter()
                        .position(|t| t.name == input.producer)
                });
            if let Some(idx) = prod_idx {
                let tr = &mut g.schedule_trackers[idx];
                if tr.last_round_id != Some(cur_round) {
                    tr.last_round_id = Some(cur_round);
                    tr.last_round_produced = 0;
                    tr.last_round_missed = 0;
                }
                tr.produced_blocks = tr.produced_blocks.saturating_add(1);
                tr.last_round_produced = tr.last_round_produced.saturating_add(1);
                tr.last_block_num = input.block_num;
                tr.last_seen_ms = timestamp_ms;
            }
            g.last_applied_slot = Some(cur_slot);
        }

        // Recent blocks ring
        if g.recent_blocks.len() >= MAX_RECENT_BLOCKS {
            g.recent_blocks.pop_front();
        }
        g.recent_blocks.push_back(RecentBlockView {
            block_num: input.block_num,
            block_id: input.block_id.to_string(),
            producer: input.producer,
            timestamp_ms,
            lib_num: input.lib_num,
            transactions: input.transactions,
            actions: input.actions,
            raw_bytes: input.raw_bytes,
            qc_kind,
            produced_locally: input.produced_locally,
            total_us: input.profile.total_us,
            header_qc_us: input.profile.header_qc_us,
            trx_exec_us: input.profile.trx_exec_us,
            wasm_exec_us: input.profile.wasm_exec_us,
            wasm_compile_us: input.profile.wasm_compile_us,
            state_commit_us: input.profile.state_commit_us,
            lib_flush_us: input.profile.lib_flush_us,
        });
    }

    /// Records one inbound Savanna P2P vote ingestion outcome and optional newly-formed QC.
    pub fn record_vote_outcome(
        &self,
        accepted: bool,
        buffered: bool,
        rejected: bool,
        quorum_block: Option<(u32, bool)>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.received = g.savanna_votes.received.saturating_add(1);
        if accepted {
            g.savanna_votes.accepted = g.savanna_votes.accepted.saturating_add(1);
        } else if buffered {
            g.savanna_votes.buffered = g.savanna_votes.buffered.saturating_add(1);
        } else if rejected {
            g.savanna_votes.rejected = g.savanna_votes.rejected.saturating_add(1);
        }
        if let Some((bnum, strong)) = quorum_block {
            g.savanna_votes.qcs_formed = g.savanna_votes.qcs_formed.saturating_add(1);
            if strong {
                g.savanna_votes.strong_qcs_formed =
                    g.savanna_votes.strong_qcs_formed.saturating_add(1);
            }
            if bnum > g.savanna_votes.last_qc_block {
                g.savanna_votes.last_qc_block = bnum;
            }
        }
    }

    /// Records locally signed Savanna votes broadcast by this node's finalizer pool.
    pub fn record_votes_emitted(&self, count: u64) {
        if count == 0 {
            return;
        }
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.emitted = g.savanna_votes.emitted.saturating_add(count);
    }

    /// Records a local finalizer key that cast no vote on a block; `kind` is one of `gate`,
    /// `quorum_timeout`, `cosign_timeout`, `monotonicity` or `io` (PRR-069).
    pub fn record_vote_failure(&self, kind: &str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let f = &mut g.savanna_votes.vote_failures;
        let slot = match kind {
            "gate" => &mut f.gate,
            "quorum_timeout" => &mut f.quorum_timeout,
            "cosign_timeout" => &mut f.cosign_timeout,
            "monotonicity" => &mut f.monotonicity,
            _ => &mut f.io,
        };
        *slot = slot.saturating_add(1);
    }

    /// Records a standby / fenced finalizer safety fast-forward merged without the
    /// `[ha_mesh]` signing gate (PRR-069).
    pub fn record_ha_fsi_fast_forward(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.ha_fsi_ungated_fast_forwards = g
            .savanna_votes
            .ha_fsi_ungated_fast_forwards
            .saturating_add(1);
    }

    /// Records local vote jobs dropped because the finalizer worker queue was full
    /// (PRR-069 phase 2).
    pub fn record_finalizer_vote_jobs_dropped(&self, count: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.vote_jobs_dropped = g.savanna_votes.vote_jobs_dropped.saturating_add(count);
    }

    /// Publishes the number of jobs waiting in the finalizer worker queue.
    pub fn set_finalizer_vote_queue(&self, depth: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.vote_queue = depth;
    }

    /// Records the latency of a local vote round, from job enqueue on the finalizer worker to
    /// signed votes.
    pub fn record_finalizer_vote_latency(&self, latency: Duration) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.savanna_votes.last_vote_latency_ms =
            u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
    }

    /// Records a custom operational event (e.g., block production round start or error).
    pub fn record_event(&self, level: &'static str, category: &'static str, message: String) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        push_event(&mut g.events, level, category, message);
    }

    /// Reverts abandoned canonical blocks popped during a Savanna fork switch from recent-block,
    /// locally-produced, and active-schedule counters, resetting `last_applied_slot` to
    /// `common_ancestor_slot` so the winning branch accurately accounts for any skipped slots.
    pub fn record_fork_switch_rollback(
        &self,
        popped_blocks: &[(Checksum256, String, BlockSlot)],
        common_ancestor_slot: Option<BlockSlot>,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bpr = self.init.timing.blocks_per_round.max(1);
        for (popped_id, producer, slot) in popped_blocks {
            let id_str = popped_id.to_string();
            if let Some(pos) = g.recent_blocks.iter().position(|b| b.block_id == id_str)
                && let Some(removed) = g.recent_blocks.remove(pos)
                && removed.produced_locally
            {
                g.total_blocks_produced = g.total_blocks_produced.saturating_sub(1);
            }
            if let Some(tr) = g.schedule_trackers.iter_mut().find(|t| t.name == *producer) {
                tr.produced_blocks = tr.produced_blocks.saturating_sub(1);
                let popped_round = slot.as_u32() / bpr;
                if tr.last_round_id == Some(popped_round) {
                    tr.last_round_produced = tr.last_round_produced.saturating_sub(1);
                }
            }
        }
        g.last_applied_slot = common_ancestor_slot.map(|s| s.as_u32());
    }

    /// Records a Savanna fork switch event.
    pub fn record_fork_switch(&self, pop_count: usize, new_head: u32, new_head_id: Checksum256) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.total_fork_switches = g.total_fork_switches.saturating_add(1);
        let short = &new_head_id.to_string()[..16];
        push_event(
            &mut g.events,
            "warn",
            "consensus",
            format!("Fork switch: popped {pop_count} block(s), new head #{new_head} ({short})"),
        );
    }

    /// Records a completed atomic Spring v8 snapshot export.
    pub fn record_snapshot_export(&self, block_num: u32, path_str: &str, total_rows: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        push_event(
            &mut g.events,
            "info",
            "snapshot",
            format!("Exported v8 snapshot @ #{block_num} ({total_rows} rows) -> {path_str}"),
        );
    }

    /// Marks an outbound peer as attempting connection.
    pub fn peer_connecting(&self, addr: &str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.peers.get_mut(addr) {
            p.state = "connecting";
            p.connected_at = None;
        }
    }

    /// Retires the transient monitor entry for one completed private dial attempt.
    pub(crate) fn forget_peer(&self, label: &str) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peers
            .remove(label);
    }

    /// Marks an outbound peer as handshaked and connected.
    pub fn peer_connected(&self, addr: &str, peer_head: u32, peer_lib: u32) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let p = g
            .peers
            .entry(addr.to_owned())
            .or_insert_with(|| PeerStateInternal {
                addr: addr.to_owned(),
                direction: "outbound",
                state: "connected",
                peer_head,
                peer_lib,
                blocks_received: 0,
                bytes_received: 0,
                reconnects: 0,
                last_rtt_ms: None,
                last_error: None,
                connected_at: Some(Instant::now()),
            });
        p.state = "connected";
        p.peer_head = peer_head;
        p.peer_lib = peer_lib;
        p.last_error = None;
        p.connected_at = Some(Instant::now());
        push_event(
            &mut g.events,
            "info",
            "p2p",
            format!("Connected peer {addr} (head=#{peer_head}, lib=#{peer_lib})"),
        );
    }

    /// Updates a peer's advertised head/LIB on re-handshake or block receipt.
    pub fn peer_block_received(&self, addr: &str, block_num: u32, raw_bytes: usize) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.peers.get_mut(addr) {
            if block_num > p.peer_head {
                p.peer_head = block_num;
            }
            p.blocks_received = p.blocks_received.saturating_add(1);
            p.bytes_received = p.bytes_received.saturating_add(raw_bytes as u64);
        }
    }

    /// Updates a peer's advertised head/LIB from a handshake message.
    pub fn peer_handshake_updated(&self, addr: &str, peer_head: u32, peer_lib: u32) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.peers.get_mut(addr) {
            if peer_head > p.peer_head {
                p.peer_head = peer_head;
            }
            if peer_lib > p.peer_lib {
                p.peer_lib = peer_lib;
            }
        }
    }

    /// Updates a peer's measured round-trip latency in milliseconds.
    pub fn peer_rtt(&self, addr: &str, rtt_ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.peers.get_mut(addr) {
            p.last_rtt_ms = Some(rtt_ms);
        }
    }

    /// Returns the highest head block number claimed by any currently connected P2P peer (`0`
    /// when no peers are connected).
    ///
    /// The value is UNVALIDATED: it comes from peer handshakes and from block numbers peers
    /// sent before validation, so a single peer can report any number. Use it for display and
    /// sync hints only, never for consensus, block production or the production latch
    /// (PRR-042; Spring never gates production on peer-advertised heads).
    #[must_use]
    pub fn max_connected_peer_head(&self) -> u32 {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.peers
            .values()
            .filter(|p| p.state == "connected")
            .map(|p| p.peer_head)
            .max()
            .unwrap_or(0)
    }

    /// Aggregates session measurements locally. A lag of `u16::MAX` means no known peer head.
    pub(crate) fn topology_peer_counts(&self) -> (u16, u16) {
        let (registry, local_head, outbound_count, outbound_head) = {
            let g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut count = 0usize;
            let mut best = 0u32;
            for p in g.peers.values().filter(|p| p.state == "connected") {
                count += 1;
                best = best.max(p.peer_head);
            }
            (g.peer_registry.clone(), g.head_block_num, count, best)
        };
        let (count, registry_head) = registry.map_or((outbound_count, 0), |r| r.topology_peers());
        let best_head = registry_head.max(outbound_head);
        let lag = if count == 0 || best_head == 0 {
            u16::MAX
        } else {
            best_head
                .saturating_sub(local_head)
                .min(u32::from(u16::MAX - 1)) as u16
        };
        (u16::try_from(count).unwrap_or(u16::MAX), lag)
    }

    /// Marks an outbound peer as disconnected / backing off.
    pub fn peer_disconnected(&self, addr: &str, reason: Option<String>) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = g.peers.get_mut(addr) {
            let was_connected = p.state == "connected";
            p.state = "backoff";
            p.connected_at = None;
            p.reconnects = p.reconnects.saturating_add(1);
            p.last_error.clone_from(&reason);
            if was_connected {
                let detail = reason.as_deref().unwrap_or("closed");
                push_event(
                    &mut g.events,
                    "warn",
                    "p2p",
                    format!("Peer {addr} disconnected ({detail})"),
                );
            }
        }
    }

    /// Runs off-thread once per second to finalize the 1 Hz time-series bucket and sample on-disk sizes.
    pub fn sample_1hz_tick(&self) {
        self.sample_1hz_tick_at(current_unix_ms());
    }

    fn sample_1hz_tick_at(&self, unix_ms: u64) {
        let (ship_dir, blocks_extra_dirs, ship_extra_dirs) = {
            let g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                g.ship_dir.clone(),
                g.blocks_extra_dirs.clone(),
                g.ship_extra_dirs.clone(),
            )
        };
        let disk_sizes = sample_disk_sizes(
            self.init.state_path.as_deref(),
            &self.init.blocks_dir,
            &blocks_extra_dirs,
            ship_dir.as_deref(),
            &ship_extra_dirs,
            &self.init.fork_db_path,
        );

        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.disk_sizes = disk_sizes;

        let acc = std::mem::take(&mut g.second_acc);
        g.last_bps = acc.blocks;
        g.last_tps = acc.txs;
        g.last_aps = acc.actions;

        let n = u64::from(acc.blocks);
        let mut sorted = acc.totals_us;
        sorted.sort_unstable();
        let p50 = percentile_sorted(&sorted, 50);
        let p95 = percentile_sorted(&sorted, 95);
        let max = sorted.last().copied().unwrap_or(0);
        let finality_lag = g.head_block_num.saturating_sub(g.lib_block_num);

        // When no blocks landed during this live second, attribute the gap to the exact
        // producer scheduled at `now_slot` so chart gap tooltips explain why zero blocks arrived.
        let missed_producer =
            if acc.blocks == 0 && g.head_block_num > 0 && !g.schedule_trackers.is_empty() {
                let bpr = self.init.timing.blocks_per_round.max(1);
                let max_live_lag_slots = (g.schedule_trackers.len() as u32)
                    .saturating_mul(bpr)
                    .saturating_mul(2);
                self.init
                    .timing
                    .timestamp_ms_to_slot(unix_ms as i64)
                    .ok()
                    .and_then(|ns| {
                        let now_s = ns.as_u32();
                        let head_s = g.head_slot.as_u32();
                        if now_s > head_s.saturating_add(1)
                            && now_s.saturating_sub(head_s) <= max_live_lag_slots
                        {
                            scheduled_producer_index(now_s, bpr, g.schedule_trackers.len())
                                .map(|idx| g.schedule_trackers[idx].name.clone())
                        } else {
                            None
                        }
                    })
            } else {
                None
            };

        if g.timeseries.len() >= MAX_TIMESERIES_POINTS {
            g.timeseries.pop_front();
        }
        g.timeseries.push_back(TimeseriesPoint {
            unix_ms,
            blocks_per_sec: acc.blocks,
            txs_per_sec: acc.txs,
            actions_per_sec: acc.actions,
            apply_p50_us: p50,
            apply_p95_us: p95,
            apply_max_us: max,
            header_qc_avg_us: acc.header_qc_sum.checked_div(n).unwrap_or(0),
            wasm_avg_us: acc.wasm_sum.checked_div(n).unwrap_or(0),
            state_commit_avg_us: acc.state_commit_sum.checked_div(n).unwrap_or(0),
            lib_flush_avg_us: acc.lib_flush_sum.checked_div(n).unwrap_or(0),
            finality_lag,
            missed_producer,
        });
    }

    /// Produces a complete point-in-time [`MonitorSnapshot`] for JSON/SSE/Prometheus export.
    #[must_use]
    pub fn snapshot(
        &self,
        inbound_connected_peers: usize,
        block_log_first: u32,
        block_log_last: u32,
    ) -> MonitorSnapshot {
        self.snapshot_at_unix_ms(
            current_unix_ms(),
            inbound_connected_peers,
            block_log_first,
            block_log_last,
        )
    }

    fn snapshot_at_unix_ms(
        &self,
        unix_ms: u64,
        inbound_connected_peers: usize,
        block_log_first: u32,
        block_log_last: u32,
    ) -> MonitorSnapshot {
        let now_us = (unix_ms as i64).saturating_mul(1_000);
        let bootstrap_cache_bytes = self.bootstrap_cache_bytes.load(Ordering::Relaxed);
        let action_proof_cache_bytes = self.action_proof_cache_bytes.load(Ordering::Relaxed);
        let recent_block_cache_bytes = self.recent_block_cache_bytes.load(Ordering::Relaxed);
        let recent_block_borrowed_bytes = self.recent_block_borrowed_bytes.load(Ordering::Relaxed);
        let missing_reversible_backing = self.missing_reversible_backing.load(Ordering::Relaxed);
        let allocator_trim_runs_total = self.allocator_trim_runs_total.load(Ordering::Relaxed);
        let allocator_trim_last_duration_us =
            self.allocator_trim_last_duration_us.load(Ordering::Relaxed);
        let allocator_trim_max_duration_us =
            self.allocator_trim_max_duration_us.load(Ordering::Relaxed);
        let allocator_trim_slow_total = self.allocator_trim_slow_total.load(Ordering::Relaxed);
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let head_timestamp_ms = self
            .init
            .timing
            .slot_to_timestamp_us(g.head_slot)
            .map_or(0, |us| us / 1_000);
        let block_age_ms = if g.head_block_num > 0 {
            self.init
                .timing
                .slot_to_timestamp_us(g.head_slot)
                .map_or(0, |slot_us| now_us.saturating_sub(slot_us) / 1_000)
                .max(0)
        } else {
            0
        };
        let finality_lag = g.head_block_num.saturating_sub(g.lib_block_num);
        let status = if g.last_bps == 0 && g.last_block_wall.elapsed() > Duration::from_secs(5) {
            "IDLE"
        } else if block_age_ms <= 5_000 && g.head_block_num > 0 {
            "LIVE"
        } else {
            "SYNC"
        };

        let latency = compute_latency_summary(&g.latency_window);

        let mut outbound_connected = 0usize;
        let peers: Vec<PeerTelemetryView> = g
            .peers
            .values()
            .map(|p| {
                if p.state == "connected" {
                    outbound_connected += 1;
                }
                PeerTelemetryView {
                    addr: p.addr.clone(),
                    direction: p.direction,
                    state: p.state,
                    peer_head: p.peer_head,
                    peer_lib: p.peer_lib,
                    blocks_received: p.blocks_received,
                    bytes_received: p.bytes_received,
                    reconnects: p.reconnects,
                    last_rtt_ms: p.last_rtt_ms,
                    last_error: p.last_error.clone(),
                    connected_secs: p.connected_at.map(|t| t.elapsed().as_secs()),
                }
            })
            .collect();

        let mut top_actions: Vec<ActionProfileView> = g
            .action_profiles
            .iter()
            .map(|((contract, action), agg)| ActionProfileView {
                contract: contract.clone(),
                action: action.clone(),
                calls: agg.calls,
                wasm_calls: agg.wasm_calls,
                total_us: agg.total_us,
                avg_us: agg.total_us.checked_div(agg.calls).unwrap_or(0),
                max_us: agg.max_us,
            })
            .collect();
        top_actions.sort_by(|a, b| {
            b.total_us
                .cmp(&a.total_us)
                .then_with(|| b.calls.cmp(&a.calls))
        });
        top_actions.truncate(40);

        let recent_blocks: Vec<RecentBlockView> = g.recent_blocks.iter().rev().cloned().collect();
        let timeseries: Vec<TimeseriesPoint> = g.timeseries.iter().cloned().collect();
        let events: Vec<NodeEventView> = g.events.iter().rev().cloned().collect();
        let schedule = build_schedule_health_view(&g, self.init.timing, unix_ms, block_age_ms);
        let deep_api = g.deep_api_stats.as_ref().map(|stats| stats.snapshot());
        let wormdb = g.wormdb_stats.as_ref().map(|stats| stats.snapshot());
        let (state_commitment_lib_block, state_commitment_digest) =
            match g.state_commitment.as_ref() {
                Some(handle) => {
                    let latest = *handle
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match latest {
                        Some((bn, digest)) => (Some(bn), Some(digest.to_string())),
                        None => (Some(0), None),
                    }
                }
                None => (None, None),
            };

        MonitorSnapshot {
            unix_ms,
            uptime_secs: g.started_at.elapsed().as_secs(),
            status,
            network: self.init.network.clone(),
            chain_id: self.init.chain_id.to_string(),
            backend: self.init.backend.to_owned(),
            engine: self.init.engine.to_owned(),
            boot_mode: g.boot_mode_label.clone(),
            block_interval_ms: self.init.timing.block_interval_ms,
            endpoints: g.endpoints.clone(),
            head_block_num: g.head_block_num,
            head_block_id: g.head_block_id.to_string(),
            head_timestamp_ms,
            head_producer: g.head_producer.clone(),
            lib_block_num: g.lib_block_num,
            committed_lib_block_num: g.committed_lib_block_num,
            finality_lag,
            block_age_ms,
            blocks_per_sec: g.last_bps,
            txs_per_sec: g.last_tps,
            actions_per_sec: g.last_aps,
            total_blocks_applied: g.total_blocks_applied,
            total_txs_applied: g.total_txs_applied,
            total_actions_executed: g.total_actions_executed,
            total_strong_qcs: g.total_strong_qcs,
            total_weak_qcs: g.total_weak_qcs,
            total_fork_switches: g.total_fork_switches,
            total_blocks_produced: g.total_blocks_produced,
            finalizer_policy_gen: g.finalizer_policy_gen,
            mempool_len: g.mempool_len,
            mempool_bytes: g.mempool_bytes,
            producer_names: self.init.producer_names.clone(),
            finalizer_keys_count: self.init.finalizer_keys_count,
            production_paused_max_reversible: g.production_paused_max_reversible,
            production_gate: g.production_gate,
            production_enabled: g.production_enabled,
            priority_lane: g.priority_lane,
            producer_onblock_failures_total: g.producer_onblock_failures_total,
            producer_writer_queue_wait_us: g.producer_writer_queue_wait_us,
            producer_writer_queue_wait_max_us: g.producer_writer_queue_wait_max_us,
            produced_blocks_past_deadline_total: g.produced_blocks_past_deadline_total,
            produced_block_lead_ms: g.produced_block_lead_ms,
            deferred_fork_switches_total: g.deferred_fork_switches_total,
            producer_watermarks: g.producer_watermarks.clone(),
            producer_watermark_skips: g
                .producer_watermark_skips
                .iter()
                .map(|((producer, reason), count)| ProducerWatermarkSkipView {
                    producer: producer.clone(),
                    reason,
                    count: *count,
                })
                .collect(),
            blocks_from_future_rejected_total: g.blocks_from_future_rejected_total,
            producer_watermark_unrecorded_future_total: g
                .producer_watermark_unrecorded_future_total,
            reversible_depth_alert: g.reversible_depth_alert,
            fork_tree: g.fork_tree,
            tls_hybrid_pq_enabled: g.tls_hybrid_pq_enabled,
            finalizer_pq_leaves_remaining: g.finalizer_pq_leaves_remaining,
            finalizer_pq_leaves_max: g.finalizer_pq_leaves_max,
            outbound_connected_peers: outbound_connected,
            outbound_configured_peers: self.init.configured_peers.len(),
            inbound_connected_peers,
            latency,
            wasm_cache: g.wasm_cache,
            bootstrap_cache_bytes,
            action_proof_cache_bytes,
            recent_block_cache_bytes,
            recent_block_borrowed_bytes,
            missing_reversible_backing,
            allocator_trim_runs_total,
            allocator_trim_last_duration_us,
            allocator_trim_max_duration_us,
            allocator_trim_slow_total,
            storage: StorageView {
                backend: self.init.backend.to_owned(),
                state_bytes: g.disk_sizes.state_bytes,
                block_log_bytes: g.disk_sizes.block_log_bytes,
                block_index_bytes: g.disk_sizes.block_index_bytes,
                ship_log_bytes: g.disk_sizes.ship_log_bytes,
                ship_index_bytes: g.disk_sizes.ship_index_bytes,
                fork_db_bytes: g.disk_sizes.fork_db_bytes,
                block_log_first,
                block_log_last,
                fork_db_entries: g.fork_db_entries,
                reversible_depth: g.reversible_depth,
                live_overlay_bytes: g.live_overlay_bytes,
                peak_live_overlay_bytes: g.peak_live_overlay_bytes,
                spilled_blocks: g.spilled_blocks,
            },
            schedule,
            savanna_votes: g.savanna_votes,
            deep_api,
            wormdb,
            state_commitment_lib_block,
            state_commitment_digest,
            ha_metrics: g.ha_handle.as_ref().map(HaMeshHandle::metrics_snapshot),
            p2p_guard: g.peer_registry.as_ref().map(|r| r.stats()),
            api_queue: g.api_queue.as_ref().map(|m| m.snapshot()),
            account_query_index: g.account_query_index.as_ref().map(|i| i.stats()),
            read_view: g.read_view.as_ref().map(|m| m.snapshot()),
            trx_retry: g.trx_retry.as_ref().map(|m| m.snapshot()),
            l1_cache: g.l1_cache.as_ref().map(|h| h.stats()),
            disk_guard: g.disk_guard.as_ref().map(|m| m.snapshot()),
            ship_trace_partial_unavailable_total:
                crate::ship_traces::ship_trace_partial_unavailable_total(),
            critical_failure: g.critical_failure.clone(),
            ship: g.ship_archive.as_ref().map(ShipArchive::writer_progress),
            peers,
            top_actions,
            timeseries,
            recent_blocks,
            events,
        }
    }
}

/// Renders the SHiP writer progress series (PRR-062).
fn render_ship_writer_metrics(out: &mut String, p: &ShipWriterProgress) {
    let series: [(&str, &str, &str, u64); 8] = [
        (
            "antelope_ship_head_block_num",
            "Highest block recorded in the SHiP archive.",
            "gauge",
            u64::from(p.head_block_num),
        ),
        (
            "antelope_ship_durable_block_num",
            "Highest SHiP disk store block known to be fsynced.",
            "gauge",
            u64::from(p.durable_block_num),
        ),
        (
            "antelope_ship_writer_queue_depth",
            "Blocks queued to the SHiP writer and not yet persisted.",
            "gauge",
            p.queue_depth,
        ),
        (
            "antelope_ship_write_failures_total",
            "SHiP writer failures: serialization or persistence errors, a writer panic or an unexpected writer exit (each one stops the node).",
            "counter",
            p.write_failures,
        ),
        (
            "antelope_ship_read_errors_total",
            "SHiP history disk reads (block or block-id lookups) that failed (PRR-081).",
            "counter",
            p.read_errors_total,
        ),
        (
            "antelope_ship_compaction_pending",
            "1 while a background native-v1 SHiP retention compaction is due and not finished (PRR-081).",
            "gauge",
            u64::from(p.compaction_pending),
        ),
        (
            "antelope_ship_compactions_total",
            "Background native-v1 SHiP retention compactions that replaced the history files (PRR-081).",
            "counter",
            p.compactions_total,
        ),
        (
            "antelope_ship_compaction_failures_total",
            "Background native-v1 SHiP retention compactions that failed (PRR-081).",
            "counter",
            p.compaction_failures_total,
        ),
    ];
    for (name, help, kind, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
    #[allow(clippy::cast_precision_loss)]
    let last_compaction_secs = p.compaction_last_duration_us as f64 / 1_000_000.0;
    let name = "antelope_ship_compaction_last_duration_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} Wall time of the last completed background native-v1 SHiP retention compaction (PRR-081)."
    );
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {last_compaction_secs}");
    render_ship_durability_metrics(out, p);
    render_ship_read_metrics(out, p);
}

/// Renders the PRR-081 SHiP session read series.
fn render_ship_read_metrics(out: &mut String, p: &ShipWriterProgress) {
    let gauges: [(&str, &str, u64); 2] = [
        (
            "antelope_ship_sessions",
            "Connected SHiP WebSocket sessions (PRR-081).",
            p.sessions,
        ),
        (
            "antelope_ship_reads_inflight",
            "SHiP session read batches running on the blocking pool, bounded by [ship].max_concurrent_reads (PRR-081).",
            p.reads_inflight,
        ),
    ];
    for (name, help, value) in gauges {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    }
    let name = "antelope_ship_read_batch_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} Time one SHiP session read batch spent reading, decoding and encoding blocks on the blocking pool (PRR-081)."
    );
    let _ = writeln!(out, "# TYPE {name} histogram");
    let mut cumulative = 0u64;
    for (bound, count) in crate::ship_server::SHIP_READ_BATCH_BUCKETS_SECONDS
        .iter()
        .zip(p.read_batch_bucket_counts)
    {
        cumulative = cumulative.saturating_add(count);
        let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {cumulative}");
    }
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", p.read_batch_count);
    #[allow(clippy::cast_precision_loss)]
    let sum_secs = p.read_batch_sum_us as f64 / 1_000_000.0;
    let _ = writeln!(out, "{name}_sum {sum_secs}");
    let _ = writeln!(out, "{name}_count {}", p.read_batch_count);
}

/// Renders the PRR-074 SHiP durability series and the SHIP-FRESH-STATE gauge.
fn render_ship_durability_metrics(out: &mut String, p: &ShipWriterProgress) {
    let name = "antelope_ship_durable_wait_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} Time the chain writer waited for the SHiP writer queue to drain and the SHiP disk store to fsync before committing finalized state (PRR-074)."
    );
    let _ = writeln!(out, "# TYPE {name} histogram");
    let mut cumulative = 0u64;
    for (bound, count) in crate::ship_server::SHIP_DURABLE_WAIT_BUCKETS_SECONDS
        .iter()
        .zip(p.durable_wait_bucket_counts)
    {
        cumulative = cumulative.saturating_add(count);
        let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {cumulative}");
    }
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", p.durable_wait_count);
    #[allow(clippy::cast_precision_loss)]
    let sum_secs = p.durable_wait_sum_us as f64 / 1_000_000.0;
    let _ = writeln!(out, "{name}_sum {sum_secs}");
    let _ = writeln!(out, "{name}_count {}", p.durable_wait_count);
    let gauges: [(&str, &str, u64); 2] = [
        (
            "antelope_ship_cap_lag_blocks",
            "Blocks between the consensus LIB and the finalized-state commit target when the SHiP durable tip held the last commit back (0 when it did not, PRR-074).",
            u64::from(p.commit_cap_lag_blocks),
        ),
        (
            "antelope_ship_chain_state_missing_base",
            "1 when the SHiP chain_state history started empty in this run and its first entry carries no initial full-state deltas (Spring-compatible indexers must bootstrap from a snapshot).",
            u64::from(p.chain_state_missing_base),
        ),
    ];
    for (name, help, value) in gauges {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    }
}

/// Keep the export independent of any private details later added to the JSON route.
fn render_bp_peering_metrics(out: &mut String, snapshot: &serde_json::Value) {
    for key in [
        "verified_sessions",
        "block_sync_only_sessions",
        "dynamic_peers",
        "healthy_outbound",
        "announcements",
        "known_recipient_keys",
        "encrypted_peering",
        "authority_fresh",
    ] {
        if let Some(value) = snapshot[key]
            .as_u64()
            .or_else(|| snapshot[key].as_bool().map(u64::from))
        {
            let _ = writeln!(
                out,
                "# TYPE antelope_bp_peering_{key} gauge\nantelope_bp_peering_{key} {value}"
            );
        }
    }
    if let Some(accepted) = snapshot["accepted_envelopes"].as_u64() {
        let _ = writeln!(
            out,
            "# TYPE antelope_bp_peering_accepted_envelopes_total counter\nantelope_bp_peering_accepted_envelopes_total {accepted}"
        );
    }
}

/// Renders the P2P resource-guard series (PRR-050 inbound byte budget, PRR-051 outbound
/// out-of-order buffer and misbehavior disconnects, PRR-047 peer block admission, PRR-046
/// off-writer vote verification).
fn render_p2p_guard_metrics(out: &mut String, g: &P2pServerStats) {
    let series: [(&str, &str, &str, u64); 44] = [
        (
            "antelope_p2p_inbound_queued_bytes",
            "gauge",
            "Bytes charged against the inbound P2P byte budget for blocks, transactions and votes queued for the node runtime (each event is charged at least inbound_queue_bytes/1024).",
            g.inbound_queued_bytes,
        ),
        (
            "antelope_p2p_inbound_queued_bytes_peak",
            "gauge",
            "Highest inbound P2P queued bytes observed since startup.",
            g.inbound_queued_bytes_peak,
        ),
        (
            "antelope_p2p_inbound_backpressure_waits_total",
            "counter",
            "Times an inbound P2P connection paused reading because its byte budget was used up.",
            g.inbound_backpressure_waits,
        ),
        (
            "antelope_p2p_outbound_pending_bytes",
            "gauge",
            "Bytes of out-of-order blocks buffered by outbound P2P sync sessions.",
            g.outbound_pending_bytes,
        ),
        (
            "antelope_p2p_outbound_pending_bytes_peak",
            "gauge",
            "Highest outbound P2P out-of-order buffer bytes observed since startup.",
            g.outbound_pending_bytes_peak,
        ),
        (
            "antelope_p2p_outbound_pending_dropped_blocks_total",
            "counter",
            "Out-of-order blocks outbound P2P sessions refused to buffer (outside the sync window or over budget).",
            g.outbound_pending_dropped_blocks,
        ),
        (
            "antelope_p2p_outbound_stale_blocks_ignored_total",
            "counter",
            "Blocks outbound P2P sessions received at or below LIB and ignored as stale (not held against the peer).",
            g.outbound_stale_blocks_ignored,
        ),
        (
            "antelope_p2p_peers_disconnected_misbehavior_total",
            "counter",
            "P2P peers disconnected for sending invalid blocks, too many unusable blocks, invalid Savanna votes or too many votes.",
            g.peers_disconnected_misbehavior,
        ),
        (
            "antelope_p2p_unauthenticated_frames_rejected_total",
            "counter",
            "Inbound P2P frames other than handshake, go_away or time rejected before a handshake, without decoding.",
            g.unauthenticated_frames_rejected,
        ),
        (
            "antelope_p2p_inbound_refused_host_limit_total",
            "counter",
            "Inbound P2P connections refused at accept time because their host already held the per-host maximum.",
            g.inbound_refused_host_limit,
        ),
        (
            "antelope_p2p_inbound_refused_cooldown_total",
            "counter",
            "Inbound P2P connections refused at accept time because their host was recently closed for misbehavior.",
            g.inbound_refused_cooldown,
        ),
        (
            "antelope_p2p_bp_preauth_refused_total",
            "counter",
            "Private BP handshakes refused because the budget for handshakes that have not authenticated yet was used up.",
            g.bp_preauth_refused,
        ),
        (
            "antelope_p2p_inbound_trx_dropped_failure_budget_total",
            "counter",
            "Gossiped transactions from inbound peers dropped without being executed because their host, or the hosts with no queued transaction together, had used up the budget for transactions that are not queued.",
            g.inbound_trx_dropped_failure_budget,
        ),
        (
            "antelope_p2p_inbound_trx_dropped_rate_limit_total",
            "counter",
            "Transactions from inbound P2P peers dropped without being executed because the peer was over max_messages_per_sec_per_peer; the peer stays connected.",
            g.inbound_trx_dropped_rate_limit,
        ),
        (
            "antelope_p2p_inbound_rate_limit_waits_total",
            "counter",
            "Messages other than transactions from inbound P2P peers that waited for the peer's max_messages_per_sec_per_peer limit before being handled.",
            g.inbound_rate_limit_waits,
        ),
        (
            "antelope_p2p_inbound_block_decodes_total",
            "counter",
            "Inbound P2P signed_block frames decoded by the listener.",
            g.inbound_block_decodes,
        ),
        (
            "antelope_p2p_consensus_frames_dropped_total",
            "counter",
            "Outbound consensus frames not queued because a peer's send queue was full; each such peer is disconnected to resync.",
            g.consensus_frames_dropped,
        ),
        (
            "antelope_p2p_consensus_lag_disconnects_total",
            "counter",
            "P2P peers disconnected because their block and vote queue was full (they fell behind and must resync).",
            g.consensus_lag_disconnects,
        ),
        (
            "antelope_p2p_duplicate_evictions_total",
            "counter",
            "Inbound P2P connections evicted because the configured outbound session to the same node_id connected.",
            g.duplicate_evictions,
        ),
        (
            "antelope_p2p_idle_timeouts_total",
            "counter",
            "Handshaked P2P connections closed after sending nothing for the heartbeat timeout.",
            g.idle_timeouts,
        ),
        (
            "antelope_p2p_inbound_sync_requests_total",
            "counter",
            "sync_request messages sent to inbound P2P peers that are ahead of this node.",
            g.inbound_sync_requests,
        ),
        (
            "antelope_p2p_inbound_sync_stalls_total",
            "counter",
            "Inbound P2P sync sources given up on after delivering no block for the sync response timeout.",
            g.inbound_sync_stalls,
        ),
        (
            "antelope_p2p_outbound_sync_stalls_total",
            "counter",
            "Outbound P2P sessions closed after the peer delivered no block of the requested sync range for the sync response timeout.",
            g.outbound_sync_stalls,
        ),
        (
            "antelope_p2p_invalid_handshakes_rejected_total",
            "counter",
            "P2P handshakes rejected as invalid (fork_db_root above fork_db_head) with go_away(fatal_other).",
            g.invalid_handshakes_rejected,
        ),
        (
            "antelope_p2p_peer_blocks_duplicate_skipped_total",
            "counter",
            "Peer blocks skipped without signature pre-recovery because the block was already accepted or another copy was being processed.",
            g.peer_blocks_duplicate_skipped,
        ),
        (
            "antelope_p2p_peer_blocks_unlinkable_dropped_total",
            "counter",
            "Inbound peer blocks dropped without signature pre-recovery because their previous block is unknown.",
            g.peer_blocks_unlinkable_dropped,
        ),
        (
            "antelope_p2p_peer_blocks_header_rejected_total",
            "counter",
            "Peer blocks rejected by the scheduled-producer and producer-signature pre-check before any transaction signature recovery.",
            g.peer_blocks_header_rejected,
        ),
        (
            "antelope_p2p_votes_verified_total",
            "counter",
            "Peer Savanna votes verified as valid off the chain writer and relayed.",
            g.votes_verified,
        ),
        (
            "antelope_p2p_votes_dropped_below_lib_total",
            "counter",
            "Peer Savanna votes dropped without verification because their block is at or below LIB.",
            g.votes_dropped_below_lib,
        ),
        (
            "antelope_p2p_votes_dropped_far_ahead_total",
            "counter",
            "Peer Savanna votes dropped without verification because their block is too far above the head.",
            g.votes_dropped_far_ahead,
        ),
        (
            "antelope_p2p_votes_rejected_invalid_total",
            "counter",
            "Peer Savanna votes with an invalid signature or an unknown finalizer key; each closes its connection.",
            g.votes_rejected_invalid,
        ),
        (
            "antelope_p2p_votes_max_exceeded_total",
            "counter",
            "P2P connections closed for exceeding the per-connection vote quota (2500 queued or buffered votes).",
            g.votes_max_exceeded,
        ),
        (
            "antelope_p2p_votes_early_dropped_total",
            "counter",
            "Early Savanna votes (block not yet known) dropped: expired, below LIB, evicted, or from a closed connection.",
            g.votes_early_dropped,
        ),
        (
            "antelope_p2p_vote_verify_queue",
            "gauge",
            "Peer Savanna votes waiting for a vote verification thread.",
            g.vote_verify_queue,
        ),
        (
            "antelope_p2p_votes_early_buffered",
            "gauge",
            "Peer Savanna votes waiting for their block to arrive.",
            g.votes_early_buffered,
        ),
        (
            "antelope_p2p_vote_threads",
            "gauge",
            "Savanna vote verification threads (Spring vote-threads; 0 = peer votes are neither accepted nor relayed).",
            g.vote_threads,
        ),
        (
            "antelope_p2p_votes_relay_suppressed_syncing_total",
            "counter",
            "Savanna votes not relayed because this node was catching up to a peer's LIB (Spring lib_catchup).",
            g.votes_relay_suppressed_syncing,
        ),
        (
            "antelope_p2p_votes_dropped_disabled_total",
            "counter",
            "Peer Savanna votes dropped on arrival because vote processing is disabled (vote-threads = 0).",
            g.votes_dropped_disabled,
        ),
        (
            "antelope_p2p_pq_votes_dropped_total",
            "counter",
            "Peer post-quantum Savanna votes (net_message variant 14) dropped on arrival: the node does not verify or aggregate peer PQ votes.",
            g.pq_votes_dropped,
        ),
        (
            "antelope_p2p_prerecover_block_mroot_mismatch_skips_total",
            "counter",
            "Peer blocks whose receipts did not hash to the header transaction_mroot; no signature was pre-recovered for them.",
            g.prerecover_block_mroot_mismatch_skips,
        ),
        (
            "antelope_p2p_peer_blocks_execution_rejected_total",
            "counter",
            "Peer blocks that passed the header checks but failed execution (counted against the sender, PRR-051).",
            g.peer_blocks_execution_rejected,
        ),
        (
            "antelope_p2p_outbound_block_decodes_total",
            "counter",
            "signed_block frames decoded by outbound sessions under the node-wide decode slots (PRR-050).",
            g.outbound_block_decodes,
        ),
        (
            "antelope_p2p_noncanonical_block_frames_total",
            "counter",
            "Received signed_block frames with non-canonical encodings; stored and relayed re-encoded.",
            g.noncanonical_block_frames,
        ),
        (
            "antelope_p2p_inbound_tx_dropped_total",
            "counter",
            "Inbound packed_transaction frames dropped because the connection's or the node-wide transaction budget was used up.",
            g.inbound_tx_dropped,
        ),
    ];
    for (name, kind, help, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
}

/// Renders the HTTP API writer queue series, labelled by lane (PRR-012, PRR-045).
fn render_api_queue_metrics(out: &mut String, s: &crate::api_queue::ApiQueueStatsSnapshot) {
    use crate::api_queue::{ApiLane, ApiLaneStats};
    type Series = (
        &'static str,
        &'static str,
        &'static str,
        fn(&ApiLaneStats) -> u64,
    );
    let series: [Series; 3] = [
        (
            "antelope_api_queue_depth",
            "gauge",
            "HTTP API requests waiting for the chain writer, by lane.",
            |l| l.depth,
        ),
        (
            "antelope_api_executed_total",
            "counter",
            "HTTP API requests the chain writer started, by lane.",
            |l| l.executed,
        ),
        (
            "antelope_api_expired_total",
            "counter",
            "HTTP API requests dropped unexecuted because their deadline passed or their caller gave up while queued, by lane.",
            |l| l.expired,
        ),
    ];
    for (name, kind, help, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for lane in ApiLane::ALL {
            let label = lane.as_str();
            let _ = writeln!(out, "{name}{{lane=\"{label}\"}} {}", value(&s.lane(lane)));
        }
    }
    let name = "antelope_api_rejected_total";
    let _ = writeln!(
        out,
        "# HELP {name} HTTP API requests refused because the lane was full or the chain writer had stopped, by lane and reason."
    );
    let _ = writeln!(out, "# TYPE {name} counter");
    for lane in ApiLane::ALL {
        let label = lane.as_str();
        let stats = s.lane(lane);
        for (reason, value) in [
            ("full", stats.rejected_full),
            ("closed", stats.rejected_closed),
        ] {
            let _ = writeln!(
                out,
                "{name}{{lane=\"{label}\",reason=\"{reason}\"}} {value}"
            );
        }
    }
}

/// Renders the finalized read view series (`[http] read_mode = "irreversible"`, PRR-045).
fn render_read_view_metrics(
    out: &mut String,
    s: &crate::read_view::ReadViewStatsSnapshot,
    head_block_num: u32,
) {
    let lag = if s.last_block == 0 {
        0
    } else {
        u64::from(head_block_num).saturating_sub(s.last_block)
    };
    let series: [(&str, &str, &str, u64); 4] = [
        (
            "antelope_read_view_in_use",
            "gauge",
            "HTTP chain reads holding a pinned finalized state snapshot (irreversible read mode).",
            s.in_use,
        ),
        (
            "antelope_read_view_block",
            "gauge",
            "Finalized block the last irreversible-mode HTTP chain read reflected.",
            s.last_block,
        ),
        (
            "antelope_read_view_lag_blocks",
            "gauge",
            "Head block minus the finalized block of the last irreversible-mode HTTP chain read.",
            lag,
        ),
        (
            "antelope_read_view_budget_stops_total",
            "counter",
            "Irreversible-mode HTTP chain reads stopped at their request deadline or cancellation.",
            s.budget_stops,
        ),
    ];
    for (name, kind, help, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
    let name = "antelope_read_view_requests_total";
    let _ = writeln!(
        out,
        "# HELP {name} Irreversible-mode HTTP chain reads, by result (ok, unavailable = 503, deadline = 408)."
    );
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name}{{result=\"ok\"}} {}", s.served);
    let _ = writeln!(out, "{name}{{result=\"unavailable\"}} {}", s.unavailable);
    let _ = writeln!(out, "{name}{{result=\"deadline\"}} {}", s.deadline);
}

/// Renders the transaction retry tracker series (`[http] transaction_retry_max_storage_size_gb > 0`).
fn render_trx_retry_metrics(out: &mut String, s: &crate::trx_retry::TrxRetryMetricsSnapshot) {
    let series: [(&str, &str, &str, u64); 6] = [
        (
            "antelope_trx_retry_tracked",
            "gauge",
            "Transactions currently tracked for retry_trx confirmation or finality.",
            s.tracked as u64,
        ),
        (
            "antelope_trx_retry_estimated_bytes",
            "gauge",
            "Estimated in-memory footprint in bytes of tracked retry_trx transactions.",
            s.estimated_bytes as u64,
        ),
        (
            "antelope_trx_retry_acked_total",
            "counter",
            "Tracked retry_trx transactions confirmed and acknowledged.",
            s.acked_total,
        ),
        (
            "antelope_trx_retry_expired_total",
            "counter",
            "Tracked retry_trx transactions expired by LIB timestamp or wall-clock stall guard.",
            s.expired_total,
        ),
        (
            "antelope_trx_retry_rebroadcasts_total",
            "counter",
            "P2P transaction re-broadcasts issued for unseen retry_trx transactions.",
            s.rebroadcasts_total,
        ),
        (
            "antelope_trx_retry_rejected_total",
            "counter",
            "retry_trx submissions rejected before tracking (expiration too far, duplicate, or resource limit).",
            s.rejected_total,
        ),
    ];
    for (name, kind, help, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
}

/// Renders proactive disk free-space shutdown guard metrics (`antelope_storage_disk_*`).
fn render_disk_guard_metrics(out: &mut String, s: &DiskGuardSnapshot) {
    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_used_pct Percentage of filesystem capacity currently used on each monitored storage mount."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_disk_used_pct gauge");
    for mount in &s.mounts {
        if !mount.last_good_probe_succeeded {
            continue;
        }
        let pct = if mount.used_pct.is_finite() {
            mount.used_pct
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "antelope_storage_disk_used_pct{{role=\"{}\"}} {:.2}",
            mount.role.as_str(),
            pct
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_free_bytes Unprivileged available bytes on each monitored storage mount."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_disk_free_bytes gauge");
    for mount in &s.mounts {
        if !mount.last_good_probe_succeeded {
            continue;
        }
        let _ = writeln!(
            out,
            "antelope_storage_disk_free_bytes{{role=\"{}\"}} {}",
            mount.role.as_str(),
            mount.free_bytes
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_total_bytes Total filesystem capacity in bytes on each monitored storage mount."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_disk_total_bytes gauge");
    for mount in &s.mounts {
        if !mount.last_good_probe_succeeded {
            continue;
        }
        let _ = writeln!(
            out,
            "antelope_storage_disk_total_bytes{{role=\"{}\"}} {}",
            mount.role.as_str(),
            mount.total_bytes
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_last_good_probe_age_secs Seconds elapsed since the last successful disk free-space probe for each monitored storage mount (or since registration if never succeeded)."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_storage_disk_last_good_probe_age_secs gauge"
    );
    for mount in &s.mounts {
        let age = if mount.last_good_probe_age_secs.is_finite()
            && mount.last_good_probe_age_secs >= 0.0
        {
            mount.last_good_probe_age_secs
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "antelope_storage_disk_last_good_probe_age_secs{{role=\"{}\"}} {:.3}",
            mount.role.as_str(),
            age
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_consecutive_probe_errors Consecutive failed or timed-out disk free-space probes for each monitored storage mount."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_storage_disk_consecutive_probe_errors gauge"
    );
    for mount in &s.mounts {
        let _ = writeln!(
            out,
            "antelope_storage_disk_consecutive_probe_errors{{role=\"{}\"}} {}",
            mount.role.as_str(),
            mount.consecutive_probe_errors
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_guard_tripped Whether the proactive disk free-space shutdown guard has tripped (1 = tripped, 0 = healthy)."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_disk_guard_tripped gauge");
    let _ = writeln!(
        out,
        "antelope_storage_disk_guard_tripped {}",
        u8::from(s.tripped)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_guard_degraded Whether any monitored storage mount is degraded due to consecutive disk free-space probe failures (1 = degraded, 0 = healthy)."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_disk_guard_degraded gauge");
    let _ = writeln!(
        out,
        "antelope_storage_disk_guard_degraded {}",
        u8::from(s.degraded)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_storage_disk_probe_errors_total Total transient OS disk free-space probe errors observed by the disk guard."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_storage_disk_probe_errors_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_storage_disk_probe_errors_total {}",
        s.probe_errors_total
    );
}

/// Renders finalized-state L1 hot-row cache metrics (`antelope_state_l1_*`).
fn render_l1_cache_metrics(out: &mut String, s: &antelope_state::L1CacheStats) {
    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_hits_total Positive finalized-state row hits served from L1 RAM cache by storage slot."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_hits_total counter");
    for (slot, val) in &s.hits_by_slot {
        let _ = writeln!(out, "antelope_state_l1_hits_total{{slot=\"{slot}\"}} {val}");
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_negative_hits_total Bounded-negative (Absent) hits served from L1 RAM cache by storage slot."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_negative_hits_total counter");
    for (slot, val) in &s.negative_hits_by_slot {
        let _ = writeln!(
            out,
            "antelope_state_l1_negative_hits_total{{slot=\"{slot}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_misses_total Finalized-state L1 cache misses forwarded to the inner backend by storage slot."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_misses_total counter");
    for (slot, val) in &s.misses_by_slot {
        let _ = writeln!(
            out,
            "antelope_state_l1_misses_total{{slot=\"{slot}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_bypasses_total Finalized-state reads that bypassed the L1 cache by reason."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_bypasses_total counter");
    for (reason, val) in [
        ("mvcc_stale", s.bypass_mvcc_stale),
        ("scan", s.bypass_scan),
        ("oversize", s.bypass_oversize),
        ("bulk", s.bypass_bulk),
        ("slot_excluded", s.bypass_slot_excluded),
        ("poisoned", s.bypass_poisoned),
    ] {
        let _ = writeln!(
            out,
            "antelope_state_l1_bypasses_total{{reason=\"{reason}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_evictions_total S3-FIFO L1 cache evictions by queue."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_evictions_total counter");
    for (queue, val) in [
        ("small", s.evictions_small),
        ("main", s.evictions_main),
        ("negative_cap", s.evictions_negative_cap),
    ] {
        let _ = writeln!(
            out,
            "antelope_state_l1_evictions_total{{queue=\"{queue}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_invalidations_total Synchronous L1 cache write-through updates, deletes, and purges by operation."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_invalidations_total counter");
    for (op, val) in [
        ("put_update", s.invalidations_put_update),
        ("delete", s.invalidations_delete),
        ("clear_all", s.invalidations_clear_all),
        ("error_purge", s.invalidations_error_purge),
    ] {
        let _ = writeln!(
            out,
            "antelope_state_l1_invalidations_total{{op=\"{op}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_resident_bytes Current accounted L1 cache resident bytes (data + overhead + ghost + warm-contract sketch)."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_resident_bytes gauge");
    let _ = writeln!(out, "antelope_state_l1_resident_bytes {}", s.resident_bytes);

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_capacity_bytes Configured hard L1 hot-row cache byte budget."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_capacity_bytes gauge");
    let _ = writeln!(out, "antelope_state_l1_capacity_bytes {}", s.capacity_bytes);

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_entries Current resident L1 cache entry count by kind (live, absent, ghost)."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_entries gauge");
    for (kind, val) in [
        ("live", s.live_entries),
        ("absent", s.absent_entries),
        ("ghost", s.ghost_entries),
    ] {
        let _ = writeln!(out, "antelope_state_l1_entries{{kind=\"{kind}\"}} {val}");
    }

    let _ = writeln!(
        out,
        "# HELP antelope_state_l1_poisoned 1 when a mid-commit panic permanently locked the L1 cache into fail-safe bypass mode, 0 otherwise."
    );
    let _ = writeln!(out, "# TYPE antelope_state_l1_poisoned gauge");
    let _ = writeln!(out, "antelope_state_l1_poisoned {}", u8::from(s.poisoned));
}

/// Renders the `get_accounts_by_authorizers` index series (PRR-044).
fn render_account_query_index_metrics(
    out: &mut String,
    s: &crate::account_query_index::AccountQueryIndexStats,
) {
    let series: [(&str, &str, &str, u64); 8] = [
        (
            "antelope_account_query_index_ready",
            "gauge",
            "1 when the get_accounts_by_authorizers index is seeded and serving, 0 while it seeds.",
            u64::from(s.ready),
        ),
        (
            "antelope_account_query_index_permissions",
            "gauge",
            "Permissions in the get_accounts_by_authorizers index.",
            s.permissions,
        ),
        (
            "antelope_account_query_index_entries",
            "gauge",
            "Authorizer links (keys and account permissions) in the get_accounts_by_authorizers index.",
            s.entries,
        ),
        (
            "antelope_account_query_index_block",
            "gauge",
            "Last finalized block reflected in the get_accounts_by_authorizers index.",
            s.block,
        ),
        (
            "antelope_account_query_index_seeds_total",
            "counter",
            "Completed seeds of the get_accounts_by_authorizers index from finalized state.",
            s.seeds_completed,
        ),
        (
            "antelope_account_query_index_stale_seeds_total",
            "counter",
            "get_accounts_by_authorizers index seeds discarded because the finalized state was older than a missed or dropped block; retried once it catches up.",
            s.stale_seeds,
        ),
        (
            "antelope_account_query_index_pending_changes",
            "gauge",
            "Permission changes buffered while the get_accounts_by_authorizers index seeds.",
            s.pending_changes,
        ),
        (
            "antelope_account_query_index_hook_buffered_blocks",
            "gauge",
            "Reversible blocks whose write sets the controller holds for the get_accounts_by_authorizers index until LIB passes them.",
            s.hook_buffered_blocks,
        ),
    ];
    for (name, kind, help, value) in series {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
    let name = "antelope_http_account_queries_total";
    let _ = writeln!(
        out,
        "# HELP {name} get_accounts_by_authorizers requests, by result (ok, or unavailable while the index seeds)."
    );
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name}{{result=\"ok\"}} {}", s.queries_ok);
    let _ = writeln!(
        out,
        "{name}{{result=\"unavailable\"}} {}",
        s.queries_unavailable
    );
    let name = "antelope_account_query_index_buffer_drops_total";
    let _ = writeln!(
        out,
        "# HELP {name} Bounded get_accounts_by_authorizers index buffers dropped (reversible_write_sets during a finality stall, pending_changes while seeding); each drop is covered by a later seed."
    );
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(
        out,
        "{name}{{buffer=\"reversible_write_sets\"}} {}",
        s.hook_buffer_drops
    );
    let _ = writeln!(
        out,
        "{name}{{buffer=\"pending_changes\"}} {}",
        s.pending_overflows
    );
}

/// Appends the `antelope_priority_lane_*` metrics.
fn render_priority_lane_metrics(out: &mut String, lane: &PriorityLaneTelemetry) {
    let _ = writeln!(
        out,
        "# HELP antelope_priority_lane_rules Rows of the priority lane rules table at the last produced block; -1 while the table is unusable and blocks are produced in FIFO order."
    );
    let _ = writeln!(out, "# TYPE antelope_priority_lane_rules gauge");
    let rules = lane
        .rules
        .map_or(-1, |rows| i64::try_from(rows).unwrap_or(i64::MAX));
    let _ = writeln!(out, "antelope_priority_lane_rules {rules}");
    let _ = writeln!(
        out,
        "# HELP antelope_priority_lane_blocks_total Produced blocks that had a non-empty priority lane."
    );
    let _ = writeln!(out, "# TYPE antelope_priority_lane_blocks_total counter");
    let _ = writeln!(
        out,
        "antelope_priority_lane_blocks_total {}",
        lane.blocks_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_priority_lane_trxs_total Priority lane transactions by outcome: included from the lane, demoted back to FIFO, or deferred by the block before the lane saw them."
    );
    let _ = writeln!(out, "# TYPE antelope_priority_lane_trxs_total counter");
    for (outcome, total) in [
        ("included", lane.included_total),
        ("demoted", lane.demoted_total),
        ("deferred", lane.deferred_total),
    ] {
        let _ = writeln!(
            out,
            "antelope_priority_lane_trxs_total{{outcome=\"{outcome}\"}} {total}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_priority_lane_stopped_total Priority lane transactions never lifted again: their lane attempt hit the per-transaction cap or failed, or they need more NET than the whole lane share."
    );
    let _ = writeln!(out, "# TYPE antelope_priority_lane_stopped_total counter");
    let _ = writeln!(
        out,
        "antelope_priority_lane_stopped_total {}",
        lane.stopped_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_priority_lane_cpu_us_total CPU microseconds the priority lane used, undone attempts included."
    );
    let _ = writeln!(out, "# TYPE antelope_priority_lane_cpu_us_total counter");
    let _ = writeln!(
        out,
        "antelope_priority_lane_cpu_us_total {}",
        lane.cpu_us_total
    );
}

/// Renders a [`MonitorSnapshot`] into standard Prometheus text exposition format (`0.0.4`).
#[must_use]
pub fn render_prometheus_metrics(s: &MonitorSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP antelope_head_block_num Current canonical head block height."
    );
    let _ = writeln!(out, "# TYPE antelope_head_block_num gauge");
    let _ = writeln!(out, "antelope_head_block_num {}", s.head_block_num);

    let _ = writeln!(
        out,
        "# HELP antelope_lib_block_num Current Last Irreversible Block height."
    );
    let _ = writeln!(out, "# TYPE antelope_lib_block_num gauge");
    let _ = writeln!(out, "antelope_lib_block_num {}", s.lib_block_num);

    let _ = writeln!(
        out,
        "# HELP antelope_committed_lib_block_num Highest block committed to the finalized state backend (trails LIB by the batched commit window)."
    );
    let _ = writeln!(out, "# TYPE antelope_committed_lib_block_num gauge");
    let _ = writeln!(
        out,
        "antelope_committed_lib_block_num {}",
        s.committed_lib_block_num
    );

    let _ = writeln!(
        out,
        "# HELP antelope_finality_lag_blocks Difference between head and LIB."
    );
    let _ = writeln!(out, "# TYPE antelope_finality_lag_blocks gauge");
    let _ = writeln!(out, "antelope_finality_lag_blocks {}", s.finality_lag);

    let _ = writeln!(
        out,
        "# HELP antelope_block_age_seconds Wall-clock age of head block in seconds."
    );
    let _ = writeln!(out, "# TYPE antelope_block_age_seconds gauge");
    let _ = writeln!(
        out,
        "antelope_block_age_seconds {:.3}",
        (s.block_age_ms as f64) / 1000.0
    );

    let _ = writeln!(
        out,
        "# HELP antelope_blocks_per_sec Blocks validated per second."
    );
    let _ = writeln!(out, "# TYPE antelope_blocks_per_sec gauge");
    let _ = writeln!(out, "antelope_blocks_per_sec {}", s.blocks_per_sec);

    let _ = writeln!(
        out,
        "# HELP antelope_blocks_applied_total Total blocks applied since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_blocks_applied_total counter");
    let _ = writeln!(
        out,
        "antelope_blocks_applied_total {}",
        s.total_blocks_applied
    );

    let _ = writeln!(
        out,
        "# HELP antelope_transactions_applied_total Total transactions applied since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_transactions_applied_total counter");
    let _ = writeln!(
        out,
        "antelope_transactions_applied_total {}",
        s.total_txs_applied
    );

    let _ = writeln!(
        out,
        "# HELP antelope_actions_executed_total Total actions executed since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_actions_executed_total counter");
    let _ = writeln!(
        out,
        "antelope_actions_executed_total {}",
        s.total_actions_executed
    );

    let _ = writeln!(
        out,
        "# HELP antelope_strong_qcs_total Verified strong Savanna QCs since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_strong_qcs_total counter");
    let _ = writeln!(out, "antelope_strong_qcs_total {}", s.total_strong_qcs);

    let _ = writeln!(
        out,
        "# HELP antelope_weak_qcs_total Verified weak Savanna QCs since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_weak_qcs_total counter");
    let _ = writeln!(out, "antelope_weak_qcs_total {}", s.total_weak_qcs);

    let _ = writeln!(
        out,
        "# HELP antelope_fork_switches_total Total Savanna fork switches since boot."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_switches_total counter");
    let _ = writeln!(
        out,
        "antelope_fork_switches_total {}",
        s.total_fork_switches
    );

    let _ = writeln!(
        out,
        "# HELP antelope_block_apply_microseconds Rolling block apply latency percentiles."
    );
    let _ = writeln!(out, "# TYPE antelope_block_apply_microseconds gauge");
    let _ = writeln!(
        out,
        "antelope_block_apply_microseconds{{quantile=\"0.5\"}} {}",
        s.latency.p50_us
    );
    let _ = writeln!(
        out,
        "antelope_block_apply_microseconds{{quantile=\"0.95\"}} {}",
        s.latency.p95_us
    );
    let _ = writeln!(
        out,
        "antelope_block_apply_microseconds{{quantile=\"0.99\"}} {}",
        s.latency.p99_us
    );
    let _ = writeln!(
        out,
        "antelope_block_apply_microseconds{{quantile=\"max\"}} {}",
        s.latency.max_us
    );

    let _ = writeln!(
        out,
        "# HELP antelope_block_phase_avg_microseconds Rolling average microseconds per execution phase."
    );
    let _ = writeln!(out, "# TYPE antelope_block_phase_avg_microseconds gauge");
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"header_qc\"}} {}",
        s.latency.avg_header_qc_us
    );
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"trx_exec\"}} {}",
        s.latency.avg_trx_exec_us
    );
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"wasm_exec\"}} {}",
        s.latency.avg_wasm_exec_us
    );
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"wasm_compile\"}} {}",
        s.latency.avg_wasm_compile_us
    );
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"state_commit\"}} {}",
        s.latency.avg_state_commit_us
    );
    let _ = writeln!(
        out,
        "antelope_block_phase_avg_microseconds{{phase=\"lib_flush\"}} {}",
        s.latency.avg_lib_flush_us
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wasm_cache_modules Cached prepared WASM modules."
    );
    let _ = writeln!(out, "# TYPE antelope_wasm_cache_modules gauge");
    let _ = writeln!(
        out,
        "antelope_wasm_cache_modules {}",
        s.wasm_cache.cached_modules
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wasm_cache_hits_total Cumulative WASM module cache hits."
    );
    let _ = writeln!(out, "# TYPE antelope_wasm_cache_hits_total counter");
    let _ = writeln!(out, "antelope_wasm_cache_hits_total {}", s.wasm_cache.hits);

    let _ = writeln!(
        out,
        "# HELP antelope_wasm_cache_misses_total Cumulative WASM module cache misses."
    );
    let _ = writeln!(out, "# TYPE antelope_wasm_cache_misses_total counter");
    let _ = writeln!(
        out,
        "antelope_wasm_cache_misses_total {}",
        s.wasm_cache.misses
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wasm_lockstep_unverified_total Cumulative lockstep block-validation actions accepted unverified after secondary engine timeout."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_wasm_lockstep_unverified_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_wasm_lockstep_unverified_total {}",
        s.wasm_cache.lockstep_unverified_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wasm_winch_fallbacks_total Cumulative modules prepared on Winch because the out-of-process Cranelift compiler was missing, mismatched, or failed."
    );
    let _ = writeln!(out, "# TYPE antelope_wasm_winch_fallbacks_total counter");
    let _ = writeln!(
        out,
        "antelope_wasm_winch_fallbacks_total {}",
        s.wasm_cache.winch_fallbacks
    );

    let _ = writeln!(
        out,
        "# HELP antelope_p2p_connected_peers Connected P2P peers by direction."
    );
    let _ = writeln!(out, "# TYPE antelope_p2p_connected_peers gauge");
    let _ = writeln!(
        out,
        "antelope_p2p_connected_peers{{direction=\"outbound\"}} {}",
        s.outbound_connected_peers
    );
    let _ = writeln!(
        out,
        "antelope_p2p_connected_peers{{direction=\"inbound\"}} {}",
        s.inbound_connected_peers
    );

    if let Some(guard) = s.p2p_guard {
        render_p2p_guard_metrics(&mut out, &guard);
    }
    if let Some(api_queue) = s.api_queue {
        render_api_queue_metrics(&mut out, &api_queue);
    }
    if let Some(index) = s.account_query_index {
        render_account_query_index_metrics(&mut out, &index);
    }
    if let Some(view) = s.read_view {
        render_read_view_metrics(&mut out, &view, s.head_block_num);
    }
    if let Some(retry) = s.trx_retry {
        render_trx_retry_metrics(&mut out, &retry);
    }
    if let Some(ref l1) = s.l1_cache {
        render_l1_cache_metrics(&mut out, l1);
    }
    if let Some(ref dg) = s.disk_guard {
        render_disk_guard_metrics(&mut out, dg);
    }

    let _ = writeln!(
        out,
        "# HELP antelope_critical_failure 1 once a critical runtime thread (chain writer, SHiP writer) failed and the node is stopping."
    );
    let _ = writeln!(out, "# TYPE antelope_critical_failure gauge");
    let _ = writeln!(
        out,
        "antelope_critical_failure {}",
        u8::from(s.critical_failure.is_some())
    );
    if let Some(ship) = s.ship {
        render_ship_writer_metrics(&mut out, &ship);
    }

    let _ = writeln!(
        out,
        "# HELP antelope_mempool_transactions Pending transactions in mempool."
    );
    let _ = writeln!(out, "# TYPE antelope_mempool_transactions gauge");
    let _ = writeln!(out, "antelope_mempool_transactions {}", s.mempool_len);

    let _ = writeln!(
        out,
        "# HELP antelope_storage_bytes On-disk bytes by storage component."
    );
    let _ = writeln!(out, "# TYPE antelope_storage_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"state\"}} {}",
        s.storage.state_bytes
    );
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"block_log\"}} {}",
        s.storage.block_log_bytes
    );
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"block_index\"}} {}",
        s.storage.block_index_bytes
    );
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"ship_log\"}} {}",
        s.storage.ship_log_bytes
    );
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"ship_index\"}} {}",
        s.storage.ship_index_bytes
    );
    let _ = writeln!(
        out,
        "antelope_storage_bytes{{component=\"fork_db\"}} {}",
        s.storage.fork_db_bytes
    );

    let _ = writeln!(
        out,
        "# HELP antelope_ship_trace_partial_unavailable_total SHiP traces of scheduled transactions written without a partial_transaction because the deferred transaction body was unavailable."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_ship_trace_partial_unavailable_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_ship_trace_partial_unavailable_total {}",
        s.ship_trace_partial_unavailable_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_reversible_overlay_bytes Live reversible state overlay bytes in RAM."
    );
    let _ = writeln!(out, "# TYPE antelope_reversible_overlay_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_reversible_overlay_bytes {}",
        s.storage.live_overlay_bytes
    );

    let _ = writeln!(
        out,
        "# HELP antelope_reversible_blocks Unfinalized reversible blocks between LIB and head."
    );
    let _ = writeln!(out, "# TYPE antelope_reversible_blocks gauge");
    let _ = writeln!(
        out,
        "antelope_reversible_blocks {}",
        s.storage.reversible_depth
    );

    let _ = writeln!(
        out,
        "# HELP antelope_reversible_blocks_spilled_to_wal Unfinalized reversible blocks spilled from RAM to the on-disk reversible WAL."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_reversible_blocks_spilled_to_wal gauge"
    );
    let _ = writeln!(
        out,
        "antelope_reversible_blocks_spilled_to_wal {}",
        s.storage.spilled_blocks
    );

    let _ = writeln!(
        out,
        "# HELP antelope_production_paused_max_reversible_blocks 1 while local block production is paused because head - LIB exceeds max_reversible_blocks."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_production_paused_max_reversible_blocks gauge"
    );
    let _ = writeln!(
        out,
        "antelope_production_paused_max_reversible_blocks {}",
        u8::from(s.production_paused_max_reversible)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_production_gate 1 for the reason currently holding back wall-clock block production, 0 for the others."
    );
    let _ = writeln!(out, "# TYPE antelope_production_gate gauge");
    for reason in PRODUCTION_GATE_REASONS {
        let _ = writeln!(
            out,
            "antelope_production_gate{{reason=\"{reason}\"}} {}",
            u8::from(s.production_gate == Some(reason))
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_production_enabled 1 once block production is enabled: a live block from the network was applied, or enable_stale_production is set (Spring _production_enabled)."
    );
    let _ = writeln!(out, "# TYPE antelope_production_enabled gauge");
    let _ = writeln!(
        out,
        "antelope_production_enabled {}",
        u8::from(s.production_enabled)
    );

    if let Some(lane) = &s.priority_lane {
        render_priority_lane_metrics(&mut out, lane);
    }

    let _ = writeln!(
        out,
        "# HELP antelope_producer_onblock_failures_total Locally produced blocks whose implicit eosio::onblock was rejected and rolled back (the block was still produced)."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_producer_onblock_failures_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_producer_onblock_failures_total {}",
        s.producer_onblock_failures_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_producer_writer_queue_wait_us Microseconds the last block production request waited in the chain writer queue."
    );
    let _ = writeln!(out, "# TYPE antelope_producer_writer_queue_wait_us gauge");
    let _ = writeln!(
        out,
        "antelope_producer_writer_queue_wait_us {}",
        s.producer_writer_queue_wait_us
    );
    let _ = writeln!(
        out,
        "# HELP antelope_producer_writer_queue_wait_max_us Largest chain writer queue wait of a block production request since start, in microseconds."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_producer_writer_queue_wait_max_us gauge"
    );
    let _ = writeln!(
        out,
        "antelope_producer_writer_queue_wait_max_us {}",
        s.producer_writer_queue_wait_max_us
    );
    let _ = writeln!(
        out,
        "# HELP antelope_produced_blocks_past_deadline_total Wall-clock blocks that started after their production deadline and packed no candidate transactions."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_produced_blocks_past_deadline_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_produced_blocks_past_deadline_total {}",
        s.produced_blocks_past_deadline_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_produced_block_lead_ms Slot timestamp minus signing time of the last wall-clock block, in milliseconds (positive: released early, as in Spring)."
    );
    let _ = writeln!(out, "# TYPE antelope_produced_block_lead_ms gauge");
    let _ = writeln!(
        out,
        "antelope_produced_block_lead_ms {}",
        s.produced_block_lead_ms
    );
    let _ = writeln!(
        out,
        "# HELP antelope_deferred_fork_switches_total Fork switches to a better branch deferred because this node was producing its round (applied once the round is over)."
    );
    let _ = writeln!(out, "# TYPE antelope_deferred_fork_switches_total counter");
    let _ = writeln!(
        out,
        "antelope_deferred_fork_switches_total {}",
        s.deferred_fork_switches_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_producer_watermark_slot Highest block slot signed for each local producer; no block at this slot or earlier is signed again."
    );
    let _ = writeln!(out, "# TYPE antelope_producer_watermark_slot gauge");
    for wm in &s.producer_watermarks {
        let _ = writeln!(
            out,
            "antelope_producer_watermark_slot{{producer=\"{}\"}} {}",
            wm.producer, wm.slot
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_producer_watermark_skips_total Production attempts refused because the producer already signed that slot or a later one (watermark), a block claiming a newer QC (qc_claim), or a slot it may have signed before the restart (restart_ceiling)."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_producer_watermark_skips_total counter"
    );
    for skip in &s.producer_watermark_skips {
        let _ = writeln!(
            out,
            "antelope_producer_watermark_skips_total{{producer=\"{}\",reason=\"{}\"}} {}",
            skip.producer, skip.reason, skip.count
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_blocks_from_future_rejected_total Blocks this producer node rejected because their timestamp is at least 15 s ahead of its clock."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_blocks_from_future_rejected_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_blocks_from_future_rejected_total {}",
        s.blocks_from_future_rejected_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_producer_watermark_unrecorded_future_total Validated local-producer blocks too far in the future to be recorded as a watermark."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_producer_watermark_unrecorded_future_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_producer_watermark_unrecorded_future_total {}",
        s.producer_watermark_unrecorded_future_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_reversible_depth_alert 1 while head - LIB is high enough that finality looks stalled."
    );
    let _ = writeln!(out, "# TYPE antelope_reversible_depth_alert gauge");
    let _ = writeln!(
        out,
        "antelope_reversible_depth_alert {}",
        u8::from(s.reversible_depth_alert)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_fork_tree_canonical_blocks Canonical reversible blocks (root to head) in the fork tree; never capped."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_tree_canonical_blocks gauge");
    let _ = writeln!(
        out,
        "antelope_fork_tree_canonical_blocks {}",
        s.fork_tree.canonical_blocks
    );
    let _ = writeln!(
        out,
        "# HELP antelope_fork_tree_noncanonical_blocks Blocks on competing non-canonical branches in the fork tree."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_tree_noncanonical_blocks gauge");
    let _ = writeln!(
        out,
        "antelope_fork_tree_noncanonical_blocks {}",
        s.fork_tree.noncanonical_blocks
    );
    let _ = writeln!(
        out,
        "# HELP antelope_fork_tree_noncanonical_bytes Raw block bytes held on competing non-canonical branches."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_tree_noncanonical_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_fork_tree_noncanonical_bytes {}",
        s.fork_tree.noncanonical_bytes
    );
    let _ = writeln!(
        out,
        "# HELP antelope_fork_tree_evicted_total Non-canonical fork tree blocks evicted to make room for newer candidates."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_tree_evicted_total counter");
    let _ = writeln!(
        out,
        "antelope_fork_tree_evicted_total {}",
        s.fork_tree.evicted_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_fork_tree_rejected_total Fork candidates rejected because the non-canonical fork tree budget was full."
    );
    let _ = writeln!(out, "# TYPE antelope_fork_tree_rejected_total counter");
    let _ = writeln!(
        out,
        "antelope_fork_tree_rejected_total {}",
        s.fork_tree.rejected_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_recent_block_borrowed_bytes Canonical bytes indexed from fork_db without an extra cache copy."
    );
    let _ = writeln!(out, "# TYPE antelope_recent_block_borrowed_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_recent_block_borrowed_bytes {}",
        s.recent_block_borrowed_bytes
    );
    let _ = writeln!(
        out,
        "# HELP antelope_recent_block_missing_backing_total Reversible overflow blocks without matching fork database backing."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_recent_block_missing_backing_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_recent_block_missing_backing_total {}",
        s.missing_reversible_backing
    );
    let _ = writeln!(
        out,
        "# HELP antelope_cache_payload_bytes Retained payload bytes by cache (raw bytes for recent blocks), excluding bookkeeping."
    );
    let _ = writeln!(out, "# TYPE antelope_cache_payload_bytes gauge");
    for (cache, bytes) in [
        ("light_bootstrap", s.bootstrap_cache_bytes),
        ("action_proof", s.action_proof_cache_bytes),
        ("recent_block", s.recent_block_cache_bytes),
    ] {
        let _ = writeln!(
            out,
            "antelope_cache_payload_bytes{{cache=\"{cache}\"}} {bytes}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_cache_payload_cap_bytes Maximum retained payload bytes by cache."
    );
    let _ = writeln!(out, "# TYPE antelope_cache_payload_cap_bytes gauge");
    for (cache, cap) in [
        ("light_bootstrap", MAX_BOOTSTRAP_CACHE_BYTES),
        ("action_proof", MAX_ACTION_PROOF_CACHE_BYTES),
        ("recent_block", MAX_RECENT_BLOCK_CACHE_BYTES),
    ] {
        let _ = writeln!(
            out,
            "antelope_cache_payload_cap_bytes{{cache=\"{cache}\"}} {cap}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_allocator_trim_runs_total Total off-writer allocator arena trim invocations."
    );
    let _ = writeln!(out, "# TYPE antelope_allocator_trim_runs_total counter");
    let _ = writeln!(
        out,
        "antelope_allocator_trim_runs_total {}",
        s.allocator_trim_runs_total
    );
    let _ = writeln!(
        out,
        "# HELP antelope_allocator_trim_last_duration_us Duration in microseconds of the most recent off-writer allocator arena trim."
    );
    let _ = writeln!(out, "# TYPE antelope_allocator_trim_last_duration_us gauge");
    let _ = writeln!(
        out,
        "antelope_allocator_trim_last_duration_us {}",
        s.allocator_trim_last_duration_us
    );
    let _ = writeln!(
        out,
        "# HELP antelope_allocator_trim_max_duration_us Maximum observed duration in microseconds of an off-writer allocator arena trim."
    );
    let _ = writeln!(out, "# TYPE antelope_allocator_trim_max_duration_us gauge");
    let _ = writeln!(
        out,
        "antelope_allocator_trim_max_duration_us {}",
        s.allocator_trim_max_duration_us
    );
    let _ = writeln!(
        out,
        "# HELP antelope_allocator_trim_slow_total Total off-writer allocator arena trims exceeding the warning duration threshold."
    );
    let _ = writeln!(out, "# TYPE antelope_allocator_trim_slow_total counter");
    let _ = writeln!(
        out,
        "antelope_allocator_trim_slow_total {}",
        s.allocator_trim_slow_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_active_producers Total producers in the active proposer schedule."
    );
    let _ = writeln!(out, "# TYPE antelope_active_producers gauge");
    let _ = writeln!(
        out,
        "antelope_active_producers {}",
        s.schedule.total_producers
    );

    let _ = writeln!(
        out,
        "# HELP antelope_missing_producers Producers currently detected as missing blocks."
    );
    let _ = writeln!(out, "# TYPE antelope_missing_producers gauge");
    let _ = writeln!(
        out,
        "antelope_missing_producers {}",
        s.schedule.missing_count
    );

    let _ = writeln!(
        out,
        "# HELP antelope_savanna_votes_received_total Inbound Savanna P2P BLS12-381 votes received."
    );
    let _ = writeln!(out, "# TYPE antelope_savanna_votes_received_total counter");
    let _ = writeln!(
        out,
        "antelope_savanna_votes_received_total {}",
        s.savanna_votes.received
    );

    let _ = writeln!(
        out,
        "# HELP antelope_savanna_votes_accepted_total Verified Savanna votes accepted into fork tree."
    );
    let _ = writeln!(out, "# TYPE antelope_savanna_votes_accepted_total counter");
    let _ = writeln!(
        out,
        "antelope_savanna_votes_accepted_total {}",
        s.savanna_votes.accepted
    );

    let _ = writeln!(
        out,
        "# HELP antelope_savanna_votes_emitted_total Savanna votes signed and broadcast by this node."
    );
    let _ = writeln!(out, "# TYPE antelope_savanna_votes_emitted_total counter");
    let _ = writeln!(
        out,
        "antelope_savanna_votes_emitted_total {}",
        s.savanna_votes.emitted
    );

    let _ = writeln!(
        out,
        "# HELP antelope_finalizer_vote_failures_total Local finalizer keys that cast no vote on a block, by cause."
    );
    let _ = writeln!(out, "# TYPE antelope_finalizer_vote_failures_total counter");
    let failures = &s.savanna_votes.vote_failures;
    for (kind, count) in [
        ("gate", failures.gate),
        ("quorum_timeout", failures.quorum_timeout),
        ("cosign_timeout", failures.cosign_timeout),
        ("monotonicity", failures.monotonicity),
        ("io", failures.io),
    ] {
        let _ = writeln!(
            out,
            "antelope_finalizer_vote_failures_total{{kind=\"{kind}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_ha_fsi_fast_forward_total Finalizer safety fast-forwards from verified strong QCs, by persistence mode."
    );
    let _ = writeln!(out, "# TYPE antelope_ha_fsi_fast_forward_total counter");
    let _ = writeln!(
        out,
        "antelope_ha_fsi_fast_forward_total{{mode=\"ungated\"}} {}",
        s.savanna_votes.ha_fsi_ungated_fast_forwards
    );

    let _ = writeln!(
        out,
        "# HELP antelope_finalizer_vote_jobs_dropped_total Local vote jobs dropped because the finalizer worker queue was full."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_finalizer_vote_jobs_dropped_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_finalizer_vote_jobs_dropped_total {}",
        s.savanna_votes.vote_jobs_dropped
    );
    let _ = writeln!(
        out,
        "# HELP antelope_finalizer_vote_queue Jobs waiting in the local finalizer worker queue."
    );
    let _ = writeln!(out, "# TYPE antelope_finalizer_vote_queue gauge");
    let _ = writeln!(
        out,
        "antelope_finalizer_vote_queue {}",
        s.savanna_votes.vote_queue
    );
    let _ = writeln!(
        out,
        "# HELP antelope_finalizer_vote_latency_ms Latency of the last local vote round, from finalizer job enqueue to signed votes."
    );
    let _ = writeln!(out, "# TYPE antelope_finalizer_vote_latency_ms gauge");
    let _ = writeln!(
        out,
        "antelope_finalizer_vote_latency_ms {}",
        s.savanna_votes.last_vote_latency_ms
    );

    let _ = writeln!(
        out,
        "# HELP antelope_savanna_qcs_formed_total Quorum certificates locally aggregated from P2P votes."
    );
    let _ = writeln!(out, "# TYPE antelope_savanna_qcs_formed_total counter");
    let _ = writeln!(
        out,
        "antelope_savanna_qcs_formed_total {}",
        s.savanna_votes.qcs_formed
    );

    let _ = writeln!(
        out,
        "# HELP antelope_savanna_last_qc_block_num Highest block height with a locally aggregated QC."
    );
    let _ = writeln!(out, "# TYPE antelope_savanna_last_qc_block_num gauge");
    let _ = writeln!(
        out,
        "antelope_savanna_last_qc_block_num {}",
        s.savanna_votes.last_qc_block
    );

    let _ = writeln!(
        out,
        "# HELP antelope_tls_hybrid_pq_enabled Whether pure-Rust hybrid X25519MLKEM768 TLS 1.3 provider is active (1 = enabled, 0 = disabled)."
    );
    let _ = writeln!(out, "# TYPE antelope_tls_hybrid_pq_enabled gauge");
    let _ = writeln!(
        out,
        "antelope_tls_hybrid_pq_enabled {}",
        u8::from(s.tls_hybrid_pq_enabled)
    );

    if let Some(remaining) = s.finalizer_pq_leaves_remaining {
        let _ = writeln!(
            out,
            "# HELP antelope_finalizer_pq_leaves_remaining Remaining unused one-time signature leaves for stateful PQ Savanna finalizer keys."
        );
        let _ = writeln!(out, "# TYPE antelope_finalizer_pq_leaves_remaining gauge");
        let _ = writeln!(out, "antelope_finalizer_pq_leaves_remaining {remaining}");
    }

    if let Some(max_leaves) = s.finalizer_pq_leaves_max {
        let _ = writeln!(
            out,
            "# HELP antelope_finalizer_pq_leaves_max Total one-time signature leaf capacity for stateful PQ Savanna finalizer keys."
        );
        let _ = writeln!(out, "# TYPE antelope_finalizer_pq_leaves_max gauge");
        let _ = writeln!(out, "antelope_finalizer_pq_leaves_max {max_leaves}");
    }

    if !s.schedule.producers.is_empty() {
        let _ = writeln!(
            out,
            "# HELP antelope_producer_missed_blocks_total Missed slots attributed per active producer since boot."
        );
        let _ = writeln!(out, "# TYPE antelope_producer_missed_blocks_total counter");
        for p in &s.schedule.producers {
            let _ = writeln!(
                out,
                "antelope_producer_missed_blocks_total{{producer=\"{}\"}} {}",
                p.name, p.missed_blocks
            );
        }
    }

    let deep = s.deep_api.unwrap_or_default();
    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_active_clients Currently connected ADEP v1 Deep API TCP clients."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_active_clients gauge");
    let _ = writeln!(
        out,
        "antelope_deep_api_active_clients {}",
        deep.active_clients
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_scans_total Total MVCC watermark scan requests served by Deep API."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_scans_total counter");
    let _ = writeln!(out, "antelope_deep_api_scans_total {}", deep.total_scans);

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_events_sent_total Total live delta stream events dispatched by Deep API."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_events_sent_total counter");
    let _ = writeln!(
        out,
        "antelope_deep_api_events_sent_total {}",
        deep.total_events_sent
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_auth_failures_total Total rejected Deep API authentication attempts."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_auth_failures_total counter");
    let _ = writeln!(
        out,
        "antelope_deep_api_auth_failures_total {}",
        deep.auth_failures
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_lagged_disconnects_total Total Deep API subscriptions rejected or aborted due to archive eviction."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_lagged_disconnects_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_lagged_disconnects_total {}",
        deep.lagged_disconnects
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_continuity_aborts_total Total Deep API streams aborted because the next archived event did not extend the chain already delivered."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_continuity_aborts_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_continuity_aborts_total {}",
        deep.continuity_aborts
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_archive_floor_block Lowest block the in-memory Deep API delta archive serves gaplessly (0 while empty)."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_archive_floor_block gauge");
    let _ = writeln!(
        out,
        "antelope_deep_api_archive_floor_block {}",
        deep.archive_floor_block
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_buffered_bytes Outbound Deep API bytes (scan pages, stream events, scan reservations) currently queued across all connections."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_buffered_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_deep_api_buffered_bytes {}",
        deep.buffered_bytes
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_buffered_bytes_high_water Highest antelope_deep_api_buffered_bytes observed since the Deep API server started."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_buffered_bytes_high_water gauge"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_buffered_bytes_high_water {}",
        deep.buffered_bytes_high_water
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_client_buffered_bytes_high_water Highest outbound bytes observed queued on a single Deep API connection."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_client_buffered_bytes_high_water gauge"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_client_buffered_bytes_high_water {}",
        deep.client_buffered_bytes_high_water
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_scan_bytes_total Total encoded SCAN_PAGE payload bytes served by Deep API."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_scan_bytes_total counter");
    let _ = writeln!(
        out,
        "antelope_deep_api_scan_bytes_total {}",
        deep.scan_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_scan_pages_truncated_total Deep API scan pages that ended early because they reached scan_page_max_bytes."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_scan_pages_truncated_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_scan_pages_truncated_total {}",
        deep.scan_pages_truncated_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_scan_denied_total Deep API SCAN_PREFIX requests refused (403) by the scan_slots policy."
    );
    let _ = writeln!(out, "# TYPE antelope_deep_api_scan_denied_total counter");
    let _ = writeln!(
        out,
        "antelope_deep_api_scan_denied_total {}",
        deep.scan_denied_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_busy_rejections_total Deep API scans refused (503) because the global outbound byte budget stayed exhausted."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_busy_rejections_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_busy_rejections_total {}",
        deep.busy_rejections_total
    );

    let _ = writeln!(
        out,
        "# HELP antelope_deep_api_revert_restore_rows_total Row pre-images sent in Deep API BLOCK_REVERTED restore lists."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_deep_api_revert_restore_rows_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_deep_api_revert_restore_rows_total {}",
        deep.revert_restore_rows_total
    );

    let worm = s.wormdb.unwrap_or_default();
    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_connected Whether the WormWire v1 push worker holds an active session (1 = connected, 0 = disconnected)."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_connected gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_connected {}",
        u8::from(worm.connected)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_blocks_pushed_total Total blocks pushed to WormDB via WormWire v1."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_blocks_pushed_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_blocks_pushed_total {}",
        worm.blocks_pushed
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_ops_pushed_total Total WormWire v1 commands transmitted to WormDB."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_ops_pushed_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_ops_pushed_total {}",
        worm.commands_sent
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_events_dropped_total Total WormDB push events dropped due to queue backpressure."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_events_dropped_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_events_dropped_total {}",
        worm.events_dropped
    );

    // The per-reason breakdown is its own family: labeled samples inside
    // `antelope_wormdb_events_dropped_total` would double any `sum()` over the bare name.
    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_events_dropped_by_reason_total WormDB push events dropped, by reason."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_wormdb_events_dropped_by_reason_total counter"
    );
    for reason in WormDbDropReason::ALL {
        let _ = writeln!(
            out,
            "antelope_wormdb_events_dropped_by_reason_total{{reason=\"{}\"}} {}",
            reason.as_str(),
            worm.drops.get(reason)
        );
    }

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_reconnects_total Total successful WormDB push worker reconnects."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_reconnects_total counter");
    let _ = writeln!(out, "antelope_wormdb_reconnects_total {}", worm.reconnects);

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_errors_total Total transport, auth, or server errors observed by the WormDB push worker."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_errors_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_errors_total {}",
        worm.last_error_count
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_last_pushed_block Most recent block height pushed to WormDB."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_last_pushed_block gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_last_pushed_block {}",
        worm.last_pushed_block
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_gap_latched Whether the WormDB push stream latched a gap (1 = WormDB is missing pushed data; alert on this)."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_gap_latched gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_gap_latched {}",
        u8::from(worm.gap_latched)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_gap_first_missing_block Earliest block missing from WormDB across latched gaps (0 = none)."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_gap_first_missing_block gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_gap_first_missing_block {}",
        worm.gap_first_missing_block
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_gaps_total Total WormDB push stream gaps latched by this process."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_gaps_total counter");
    let _ = writeln!(out, "antelope_wormdb_gaps_total {}", worm.gaps_total);

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_queued_bytes Approximate bytes of WormDB push events queued, gated, or awaiting delivery."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_queued_bytes gauge");
    let _ = writeln!(out, "antelope_wormdb_queued_bytes {}", worm.queued_bytes);

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_reverts_pushed_total Fork reverts rolled back in WormDB by the push worker."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_reverts_pushed_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_reverts_pushed_total {}",
        worm.reverts_pushed
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_revert_rows_restored_total Rows written back to their prior value (or deleted) while rolling back reverted blocks."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_wormdb_revert_rows_restored_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_wormdb_revert_rows_restored_total {}",
        worm.revert_rows_restored
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_undo_commands_total Undo-journal commands (undo record SET/DEL, pre-image and record GET) sent to WormDB."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_undo_commands_total counter");
    let _ = writeln!(
        out,
        "antelope_wormdb_undo_commands_total {}",
        worm.undo_commands_sent
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_undo_records Undo records (<prefix>undo:{{n}}) the push worker holds in WormDB for reversible blocks."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_undo_records gauge");
    let _ = writeln!(out, "antelope_wormdb_undo_records {}", worm.undo_records);

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_undo_journal_bytes Approximate bytes of undo records the push worker holds in memory (capped; older records are re-read from WormDB)."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_undo_journal_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_undo_journal_bytes {}",
        worm.undo_journal_bytes
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_undo_journal_peak_bytes Highest antelope_wormdb_undo_journal_bytes since the push worker started (includes records read at startup)."
    );
    let _ = writeln!(out, "# TYPE antelope_wormdb_undo_journal_peak_bytes gauge");
    let _ = writeln!(
        out,
        "antelope_wormdb_undo_journal_peak_bytes {}",
        worm.undo_journal_peak_bytes
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_undo_journal_evictions_total Undo records dropped from memory by the journal byte cap."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_wormdb_undo_journal_evictions_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_wormdb_undo_journal_evictions_total {}",
        worm.undo_journal_evictions
    );

    let _ = writeln!(
        out,
        "# HELP antelope_wormdb_startup_unwound_blocks_total Blocks WormDB held from an abandoned fork that were unwound at startup from persisted undo records."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_wormdb_startup_unwound_blocks_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_wormdb_startup_unwound_blocks_total {}",
        worm.startup_unwound_blocks
    );

    let _ = writeln!(
        out,
        "# HELP antelope_state_commitment_lib_block Most recent finalized LIB block height committed by the rolling state commitment hook."
    );
    let _ = writeln!(out, "# TYPE antelope_state_commitment_lib_block gauge");
    let _ = writeln!(
        out,
        "antelope_state_commitment_lib_block {}",
        s.state_commitment_lib_block.unwrap_or(0)
    );

    if let Some(ha) = s.ha_metrics {
        let _ = writeln!(
            out,
            "# HELP antelope_ha_role Current [ha_mesh] role (2=active, 3=draining, 1=candidate, 0=standby, -1=fenced)."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_role gauge");
        let _ = writeln!(out, "antelope_ha_role {}", ha.role_code);
        let _ = writeln!(
            out,
            "# HELP antelope_ha_epoch Current monotonic [ha_mesh] lease epoch."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_epoch gauge");
        let _ = writeln!(out, "antelope_ha_epoch {}", ha.epoch);
        let _ = writeln!(
            out,
            "# HELP antelope_ha_connected_voting_nodes Connected voting nodes including self."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_connected_voting_nodes gauge");
        let _ = writeln!(
            out,
            "antelope_ha_connected_voting_nodes {}",
            ha.connected_voting_nodes
        );
        let _ = writeln!(
            out,
            "# HELP antelope_ha_signing_allowed Whether local hardware-clock signing lease gate allows signing (1=yes, 0=fenced)."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_signing_allowed gauge");
        let _ = writeln!(
            out,
            "antelope_ha_signing_allowed {}",
            u8::from(ha.signing_allowed)
        );
        let _ = writeln!(
            out,
            "# HELP antelope_ha_lease_remaining_ms Remaining milliseconds on active signing lease."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_lease_remaining_ms gauge");
        let _ = writeln!(
            out,
            "antelope_ha_lease_remaining_ms {}",
            ha.lease_remaining_ms
        );
        let _ = writeln!(
            out,
            "# HELP antelope_ha_fsi_seq Monotonic replicated safety.dat sequence counter."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_fsi_seq counter");
        let _ = writeln!(out, "antelope_ha_fsi_seq {}", ha.fsi_seq);
        write_ha_lease_metrics(&mut out, &ha);
        write_ha_cosign_metrics(&mut out, &ha);
    }

    #[cfg(feature = "native-mldsa")]
    {
        let status = antelope_crypto::mldsa_verifier_status();
        write_mldsa_shadow_metrics(
            &mut out,
            status.native_shadow_active,
            antelope_crypto::mldsa_native_shadow_checked(),
            antelope_crypto::mldsa_native_shadow_disagreements(),
            antelope_crypto::mldsa_native_shadow_dropped(),
            antelope_crypto::mldsa_native_shadow_disconnected(),
        );
    }

    out
}

/// Renders Stage 1 `native-mldsa` off-thread shadow verification worker status and counters.
#[cfg(any(feature = "native-mldsa", test))]
fn write_mldsa_shadow_metrics(
    out: &mut String,
    worker_active: bool,
    checked: u64,
    disagreements: u64,
    dropped: u64,
    disconnected: u64,
) {
    let _ = writeln!(
        out,
        "# HELP antelope_mldsa_shadow_worker_active 1 while the Stage 1 native-mldsa shadow worker thread is alive, 0 if unsupported or exited."
    );
    let _ = writeln!(out, "# TYPE antelope_mldsa_shadow_worker_active gauge");
    let _ = writeln!(
        out,
        "antelope_mldsa_shadow_worker_active {}",
        u8::from(worker_active)
    );

    let _ = writeln!(
        out,
        "# HELP antelope_mldsa_shadow_checked_total Stage 1 native-mldsa off-thread shadow verifications completed."
    );
    let _ = writeln!(out, "# TYPE antelope_mldsa_shadow_checked_total counter");
    let _ = writeln!(out, "antelope_mldsa_shadow_checked_total {checked}");

    let _ = writeln!(
        out,
        "# HELP antelope_mldsa_shadow_disagreements_total Stage 1 native-mldsa shadow verifications that disagreed with the deciding verifier."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_mldsa_shadow_disagreements_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_mldsa_shadow_disagreements_total {disagreements}"
    );

    let _ = writeln!(
        out,
        "# HELP antelope_mldsa_shadow_dropped_total Stage 1 native-mldsa shadow verification jobs dropped due to bounded queue backpressure."
    );
    let _ = writeln!(out, "# TYPE antelope_mldsa_shadow_dropped_total counter");
    let _ = writeln!(out, "antelope_mldsa_shadow_dropped_total {dropped}");

    let _ = writeln!(
        out,
        "# HELP antelope_mldsa_shadow_disconnected_total Stage 1 native-mldsa shadow verification jobs skipped because the worker thread exited or disconnected."
    );
    let _ = writeln!(
        out,
        "# TYPE antelope_mldsa_shadow_disconnected_total counter"
    );
    let _ = writeln!(
        out,
        "antelope_mldsa_shadow_disconnected_total {disconnected}"
    );
}

/// `[ha_mesh]` threshold cosign and replicated-FSI admission metrics (PRR-068).
fn write_ha_cosign_metrics(out: &mut String, ha: &HaMetricsSnapshot) {
    use crate::ha_mesh::{CosignRejectReason, FsiMergeRejectReason};
    let _ = writeln!(
        out,
        "# HELP antelope_ha_cosign_rejected_total Remote threshold cosign requests refused by this node, by reason."
    );
    let _ = writeln!(out, "# TYPE antelope_ha_cosign_rejected_total counter");
    for (reason, count) in CosignRejectReason::ALL.iter().zip(ha.cosign_rejected) {
        let _ = writeln!(
            out,
            "antelope_ha_cosign_rejected_total{{reason=\"{}\"}} {count}",
            reason.as_str()
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_ha_fsi_merge_rejected_total Replicated safety.dat frames this node refused to merge, by reason."
    );
    let _ = writeln!(out, "# TYPE antelope_ha_fsi_merge_rejected_total counter");
    for (reason, count) in FsiMergeRejectReason::ALL.iter().zip(ha.fsi_merge_rejected) {
        let _ = writeln!(
            out,
            "antelope_ha_fsi_merge_rejected_total{{reason=\"{}\"}} {count}",
            reason.as_str()
        );
    }
    if let Some(tol) = ha.threshold_tolerance {
        let _ = writeln!(
            out,
            "# HELP antelope_ha_threshold_compromise_tolerant Whether the threshold BLS layout tolerates one compromised node (1) or is only crash-fault tolerant (0)."
        );
        let _ = writeln!(
            out,
            "# TYPE antelope_ha_threshold_compromise_tolerant gauge"
        );
        let _ = writeln!(
            out,
            "antelope_ha_threshold_compromise_tolerant {}",
            u8::from(tol.compromise_tolerant)
        );
        let _ = writeln!(
            out,
            "# HELP antelope_ha_threshold_crash_tolerance Threshold share holders that may be down while signing still succeeds (n - t)."
        );
        let _ = writeln!(out, "# TYPE antelope_ha_threshold_crash_tolerance gauge");
        let _ = writeln!(
            out,
            "antelope_ha_threshold_crash_tolerance {}",
            tol.crash_tolerance
        );
    }
}

/// `[ha_mesh]` lease-safety metrics (PRR-067).
fn write_ha_lease_metrics(out: &mut String, ha: &HaMetricsSnapshot) {
    for (name, kind, help, value) in [
        (
            "antelope_ha_lease_anchor_age_ms",
            "gauge",
            "Age of the heartbeat send time anchoring the current signing lease (0 when not active).",
            ha.lease_anchor_age_ms,
        ),
        (
            "antelope_ha_peer_rtt_max_ms",
            "gauge",
            "Highest last heartbeat round-trip time across connected [ha_mesh] peers.",
            ha.max_peer_rtt_ms,
        ),
        (
            "antelope_ha_quorum_loop_lag_ms",
            "gauge",
            "Lateness of the last [ha_mesh] quorum-loop tick against its 50 ms schedule.",
            ha.quorum_loop_lag_ms,
        ),
        (
            "antelope_ha_safety_persist_latency_ms",
            "gauge",
            "Duration of the last locked safety.dat persist or merge.",
            ha.safety_persist_latency_ms,
        ),
        (
            "antelope_ha_peer_lease_ttl_mismatch",
            "gauge",
            "Peers whose advertised lease_ttl_ms differs from the local value; non-zero is an unsafe configuration (every node must use one lease_ttl_ms).",
            ha.peer_lease_ttl_mismatch,
        ),
    ] {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        let _ = writeln!(out, "{name} {value}");
    }
    let _ = writeln!(
        out,
        "# HELP antelope_ha_signing_refused_total Signatures refused at signing time because the [ha_mesh] lease had expired, by kind."
    );
    let _ = writeln!(out, "# TYPE antelope_ha_signing_refused_total counter");
    for (kind, count) in [
        ("block", ha.signing_refused_block),
        ("vote", ha.signing_refused_vote),
        ("threshold", ha.signing_refused_threshold),
    ] {
        let _ = writeln!(
            out,
            "antelope_ha_signing_refused_total{{kind=\"{kind}\"}} {count}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP antelope_ha_heartbeat_refused_total [ha_mesh] heartbeats refused by the sender checks, by reason."
    );
    let _ = writeln!(out, "# TYPE antelope_ha_heartbeat_refused_total counter");
    for (reason, count) in [
        ("not_sender", ha.heartbeat_refused_not_sender),
        ("not_producer", ha.heartbeat_refused_not_producer),
    ] {
        let _ = writeln!(
            out,
            "antelope_ha_heartbeat_refused_total{{reason=\"{reason}\"}} {count}"
        );
    }
}

/// Callback returning current `(block_log_first, block_log_last)` without locking the writer thread.
pub type BlockLogBoundsFn = Arc<dyn Fn() -> (u32, u32) + Send + Sync>;

/// Running handle for the isolated read-only [`MonitorServer`].
pub struct MonitorServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    sampler_task: Option<JoinHandle<()>>,
}

impl MonitorServerHandle {
    /// Bound local address of the monitor HTTP/SSE server.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals graceful shutdown to the monitor accept loop and all active SSE streams.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits teardown of monitor tasks.
    pub async fn wait_stopped(mut self) {
        self.shutdown();
        if let Some(t) = self.accept_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.sampler_task.take() {
            let _ = t.await;
        }
    }
}

/// Isolated pure-Rust read-only monitoring & profiling HTTP/1.1 + SSE server.
pub struct MonitorServer;

impl MonitorServer {
    /// Binds the monitor TCP listener and spawns its off-thread 1 Hz sampler and HTTP/SSE loop.
    pub async fn bind(
        config: MonitorConfig,
        telemetry: Arc<TelemetryHub>,
        p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
        block_log_bounds: BlockLogBoundsFn,
    ) -> Result<MonitorServerHandle> {
        let listener = TcpListener::bind(config.listen_addr)
            .await
            .with_context(|| format!("failed binding monitor server on {}", config.listen_addr))?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let stream_interval = Duration::from_millis(config.stream_interval_ms.clamp(250, 10_000));
        let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));

        // Off-thread 1 Hz sampler (finalizes time-series bucket & reads disk file sizes).
        let sampler_telemetry = Arc::clone(&telemetry);
        let mut sampler_shutdown = shutdown_rx.clone();
        let sampler_task = tokio::spawn(async move {
            sampler_telemetry.sample_1hz_tick();
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    changed = sampler_shutdown.changed() => {
                        if changed.is_err() || *sampler_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let hub = Arc::clone(&sampler_telemetry);
                        let _ = tokio::task::spawn_blocking(move || hub.sample_1hz_tick()).await;
                    }
                }
            }
        });

        let accept_task = tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => continue,
                    }
                };
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_telemetry = Arc::clone(&telemetry);
                let conn_p2p = Arc::clone(&p2p_slot);
                let conn_bounds = Arc::clone(&block_log_bounds);
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_monitor_conn(
                        stream,
                        conn_telemetry,
                        conn_p2p,
                        conn_bounds,
                        stream_interval,
                        conn_shutdown,
                    )
                    .await;
                });
            }
        });

        Ok(MonitorServerHandle {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
            sampler_task: Some(sampler_task),
        })
    }
}

/// `/healthz`: `200 {"ok":true}` when healthy, `200 {"ok":true,"degraded":true,...}` when the node
/// is still serving but a non-fatal subsystem (such as disk-space probe health) is degraded, or
/// `503` with the critical failure once a critical runtime thread failed and the node is stopping
/// (PRR-062).
fn healthz_response(telemetry: &TelemetryHub) -> (&'static str, Vec<u8>) {
    if let Some(failure) = telemetry.critical_failure() {
        return (
            "503 Service Unavailable",
            serde_json::to_vec(&serde_json::json!({
                "ok": false,
                "critical_failure": failure,
            }))
            .unwrap_or_else(|_| b"{\"ok\":false}".to_vec()),
        );
    }
    let degraded_roles = telemetry.disk_guard_degraded_roles();
    if degraded_roles.is_empty() {
        ("200 OK", b"{\"ok\":true}".to_vec())
    } else {
        let degraded_reasons: Vec<String> = degraded_roles
            .iter()
            .map(|role| {
                format!(
                    "disk-space-guard: consecutive probe errors on role={}",
                    role.as_str()
                )
            })
            .collect();
        (
            "200 OK",
            serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "degraded": true,
                "degraded_reasons": degraded_reasons,
                "disk_guard_degraded_roles": degraded_roles,
            }))
            .unwrap_or_else(|_| b"{\"ok\":true,\"degraded\":true}".to_vec()),
        )
    }
}

async fn handle_monitor_conn(
    mut stream: TcpStream,
    telemetry: Arc<TelemetryHub>,
    p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
    block_log_bounds: BlockLogBoundsFn,
    stream_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_MONITOR_REQ_BYTES {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    if read_res.is_err() || buf.is_empty() {
        return Ok(());
    }

    let req_text = String::from_utf8_lossy(&buf);
    let Some(req_line) = req_text.lines().next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    if method != "GET" && method != "HEAD" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            b"{\"error\":\"monitor listener is strictly read-only (GET/HEAD only)\"}",
            false,
            false,
        )
        .await?;
        return Ok(());
    }
    let head_only = method == "HEAD";

    let build_snap = || {
        let inbound = p2p_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(P2pServerHandle::peer_count))
            .unwrap_or(0);
        let (first, last) = (block_log_bounds)();
        telemetry.snapshot(inbound, first, last)
    };

    match path {
        "/" | "/index.html" => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                MONITOR_UI_HTML.as_bytes(),
                head_only,
                false,
            )
            .await?;
        }
        "/v1/monitor/bp_peering" => {
            let view = telemetry
                .bp_peering
                .get()
                .map_or_else(|| serde_json::json!({"enabled":false}), |bp| bp.snapshot());
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&view)?,
                head_only,
                false,
            )
            .await?;
        }
        "/v1/monitor/topology" | "/api/topology" => {
            let view = telemetry.topology.get().map_or_else(
                || serde_json::json!({"enabled": false}),
                |topology| topology.snapshot(),
            );
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&view)?,
                head_only,
                false,
            )
            .await?;
        }
        "/api/snapshot" => {
            let snap = build_snap();
            let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                head_only,
                true,
            )
            .await?;
        }
        "/metrics" => {
            let snap = build_snap();
            let mut body = render_prometheus_metrics(&snap);
            if let Some(service) = telemetry.topology.get() {
                service.write_metrics(&mut body);
            }
            if let Some(bp) = telemetry.bp_peering.get() {
                render_bp_peering_metrics(&mut body, &bp.snapshot());
            }
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
                head_only,
                true,
            )
            .await?;
        }
        "/healthz" => {
            let (status, body) = healthz_response(&telemetry);
            write_http_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &body,
                head_only,
                true,
            )
            .await?;
        }
        "/api/stream" => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n{SECURITY_HEADERS}\r\n"
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.flush().await?;
            if head_only {
                return Ok(());
            }

            let mut ticker = tokio::time::interval(stream_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let snap = build_snap();
                        let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
                        let frame = format!("event: snapshot\ndata: {json}\n\n");
                        if stream.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                        if stream.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                b"{\"error\":\"not found\"}",
                head_only,
                true,
            )
            .await?;
        }
    }

    Ok(())
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    no_store: bool,
) -> Result<()> {
    let cache = if no_store {
        "Cache-Control: no-store\r\n"
    } else {
        "Cache-Control: no-cache\r\n"
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cache}Connection: close\r\n{SECURITY_HEADERS}\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

fn push_event(
    events: &mut VecDeque<NodeEventView>,
    level: &'static str,
    category: &'static str,
    message: String,
) {
    if events.len() >= MAX_RECENT_EVENTS {
        events.pop_front();
    }
    events.push_back(NodeEventView {
        unix_ms: current_unix_ms(),
        level,
        category,
        message,
    });
}

fn compute_latency_summary(window: &VecDeque<BlockExecutionProfile>) -> LatencySummaryView {
    let count = window.len();
    if count == 0 {
        return LatencySummaryView::default();
    }
    let mut totals = Vec::with_capacity(count);
    let mut sum_total = 0u64;
    let mut sum_header = 0u64;
    let mut sum_trx = 0u64;
    let mut sum_wasm = 0u64;
    let mut sum_compile = 0u64;
    let mut sum_commit = 0u64;
    let mut sum_lib = 0u64;
    for p in window {
        totals.push(p.total_us);
        sum_total = sum_total.saturating_add(p.total_us);
        sum_header = sum_header.saturating_add(p.header_qc_us);
        sum_trx = sum_trx.saturating_add(p.trx_exec_us);
        sum_wasm = sum_wasm.saturating_add(p.wasm_exec_us);
        sum_compile = sum_compile.saturating_add(p.wasm_compile_us);
        sum_commit = sum_commit.saturating_add(p.state_commit_us);
        sum_lib = sum_lib.saturating_add(p.lib_flush_us);
    }
    totals.sort_unstable();
    let n = count as u64;
    LatencySummaryView {
        sample_count: count,
        p50_us: percentile_sorted(&totals, 50),
        p95_us: percentile_sorted(&totals, 95),
        p99_us: percentile_sorted(&totals, 99),
        max_us: totals.last().copied().unwrap_or(0),
        avg_total_us: sum_total / n,
        avg_header_qc_us: sum_header / n,
        avg_trx_exec_us: sum_trx / n,
        avg_wasm_exec_us: sum_wasm / n,
        avg_wasm_compile_us: sum_compile / n,
        avg_state_commit_us: sum_commit / n,
        avg_lib_flush_us: sum_lib / n,
    }
}

fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn sample_disk_sizes(
    state_path: Option<&Path>,
    blocks_dir: &Path,
    blocks_extra_dirs: &[PathBuf],
    ship_dir: Option<&Path>,
    ship_extra_dirs: &[PathBuf],
    fork_db_path: &Path,
) -> DiskSizes {
    let state_bytes = state_path.map_or(0, |p| {
        if p.is_dir() {
            file_len(&p.join("mdbx.dat"))
        } else {
            file_len(p)
        }
    });
    let (block_log_bytes, block_index_bytes) =
        sample_segmented_dir_bytes(Some(blocks_dir), blocks_extra_dirs);
    let (ship_log_bytes, ship_index_bytes) = sample_segmented_dir_bytes(ship_dir, ship_extra_dirs);
    DiskSizes {
        state_bytes,
        block_log_bytes,
        block_index_bytes,
        ship_log_bytes,
        ship_index_bytes,
        fork_db_bytes: file_len(fork_db_path),
    }
}

/// Recursively sums multi-segment `(log_bytes, index_bytes)` across active, rotated, WAL, and
/// Hybrid read-only Spring directories without following symlinks or double-counting overlapping
/// paths.
///
/// Data/log extensions: `.log`, `.zblk`, `.zseg`, `.wal` (including `blocks_tip.wal`,
/// `ship_tip.wal`, and `tip.wal`).
/// Index extensions: `.index`, `.zidx`.
fn sample_segmented_dir_bytes(primary: Option<&Path>, extra_dirs: &[PathBuf]) -> (u64, u64) {
    let mut stack: Vec<PathBuf> = Vec::new();
    if let Some(root) = primary {
        stack.push(root.to_path_buf());
    }
    for extra in extra_dirs {
        if !extra.as_os_str().is_empty() {
            stack.push(extra.clone());
        }
    }

    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut log_bytes = 0u64;
    let mut index_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        if !dir.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(canon) {
            continue;
        }

        // Auto-discover Hybrid RO Spring & retained directories referenced by `hybrid_cutoff.toml`.
        let hybrid_manifest = dir.join(crate::block_log::HYBRID_CUTOFF_FILENAME);
        if hybrid_manifest.is_file() {
            for extra in extract_hybrid_extra_dirs(&dir, &hybrid_manifest) {
                stack.push(extra);
            }
        }

        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let len = entry.metadata().map_or(0, |m| m.len());
                if ext.eq_ignore_ascii_case("log")
                    || ext.eq_ignore_ascii_case("zblk")
                    || ext.eq_ignore_ascii_case("zseg")
                    || ext.eq_ignore_ascii_case("wal")
                {
                    log_bytes = log_bytes.saturating_add(len);
                } else if ext.eq_ignore_ascii_case("index") || ext.eq_ignore_ascii_case("zidx") {
                    index_bytes = index_bytes.saturating_add(len);
                }
            }
        }
    }

    (log_bytes, index_bytes)
}

fn extract_hybrid_extra_dirs(base_dir: &Path, manifest_path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(raw) = fs::read_to_string(manifest_path) else {
        return out;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&raw) else {
        return out;
    };
    let resolve_against = |root: &Path, value: &str| -> Option<PathBuf> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return None;
        }
        let candidate = PathBuf::from(trimmed);
        Some(if candidate.is_absolute() {
            candidate
        } else {
            root.join(candidate)
        })
    };
    let spring_dir = parsed
        .get("spring_dir")
        .and_then(toml::Value::as_str)
        .and_then(|s| resolve_against(base_dir, s));
    if let Some(ref sp) = spring_dir {
        out.push(sp.clone());
        if let Some(ret) = parsed
            .get("spring_retained_dir")
            .and_then(toml::Value::as_str)
            .and_then(|s| resolve_against(sp, s))
        {
            out.push(ret);
        }
    }
    if let Some(native_ret) = parsed
        .get("native_retained_dir")
        .and_then(toml::Value::as_str)
        .and_then(|s| resolve_against(base_dir, s))
    {
        out.push(native_ret);
    }
    out
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |m| m.len())
}

fn scheduled_producer_index(
    slot: u32,
    blocks_per_round: u32,
    schedule_len: usize,
) -> Option<usize> {
    if schedule_len == 0 || blocks_per_round == 0 {
        return None;
    }
    Some(((slot / blocks_per_round) as usize) % schedule_len)
}

fn build_schedule_health_view(
    g: &TelemetryInner,
    timing: TimingSpec,
    unix_ms: u64,
    block_age_ms: i64,
) -> ScheduleHealthView {
    let bpr = timing.blocks_per_round.max(1);
    let total = g.schedule_trackers.len();
    let round_duration_ms = u64::from(bpr).saturating_mul(timing.block_interval_ms);
    let rotation_duration_ms = round_duration_ms.saturating_mul(total as u64);

    if total == 0 {
        return ScheduleHealthView {
            schedule_version: g.schedule_version,
            blocks_per_round: bpr,
            round_duration_ms,
            rotation_duration_ms,
            ..ScheduleHealthView::default()
        };
    }

    let now_slot = timing.timestamp_ms_to_slot(unix_ms as i64).ok();
    let expected_idx_now =
        now_slot.and_then(|ns| scheduled_producer_index(ns.as_u32(), bpr, total));
    let expected_producer_now = expected_idx_now.map(|i| g.schedule_trackers[i].name.clone());

    // Attribute in-flight missed slots `(head_slot + 1)..=now_slot` in real time when live,
    // capped to two full rotations so offline catch-up never exaggerates counts.
    let mut live_missed_by_idx = vec![0u32; total];
    let mut live_round_by_idx: Vec<Option<u32>> = vec![None; total];
    let max_walk = (total as u32).saturating_mul(bpr).saturating_mul(2);
    let live_window_ms = (rotation_duration_ms.saturating_mul(2)).max(120_000) as i64;
    if g.head_block_num > 0
        && block_age_ms < live_window_ms
        && let Some(ns) = now_slot
    {
        let head_s = g.head_slot.as_u32();
        let now_s = ns.as_u32();
        if now_s > head_s.saturating_add(1) {
            let walk_end = now_s.min(head_s.saturating_add(max_walk));
            for s in head_s.saturating_add(1)..=walk_end {
                if let Some(idx) = scheduled_producer_index(s, bpr, total) {
                    let round_id = s / bpr;
                    if live_round_by_idx[idx] != Some(round_id) {
                        live_round_by_idx[idx] = Some(round_id);
                        live_missed_by_idx[idx] = 0;
                    }
                    live_missed_by_idx[idx] = live_missed_by_idx[idx].saturating_add(1);
                }
            }
        }
    }

    let (currently_missing_producer, currently_missing_ms) = expected_idx_now
        .filter(|&i| live_missed_by_idx[i] >= 2)
        .map_or((None, 0), |i| {
            (Some(g.schedule_trackers[i].name.clone()), block_age_ms)
        });

    let mut healthy_count = 0usize;
    let mut degraded_count = 0usize;
    let mut missing_count = 0usize;
    let mut pending_count = 0usize;
    let mut missing_producers = Vec::new();
    let mut producers = Vec::with_capacity(total);

    for (idx, tr) in g.schedule_trackers.iter().enumerate() {
        let is_expected_now = expected_idx_now == Some(idx);
        let live_missed = live_missed_by_idx[idx];
        let live_round = live_round_by_idx[idx];

        let (eff_prod, eff_missed) = match (tr.last_round_id, live_round) {
            (Some(rec_r), Some(live_r)) if live_r > rec_r => (0, live_missed),
            (None, Some(_)) => (0, live_missed),
            (Some(rec_r), Some(live_r)) if live_r == rec_r => (
                tr.last_round_produced,
                tr.last_round_missed.saturating_add(live_missed),
            ),
            _ => (tr.last_round_produced, tr.last_round_missed),
        };

        let status = if is_expected_now
            && live_missed <= 1
            && g.head_producer == tr.name
            && block_age_ms <= 2_000
        {
            healthy_count += 1;
            "producing"
        } else if eff_prod == 0 && eff_missed >= 2 {
            missing_count += 1;
            missing_producers.push(tr.name.clone());
            "missing"
        } else if eff_prod > 0 && eff_missed > 0 {
            degraded_count += 1;
            "degraded"
        } else if eff_prod > 0 {
            healthy_count += 1;
            "healthy"
        } else {
            pending_count += 1;
            "pending"
        };

        producers.push(ProducerHealthView {
            name: tr.name.clone(),
            schedule_index: idx + 1,
            status,
            produced_blocks: tr.produced_blocks,
            missed_blocks: tr.missed_blocks.saturating_add(u64::from(live_missed)),
            last_round_produced: eff_prod,
            last_round_missed: eff_missed,
            last_block_num: tr.last_block_num,
            last_seen_ms: tr.last_seen_ms,
            currently_missing_slots: live_missed,
            is_expected_now,
        });
    }

    ScheduleHealthView {
        schedule_version: g.schedule_version,
        blocks_per_round: bpr,
        round_duration_ms,
        rotation_duration_ms,
        total_producers: total,
        healthy_count,
        degraded_count,
        missing_count,
        pending_count,
        expected_producer_now,
        currently_missing_producer,
        currently_missing_ms,
        missing_producers,
        producers,
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
pub(crate) fn test_hub() -> Arc<TelemetryHub> {
    TelemetryHub::new(tests::test_init())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    pub(super) fn test_init() -> TelemetryInit {
        TelemetryInit {
            network: "alcor-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([0xAB; 32]),
            backend: "mdbx",
            engine: "winch",
            timing: TimingSpec {
                block_interval_ms: 200,
                epoch_ms: 1_735_689_600_000,
                blocks_per_round: 30,
            },
            boot_mode_label: "resumed mdbx @ #100".to_owned(),
            data_dir: PathBuf::from("unused"),
            state_path: None,
            blocks_dir: PathBuf::from("unused/blocks"),
            fork_db_path: PathBuf::from("unused/fork_db.dat"),
            configured_peers: vec!["peer1.example.org:9876".to_owned()],
            http_listen: Some("127.0.0.1:18888".parse().unwrap()),
            ship_listen: None,
            p2p_listen: None,
            monitor_listen: Some("127.0.0.1:9090".parse().unwrap()),
            deep_api_listen: None,
            wormdb_endpoint: None,
            producer_names: Vec::new(),
            finalizer_keys_count: 0,
        }
    }

    pub(super) async fn http_raw(addr: SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn monitor_server_serves_ui_snapshot_sse_metrics_and_rejects_writes() {
        let hub = TelemetryHub::new(test_init());
        hub.peer_connected("peer1.example.org:9876", 105, 103);
        hub.peer_block_received("peer1.example.org:9876", 101, 512);
        hub.record_block(BlockTelemetryInput {
            block_num: 101,
            block_id: Checksum256::from_bytes([0x11; 32]),
            producer: "eosrio".to_owned(),
            slot: BlockSlot::new(1000),
            lib_num: 99,
            transactions: 2,
            actions: 3,
            qc_verified: true,
            strong_qc: true,
            finalizer_policy_gen: 1,
            reversible_depth: 2,
            raw_bytes: 512,
            profile: BlockExecutionProfile {
                total_us: 1_250,
                header_qc_us: 200,
                trx_exec_us: 700,
                wasm_exec_us: 500,
                wasm_compile_us: 50,
                state_commit_us: 150,
                lib_flush_us: 200,
                wasm_cache_hits: 2,
                wasm_cache_misses: 1,
            },
            wasm_cache: WasmCacheStats {
                cached_modules: 4,
                hits: 10,
                misses: 4,
                compile_us_total: 4_000,
                exec_calls: 14,
                exec_us_total: 8_000,
                stack_fallbacks: 0,
                pool_fallbacks: 0,
                lockstep_unverified_total: 3,
                winch_fallbacks: 7,
            },
            live_overlay_bytes: 4096,
            peak_live_overlay_bytes: 8192,
            spilled_blocks: 0,
            fork_db_entries: 2,
            mempool_len: 1,
            mempool_bytes: 256,
            produced_locally: false,
            action_samples: vec![
                ActionSample {
                    contract: "eosio".to_owned(),
                    action: "onblock".to_owned(),
                    elapsed_us: 180,
                    executed_wasm: true,
                },
                ActionSample {
                    contract: "eosio.token".to_owned(),
                    action: "transfer".to_owned(),
                    elapsed_us: 420,
                    executed_wasm: true,
                },
            ],
        });
        hub.sample_1hz_tick();

        let cfg = MonitorConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: 16,
            stream_interval_ms: 250,
        };
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let bounds: BlockLogBoundsFn = Arc::new(|| (50, 99));
        let handle = MonitorServer::bind(cfg, Arc::clone(&hub), p2p_slot, bounds)
            .await
            .expect("bind monitor server");
        let addr = handle.local_addr();

        // 1. Embedded HTML dashboard
        let html_resp = http_raw(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(html_resp.contains("Content-Security-Policy:"));
        assert!(html_resp.contains("<!doctype html>"));

        // 2. JSON snapshot
        let snap_resp = http_raw(
            addr,
            "GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(snap_resp.starts_with("HTTP/1.1 200 OK"));
        let (_, json_body) = snap_resp.split_once("\r\n\r\n").expect("split headers");
        let parsed: serde_json::Value = serde_json::from_str(json_body).expect("valid json");
        assert_eq!(parsed["head_block_num"], 101);
        assert_eq!(parsed["lib_block_num"], 99);
        assert_eq!(parsed["finality_lag"], 2);
        assert_eq!(parsed["latency"]["p50_us"], 1250);
        assert_eq!(parsed["top_actions"][0]["contract"], "eosio.token");
        assert_eq!(parsed["peers"][0]["state"], "connected");
        assert_eq!(parsed["wasm_cache"]["lockstep_unverified_total"], 3);

        // 3. Prometheus metrics
        let prom_resp = http_raw(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(prom_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(prom_resp.contains("antelope_head_block_num 101"));
        assert!(prom_resp.contains("antelope_block_apply_microseconds{quantile=\"0.5\"} 1250"));
        assert!(prom_resp.contains("antelope_wasm_lockstep_unverified_total 3"));
        assert!(prom_resp.contains("antelope_wasm_winch_fallbacks_total 7"));

        // 4. SSE live stream emits valid snapshot frame and terminates cleanly on shutdown
        let mut sse = TcpStream::connect(addr).await.expect("connect sse");
        sse.write_all(b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write sse");
        let mut sse_buf = vec![0u8; 8192];
        let mut collected = String::new();
        for _ in 0..10 {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut sse_buf))
                .await
                .expect("sse read timeout")
                .expect("sse read");
            if n == 0 {
                break;
            }
            collected.push_str(&String::from_utf8_lossy(&sse_buf[..n]));
            if collected.contains("event: snapshot\ndata: ") && collected.contains("\n\n") {
                break;
            }
        }
        assert!(collected.contains("Content-Type: text/event-stream"));
        assert!(collected.contains("event: snapshot\ndata: {"));

        // 5. Strict read-only enforcement
        let post_resp = http_raw(
            addr,
            "POST /api/snapshot HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(post_resp.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let not_found = http_raw(
            addr,
            "GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found"));

        handle.wait_stopped().await;
    }

    #[test]
    fn bp_metrics_export_only_aggregate_fields_and_keep_zeroes() {
        let mut out = String::new();
        render_bp_peering_metrics(&mut out, &serde_json::json!({"enabled":false}));
        assert!(out.is_empty());
        render_bp_peering_metrics(
            &mut out,
            &serde_json::json!({
                "verified_sessions":3, "healthy_outbound":1, "dynamic_peers":0,
                "encrypted_peering":true, "authority_fresh":false, "accepted_envelopes":8,
                "endpoint":"private.example:9000", "membership_epoch":77, "key": "sensitive",
            }),
        );
        assert!(out.contains("antelope_bp_peering_verified_sessions 3\n"));
        assert!(out.contains("antelope_bp_peering_dynamic_peers 0\n"));
        assert!(out.contains("antelope_bp_peering_encrypted_peering 1\n"));
        assert!(out.contains("antelope_bp_peering_authority_fresh 0\n"));
        assert!(out.contains("antelope_bp_peering_accepted_envelopes_total counter\n"));
        assert!(out.contains("antelope_bp_peering_accepted_envelopes_total 8\n"));
        assert_eq!(out.lines().count(), 12);
        assert!(
            !out.contains("private")
                && !out.contains("sensitive")
                && !out.contains("membership_epoch")
        );
    }

    #[test]
    fn prometheus_cache_payload_gauges_track_eviction_and_caps() {
        let hub = TelemetryHub::new(test_init());
        hub.record_cache_bytes(8_192, 4_096, 2_048, 0, 0);
        hub.record_cache_bytes(512, 0, 1_024, 16_384, 2);
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("antelope_recent_block_borrowed_bytes 16384\n"));
        assert!(prom.contains("antelope_recent_block_missing_backing_total 2\n"));
        assert!(prom.contains("# TYPE antelope_cache_payload_bytes gauge\n"));
        assert!(prom.contains("# TYPE antelope_cache_payload_cap_bytes gauge\n"));
        for (cache, bytes, cap) in [
            ("light_bootstrap", 512, MAX_BOOTSTRAP_CACHE_BYTES),
            ("action_proof", 0, MAX_ACTION_PROOF_CACHE_BYTES),
            ("recent_block", 1_024, MAX_RECENT_BLOCK_CACHE_BYTES),
        ] {
            assert!(prom.contains(&format!(
                "antelope_cache_payload_bytes{{cache=\"{cache}\"}} {bytes}\n"
            )));
            assert!(prom.contains(&format!(
                "antelope_cache_payload_cap_bytes{{cache=\"{cache}\"}} {cap}\n"
            )));
        }

        hub.record_allocator_trim(1_200, 5_000);
        hub.record_allocator_trim(7_500, 5_000);
        let prom_trim = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom_trim.contains("antelope_allocator_trim_runs_total 2\n"));
        assert!(prom_trim.contains("antelope_allocator_trim_last_duration_us 7500\n"));
        assert!(prom_trim.contains("antelope_allocator_trim_max_duration_us 7500\n"));
        assert!(prom_trim.contains("antelope_allocator_trim_slow_total 1\n"));
    }

    #[test]
    fn prr050_prr051_prometheus_exports_p2p_guard_counters() {
        let hub = TelemetryHub::new(test_init());
        let without = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(!without.contains("antelope_p2p_inbound_queued_bytes"));

        let registry = Arc::new(PeerRegistry::new());
        hub.attach_peer_registry(Arc::clone(&registry));
        registry.add_outbound_pending_bytes(4_096);
        registry.sub_outbound_pending_bytes(1_024);
        registry.record_outbound_pending_drop();
        registry.record_misbehavior_disconnect();
        registry.record_stale_block_ignored();
        registry.record_stale_block_ignored();
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_p2p_inbound_queued_bytes gauge"));
        assert!(prom.contains("antelope_p2p_inbound_backpressure_waits_total 0"));
        assert!(prom.contains("antelope_p2p_outbound_pending_bytes 3072"));
        assert!(prom.contains("antelope_p2p_outbound_pending_bytes_peak 4096"));
        assert!(prom.contains("antelope_p2p_outbound_pending_dropped_blocks_total 1"));
        assert!(prom.contains("# TYPE antelope_p2p_peers_disconnected_misbehavior_total counter"));
        assert!(prom.contains("antelope_p2p_peers_disconnected_misbehavior_total 1"));
        assert!(prom.contains("antelope_p2p_outbound_stale_blocks_ignored_total 2"));
        assert!(prom.contains("antelope_p2p_unauthenticated_frames_rejected_total 0"));
        assert!(prom.contains("antelope_p2p_inbound_block_decodes_total 0"));

        // PRR-047 peer block admission counters.
        registry.record_peer_block_duplicate_skipped();
        registry.record_peer_block_duplicate_skipped();
        registry.record_peer_block_unlinkable_dropped();
        registry.record_peer_block_header_rejected();
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_p2p_peer_blocks_duplicate_skipped_total counter"));
        assert!(prom.contains("antelope_p2p_peer_blocks_duplicate_skipped_total 2"));
        assert!(prom.contains("antelope_p2p_peer_blocks_unlinkable_dropped_total 1"));
        assert!(prom.contains("antelope_p2p_peer_blocks_header_rejected_total 1"));

        // PRR-046 off-writer vote verification counters.
        registry.record_vote_verified();
        registry.record_vote_below_lib();
        registry.record_vote_below_lib();
        registry.record_vote_far_ahead();
        registry.record_vote_rejected();
        registry.record_vote_max_exceeded();
        registry.record_votes_early_dropped(7);
        registry.set_vote_gauges(3, 5);
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_p2p_votes_verified_total counter"));
        assert!(prom.contains("antelope_p2p_votes_verified_total 1"));
        assert!(prom.contains("antelope_p2p_votes_dropped_below_lib_total 2"));
        assert!(prom.contains("antelope_p2p_votes_dropped_far_ahead_total 1"));
        assert!(prom.contains("antelope_p2p_votes_rejected_invalid_total 1"));
        assert!(prom.contains("antelope_p2p_votes_max_exceeded_total 1"));
        assert!(prom.contains("antelope_p2p_votes_early_dropped_total 7"));
        assert!(prom.contains("# TYPE antelope_p2p_vote_verify_queue gauge"));
        assert!(prom.contains("antelope_p2p_vote_verify_queue 3"));
        assert!(prom.contains("antelope_p2p_votes_early_buffered 5"));

        // PRR-046 vote pool size and relay/disabled drops; PRR-047 receipts-mismatch skips.
        registry.set_vote_threads(4);
        registry.record_vote_relay_suppressed_syncing();
        registry.record_vote_dropped_disabled();
        registry.record_vote_dropped_disabled();
        registry.record_pq_vote_dropped();
        registry.record_pq_vote_dropped();
        registry.record_pq_vote_dropped();
        registry.record_bp_preauth_refused();
        registry.record_bp_preauth_refused();
        registry.record_prerecover_mroot_mismatch_skip();
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_p2p_vote_threads gauge"));
        assert!(prom.contains("antelope_p2p_vote_threads 4"));
        assert!(prom.contains("antelope_p2p_votes_relay_suppressed_syncing_total 1"));
        assert!(prom.contains("antelope_p2p_votes_dropped_disabled_total 2"));
        assert!(prom.contains("# TYPE antelope_p2p_pq_votes_dropped_total counter"));
        assert!(prom.contains("antelope_p2p_pq_votes_dropped_total 3"));
        assert!(prom.contains("# TYPE antelope_p2p_bp_preauth_refused_total counter"));
        assert!(prom.contains("antelope_p2p_bp_preauth_refused_total 2"));
        assert!(
            prom.contains(
                "# TYPE antelope_p2p_prerecover_block_mroot_mismatch_skips_total counter"
            )
        );
        assert!(prom.contains("antelope_p2p_prerecover_block_mroot_mismatch_skips_total 1"));

        // PRR-050 / PRR-051 decode, encoding, execution and transaction-budget counters.
        registry.record_peer_block_execution_rejected();
        registry.record_outbound_block_decode();
        registry.record_outbound_block_decode();
        registry.record_noncanonical_block_frame();
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_p2p_peer_blocks_execution_rejected_total counter"));
        assert!(prom.contains("antelope_p2p_peer_blocks_execution_rejected_total 1"));
        assert!(prom.contains("antelope_p2p_outbound_block_decodes_total 2"));
        assert!(prom.contains("antelope_p2p_noncanonical_block_frames_total 1"));
        assert!(prom.contains("antelope_p2p_inbound_tx_dropped_total 0"));
    }

    #[test]
    fn prr065_prometheus_exports_deep_api_floor_and_continuity_aborts() {
        let hub = TelemetryHub::new(test_init());
        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        snap.deep_api = Some(DeepApiStatsSnapshot {
            lagged_disconnects: 5,
            continuity_aborts: 2,
            archive_floor_block: 1_234,
            ..DeepApiStatsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_deep_api_lagged_disconnects_total 5"));
        assert!(prom.contains("# TYPE antelope_deep_api_continuity_aborts_total counter"));
        assert!(prom.contains("antelope_deep_api_continuity_aborts_total 2"));
        assert!(prom.contains("# TYPE antelope_deep_api_archive_floor_block gauge"));
        assert!(prom.contains("antelope_deep_api_archive_floor_block 1234"));
    }

    #[test]
    fn prr066_prometheus_exports_deep_api_byte_budget_and_scan_metrics() {
        let hub = TelemetryHub::new(test_init());
        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        snap.deep_api = Some(DeepApiStatsSnapshot {
            buffered_bytes: 1_024,
            buffered_bytes_high_water: 8_192,
            client_buffered_bytes_high_water: 4_096,
            scan_bytes_total: 77,
            scan_pages_truncated_total: 3,
            scan_denied_total: 2,
            busy_rejections_total: 1,
            ..DeepApiStatsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("# TYPE antelope_deep_api_buffered_bytes gauge"));
        assert!(prom.contains("antelope_deep_api_buffered_bytes 1024"));
        assert!(prom.contains("antelope_deep_api_buffered_bytes_high_water 8192"));
        assert!(prom.contains("antelope_deep_api_client_buffered_bytes_high_water 4096"));
        assert!(prom.contains("# TYPE antelope_deep_api_scan_bytes_total counter"));
        assert!(prom.contains("antelope_deep_api_scan_bytes_total 77"));
        assert!(prom.contains("antelope_deep_api_scan_pages_truncated_total 3"));
        assert!(prom.contains("antelope_deep_api_scan_denied_total 2"));
        assert!(prom.contains("antelope_deep_api_busy_rejections_total 1"));
    }

    #[test]
    fn prr080_prometheus_exports_wormdb_gap_latch_and_drop_reasons() {
        let hub = TelemetryHub::new(test_init());
        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        snap.wormdb = Some(WormDbSinkStatsSnapshot {
            events_dropped: 9,
            queued_bytes: 4_096,
            drops: crate::wormwire::WormDbDropCounts {
                queue_full: 1,
                gap_halted: 8,
                ..crate::wormwire::WormDbDropCounts::default()
            },
            gap_latched: true,
            gap_halted: true,
            gap_first_missing_block: 777,
            gaps_total: 2,
            ..WormDbSinkStatsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        // The unlabeled total stays the only series of its family, so a `sum()` over the bare
        // name keeps matching the real drop count.
        assert!(prom.contains("antelope_wormdb_events_dropped_total 9\n"));
        assert!(!prom.contains("antelope_wormdb_events_dropped_total{"));
        let total_series = prom
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter(|l| l.split([' ', '{']).next() == Some("antelope_wormdb_events_dropped_total"))
            .count();
        assert_eq!(total_series, 1);
        // The per-reason breakdown is a separate counter family.
        assert!(prom.contains("# TYPE antelope_wormdb_events_dropped_by_reason_total counter"));
        assert!(
            prom.contains(
                "antelope_wormdb_events_dropped_by_reason_total{reason=\"queue_full\"} 1\n"
            )
        );
        assert!(
            prom.contains(
                "antelope_wormdb_events_dropped_by_reason_total{reason=\"gap_halted\"} 8\n"
            )
        );
        assert!(prom.contains(
            "antelope_wormdb_events_dropped_by_reason_total{reason=\"queue_bytes\"} 0\n"
        ));
        for reason in WormDbDropReason::ALL {
            assert!(prom.contains(&format!(
                "antelope_wormdb_events_dropped_by_reason_total{{reason=\"{}\"}} ",
                reason.as_str()
            )));
        }
        assert!(prom.contains("# TYPE antelope_wormdb_gap_latched gauge"));
        assert!(prom.contains("antelope_wormdb_gap_latched 1"));
        assert!(prom.contains("antelope_wormdb_gap_first_missing_block 777"));
        assert!(prom.contains("# TYPE antelope_wormdb_gaps_total counter"));
        assert!(prom.contains("antelope_wormdb_gaps_total 2"));
        assert!(prom.contains("antelope_wormdb_queued_bytes 4096"));

        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(quiet.contains("antelope_wormdb_gap_latched 0"));
    }

    #[test]
    fn prr079_prometheus_exports_wormdb_undo_journal_and_deep_restore_metrics() {
        let hub = TelemetryHub::new(test_init());
        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(quiet.contains("antelope_wormdb_undo_records 0"));
        assert!(quiet.contains("antelope_deep_api_revert_restore_rows_total 0"));

        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        snap.wormdb = Some(WormDbSinkStatsSnapshot {
            reverts_pushed: 3,
            revert_rows_restored: 11,
            undo_commands_sent: 42,
            undo_records: 5,
            undo_journal_bytes: 4096,
            undo_journal_peak_bytes: 8192,
            undo_journal_evictions: 7,
            startup_unwound_blocks: 2,
            ..WormDbSinkStatsSnapshot::default()
        });
        snap.deep_api = Some(DeepApiStatsSnapshot {
            revert_restore_rows_total: 9,
            ..DeepApiStatsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("# TYPE antelope_wormdb_reverts_pushed_total counter"));
        assert!(prom.contains("antelope_wormdb_reverts_pushed_total 3"));
        assert!(prom.contains("antelope_wormdb_revert_rows_restored_total 11"));
        assert!(prom.contains("# TYPE antelope_wormdb_undo_commands_total counter"));
        assert!(prom.contains("antelope_wormdb_undo_commands_total 42"));
        assert!(prom.contains("# TYPE antelope_wormdb_undo_records gauge"));
        assert!(prom.contains("antelope_wormdb_undo_records 5"));
        assert!(
            prom.contains("# HELP antelope_wormdb_undo_records Undo records (<prefix>undo:{n})")
        );
        assert!(prom.contains("antelope_wormdb_startup_unwound_blocks_total 2"));
        assert!(prom.contains("# TYPE antelope_wormdb_undo_journal_bytes gauge"));
        assert!(prom.contains("antelope_wormdb_undo_journal_bytes 4096"));
        assert!(prom.contains("# TYPE antelope_wormdb_undo_journal_peak_bytes gauge"));
        assert!(prom.contains("antelope_wormdb_undo_journal_peak_bytes 8192"));
        assert!(prom.contains("# TYPE antelope_wormdb_undo_journal_evictions_total counter"));
        assert!(prom.contains("antelope_wormdb_undo_journal_evictions_total 7"));
        assert!(prom.contains("# TYPE antelope_deep_api_revert_restore_rows_total counter"));
        assert!(prom.contains("antelope_deep_api_revert_restore_rows_total 9"));
    }

    #[test]
    fn prr069_prometheus_exports_vote_failures_by_kind_and_ungated_fast_forwards() {
        let hub = TelemetryHub::new(test_init());
        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(quiet.contains("# TYPE antelope_finalizer_vote_failures_total counter"));
        assert!(quiet.contains("antelope_finalizer_vote_failures_total{kind=\"gate\"} 0"));
        assert!(quiet.contains("antelope_ha_fsi_fast_forward_total{mode=\"ungated\"} 0"));

        hub.record_vote_failure("gate");
        hub.record_vote_failure("gate");
        hub.record_vote_failure("quorum_timeout");
        hub.record_vote_failure("cosign_timeout");
        hub.record_vote_failure("monotonicity");
        hub.record_vote_failure("something else");
        hub.record_ha_fsi_fast_forward();
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_finalizer_vote_failures_total{kind=\"gate\"} 2"));
        assert!(prom.contains("antelope_finalizer_vote_failures_total{kind=\"quorum_timeout\"} 1"));
        assert!(prom.contains("antelope_finalizer_vote_failures_total{kind=\"cosign_timeout\"} 1"));
        assert!(prom.contains("antelope_finalizer_vote_failures_total{kind=\"monotonicity\"} 1"));
        assert!(prom.contains("antelope_finalizer_vote_failures_total{kind=\"io\"} 1"));
        assert!(prom.contains("antelope_ha_fsi_fast_forward_total{mode=\"ungated\"} 1"));
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["savanna_votes"]["vote_failures"]["gate"], 2);
        assert_eq!(json["savanna_votes"]["ha_fsi_ungated_fast_forwards"], 1);
    }

    #[test]
    fn prr069_prometheus_exports_finalizer_worker_queue_drops_and_latency() {
        let hub = TelemetryHub::new(test_init());
        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(quiet.contains("# TYPE antelope_finalizer_vote_jobs_dropped_total counter"));
        assert!(quiet.contains("antelope_finalizer_vote_jobs_dropped_total 0"));
        assert!(quiet.contains("# TYPE antelope_finalizer_vote_queue gauge"));
        assert!(quiet.contains("# TYPE antelope_finalizer_vote_latency_ms gauge"));

        hub.record_finalizer_vote_jobs_dropped(2);
        hub.record_finalizer_vote_jobs_dropped(1);
        hub.set_finalizer_vote_queue(7);
        hub.record_finalizer_vote_latency(Duration::from_millis(42));
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_finalizer_vote_jobs_dropped_total 3"));
        assert!(prom.contains("antelope_finalizer_vote_queue 7"));
        assert!(prom.contains("antelope_finalizer_vote_latency_ms 42"));
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["savanna_votes"]["vote_jobs_dropped"], 3);
        assert_eq!(json["savanna_votes"]["vote_queue"], 7);
        assert_eq!(json["savanna_votes"]["last_vote_latency_ms"], 42);
    }

    #[test]
    fn prr067_prometheus_exports_ha_lease_safety_metrics() {
        let hub = TelemetryHub::new(test_init());
        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert!(!render_prometheus_metrics(&snap).contains("antelope_ha_signing_refused_total"));
        snap.ha_metrics = Some(HaMetricsSnapshot {
            enabled: true,
            lease_anchor_age_ms: 40,
            max_peer_rtt_ms: 7,
            quorum_loop_lag_ms: 3,
            safety_persist_latency_ms: 12,
            signing_refused_block: 2,
            signing_refused_vote: 1,
            signing_refused_threshold: 4,
            heartbeat_refused_not_sender: 5,
            heartbeat_refused_not_producer: 6,
            peer_lease_ttl_mismatch: 1,
            ..HaMetricsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        for line in [
            "antelope_ha_lease_anchor_age_ms 40",
            "antelope_ha_peer_rtt_max_ms 7",
            "antelope_ha_quorum_loop_lag_ms 3",
            "antelope_ha_safety_persist_latency_ms 12",
            "antelope_ha_peer_lease_ttl_mismatch 1",
            "# TYPE antelope_ha_signing_refused_total counter",
            "antelope_ha_signing_refused_total{kind=\"block\"} 2",
            "antelope_ha_signing_refused_total{kind=\"vote\"} 1",
            "antelope_ha_signing_refused_total{kind=\"threshold\"} 4",
            "antelope_ha_heartbeat_refused_total{reason=\"not_sender\"} 5",
            "antelope_ha_heartbeat_refused_total{reason=\"not_producer\"} 6",
        ] {
            assert!(prom.contains(line), "missing `{line}` in:\n{prom}");
        }
    }

    #[test]
    fn prr068_prometheus_exports_cosign_rejections_and_threshold_tolerance() {
        use crate::ha_mesh::{COSIGN_REJECT_REASONS, FSI_MERGE_REJECT_REASONS, ThresholdTolerance};
        let hub = TelemetryHub::new(test_init());
        let mut snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let mut cosign = [0u64; COSIGN_REJECT_REASONS];
        cosign[0] = 3; // non_leader
        cosign[3] = 2; // future_slot
        let mut merges = [0u64; FSI_MERGE_REJECT_REASONS];
        merges[1] = 4; // epoch
        snap.ha_metrics = Some(HaMetricsSnapshot {
            enabled: true,
            cosign_rejected: cosign,
            fsi_merge_rejected: merges,
            ..HaMetricsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        for line in [
            "# TYPE antelope_ha_cosign_rejected_total counter",
            "antelope_ha_cosign_rejected_total{reason=\"non_leader\"} 3",
            "antelope_ha_cosign_rejected_total{reason=\"future_slot\"} 2",
            "antelope_ha_cosign_rejected_total{reason=\"lock_order\"} 0",
            "antelope_ha_fsi_merge_rejected_total{reason=\"epoch\"} 4",
            "antelope_ha_fsi_merge_rejected_total{reason=\"malformed\"} 0",
        ] {
            assert!(
                prom.contains(line),
                "missing `{line}` in:
{prom}"
            );
        }
        assert!(!prom.contains("antelope_ha_threshold_compromise_tolerant"));

        snap.ha_metrics = Some(HaMetricsSnapshot {
            enabled: true,
            threshold_tolerance: Some(ThresholdTolerance::compute(3, 2, 0)),
            ..HaMetricsSnapshot::default()
        });
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_ha_threshold_compromise_tolerant 0"));
        assert!(prom.contains("antelope_ha_threshold_crash_tolerance 1"));
    }

    #[test]
    fn prr053_prometheus_exports_depth_alert_and_fork_tree_split() {
        let hub = TelemetryHub::new(test_init());
        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(quiet.contains("# TYPE antelope_reversible_depth_alert gauge"));
        assert!(quiet.contains("antelope_reversible_depth_alert 0"));
        assert!(quiet.contains("antelope_fork_tree_noncanonical_blocks 0"));

        hub.set_reversible_depth_alert(true);
        hub.set_fork_tree(ForkTreeView {
            canonical_blocks: 5_000,
            noncanonical_blocks: 12,
            noncanonical_bytes: 34_567,
            evicted_total: 8,
            rejected_total: 2,
        });
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert!(snap.reversible_depth_alert);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_reversible_depth_alert 1"));
        assert!(prom.contains("antelope_fork_tree_canonical_blocks 5000"));
        assert!(prom.contains("# TYPE antelope_fork_tree_noncanonical_blocks gauge"));
        assert!(prom.contains("antelope_fork_tree_noncanonical_blocks 12"));
        assert!(prom.contains("antelope_fork_tree_noncanonical_bytes 34567"));
        assert!(prom.contains("# TYPE antelope_fork_tree_evicted_total counter"));
        assert!(prom.contains("antelope_fork_tree_evicted_total 8"));
        assert!(prom.contains("antelope_fork_tree_rejected_total 2"));
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"reversible_depth_alert\":true"));
        assert!(json.contains("\"noncanonical_blocks\":12"));
    }

    #[test]
    fn prr052_prometheus_exports_reversible_depth_wal_spill_and_production_pause() {
        let hub = TelemetryHub::new(test_init());
        hub.record_block(BlockTelemetryInput {
            block_num: 1_500,
            block_id: Checksum256::from_bytes([7u8; 32]),
            producer: "bp1".to_owned(),
            slot: BlockSlot::new(1_500),
            lib_num: 100,
            transactions: 0,
            actions: 1,
            qc_verified: false,
            strong_qc: false,
            finalizer_policy_gen: 1,
            reversible_depth: 1_400,
            raw_bytes: 128,
            profile: BlockExecutionProfile::default(),
            wasm_cache: WasmCacheStats::default(),
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            spilled_blocks: 1_144,
            fork_db_entries: 1_400,
            mempool_len: 0,
            mempool_bytes: 0,
            produced_locally: false,
            action_samples: Vec::new(),
        });
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1_500);
        assert!(!snap.production_paused_max_reversible);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("# TYPE antelope_reversible_blocks gauge"));
        assert!(prom.contains("antelope_reversible_blocks 1400"));
        assert!(prom.contains("# TYPE antelope_reversible_blocks_spilled_to_wal gauge"));
        assert!(prom.contains("antelope_reversible_blocks_spilled_to_wal 1144"));
        assert!(prom.contains("antelope_production_paused_max_reversible_blocks 0"));

        hub.set_production_paused_max_reversible(true);
        let paused = hub.snapshot_at_unix_ms(0, 0, 1, 1_500);
        assert!(paused.production_paused_max_reversible);
        assert!(
            render_prometheus_metrics(&paused)
                .contains("antelope_production_paused_max_reversible_blocks 1")
        );
        let json = serde_json::to_string(&paused).unwrap();
        assert!(json.contains("\"production_paused_max_reversible\":true"));
    }

    #[test]
    fn prr087_producer_onblock_failures_are_counted_and_exported() {
        let hub = TelemetryHub::new(test_init());
        let quiet = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(quiet.producer_onblock_failures_total, 0);
        assert!(
            render_prometheus_metrics(&quiet)
                .contains("antelope_producer_onblock_failures_total 0")
        );

        hub.record_producer_onblock_failure();
        hub.record_producer_onblock_failure();
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(snap.producer_onblock_failures_total, 2);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("# TYPE antelope_producer_onblock_failures_total counter"));
        assert!(prom.contains("antelope_producer_onblock_failures_total 2"));
    }

    #[test]
    fn priority_lane_metrics_appear_once_enabled_and_count_outcomes() {
        let hub = TelemetryHub::new(test_init());
        let off = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(off.priority_lane, None);
        assert!(!render_prometheus_metrics(&off).contains("antelope_priority_lane_"));
        let off_json = serde_json::to_value(&off).unwrap();
        assert!(off_json.get("priority_lane").is_none(), "{off_json}");

        hub.set_priority_lane_rules(None);
        let unusable = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(unusable.contains("antelope_priority_lane_rules -1"));

        hub.set_priority_lane_rules(Some(3));
        let lane = antelope_chain::PriorityLaneOutcome {
            candidates: 6,
            included: 3,
            demoted: 2,
            deferred: 1,
            cpu_us: 1_500,
            stopped_trx_ids: vec![antelope_primitives::Checksum256::ZERO],
            ..Default::default()
        };
        hub.record_priority_lane(&lane);
        hub.record_priority_lane(&lane);
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(snap.priority_lane.map(|l| l.included_total), Some(6));
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_priority_lane_rules 3"));
        assert!(prom.contains("antelope_priority_lane_blocks_total 2"));
        assert!(prom.contains("antelope_priority_lane_trxs_total{outcome=\"included\"} 6"));
        assert!(prom.contains("antelope_priority_lane_trxs_total{outcome=\"demoted\"} 4"));
        assert!(prom.contains("antelope_priority_lane_trxs_total{outcome=\"deferred\"} 2"));
        assert!(prom.contains("antelope_priority_lane_stopped_total 2"));
        assert!(prom.contains("antelope_priority_lane_cpu_us_total 3000"));
    }

    #[test]
    fn prr043_production_timing_metrics_are_recorded_and_exported() {
        let hub = TelemetryHub::new(test_init());
        let quiet = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        for line in [
            "antelope_producer_writer_queue_wait_us 0",
            "antelope_producer_writer_queue_wait_max_us 0",
            "antelope_produced_blocks_past_deadline_total 0",
            "antelope_produced_block_lead_ms 0",
            "antelope_deferred_fork_switches_total 0",
        ] {
            assert!(quiet.contains(line), "missing {line}");
        }

        hub.record_producer_writer_queue_wait(7_000);
        hub.record_producer_writer_queue_wait(250);
        assert_eq!(hub.producer_writer_queue_wait_us(), 250);
        hub.record_produced_block_timing(437, false);
        hub.record_produced_block_timing(-12, true);
        hub.record_deferred_fork_switch();
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(snap.producer_writer_queue_wait_us, 250);
        assert_eq!(snap.producer_writer_queue_wait_max_us, 7_000);
        assert_eq!(snap.produced_blocks_past_deadline_total, 1);
        assert_eq!(snap.produced_block_lead_ms, -12);
        assert_eq!(snap.deferred_fork_switches_total, 1);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("# TYPE antelope_producer_writer_queue_wait_us gauge"));
        assert!(prom.contains("antelope_producer_writer_queue_wait_us 250"));
        assert!(prom.contains("antelope_producer_writer_queue_wait_max_us 7000"));
        assert!(prom.contains("# TYPE antelope_produced_blocks_past_deadline_total counter"));
        assert!(prom.contains("antelope_produced_blocks_past_deadline_total 1"));
        assert!(prom.contains("antelope_produced_block_lead_ms -12"));
        assert!(prom.contains("# TYPE antelope_deferred_fork_switches_total counter"));
        assert!(prom.contains("antelope_deferred_fork_switches_total 1"));
    }

    #[test]
    fn prr042_production_gate_and_latch_gauges_are_exported() {
        let hub = TelemetryHub::new(test_init());
        let quiet = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(quiet.production_gate, None);
        assert!(!quiet.production_enabled);
        let prom = render_prometheus_metrics(&quiet);
        assert!(prom.contains("# TYPE antelope_production_gate gauge"));
        for reason in PRODUCTION_GATE_REASONS {
            assert!(prom.contains(&format!(
                "antelope_production_gate{{reason=\"{reason}\"}} 0"
            )));
        }
        assert!(prom.contains("# TYPE antelope_production_enabled gauge"));
        assert!(prom.contains("antelope_production_enabled 0"));

        hub.set_production_gate(Some("stale_not_enabled"));
        let gated = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(gated.production_gate, Some("stale_not_enabled"));
        let prom = render_prometheus_metrics(&gated);
        assert!(prom.contains("antelope_production_gate{reason=\"stale_not_enabled\"} 1"));
        assert!(prom.contains("antelope_production_gate{reason=\"paused\"} 0"));
        let json = serde_json::to_string(&gated).unwrap();
        assert!(json.contains("\"production_gate\":\"stale_not_enabled\""));

        hub.set_production_gate(None);
        hub.set_production_enabled(true);
        let live = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let prom = render_prometheus_metrics(&live);
        assert!(prom.contains("antelope_production_enabled 1"));
        assert!(!prom.contains("antelope_production_gate{reason=\"stale_not_enabled\"} 1"));
        assert!(
            serde_json::to_string(&live)
                .unwrap()
                .contains("\"production_enabled\":true")
        );
    }

    #[test]
    fn prr041_watermark_metrics_are_exported() {
        let hub = TelemetryHub::new(test_init());
        let quiet = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert!(quiet.producer_watermarks.is_empty());
        assert!(quiet.producer_watermark_skips.is_empty());
        let prom = render_prometheus_metrics(&quiet);
        assert!(prom.contains("# TYPE antelope_producer_watermark_slot gauge"));
        assert!(prom.contains("# TYPE antelope_producer_watermark_skips_total counter"));
        assert!(prom.contains("antelope_blocks_from_future_rejected_total 0"));
        assert!(prom.contains("antelope_producer_watermark_unrecorded_future_total 0"));

        hub.set_producer_watermarks(vec![ProducerWatermarkView {
            producer: "proda".to_owned(),
            block_num: 101,
            slot: 2_000,
            qc_claim_slot: 1_999,
        }]);
        hub.record_producer_watermark_skip("proda", "watermark");
        hub.record_producer_watermark_skip("proda", "watermark");
        hub.record_producer_watermark_skip("proda", "restart_ceiling");
        hub.record_block_from_future_rejected();
        hub.record_producer_watermark_unrecorded_future();
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(snap.producer_watermarks.len(), 1);
        assert_eq!(snap.producer_watermark_skips.len(), 2);
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_producer_watermark_slot{producer=\"proda\"} 2000"));
        assert!(prom.contains(
            "antelope_producer_watermark_skips_total{producer=\"proda\",reason=\"watermark\"} 2"
        ));
        assert!(prom.contains(
            "antelope_producer_watermark_skips_total{producer=\"proda\",reason=\"restart_ceiling\"} 1"
        ));
        assert!(prom.contains("antelope_blocks_from_future_rejected_total 1"));
        assert!(prom.contains("antelope_producer_watermark_unrecorded_future_total 1"));
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"producer_watermarks\":[{\"producer\":\"proda\""));
    }

    #[test]
    fn topology_peer_lag_tracks_current_connections_and_reserves_unknown() {
        let hub = TelemetryHub::new(test_init());
        hub.record_initial_head(
            100,
            Checksum256::ZERO,
            98,
            BlockSlot::new(100),
            "eosio".into(),
            1,
            2,
            0,
            0,
        );
        assert_eq!(hub.topology_peer_counts(), (0, u16::MAX));
        hub.peer_connected("one", 80, 70);
        assert_eq!(hub.topology_peer_counts(), (1, 0));
        hub.peer_connected("two", 105, 102);
        assert_eq!(hub.topology_peer_counts(), (2, 5));
        hub.peer_connected("three", u32::MAX, 0);
        assert_eq!(hub.topology_peer_counts(), (3, u16::MAX - 1));
        hub.peer_disconnected("three", None);
        hub.peer_disconnected("two", None);
        assert_eq!(hub.topology_peer_counts(), (1, 0));
    }

    #[test]
    fn prr042_max_connected_peer_head_still_reports_claimed_heads_for_display() {
        let hub = TelemetryHub::new(test_init());
        assert_eq!(hub.max_connected_peer_head(), 0);
        hub.peer_connected("peer1.example.org:9876", 105, 103);
        hub.peer_connected("peer2.example.org:9876", u32::MAX, 0);
        assert_eq!(hub.max_connected_peer_head(), u32::MAX);
        hub.peer_disconnected("peer2.example.org:9876", None);
        assert_eq!(hub.max_connected_peer_head(), 105);
    }

    #[test]
    fn prr054_committed_lib_is_reported_separately_from_consensus_lib() {
        let hub = TelemetryHub::new(test_init());
        hub.record_block(BlockTelemetryInput {
            block_num: 130,
            block_id: Checksum256::from_bytes([9u8; 32]),
            producer: "bp1".to_owned(),
            slot: BlockSlot::new(130),
            lib_num: 128,
            transactions: 0,
            actions: 1,
            qc_verified: true,
            strong_qc: true,
            finalizer_policy_gen: 1,
            reversible_depth: 5,
            raw_bytes: 128,
            profile: BlockExecutionProfile::default(),
            wasm_cache: WasmCacheStats::default(),
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            spilled_blocks: 0,
            fork_db_entries: 5,
            mempool_len: 0,
            mempool_bytes: 0,
            produced_locally: false,
            action_samples: Vec::new(),
        });
        hub.record_committed_lib(125);
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 130);
        assert_eq!(
            snap.lib_block_num, 128,
            "consensus LIB comes from the header state"
        );
        assert_eq!(snap.committed_lib_block_num, 125);
        assert_eq!(
            snap.finality_lag, 2,
            "finality lag stays head - consensus LIB"
        );
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_lib_block_num 128"));
        assert!(prom.contains("# TYPE antelope_committed_lib_block_num gauge"));
        assert!(prom.contains("antelope_committed_lib_block_num 125"));
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"committed_lib_block_num\":125"));
    }

    #[test]
    fn schedule_tracks_missing_producers_live_gaps_and_recovery() {
        let init = test_init();
        let timing = init.timing;
        let hub = TelemetryHub::new(init);
        hub.set_active_schedule(
            7,
            vec![
                "bp1".to_owned(),
                "bp2".to_owned(),
                "bp3".to_owned(),
                "bp4".to_owned(),
            ],
        );

        let mk_block = |block_num: u32, slot: u32, producer: &str| BlockTelemetryInput {
            block_num,
            block_id: Checksum256::from_bytes([block_num as u8; 32]),
            producer: producer.to_owned(),
            slot: BlockSlot::new(slot),
            lib_num: block_num.saturating_sub(2),
            transactions: 0,
            actions: 1,
            qc_verified: true,
            strong_qc: true,
            finalizer_policy_gen: 1,
            reversible_depth: 2,
            raw_bytes: 128,
            profile: BlockExecutionProfile::default(),
            wasm_cache: WasmCacheStats::default(),
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            spilled_blocks: 0,
            fork_db_entries: 2,
            mempool_len: 0,
            mempool_bytes: 0,
            produced_locally: false,
            action_samples: Vec::new(),
        };

        // Round 0 (slots 0..30): bp1 produces last slot 29; flush that active 1 Hz bucket.
        hub.record_block(mk_block(100, 29, "bp1"));
        let ts_slot_29 = timing.slot_to_timestamp_ms(BlockSlot::new(29)).unwrap() as u64;
        hub.sample_1hz_tick_at(ts_slot_29);

        // Next silent second mid-gap during bp2's round (slot 35 = 6 slots past slot 29, 0 blocks).
        let ts_slot_35 = timing.slot_to_timestamp_ms(BlockSlot::new(35)).unwrap() as u64;
        hub.sample_1hz_tick_at(ts_slot_35);
        let live_gap = hub.snapshot_at_unix_ms(ts_slot_35, 0, 1, 100);
        assert_eq!(
            live_gap.schedule.currently_missing_producer.as_deref(),
            Some("bp2")
        );
        assert_eq!(live_gap.schedule.missing_producers, vec!["bp2"]);
        assert_eq!(
            live_gap
                .timeseries
                .last()
                .and_then(|pt| pt.missed_producer.as_deref()),
            Some("bp2")
        );

        // bp2 (slots 30..60) AND bp3 (slots 60..90) both miss entirely; bp4 resumes at slot 90!
        hub.record_block(mk_block(101, 90, "bp4"));
        let ts_slot_90 = timing.slot_to_timestamp_ms(BlockSlot::new(90)).unwrap() as u64;
        let after_gap = hub.snapshot_at_unix_ms(ts_slot_90, 0, 1, 101);
        assert_eq!(after_gap.schedule.currently_missing_producer, None);
        assert_eq!(after_gap.schedule.missing_producers, vec!["bp2", "bp3"]);
        assert_eq!(after_gap.schedule.missing_count, 2);
        assert_eq!(after_gap.schedule.producers[1].missed_blocks, 30);
        assert_eq!(after_gap.schedule.producers[2].missed_blocks, 30);
        assert_eq!(after_gap.schedule.producers[3].status, "producing");

        let prom = render_prometheus_metrics(&after_gap);
        assert!(prom.contains("antelope_active_producers 4"));
        assert!(prom.contains("antelope_missing_producers 2"));
        assert!(prom.contains("antelope_producer_missed_blocks_total{producer=\"bp2\"} 30"));
        assert!(prom.contains("antelope_producer_missed_blocks_total{producer=\"bp3\"} 30"));

        // Next rotation: bp2 comes back online at slot 150 (round 5 = 5 % 4 == 1) -> recovers!
        hub.record_block(mk_block(102, 150, "bp2"));
        let ts_slot_150 = timing.slot_to_timestamp_ms(BlockSlot::new(150)).unwrap() as u64;
        let recovered = hub.snapshot_at_unix_ms(ts_slot_150, 0, 1, 102);
        assert_eq!(recovered.schedule.producers[1].status, "producing");
        assert!(
            !recovered
                .schedule
                .missing_producers
                .contains(&"bp2".to_owned())
        );
    }

    #[test]
    fn fork_switch_rollback_reverts_popped_block_and_counts_missed_handoff_slot() {
        let timing = TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 30,
        };
        let mut init = test_init();
        init.timing = timing;
        let hub = TelemetryHub::new(init);
        hub.set_active_schedule(19, vec!["bp1".into(), "bp2".into()]);

        let mk = |bn: u32, slot: u32, prod: &str, local: bool, salt: u8| BlockTelemetryInput {
            block_num: bn,
            block_id: Checksum256([salt; 32]),
            producer: prod.to_owned(),
            slot: BlockSlot::new(slot),
            lib_num: bn.saturating_sub(2),
            transactions: 0,
            actions: 1,
            qc_verified: true,
            strong_qc: true,
            finalizer_policy_gen: 1,
            reversible_depth: 2,
            raw_bytes: 200,
            profile: BlockExecutionProfile::default(),
            wasm_cache: WasmCacheStats::default(),
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            spilled_blocks: 0,
            fork_db_entries: 2,
            mempool_len: 0,
            mempool_bytes: 0,
            produced_locally: local,
            action_samples: Vec::new(),
        };

        // bp1 produces slots 28 (29th) and 29 (30th, locally)
        hub.record_block(mk(100, 28, "bp1", true, 0x11));
        hub.record_block(mk(101, 29, "bp1", true, 0x22));
        // Fork switch: bp2 forks over slot 29 at slot 30 (common ancestor = slot 28)
        hub.record_fork_switch_rollback(
            &[(
                Checksum256([0x22; 32]),
                "bp1".to_owned(),
                BlockSlot::new(29),
            )],
            Some(BlockSlot::new(28)),
        );
        hub.record_block(mk(101, 30, "bp2", false, 0x33));

        let ts = timing.slot_to_timestamp_ms(BlockSlot::new(30)).unwrap() as u64;
        let snap = hub.snapshot_at_unix_ms(ts, 0, 1, 101);
        assert_eq!(snap.total_blocks_produced, 1);
        assert_eq!(snap.schedule.producers[0].produced_blocks, 1);
        assert_eq!(snap.schedule.producers[0].missed_blocks, 1);
        assert_eq!(snap.schedule.producers[0].last_round_produced, 1);
        assert_eq!(snap.schedule.producers[0].last_round_missed, 1);
        assert!(
            !snap
                .recent_blocks
                .iter()
                .any(|b| b.block_id == Checksum256([0x22; 32]).to_string())
        );
    }

    #[test]
    fn monitor_samples_multi_segment_blocks_and_ship_bytes_in_snapshot_and_prometheus() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let blocks_dir = tmp.path().join("blocks");
        let blocks_retained = blocks_dir.join("retained");
        let spring_blocks = tmp.path().join("spring-blocks");
        let ship_dir = tmp.path().join("ship");
        let ship_retained = ship_dir.join("retained");
        let fork_db_path = tmp.path().join("fork_db.dat");

        fs::create_dir_all(&blocks_retained).unwrap();
        fs::create_dir_all(&spring_blocks).unwrap();
        fs::create_dir_all(&ship_retained).unwrap();

        // Write multi-segment blocks files (NativeV2 active + rotated + tip.wal + Hybrid RO Spring).
        fs::write(blocks_dir.join("blocks_active.zblk"), vec![1u8; 1_000]).unwrap();
        fs::write(blocks_dir.join("blocks_active.zidx"), vec![2u8; 160]).unwrap();
        fs::write(blocks_dir.join("blocks_tip.wal"), vec![3u8; 250]).unwrap();
        fs::write(
            blocks_retained.join("blocks-101-200.zblk"),
            vec![4u8; 2_000],
        )
        .unwrap();
        fs::write(blocks_retained.join("blocks-101-200.zidx"), vec![5u8; 320]).unwrap();
        fs::write(blocks_dir.join(".antelope.lock"), vec![0u8; 64]).unwrap();
        fs::write(blocks_dir.join("ignored.tmp"), vec![0u8; 999]).unwrap();
        // Hybrid manifest referencing RO Spring directory (auto-discovered & deduped).
        fs::write(
            blocks_dir.join("hybrid_cutoff.toml"),
            format!(
                "version = 1\nchain_id = \"{}\"\ncutoff_block = 100\ncutoff_block_id = \"{}\"\nspring_dir = {:?}\n",
                "00".repeat(32),
                "00".repeat(32),
                spring_blocks.to_string_lossy()
            ),
        )
        .unwrap();
        fs::write(spring_blocks.join("blocks-1-100.log"), vec![6u8; 4_000]).unwrap();
        fs::write(spring_blocks.join("blocks-1-100.index"), vec![7u8; 800]).unwrap();

        // Write multi-segment SHiP files (NativeV2 active + rotated + tip.wal + Spring catalog).
        fs::write(ship_dir.join("ship_active.zseg"), vec![8u8; 3_000]).unwrap();
        fs::write(ship_dir.join("ship_active.zidx"), vec![9u8; 192]).unwrap();
        fs::write(ship_dir.join("ship_tip.wal"), vec![10u8; 450]).unwrap();
        fs::write(ship_retained.join("ship-1-100.zseg"), vec![11u8; 5_000]).unwrap();
        fs::write(ship_retained.join("ship-1-100.zidx"), vec![12u8; 256]).unwrap();
        fs::write(
            ship_retained.join("trace_history-1-50.log"),
            vec![13u8; 700],
        )
        .unwrap();
        fs::write(
            ship_retained.join("trace_history-1-50.index"),
            vec![14u8; 400],
        )
        .unwrap();
        fs::write(ship_dir.join(".antelope.lock"), vec![0u8; 32]).unwrap();

        fs::write(&fork_db_path, vec![15u8; 512]).unwrap();

        let mut init = test_init();
        init.blocks_dir = blocks_dir;
        init.fork_db_path = fork_db_path;
        let hub = TelemetryHub::new(init);
        // Pass `spring_blocks` explicitly too to prove canonical-path deduplication avoids double-counting.
        hub.set_storage_dirs(Some(ship_dir), vec![spring_blocks], vec![]);
        hub.sample_1hz_tick();

        let snap = hub.snapshot(0, 1, 200);
        assert_eq!(snap.storage.block_log_bytes, 1_000 + 250 + 2_000 + 4_000);
        assert_eq!(snap.storage.block_index_bytes, 160 + 320 + 800);
        assert_eq!(snap.storage.ship_log_bytes, 3_000 + 450 + 5_000 + 700);
        assert_eq!(snap.storage.ship_index_bytes, 192 + 256 + 400);
        assert_eq!(snap.storage.fork_db_bytes, 512);

        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_storage_bytes{component=\"block_log\"} 7250"));
        assert!(prom.contains("antelope_storage_bytes{component=\"block_index\"} 1280"));
        assert!(prom.contains("antelope_storage_bytes{component=\"ship_log\"} 9150"));
        assert!(prom.contains("antelope_storage_bytes{component=\"ship_index\"} 848"));
        assert!(prom.contains("antelope_storage_bytes{component=\"fork_db\"} 512"));
    }

    /// PRR-062: `/healthz` reports 503 with the failure once a critical thread failed.
    #[tokio::test]
    async fn prr062_healthz_reports_503_after_critical_failure() {
        let hub = TelemetryHub::new(test_init());
        let cfg = MonitorConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: 4,
            stream_interval_ms: 250,
        };
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let bounds: BlockLogBoundsFn = Arc::new(|| (0, 0));
        let handle = MonitorServer::bind(cfg, Arc::clone(&hub), p2p_slot, bounds)
            .await
            .expect("bind monitor server");
        let addr = handle.local_addr();

        let ok = http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.ends_with("{\"ok\":true}"), "{ok}");

        hub.record_critical_failure(
            "antelope-ship-writer",
            "SHiP persistence failed at block #110: no space left on device",
        );
        hub.record_critical_failure("antelope-chain-writer", "later failure is ignored");
        let failed = http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            failed.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{failed}"
        );
        let (_, body) = failed.split_once("\r\n\r\n").expect("split headers");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("valid json");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["critical_failure"]["thread"], "antelope-ship-writer");
        assert_eq!(
            parsed["critical_failure"]["message"],
            "SHiP persistence failed at block #110: no space left on device"
        );
        handle.wait_stopped().await;
    }

    /// PRR-062: `antelope_critical_failure` is always exported; the `antelope_ship_*` series
    /// appear once a SHiP archive is attached.
    #[test]
    fn prr062_prometheus_exports_critical_failure_and_ship_writer_series() {
        let hub = TelemetryHub::new(test_init());
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_critical_failure gauge"));
        assert!(prom.contains("antelope_critical_failure 0"));
        assert!(!prom.contains("antelope_ship_head_block_num"));

        let archive = ShipArchive::new(Checksum256::from_bytes([0x11; 32]), 8, true, true, true);
        let tip = crate::ship_server::BlockPosition {
            block_num: 42,
            block_id: Checksum256::from_bytes([0x22; 32]),
        };
        archive.set_initial_head(tip, tip);
        hub.attach_ship_archive(archive);
        hub.record_critical_failure("antelope-ship-writer", "boom");
        let snap = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert_eq!(
            snap.critical_failure.as_ref().map(|f| f.thread.as_str()),
            Some("antelope-ship-writer")
        );
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("antelope_critical_failure 1"));
        assert!(prom.contains("# TYPE antelope_ship_head_block_num gauge"));
        assert!(prom.contains("antelope_ship_head_block_num 42"));
        assert!(prom.contains("antelope_ship_durable_block_num 0"));
        assert!(prom.contains("antelope_ship_writer_queue_depth 0"));
        assert!(prom.contains("# TYPE antelope_ship_write_failures_total counter"));
        assert!(prom.contains("antelope_ship_write_failures_total 0"));
        // PRR-081 read and background compaction series.
        assert!(prom.contains("# TYPE antelope_ship_read_errors_total counter"));
        assert!(prom.contains("antelope_ship_read_errors_total 0"));
        assert!(prom.contains("# TYPE antelope_ship_compaction_pending gauge"));
        assert!(prom.contains("antelope_ship_compaction_pending 0"));
        assert!(prom.contains("antelope_ship_compactions_total 0"));
        assert!(prom.contains("antelope_ship_compaction_failures_total 0"));
        assert!(prom.contains("# TYPE antelope_ship_compaction_last_duration_seconds gauge"));
        assert!(prom.contains("antelope_ship_compaction_last_duration_seconds 0"));
    }

    /// PRR-074 / SHIP-FRESH-STATE: the SHiP durability histogram, the commit cap lag and the
    /// missing chain_state base gauges are exported with the SHiP series.
    #[test]
    fn prr074_prometheus_exports_ship_durable_wait_histogram_and_cap_gauges() {
        let hub = TelemetryHub::new(test_init());
        let archive = ShipArchive::new(Checksum256::from_bytes([0x11; 32]), 8, true, true, true);
        archive.record_durable_wait(std::time::Duration::from_micros(800));
        archive.record_durable_wait(std::time::Duration::from_millis(30));
        archive.record_durable_wait(std::time::Duration::from_secs(20));
        archive.set_commit_cap_lag(7);
        archive.set_chain_state_missing_base(true);
        hub.attach_ship_archive(archive);
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_ship_durable_wait_seconds histogram"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_bucket{le=\"0.001\"} 1"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_bucket{le=\"0.025\"} 1"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_bucket{le=\"0.05\"} 2"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_bucket{le=\"10\"} 2"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_bucket{le=\"+Inf\"} 3"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_count 3"));
        assert!(prom.contains("antelope_ship_durable_wait_seconds_sum 20.0308"));
        assert!(prom.contains("# TYPE antelope_ship_cap_lag_blocks gauge"));
        assert!(prom.contains("antelope_ship_cap_lag_blocks 7"));
        assert!(prom.contains("antelope_ship_chain_state_missing_base 1"));
    }

    /// PRR-081 phase B: the SHiP session, in-flight read and read batch series are exported
    /// with the SHiP series.
    #[test]
    fn prr081_prometheus_exports_ship_session_read_series() {
        let hub = TelemetryHub::new(test_init());
        let archive = ShipArchive::new(Checksum256::from_bytes([0x11; 32]), 8, true, true, true);
        archive.record_read_batch(std::time::Duration::from_micros(300));
        archive.record_read_batch(std::time::Duration::from_millis(40));
        hub.attach_ship_archive(archive);
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("# TYPE antelope_ship_sessions gauge"));
        assert!(prom.contains("antelope_ship_sessions 0"));
        assert!(prom.contains("# TYPE antelope_ship_reads_inflight gauge"));
        assert!(prom.contains("antelope_ship_reads_inflight 0"));
        assert!(prom.contains("# TYPE antelope_ship_read_batch_seconds histogram"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_bucket{le=\"0.0005\"} 1"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_bucket{le=\"0.025\"} 1"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_bucket{le=\"0.05\"} 2"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_bucket{le=\"+Inf\"} 2"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_count 2"));
        assert!(prom.contains("antelope_ship_read_batch_seconds_sum 0.0403"));
    }
}

/// PRR-012: the writer's HTTP API queue is exported per lane on the Prometheus endpoint.
#[cfg(test)]
mod prr012_api_queue_metrics_tests {
    use super::tests::test_init;
    use super::*;
    use crate::api_queue::{ApiEnvelope, ApiJob, ApiLane, ApiQueue, ApiQueueCapacities, ApiSkip};
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    struct Job(ApiLane);

    impl ApiJob for Job {
        fn lane(&self) -> ApiLane {
            self.0
        }
        fn skip(self, _reason: ApiSkip) {}
    }

    fn envelope(lane: ApiLane, deadline: Instant) -> ApiEnvelope<Job> {
        ApiEnvelope::new(
            Job(lane),
            Instant::now(),
            deadline,
            Arc::new(AtomicBool::new(false)),
        )
    }

    #[test]
    fn prr012_prometheus_exports_api_queue_lanes() {
        let hub = TelemetryHub::new(test_init());
        let without = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(!without.contains("antelope_api_queue_depth"));

        let queue = ApiQueue::new(ApiQueueCapacities {
            txn: 1,
            query: 4,
            read_only: 1,
        });
        hub.attach_api_queue_metrics(queue.metrics());
        let later = Instant::now() + Duration::from_secs(60);
        let ring = || Ok(());
        queue.enqueue(envelope(ApiLane::Txn, later), ring).unwrap();
        assert!(queue.enqueue(envelope(ApiLane::Txn, later), ring).is_err());
        queue
            .enqueue(envelope(ApiLane::Query, later), ring)
            .unwrap();
        queue
            .enqueue(envelope(ApiLane::Query, Instant::now()), ring)
            .unwrap();
        queue
            .enqueue(envelope(ApiLane::Query, later), ring)
            .unwrap();
        // One query runs, the next has expired, one stays queued.
        assert!(queue.pop_live(ApiLane::Query, Instant::now()).is_some());
        let now = Instant::now() + Duration::from_millis(1);
        assert!(queue.pop_live(ApiLane::Query, now).is_some());
        queue.close();
        assert!(
            queue
                .enqueue(envelope(ApiLane::ReadOnly, later), ring)
                .is_err()
        );

        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom.contains("# TYPE antelope_api_queue_depth gauge"),
            "{prom}"
        );
        assert!(prom.contains("antelope_api_queue_depth{lane=\"query\"} 0"));
        assert!(prom.contains("# TYPE antelope_api_executed_total counter"));
        assert!(prom.contains("antelope_api_executed_total{lane=\"query\"} 2"));
        assert!(prom.contains("antelope_api_expired_total{lane=\"query\"} 1"));
        assert!(prom.contains("antelope_api_rejected_total{lane=\"txn\",reason=\"full\"} 1"));
        assert!(
            prom.contains("antelope_api_rejected_total{lane=\"read_only\",reason=\"closed\"} 1")
        );
    }
}

/// PRR-044: the account query index is exported on the Prometheus endpoint once attached.
#[cfg(test)]
mod prr044_account_query_index_metrics_tests {
    use super::tests::test_init;
    use super::*;
    use crate::account_query_index::AccountQueryIndex;
    use antelope_chain::AccountsByAuthorizersRequest;

    #[test]
    fn prr044_prometheus_exports_account_query_index() {
        let hub = TelemetryHub::new(test_init());
        let without = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(!without.contains("antelope_account_query_index"));

        let index = Arc::new(AccountQueryIndex::new());
        hub.attach_account_query_index(Arc::clone(&index));
        let req = AccountsByAuthorizersRequest {
            keys: vec![antelope_primitives::WirePublicKey::K1([2; 33])],
            ..AccountsByAuthorizersRequest::default()
        };
        assert!(index.query(&req).is_err());
        let backend = antelope_state::MemBackend::new();
        index.seed_once(&backend).expect("seed empty state");
        assert!(index.query(&req).is_ok());

        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom.contains("# TYPE antelope_account_query_index_ready gauge"),
            "{prom}"
        );
        assert!(prom.contains("antelope_account_query_index_ready 1"));
        assert!(prom.contains("antelope_account_query_index_entries 0"));
        assert!(prom.contains("antelope_account_query_index_block 0"));
        assert!(prom.contains("antelope_account_query_index_seeds_total 1"));
        assert!(prom.contains("antelope_account_query_index_stale_seeds_total 0"));
        assert!(prom.contains("antelope_http_account_queries_total{result=\"ok\"} 1"));
        assert!(prom.contains("antelope_http_account_queries_total{result=\"unavailable\"} 1"));
        index.record_hook_buffer(7);
        index.record_hook_buffer_dropped();
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(prom.contains("antelope_account_query_index_pending_changes 0"));
        assert!(prom.contains("antelope_account_query_index_hook_buffered_blocks 7"));
        assert!(prom.contains(
            "antelope_account_query_index_buffer_drops_total{buffer=\"reversible_write_sets\"} 1"
        ));
        assert!(prom.contains(
            "antelope_account_query_index_buffer_drops_total{buffer=\"pending_changes\"} 0"
        ));
    }
}

#[cfg(test)]
mod prr045_read_view_metrics_tests {
    use super::tests::test_init;
    use super::*;
    use crate::read_view::{ReadViewMetrics, ReadViewStatsSnapshot};

    #[test]
    fn prr045_prometheus_exports_read_view_series() {
        let hub = TelemetryHub::new(test_init());
        let without = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(!without.contains("antelope_read_view"));
        hub.attach_read_view_metrics(Arc::new(ReadViewMetrics::default()));
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom.contains("# TYPE antelope_read_view_in_use gauge"),
            "{prom}"
        );
        assert!(prom.contains("antelope_read_view_lag_blocks 0"), "{prom}");
        assert!(prom.contains("antelope_read_view_requests_total{result=\"ok\"} 0"));

        let mut out = String::new();
        render_read_view_metrics(
            &mut out,
            &ReadViewStatsSnapshot {
                in_use: 2,
                served: 9,
                unavailable: 1,
                deadline: 3,
                budget_stops: 1,
                last_block: 100,
            },
            103,
        );
        assert!(out.contains("antelope_read_view_in_use 2"), "{out}");
        assert!(out.contains("antelope_read_view_block 100"));
        assert!(out.contains("antelope_read_view_lag_blocks 3"));
        assert!(out.contains("antelope_read_view_budget_stops_total 1"));
        assert!(out.contains("antelope_read_view_requests_total{result=\"deadline\"} 3"));
        assert!(out.contains("antelope_read_view_requests_total{result=\"unavailable\"} 1"));
    }

    #[test]
    fn prometheus_exports_trx_retry_series() {
        let hub = TelemetryHub::new(test_init());
        let without = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(!without.contains("antelope_trx_retry"));

        let metrics = Arc::new(crate::trx_retry::TrxRetryMetrics::default());
        hub.attach_trx_retry_metrics(metrics);
        let prom = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom.contains("# TYPE antelope_trx_retry_tracked gauge"),
            "{prom}"
        );
        assert!(prom.contains("antelope_trx_retry_tracked 0"));
        assert!(prom.contains("antelope_trx_retry_estimated_bytes 0"));
        assert!(prom.contains("antelope_trx_retry_acked_total 0"));
        assert!(prom.contains("antelope_trx_retry_expired_total 0"));
        assert!(prom.contains("antelope_trx_retry_rebroadcasts_total 0"));
        assert!(prom.contains("antelope_trx_retry_rejected_total 0"));

        let mut out = String::new();
        render_trx_retry_metrics(
            &mut out,
            &crate::trx_retry::TrxRetryMetricsSnapshot {
                tracked: 3,
                estimated_bytes: 4096,
                acked_total: 10,
                expired_total: 2,
                rebroadcasts_total: 5,
                rejected_total: 1,
            },
        );
        assert!(out.contains("antelope_trx_retry_tracked 3"), "{out}");
        assert!(out.contains("antelope_trx_retry_estimated_bytes 4096"));
        assert!(out.contains("antelope_trx_retry_acked_total 10"));
        assert!(out.contains("antelope_trx_retry_expired_total 2"));
        assert!(out.contains("antelope_trx_retry_rebroadcasts_total 5"));
        assert!(out.contains("antelope_trx_retry_rejected_total 1"));
    }

    #[test]
    fn phase1_l1_hot_row_cache_metrics_and_snapshot_export() {
        use antelope_state::{
            CachedFinalizedBackend, FinalizedBackend, L1CacheConfig, MemBackend, StorageSlot,
            StorageWriteOp, encode_primary_row_key,
        };

        let hub = TelemetryHub::new(test_init());

        // When L1 cache is disabled (not attached), neither `/api/snapshot` nor `/metrics` emits it.
        let snap_off = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert!(snap_off.l1_cache.is_none());
        let json_off = serde_json::to_string(&snap_off).unwrap();
        assert!(!json_off.contains("l1_cache"));
        let prom_off = render_prometheus_metrics(&snap_off);
        assert!(!prom_off.contains("antelope_state_l1_"));

        // Attach a live L1 cache, exercise hits/misses/bypasses/invalidations, and verify all
        // 10 Prometheus series + `/api/snapshot` JSON payload.
        let cache = CachedFinalizedBackend::new(
            MemBackend::new(),
            L1CacheConfig::with_capacity_bytes(512 * 1024),
        );
        let stats_handle = cache.stats_handle();
        let (writer, reader) = cache.into_split_handles();
        hub.attach_l1_cache_stats(stats_handle);

        let key = encode_primary_row_key(1, 2, 3, 4).to_vec();
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: key.clone(),
                    value: b"row_v1".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert!(reader.get(StorageSlot::KeyValue, &key).unwrap().is_some()); // miss + admit
        assert!(reader.get(StorageSlot::KeyValue, &key).unwrap().is_some()); // hit
        assert!(reader.get(StorageSlot::Code, b"wasm").unwrap().is_none()); // slot_excluded bypass
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: key.clone(),
                    value: b"row_v2".to_vec(),
                }],
                None,
            )
            .unwrap();

        let snap_on = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let l1 = snap_on.l1_cache.as_ref().expect("l1_cache in snapshot");
        assert_eq!(l1.hits_total, 1);
        assert_eq!(l1.misses_total, 1);
        assert_eq!(l1.bypass_slot_excluded, 1);
        assert_eq!(l1.invalidations_put_update, 1);
        assert!(!l1.poisoned);
        let json_on = serde_json::to_string(&snap_on).unwrap();
        assert!(json_on.contains("\"l1_cache\""));

        let prom_on = render_prometheus_metrics(&snap_on);
        for metric in [
            "antelope_state_l1_hits_total{slot=\"key_value\"} 1",
            "antelope_state_l1_negative_hits_total{slot=\"key_value\"} 0",
            "antelope_state_l1_misses_total{slot=\"key_value\"} 1",
            "antelope_state_l1_bypasses_total{reason=\"slot_excluded\"} 1",
            "antelope_state_l1_evictions_total{queue=\"small\"} 0",
            "antelope_state_l1_invalidations_total{op=\"put_update\"} 1",
            "antelope_state_l1_resident_bytes ",
            "antelope_state_l1_capacity_bytes 524288",
            "antelope_state_l1_entries{kind=\"live\"} 1",
            "antelope_state_l1_poisoned 0",
        ] {
            assert!(
                prom_on.contains(metric),
                "missing metric `{metric}` in Prometheus output:\n{prom_on}"
            );
        }

        // Also verify `antelope_state_l1_poisoned 1` rendering when poisoned.
        let mut poisoned_stats = l1.clone();
        poisoned_stats.poisoned = true;
        let mut out = String::new();
        render_l1_cache_metrics(&mut out, &poisoned_stats);
        assert!(out.contains("antelope_state_l1_poisoned 1"), "{out}");
    }

    #[test]
    fn disk_guard_metrics_and_snapshot_export() {
        use crate::disk_guard::{DiskGuardMetrics, DiskGuardRole, DiskSpaceSnapshot};

        const GIB: u64 = 1024 * 1024 * 1024;
        let hub = TelemetryHub::new(test_init());

        // 1. When disk guard is disabled (not attached), neither JSON nor Prometheus emits it.
        let snap_off = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        assert!(snap_off.disk_guard.is_none());
        let json_off = serde_json::to_string(&snap_off).unwrap();
        assert!(!json_off.contains("disk_guard"));
        let prom_off = render_prometheus_metrics(&snap_off);
        assert!(!prom_off.contains("antelope_storage_disk_"));

        // 2. Attach metrics, populate mounts + probe error, and verify all 5 Prometheus series + JSON.
        let metrics = DiskGuardMetrics::new();
        metrics.update_mount(
            DiskGuardRole::DataDir,
            DiskSpaceSnapshot {
                total_bytes: 100 * GIB,
                available_bytes: 25 * GIB,
                reserved_bytes: 0,
                fs_id: Some(1),
            },
        );
        metrics.update_mount(
            DiskGuardRole::Blocks,
            DiskSpaceSnapshot {
                total_bytes: 200 * GIB,
                available_bytes: 100 * GIB,
                reserved_bytes: 0,
                fs_id: Some(2),
            },
        );
        metrics.record_probe_error(DiskGuardRole::Blocks);
        hub.attach_disk_guard_metrics(Arc::clone(&metrics));

        let snap_on = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let dg = snap_on
            .disk_guard
            .as_ref()
            .expect("disk_guard in MonitorSnapshot");
        assert!(!dg.tripped);
        assert!(dg.tripped_reason.is_none());
        assert!(!dg.degraded);
        assert!(dg.degraded_roles.is_empty());
        assert_eq!(dg.probe_errors_total, 1);
        assert_eq!(dg.mounts.len(), 2);

        let json_on = serde_json::to_string(&snap_on).unwrap();
        assert!(json_on.contains("\"disk_guard\""));
        assert!(json_on.contains("\"data_dir\""));
        assert!(json_on.contains("\"blocks\""));
        assert!(!json_on.contains("degraded_roles"));

        let prom_on = render_prometheus_metrics(&snap_on);
        for expected in [
            "antelope_storage_disk_used_pct{role=\"data_dir\"} 75.00",
            "antelope_storage_disk_used_pct{role=\"blocks\"} 50.00",
            &format!(
                "antelope_storage_disk_free_bytes{{role=\"data_dir\"}} {}",
                25 * GIB
            ),
            &format!(
                "antelope_storage_disk_free_bytes{{role=\"blocks\"}} {}",
                100 * GIB
            ),
            &format!(
                "antelope_storage_disk_total_bytes{{role=\"data_dir\"}} {}",
                100 * GIB
            ),
            &format!(
                "antelope_storage_disk_total_bytes{{role=\"blocks\"}} {}",
                200 * GIB
            ),
            "antelope_storage_disk_last_good_probe_age_secs{role=\"data_dir\"} ",
            "antelope_storage_disk_last_good_probe_age_secs{role=\"blocks\"} ",
            "antelope_storage_disk_consecutive_probe_errors{role=\"data_dir\"} 0",
            "antelope_storage_disk_consecutive_probe_errors{role=\"blocks\"} 1",
            "antelope_storage_disk_guard_tripped 0",
            "antelope_storage_disk_guard_degraded 0",
            "antelope_storage_disk_probe_errors_total 1",
        ] {
            assert!(
                prom_on.contains(expected),
                "missing `{expected}` in Prometheus output:\n{prom_on}"
            );
        }

        // 3. Verify `tripped = 0 -> 1` transition in both JSON and Prometheus output.
        metrics.record_trip("disk full on data_dir".to_owned());
        let snap_tripped = hub.snapshot_at_unix_ms(0, 0, 1, 1);
        let dg_tripped = snap_tripped.disk_guard.as_ref().unwrap();
        assert!(dg_tripped.tripped);
        assert_eq!(
            dg_tripped.tripped_reason.as_deref(),
            Some("disk full on data_dir")
        );
        let prom_tripped = render_prometheus_metrics(&snap_tripped);
        assert!(
            prom_tripped.contains("antelope_storage_disk_guard_tripped 1"),
            "{prom_tripped}"
        );
    }

    #[tokio::test]
    async fn disk_guard_degraded_healthz_prometheus_and_recovery() {
        use std::net::{IpAddr, Ipv4Addr};

        use super::tests::http_raw;
        use crate::disk_guard::{
            DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS, DiskGuardMetrics, DiskGuardRole,
            DiskGuardTarget, DiskSpaceSnapshot,
        };

        const GIB: u64 = 1024 * 1024 * 1024;
        let hub = TelemetryHub::new(test_init());
        let metrics = DiskGuardMetrics::new();
        metrics.register_targets(&[
            DiskGuardTarget {
                role: DiskGuardRole::DataDir,
                path: PathBuf::from("data"),
            },
            DiskGuardTarget {
                role: DiskGuardRole::SnapshotDir,
                path: PathBuf::from("snapshots"),
            },
        ]);
        metrics.update_mount(
            DiskGuardRole::DataDir,
            DiskSpaceSnapshot {
                total_bytes: 100 * GIB,
                available_bytes: 50 * GIB,
                reserved_bytes: 0,
                fs_id: Some(1),
            },
        );
        hub.attach_disk_guard_metrics(Arc::clone(&metrics));

        let cfg = MonitorConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: 4,
            stream_interval_ms: 250,
        };
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let bounds: BlockLogBoundsFn = Arc::new(|| (0, 0));
        let handle = MonitorServer::bind(cfg, Arc::clone(&hub), p2p_slot, bounds)
            .await
            .expect("bind monitor server");
        let addr = handle.local_addr();

        // 1. Below threshold (2 consecutive errors): /healthz stays exact 200 {"ok":true},
        //    Prometheus reports degraded=0 and consecutive_probe_errors=2 without fabricating
        //    capacity gauges for never-succeeded snapshot_dir.
        metrics.record_probe_error(DiskGuardRole::SnapshotDir);
        metrics.record_probe_error(DiskGuardRole::SnapshotDir);
        let ok_before = http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(ok_before.starts_with("HTTP/1.1 200 OK"), "{ok_before}");
        assert!(ok_before.ends_with("{\"ok\":true}"), "{ok_before}");

        let prom_before = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom_before.contains("antelope_storage_disk_guard_degraded 0"),
            "{prom_before}"
        );
        assert!(
            prom_before.contains(
                "antelope_storage_disk_consecutive_probe_errors{role=\"snapshot_dir\"} 2"
            ),
            "{prom_before}"
        );
        assert!(
            prom_before
                .contains("antelope_storage_disk_last_good_probe_age_secs{role=\"snapshot_dir\"} "),
            "{prom_before}"
        );
        assert!(
            !prom_before.contains("antelope_storage_disk_free_bytes{role=\"snapshot_dir\"}"),
            "never-succeeded mount must not emit fabricated 0 free_bytes:\n{prom_before}"
        );

        // 2. Hit threshold (3 consecutive errors): /healthz returns 200 with degraded=true & role,
        //    Prometheus emits degraded=1 and consecutive_probe_errors=3.
        assert_eq!(DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS, 3);
        metrics.record_probe_error(DiskGuardRole::SnapshotDir);
        let degraded_resp =
            http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            degraded_resp.starts_with("HTTP/1.1 200 OK"),
            "{degraded_resp}"
        );
        let (_, body) = degraded_resp.split_once("\r\n\r\n").expect("split headers");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("valid json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["degraded"], true);
        assert_eq!(
            parsed["disk_guard_degraded_roles"],
            serde_json::json!(["snapshot_dir"])
        );
        assert_eq!(
            parsed["degraded_reasons"],
            serde_json::json!(["disk-space-guard: consecutive probe errors on role=snapshot_dir"])
        );

        let prom_degraded = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom_degraded.contains("antelope_storage_disk_guard_degraded 1"),
            "{prom_degraded}"
        );
        assert!(
            prom_degraded.contains(
                "antelope_storage_disk_consecutive_probe_errors{role=\"snapshot_dir\"} 3"
            ),
            "{prom_degraded}"
        );
        assert!(
            prom_degraded
                .contains("antelope_storage_disk_consecutive_probe_errors{role=\"data_dir\"} 0"),
            "{prom_degraded}"
        );
        assert!(
            prom_degraded
                .contains("antelope_storage_disk_last_good_probe_age_secs{role=\"snapshot_dir\"} "),
            "{prom_degraded}"
        );

        // 3. Recovery: a successful probe clears degraded state and returns /healthz to {"ok":true}.
        metrics.update_mount(
            DiskGuardRole::SnapshotDir,
            DiskSpaceSnapshot {
                total_bytes: 200 * GIB,
                available_bytes: 150 * GIB,
                reserved_bytes: 0,
                fs_id: Some(2),
            },
        );
        let recovered_resp =
            http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            recovered_resp.starts_with("HTTP/1.1 200 OK"),
            "{recovered_resp}"
        );
        assert!(
            recovered_resp.ends_with("{\"ok\":true}"),
            "{recovered_resp}"
        );
        let prom_recovered = render_prometheus_metrics(&hub.snapshot_at_unix_ms(0, 0, 1, 1));
        assert!(
            prom_recovered.contains("antelope_storage_disk_guard_degraded 0"),
            "{prom_recovered}"
        );
        assert!(
            prom_recovered.contains(
                "antelope_storage_disk_consecutive_probe_errors{role=\"snapshot_dir\"} 0"
            ),
            "{prom_recovered}"
        );
        assert!(
            prom_recovered.contains("antelope_storage_disk_used_pct{role=\"snapshot_dir\"} 25.00"),
            "{prom_recovered}"
        );

        // 4. Critical failure takes precedence over degraded status and still returns 503.
        for _ in 0..DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS {
            metrics.record_probe_error(DiskGuardRole::SnapshotDir);
        }
        hub.record_critical_failure("disk-space-guard", "disk full on data_dir");
        let tripped_resp = http_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            tripped_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{tripped_resp}"
        );
        let (_, body) = tripped_resp.split_once("\r\n\r\n").expect("split headers");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("valid json");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["critical_failure"]["thread"], "disk-space-guard");

        handle.wait_stopped().await;
    }

    #[test]
    fn mldsa_shadow_prometheus_metrics_format() {
        let mut out = String::new();
        write_mldsa_shadow_metrics(&mut out, true, 42, 0, 3, 0);
        assert!(out.contains("# TYPE antelope_mldsa_shadow_worker_active gauge\n"));
        assert!(out.contains("antelope_mldsa_shadow_worker_active 1\n"));
        assert!(out.contains("# TYPE antelope_mldsa_shadow_checked_total counter\n"));
        assert!(out.contains("antelope_mldsa_shadow_checked_total 42\n"));
        assert!(out.contains("# TYPE antelope_mldsa_shadow_disagreements_total counter\n"));
        assert!(out.contains("antelope_mldsa_shadow_disagreements_total 0\n"));
        assert!(out.contains("# TYPE antelope_mldsa_shadow_dropped_total counter\n"));
        assert!(out.contains("antelope_mldsa_shadow_dropped_total 3\n"));
        assert!(out.contains("# TYPE antelope_mldsa_shadow_disconnected_total counter\n"));
        assert!(out.contains("antelope_mldsa_shadow_disconnected_total 0\n"));

        let mut inactive = String::new();
        write_mldsa_shadow_metrics(&mut inactive, false, 42, 1, 5, 7);
        assert!(inactive.contains("antelope_mldsa_shadow_worker_active 0\n"));
        assert!(inactive.contains("antelope_mldsa_shadow_disconnected_total 7\n"));
    }
}
