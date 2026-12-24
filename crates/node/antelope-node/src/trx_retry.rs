//! Spring-compatible in-memory transaction retry tracker (`POST /v1/chain/send_transaction2`
//! with `retry_trx = true`).
//!
//! Mirrors Spring `plugins/chain_plugin/trx_retry_db.cpp` while keeping strict Rust safety
//! bounds:
//! - Bounded by both total estimated memory (`max_storage_bytes`) and concurrently tracked
//!   transaction count (`max_tracked_transactions`, protecting HTTP connection/fd pools).
//! - Duplicate `tx_id` submissions are rejected immediately with `tx_duplicate` (`3040008`)
//!   rather than silently hanging the caller.
//! - Wall-clock expiry sweep (`wall_clock_expiry_grace`) protects held waiters from hanging
//!   indefinitely if finality (LIB) stalls.
//! - Zero `unsafe` code.

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use antelope_chain::TransactionTrace;
use antelope_primitives::{Checksum256, Name, TransactionStatus};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::oneshot;

use crate::http_api::{ApiError, SpringRpcError};
use crate::read_view::HttpReadMode;

/// Default storage budget in GiB for transaction retry (`0` = disabled).
pub const DEFAULT_TRX_RETRY_MAX_STORAGE_SIZE_GB: u64 = 0;

/// Maximum configurable storage budget in GiB (`1024` GiB = `1 TiB`), preventing `u64` byte
/// multiplication overflow and accidental runaway configs.
pub const MAX_TRX_RETRY_STORAGE_SIZE_GB: u64 = 1_024;

/// Default minimum interval in seconds between P2P re-broadcasts of unseen retry transactions
/// (Spring `transaction-retry-interval-sec`).
pub const DEFAULT_TRX_RETRY_INTERVAL_SEC: u32 = 20;

/// Minimum allowed retry interval in seconds (`2 * 10 s`, matching twice Spring's default
/// `p2p-dedup-cache-expire-time-sec` so remote Spring peers do not drop retried broadcasts).
pub const MIN_TRX_RETRY_INTERVAL_SEC: u32 = 20;

/// Default maximum allowed transaction expiration horizon in seconds for `retry_trx = true`
/// (Spring `transaction-retry-max-expiration-sec`).
pub const DEFAULT_TRX_RETRY_MAX_EXPIRATION_SEC: u32 = 120;

/// Default cap on simultaneously tracked retry transactions / held HTTP requests.
pub const DEFAULT_TRX_RETRY_MAX_WAITERS: usize = 1_024;

/// Default per-IP cap on simultaneously held HTTP retry waiters (`0` = disabled / bounded by
/// [`DEFAULT_TRX_RETRY_MAX_WAITERS`], safe behind reverse proxies where traffic shares proxy IPs).
pub const DEFAULT_TRX_RETRY_MAX_WAITERS_PER_IP: usize = 0;

/// Default wall-clock expiry grace past `expiration_sec` for unseen transactions when LIB stalls.
pub const DEFAULT_TRX_RETRY_WALL_CLOCK_EXPIRY_GRACE_SEC: u32 = 30;

/// Default finality-stall timeout in seconds for already-included transactions awaiting LIB or
/// `retry_trx_num_blocks` confirmations (`300 s`, comfortably exceeding Legacy DPoS ~165 s LIB
/// lag and large confirmation windows). Exceeding this emits HTTP `408` `deadline_exception`
/// (never `3040005 expired_tx_exception`).
pub const DEFAULT_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC: u32 = 300;

/// Minimum configurable `transaction_retry_included_stall_timeout_sec` when retry is enabled.
pub const MIN_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC: u32 = 30;

/// Fork-switch settle grace added before re-broadcasting a rolled-back transaction that was
/// already due for retry (matching Spring's `10 s` fork-switch settle grace).
const FORK_ROLLBACK_SETTLE_GRACE: Duration = Duration::from_secs(10);

/// Bytes per GiB (`2^30`).
const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;

/// System `eosio` account name (for defensive `eosio::onblock` exclusion).
const SYSTEM_EOSIO_ACCOUNT: Name = Name::from_raw(Name::encode_unchecked("eosio"));

/// Implicit `onblock` action name (for defensive `eosio::onblock` exclusion).
const SYSTEM_ONBLOCK_ACTION: Name = Name::from_raw(Name::encode_unchecked("onblock"));

/// Configuration for [`TrxRetryDb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrxRetryConfig {
    /// Hard memory budget in bytes (`0` = transaction retry disabled).
    pub max_storage_bytes: u64,
    /// Minimum interval between P2P re-broadcasts of unseen tracked transactions (default `20 s`).
    pub retry_interval: Duration,
    /// Maximum allowed transaction expiration ahead of current time (default `120 s`).
    pub max_expiration: Duration,
    /// Hard cap on concurrently tracked transactions / held HTTP waiters (default `1_024`).
    pub max_tracked_transactions: usize,
    /// Per-IP cap on concurrently held HTTP retry waiters (`0` = disabled / bounded by
    /// `max_tracked_transactions`, default `0`).
    pub max_waiters_per_ip: usize,
    /// Wall-clock grace period past transaction expiration for unseen transactions when LIB
    /// stalls (default `30 s`). Only unseen transactions (`included_block_num == None`) expire
    /// with `3040005 expired_tx_exception`.
    pub wall_clock_expiry_grace: Duration,
    /// Maximum time an already-included transaction waits for LIB or `retry_trx_num_blocks`
    /// confirmation before timing out with HTTP `408` `deadline_exception` (default `300 s`,
    /// never `3040005 expired_tx_exception`).
    pub included_stall_timeout: Duration,
}

impl Default for TrxRetryConfig {
    fn default() -> Self {
        Self {
            max_storage_bytes: 0,
            retry_interval: Duration::from_secs(u64::from(DEFAULT_TRX_RETRY_INTERVAL_SEC)),
            max_expiration: Duration::from_secs(u64::from(DEFAULT_TRX_RETRY_MAX_EXPIRATION_SEC)),
            max_tracked_transactions: DEFAULT_TRX_RETRY_MAX_WAITERS,
            max_waiters_per_ip: DEFAULT_TRX_RETRY_MAX_WAITERS_PER_IP,
            wall_clock_expiry_grace: Duration::from_secs(u64::from(
                DEFAULT_TRX_RETRY_WALL_CLOCK_EXPIRY_GRACE_SEC,
            )),
            included_stall_timeout: Duration::from_secs(u64::from(
                DEFAULT_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC,
            )),
        }
    }
}

impl TrxRetryConfig {
    /// Returns `true` when transaction retry tracking is enabled (`max_storage_bytes > 0`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.max_storage_bytes > 0
    }

    /// Resolves and validates `[http]` TOML/CLI retry settings against node role and read mode.
    ///
    /// Matching Spring, companion settings (`retry_interval_sec`, `max_expiration_sec`,
    /// `included_stall_timeout_sec`, `max_waiters`, `max_waiters_per_ip`) and node role /
    /// `read_mode` restrictions are enforced **only** when `max_storage_size_gb > 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve(
        max_storage_size_gb: u64,
        retry_interval_sec: u32,
        max_expiration_sec: u32,
        included_stall_timeout_sec: u32,
        max_waiters: usize,
        max_waiters_per_ip: usize,
        has_producers: bool,
        read_mode: HttpReadMode,
    ) -> Result<Self, String> {
        if max_storage_size_gb == 0 {
            return Ok(Self {
                max_storage_bytes: 0,
                retry_interval: Duration::from_secs(u64::from(retry_interval_sec)),
                max_expiration: Duration::from_secs(u64::from(max_expiration_sec)),
                max_tracked_transactions: max_waiters,
                max_waiters_per_ip,
                wall_clock_expiry_grace: Duration::from_secs(u64::from(
                    DEFAULT_TRX_RETRY_WALL_CLOCK_EXPIRY_GRACE_SEC,
                )),
                included_stall_timeout: Duration::from_secs(u64::from(included_stall_timeout_sec)),
            });
        }
        if retry_interval_sec < MIN_TRX_RETRY_INTERVAL_SEC {
            return Err(format!(
                "transaction_retry_interval_sec ({retry_interval_sec}) must be >= {MIN_TRX_RETRY_INTERVAL_SEC} \
                 (at least 2x Spring's default 10s p2p-dedup-cache-expire-time-sec)"
            ));
        }
        if max_expiration_sec <= retry_interval_sec {
            return Err(format!(
                "transaction_retry_max_expiration_sec ({max_expiration_sec}) must be > \
                 transaction_retry_interval_sec ({retry_interval_sec})"
            ));
        }
        if included_stall_timeout_sec < MIN_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC {
            return Err(format!(
                "transaction_retry_included_stall_timeout_sec ({included_stall_timeout_sec}) must be >= {MIN_TRX_RETRY_INCLUDED_STALL_TIMEOUT_SEC}"
            ));
        }
        if max_waiters == 0 {
            return Err("transaction_retry_max_waiters must be >= 1".to_owned());
        }
        if max_storage_size_gb > MAX_TRX_RETRY_STORAGE_SIZE_GB {
            return Err(format!(
                "transaction_retry_max_storage_size_gb ({max_storage_size_gb}) must be <= {MAX_TRX_RETRY_STORAGE_SIZE_GB}"
            ));
        }
        let max_storage_bytes = max_storage_size_gb
            .checked_mul(BYTES_PER_GIB)
            .ok_or_else(|| {
                format!(
                    "transaction_retry_max_storage_size_gb ({max_storage_size_gb}) overflows byte count"
                )
            })?;
        let cfg = Self {
            max_storage_bytes,
            retry_interval: Duration::from_secs(u64::from(retry_interval_sec)),
            max_expiration: Duration::from_secs(u64::from(max_expiration_sec)),
            max_tracked_transactions: max_waiters,
            max_waiters_per_ip,
            wall_clock_expiry_grace: Duration::from_secs(u64::from(
                DEFAULT_TRX_RETRY_WALL_CLOCK_EXPIRY_GRACE_SEC,
            )),
            included_stall_timeout: Duration::from_secs(u64::from(included_stall_timeout_sec)),
        };
        cfg.validate_runtime(has_producers, read_mode)?;
        Ok(cfg)
    }

    /// Validates an already-constructed [`TrxRetryConfig`] against node role and read mode.
    pub fn validate_runtime(
        &self,
        has_producers: bool,
        read_mode: HttpReadMode,
    ) -> Result<(), String> {
        if !self.is_enabled() {
            return Ok(());
        }
        if has_producers {
            return Err("Transaction retry not allowed on producer nodes".to_owned());
        }
        if read_mode == HttpReadMode::Irreversible {
            return Err("Transaction retry requires read_mode 'head' or 'speculative'".to_owned());
        }
        if self.retry_interval.is_zero() {
            return Err("transaction retry_interval must be > 0".to_owned());
        }
        if self.max_expiration <= self.retry_interval {
            return Err(format!(
                "transaction retry max_expiration ({:?}) must be > retry_interval ({:?})",
                self.max_expiration, self.retry_interval
            ));
        }
        if self.included_stall_timeout.is_zero() {
            return Err("transaction retry included_stall_timeout must be > 0".to_owned());
        }
        if self.max_tracked_transactions == 0 {
            return Err("transaction retry max_tracked_transactions must be >= 1".to_owned());
        }
        Ok(())
    }

    /// Computes the HTTP-layer last-resort safety wait timeout for a tracked transaction whose
    /// expiration is `expiration_sec` at wall-clock time `now_sec`.
    ///
    /// Covers both `expiration + wall_clock_expiry_grace` and late inclusion followed by a full
    /// `included_stall_timeout`, plus a 15 s cushion so [`TrxRetryDb`] is always the authoritative
    /// resolver while guaranteeing the async HTTP task can never hang.
    #[must_use]
    pub fn wait_timeout_for(&self, expiration_sec: u32, now_sec: u32) -> Duration {
        let until_exp = Duration::from_secs(u64::from(expiration_sec.saturating_sub(now_sec)));
        let unseen_ceiling = until_exp.saturating_add(self.wall_clock_expiry_grace);
        let included_ceiling = until_exp.saturating_add(self.included_stall_timeout);
        unseen_ceiling
            .max(included_ceiling)
            .saturating_add(Duration::from_secs(15))
    }
}

/// Point-in-time snapshot of [`TrxRetryDb`] telemetry exported via Prometheus `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TrxRetryMetricsSnapshot {
    /// Currently tracked retry transactions.
    pub tracked: usize,
    /// Current estimated in-memory footprint in bytes.
    pub estimated_bytes: usize,
    /// Cumulative tracked transactions acknowledged (`202`).
    pub acked_total: u64,
    /// Cumulative tracked transactions expired (via LIB timestamp or wall-clock stall guard).
    pub expired_total: u64,
    /// Cumulative P2P re-broadcasts triggered for unseen tracked transactions.
    pub rebroadcasts_total: u64,
    /// Cumulative retry submissions rejected before tracking (exp too far, duplicate, or limits).
    pub rejected_total: u64,
}

/// Lock-free atomic metrics mirror updated by [`TrxRetryDb`] on the chain writer and sampled
/// off-writer by [`crate::monitor::TelemetryHub`].
#[derive(Debug, Default)]
pub struct TrxRetryMetrics {
    tracked: AtomicUsize,
    estimated_bytes: AtomicUsize,
    acked_total: AtomicU64,
    expired_total: AtomicU64,
    rebroadcasts_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl TrxRetryMetrics {
    /// Returns a point-in-time [`TrxRetryMetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> TrxRetryMetricsSnapshot {
        TrxRetryMetricsSnapshot {
            tracked: self.tracked.load(Ordering::Relaxed),
            estimated_bytes: self.estimated_bytes.load(Ordering::Relaxed),
            acked_total: self.acked_total.load(Ordering::Relaxed),
            expired_total: self.expired_total.load(Ordering::Relaxed),
            rebroadcasts_total: self.rebroadcasts_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
        }
    }
}

struct TrackedRetryTx {
    tx_id: Checksum256,
    raw_packed_trx: Vec<u8>,
    expiration_sec: u32,
    num_blocks: Option<u16>,
    included_block_num: Option<u32>,
    included_at: Option<Instant>,
    serialized_response: Option<Value>,
    serialized_response_bytes: usize,
    last_try: Instant,
    waiter: Option<oneshot::Sender<Result<Value, ApiError>>>,
}

impl TrackedRetryTx {
    #[inline]
    fn base_bytes(raw_len: usize) -> usize {
        size_of::<Self>().saturating_add(raw_len)
    }

    #[inline]
    fn total_bytes(&self) -> usize {
        Self::base_bytes(self.raw_packed_trx.len()).saturating_add(self.serialized_response_bytes)
    }
}

/// Estimates heap + inline footprint of a `serde_json::Value` without allocating.
fn estimate_json_value_bytes(val: &Value) -> usize {
    match val {
        Value::Null | Value::Bool(_) => size_of::<Value>(),
        Value::Number(_) => size_of::<Value>().saturating_add(8),
        Value::String(s) => size_of::<Value>().saturating_add(s.len()),
        Value::Array(arr) => size_of::<Value>()
            .saturating_add(arr.iter().map(estimate_json_value_bytes).sum::<usize>()),
        Value::Object(map) => size_of::<Value>().saturating_add(
            map.iter()
                .map(|(k, v)| {
                    size_of::<String>()
                        .saturating_add(k.len())
                        .saturating_add(estimate_json_value_bytes(v))
                        .saturating_add(16)
                })
                .sum::<usize>(),
        ),
    }
}

/// Returns `true` when `trace` represents the implicit `eosio::onblock` system transaction.
fn is_onblock_trace(trace: &TransactionTrace) -> bool {
    trace.action_traces.len() == 1
        && trace.action_traces[0].act.account == SYSTEM_EOSIO_ACCOUNT
        && trace.action_traces[0].act.name == SYSTEM_ONBLOCK_ACTION
}

/// Returns `true` when `trace` is an eligible executed non-scheduled user transaction.
fn is_eligible_applied_trace(trace: &TransactionTrace) -> bool {
    !trace.scheduled
        && !is_onblock_trace(trace)
        && trace
            .receipt
            .as_ref()
            .is_some_and(|r| r.status == TransactionStatus::Executed)
}

/// Spring-compatible in-memory transaction retry database owned exclusively by the single
/// chain-writer thread.
pub struct TrxRetryDb {
    config: TrxRetryConfig,
    entries: HashMap<Checksum256, TrackedRetryTx>,
    estimated_bytes: usize,
    metrics: Arc<TrxRetryMetrics>,
}

impl TrxRetryDb {
    /// Creates a new [`TrxRetryDb`] with the given [`TrxRetryConfig`].
    #[must_use]
    pub fn new(config: TrxRetryConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            estimated_bytes: 0,
            metrics: Arc::new(TrxRetryMetrics::default()),
        }
    }

    /// Creates a disabled [`TrxRetryDb`] (`max_storage_bytes == 0`).
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(TrxRetryConfig::default())
    }

    /// Returns the active [`TrxRetryConfig`].
    #[must_use]
    pub const fn config(&self) -> TrxRetryConfig {
        self.config
    }

    /// Returns `true` when transaction retry tracking is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Returns `true` when no transactions are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of currently tracked transactions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns the exact running estimated memory usage in bytes.
    #[must_use]
    pub const fn estimated_bytes(&self) -> usize {
        self.estimated_bytes
    }

    /// Returns `true` if `tx_id` is currently tracked.
    #[must_use]
    pub fn contains(&self, tx_id: &Checksum256) -> bool {
        self.entries.contains_key(tx_id)
    }

    /// Returns a shared handle to the lock-free Prometheus metrics collector.
    #[must_use]
    pub fn metrics(&self) -> Arc<TrxRetryMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Returns a point-in-time [`TrxRetryMetricsSnapshot`].
    #[must_use]
    pub fn metrics_snapshot(&self) -> TrxRetryMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Computes Spring's maximum allowed transaction expiration in Unix seconds:
    /// `floor((now_us + max_expiration + 999_999 us) / 1_000_000)`.
    #[must_use]
    pub fn max_allowed_expiration_sec(&self, now_us: u64) -> u32 {
        let max_exp_us = u64::try_from(self.config.max_expiration.as_micros()).unwrap_or(u64::MAX);
        let total_us = now_us.saturating_add(max_exp_us).saturating_add(999_999);
        u32::try_from(total_us / 1_000_000).unwrap_or(u32::MAX)
    }

    /// Pre-execution admission check matching Spring's pre-checks before running a retryable
    /// transaction speculatively: verifies feature enablement, expiration ceiling, duplicate
    /// rejection, memory cap, and tracked-count cap.
    pub fn check_admissible(
        &self,
        tx_id: Checksum256,
        raw_packed_len: usize,
        expiration_sec: u32,
        now_us: u64,
    ) -> Result<(), ApiError> {
        if !self.is_enabled() {
            return Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
                "Transaction retry not enabled on node. transaction-retry-max-storage-size-gb is 0"
                    .into(),
            )));
        }
        let max_exp = self.max_allowed_expiration_sec(now_us);
        if expiration_sec > max_exp {
            self.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::Spring(SpringRpcError::TxExpTooFarException(
                format!(
                    "Transaction expiration {expiration_sec} exceeds maximum allowed retry expiration {max_exp}"
                ),
            )));
        }
        if self.entries.contains_key(&tx_id) {
            self.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::Spring(SpringRpcError::TxDuplicate(format!(
                "Transaction {tx_id} is already tracked for retry"
            ))));
        }
        if self.entries.len() >= self.config.max_tracked_transactions {
            self.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::Spring(SpringRpcError::TxResourceExhaustion(
                format!(
                    "Transaction retry tracked count limit ({}) reached",
                    self.config.max_tracked_transactions
                ),
            )));
        }
        let entry_bytes = TrackedRetryTx::base_bytes(raw_packed_len);
        let projected = (self.estimated_bytes as u64).saturating_add(entry_bytes as u64);
        if projected > self.config.max_storage_bytes {
            self.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::Spring(SpringRpcError::TxResourceExhaustion(
                format!(
                    "Transaction retry storage limit ({} bytes) exceeded (current {} + entry {})",
                    self.config.max_storage_bytes, self.estimated_bytes, entry_bytes
                ),
            )));
        }
        Ok(())
    }

    /// Tracks `tx_id` for block/LIB confirmation and periodic P2P re-broadcast, returning the
    /// oneshot receiver that resolves when the transaction is confirmed, expired, or cancelled.
    pub fn track_transaction(
        &mut self,
        tx_id: Checksum256,
        raw_packed_trx: Vec<u8>,
        expiration_sec: u32,
        num_blocks: Option<u16>,
        now_us: u64,
        now: Instant,
    ) -> Result<oneshot::Receiver<Result<Value, ApiError>>, ApiError> {
        self.check_admissible(tx_id, raw_packed_trx.len(), expiration_sec, now_us)?;
        let (tx, rx) = oneshot::channel();
        let entry = TrackedRetryTx {
            tx_id,
            raw_packed_trx,
            expiration_sec,
            num_blocks,
            included_block_num: None,
            included_at: None,
            serialized_response: None,
            serialized_response_bytes: 0,
            last_try: now,
            waiter: Some(tx),
        };
        self.estimated_bytes = self.estimated_bytes.saturating_add(entry.total_bytes());
        self.entries.insert(tx_id, entry);
        self.sync_gauges();
        Ok(rx)
    }

    /// Records executed user transactions from canonical block `block_num`, immediately
    /// formatting `{transaction_id, processed}` via `format_fn` while the block's ABI state is
    /// live.
    pub fn on_applied_block_transactions<F>(
        &mut self,
        block_num: u32,
        traces: &[TransactionTrace],
        now: Instant,
        mut format_fn: F,
    ) where
        F: FnMut(&TransactionTrace) -> Result<Value, ApiError>,
    {
        if self.entries.is_empty() {
            return;
        }
        let mut failed_ids: Vec<(Checksum256, ApiError)> = Vec::new();
        for trace in traces {
            if !is_eligible_applied_trace(trace) {
                continue;
            }
            let Some(entry) = self.entries.get_mut(&trace.id) else {
                continue;
            };
            match format_fn(trace) {
                Ok(val) => {
                    let resp_bytes = estimate_json_value_bytes(&val);
                    self.estimated_bytes = self
                        .estimated_bytes
                        .saturating_sub(entry.serialized_response_bytes)
                        .saturating_add(resp_bytes);
                    entry.serialized_response = Some(val);
                    entry.serialized_response_bytes = resp_bytes;
                    entry.included_block_num = Some(block_num);
                    entry.included_at = Some(now);
                }
                Err(err) => {
                    failed_ids.push((entry.tx_id, err));
                }
            }
        }
        for (tx_id, err) in failed_ids {
            if let Some(mut entry) = self.entries.remove(&tx_id) {
                self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
                if let Some(waiter) = entry.waiter.take() {
                    let _ = waiter.send(Err(err));
                }
            }
        }
        self.sync_gauges();
    }

    /// Resets every tracked transaction whose `included_block_num >= from_block_num` back to
    /// unseen after a fork switch rollback, releasing its cached response and applying Spring's
    /// `10 s` fork-switch settle grace if it was already due for re-broadcast.
    pub fn on_rollback_to(&mut self, from_block_num: u32, now: Instant) {
        if self.entries.is_empty() {
            return;
        }
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry
                .included_block_num
                .is_some_and(|b| b >= from_block_num)
            {
                changed = true;
                entry.included_block_num = None;
                entry.included_at = None;
                entry.serialized_response = None;
                self.estimated_bytes = self
                    .estimated_bytes
                    .saturating_sub(entry.serialized_response_bytes);
                entry.serialized_response_bytes = 0;
                if entry.last_try + self.config.retry_interval <= now {
                    // Preserve Spring's 10s fork-switch settle grace even if the transaction was
                    // included longer than `retry_interval` ago.
                    entry.last_try = match now.checked_sub(self.config.retry_interval) {
                        Some(due_base) => due_base + FORK_ROLLBACK_SETTLE_GRACE,
                        None => entry.last_try + FORK_ROLLBACK_SETTLE_GRACE,
                    };
                }
            }
        }
        if changed {
            self.sync_gauges();
        }
    }

    /// Processes canonical accepted block `block_num`:
    /// 1. Acknowledges and removes every tracked entry with `num_blocks == Some(n)` whose
    ///    `included_block_num + n <= block_num`.
    /// 2. Collects canonical `raw_packed_trx` bytes for every unseen entry whose
    ///    `last_try + retry_interval <= now`, updating `last_try = now`.
    pub fn on_accepted_block(&mut self, block_num: u32, now: Instant) -> Vec<Vec<u8>> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let ack_ids: Vec<Checksum256> = self
            .entries
            .values()
            .filter_map(|entry| {
                let included = entry.included_block_num?;
                let num_blocks = entry.num_blocks?;
                (included.saturating_add(u32::from(num_blocks)) <= block_num).then_some(entry.tx_id)
            })
            .collect();
        for tx_id in ack_ids {
            self.ack_and_remove(&tx_id);
        }

        let mut rebroadcasts = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.included_block_num.is_none()
                && entry.last_try + self.config.retry_interval <= now
            {
                entry.last_try = now;
                rebroadcasts.push(entry.raw_packed_trx.clone());
            }
        }
        if !rebroadcasts.is_empty() {
            self.metrics
                .rebroadcasts_total
                .fetch_add(rebroadcasts.len() as u64, Ordering::Relaxed);
        }
        self.sync_gauges();
        rebroadcasts
    }

    /// Processes LIB advancement (`lib_num`, `lib_timestamp_sec`):
    /// 1. Acknowledges and removes every tracked entry with `included_block_num <= Some(lib_num)`.
    /// 2. Expires and removes every remaining unseen entry with `expiration_sec <= lib_timestamp_sec`.
    pub fn on_irreversible_block(&mut self, lib_num: u32, lib_timestamp_sec: u32) {
        if self.entries.is_empty() {
            return;
        }
        let ack_ids: Vec<Checksum256> = self
            .entries
            .values()
            .filter_map(|entry| {
                entry
                    .included_block_num
                    .filter(|&b| b <= lib_num)
                    .map(|_| entry.tx_id)
            })
            .collect();
        for tx_id in ack_ids {
            self.ack_and_remove(&tx_id);
        }

        let expired_ids: Vec<Checksum256> = self
            .entries
            .values()
            .filter_map(|entry| {
                (entry.included_block_num.is_none() && entry.expiration_sec <= lib_timestamp_sec)
                    .then_some(entry.tx_id)
            })
            .collect();
        for tx_id in expired_ids {
            self.expire_and_remove(
                &tx_id,
                format!(
                    "Transaction {tx_id} expired before inclusion (lib_timestamp={lib_timestamp_sec})"
                ),
            );
        }
        self.sync_gauges();
    }

    /// Removes `tx_id` from tracking only if its waiter receiver is already closed, without
    /// incrementing `acked_total` or `expired_total`.
    ///
    /// Checking `is_closed()` prevents a stale `UntrackRetryTrx` queued by an earlier
    /// disconnected request from evicting a newer live waiter for the same `tx_id`.
    pub fn untrack(&mut self, tx_id: &Checksum256) -> bool {
        let is_closed = self
            .entries
            .get(tx_id)
            .is_some_and(|e| e.waiter.as_ref().is_none_or(oneshot::Sender::is_closed));
        if !is_closed {
            return false;
        }
        let Some(entry) = self.entries.remove(tx_id) else {
            return false;
        };
        self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
        self.sync_gauges();
        true
    }

    /// Removes any tracked entry whose HTTP waiter receiver has already been dropped, freeing
    /// memory and count slots promptly even if an explicit `UntrackRetryTrx` command was missed.
    pub fn prune_closed_waiters(&mut self) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let closed_ids: Vec<Checksum256> = self
            .entries
            .values()
            .filter_map(|entry| {
                entry
                    .waiter
                    .as_ref()
                    .is_none_or(oneshot::Sender::is_closed)
                    .then_some(entry.tx_id)
            })
            .collect();
        let count = closed_ids.len();
        for tx_id in closed_ids {
            if let Some(entry) = self.entries.remove(&tx_id) {
                self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
            }
        }
        if count > 0 {
            self.sync_gauges();
        }
        count
    }

    /// Wall-clock LIB-stall defense and closed-waiter cleanup:
    /// - First prunes any entry whose waiter receiver is already closed.
    /// - For **unseen** entries (`included_block_num.is_none()`): expires entries whose
    ///   `expiration_sec + wall_clock_expiry_grace <= now_sec` with `3040005 expired_tx_exception`.
    /// - For **already-included** entries (`included_block_num == Some(b)`): NEVER emits
    ///   `3040005 expired_tx_exception`; only times them out once
    ///   `included_at + included_stall_timeout <= now` with HTTP `408` `deadline_exception`
    ///   explicitly naming the reversible block `#b`.
    pub fn sweep_wall_clock_expired(&mut self, now_sec: u32, now: Instant) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let pruned = self.prune_closed_waiters();
        if self.entries.is_empty() {
            return pruned;
        }
        let grace_sec =
            u32::try_from(self.config.wall_clock_expiry_grace.as_secs()).unwrap_or(u32::MAX);
        let expired_unseen_ids: Vec<Checksum256> = self
            .entries
            .values()
            .filter_map(|entry| {
                (entry.included_block_num.is_none()
                    && entry.expiration_sec.saturating_add(grace_sec) <= now_sec)
                    .then_some(entry.tx_id)
            })
            .collect();
        let stalled_included: Vec<(Checksum256, u32)> = self
            .entries
            .values()
            .filter_map(|entry| {
                let block_num = entry.included_block_num?;
                let included_at = entry.included_at?;
                (now.saturating_duration_since(included_at) >= self.config.included_stall_timeout)
                    .then_some((entry.tx_id, block_num))
            })
            .collect();
        let count = expired_unseen_ids.len() + stalled_included.len();
        for tx_id in expired_unseen_ids {
            self.expire_and_remove(
                &tx_id,
                format!(
                    "Transaction {tx_id} expired past wall-clock grace (now={now_sec}, grace={grace_sec}s)"
                ),
            );
        }
        for (tx_id, block_num) in stalled_included {
            self.timeout_included_and_remove(
                &tx_id,
                format!(
                    "transaction {tx_id} included in reversible block #{block_num}, finality confirmation timed out after {:?}",
                    self.config.included_stall_timeout
                ),
            );
        }
        if count > 0 {
            self.sync_gauges();
        }
        pruned + count
    }

    /// Resolves all remaining waiters with HTTP `503` (`ServiceUnavailable`) during node shutdown
    /// so held HTTP tasks exit cleanly without hanging.
    pub fn fail_all_on_shutdown(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        for (_, mut entry) in self.entries.drain() {
            if let Some(waiter) = entry.waiter.take() {
                let _ = waiter.send(Err(ApiError::Spring(SpringRpcError::ServiceUnavailable(
                    "Node is shutting down".into(),
                ))));
            }
        }
        self.estimated_bytes = 0;
        self.sync_gauges();
    }

    fn ack_and_remove(&mut self, tx_id: &Checksum256) {
        let Some(mut entry) = self.entries.remove(tx_id) else {
            return;
        };
        self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
        self.metrics.acked_total.fetch_add(1, Ordering::Relaxed);
        if let Some(waiter) = entry.waiter.take() {
            let response = entry.serialized_response.unwrap_or_else(|| {
                serde_json::json!({
                    "transaction_id": tx_id.to_string(),
                    "processed": Value::Null,
                })
            });
            let _ = waiter.send(Ok(response));
        }
    }

    fn expire_and_remove(&mut self, tx_id: &Checksum256, detail: String) {
        let Some(mut entry) = self.entries.remove(tx_id) else {
            return;
        };
        self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
        self.metrics.expired_total.fetch_add(1, Ordering::Relaxed);
        if let Some(waiter) = entry.waiter.take() {
            let _ = waiter.send(Err(ApiError::Spring(SpringRpcError::ExpiredTxException(
                detail,
            ))));
        }
    }

    fn timeout_included_and_remove(&mut self, tx_id: &Checksum256, detail: String) {
        let Some(mut entry) = self.entries.remove(tx_id) else {
            return;
        };
        self.estimated_bytes = self.estimated_bytes.saturating_sub(entry.total_bytes());
        self.metrics.expired_total.fetch_add(1, Ordering::Relaxed);
        if let Some(waiter) = entry.waiter.take() {
            let _ = waiter.send(Err(ApiError::Timeout(detail)));
        }
    }

    fn sync_gauges(&self) {
        self.metrics
            .tracked
            .store(self.entries.len(), Ordering::Relaxed);
        self.metrics
            .estimated_bytes
            .store(self.estimated_bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use antelope_chain::ActionTrace;
    use antelope_primitives::{Action, BlockSlot, TransactionReceiptHeader, VarUint32};
    use serde_json::json;

    fn test_config() -> TrxRetryConfig {
        TrxRetryConfig {
            max_storage_bytes: 1024 * 1024,
            retry_interval: Duration::from_secs(20),
            max_expiration: Duration::from_secs(120),
            max_tracked_transactions: 16,
            max_waiters_per_ip: 8,
            wall_clock_expiry_grace: Duration::from_secs(30),
            included_stall_timeout: Duration::from_secs(300),
        }
    }

    fn tx_id_byte(b: u8) -> Checksum256 {
        Checksum256::from_bytes([b; 32])
    }

    fn make_trace(id: Checksum256, block_num: u32, status: TransactionStatus) -> TransactionTrace {
        let contract = Name::from_raw(Name::encode_unchecked("eosio.token"));
        let action = Name::from_raw(Name::encode_unchecked("transfer"));
        TransactionTrace {
            id,
            block_num,
            block_time: BlockSlot::new(block_num),
            receipt: Some(TransactionReceiptHeader {
                status,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(10),
            }),
            net_usage: 80,
            scheduled: false,
            action_traces: vec![ActionTrace {
                action_ordinal: 1,
                creator_action_ordinal: 0,
                closest_unnotified_ancestor_action_ordinal: 0,
                receipt: None,
                receipt_extension: None,
                receiver: contract,
                act: Action {
                    account: contract,
                    name: action,
                    authorization: Vec::new(),
                    data: vec![1, 2, 3],
                },
                context_free: false,
                elapsed_us: 10,
                executed_wasm: false,
                console: String::new(),
                trx_id: id,
                block_num,
                block_time: BlockSlot::new(block_num),
                account_ram_deltas: BTreeMap::new(),
                return_value: Vec::new(),
            }],
        }
    }

    fn assert_bytes_exact(db: &TrxRetryDb) {
        let sum: usize = db.entries.values().map(TrackedRetryTx::total_bytes).sum();
        assert_eq!(db.estimated_bytes(), sum);
        assert_eq!(db.metrics_snapshot().estimated_bytes, sum);
        assert_eq!(db.metrics_snapshot().tracked, db.len());
    }

    #[test]
    fn disabled_rejects_with_unsupported_feature() {
        let mut db = TrxRetryDb::disabled();
        assert!(!db.is_enabled());
        let err = db
            .track_transaction(
                tx_id_byte(1),
                vec![1, 2, 3],
                1_700_000_030,
                Some(0),
                1_700_000_000_000_000,
                Instant::now(),
            )
            .unwrap_err();
        match err.to_spring_rpc_error() {
            SpringRpcError::UnsupportedFeature(msg) => {
                assert!(msg.contains("transaction-retry-max-storage-size-gb is 0"));
            }
            other => panic!("expected UnsupportedFeature, got {other:?}"),
        }
    }

    #[test]
    fn config_resolve_enforces_spring_invariants() {
        // Producer node rejected when storage > 0.
        let err = TrxRetryConfig::resolve(1, 20, 120, 300, 1024, 64, true, HttpReadMode::Head)
            .unwrap_err();
        assert!(err.contains("producer"), "{err}");

        // Irreversible read_mode rejected when storage > 0.
        let err =
            TrxRetryConfig::resolve(1, 20, 120, 300, 1024, 64, false, HttpReadMode::Irreversible)
                .unwrap_err();
        assert!(err.contains("read_mode"), "{err}");

        // Interval < 20 rejected when storage > 0.
        let err = TrxRetryConfig::resolve(1, 19, 120, 300, 1024, 64, false, HttpReadMode::Head)
            .unwrap_err();
        assert!(err.contains("transaction_retry_interval_sec"), "{err}");

        // Max expiration <= interval rejected when storage > 0.
        let err = TrxRetryConfig::resolve(1, 20, 20, 300, 1024, 64, false, HttpReadMode::Head)
            .unwrap_err();
        assert!(
            err.contains("transaction_retry_max_expiration_sec"),
            "{err}"
        );

        // Included stall timeout < 30 rejected when storage > 0.
        let err = TrxRetryConfig::resolve(1, 20, 120, 29, 1024, 64, false, HttpReadMode::Head)
            .unwrap_err();
        assert!(
            err.contains("transaction_retry_included_stall_timeout_sec"),
            "{err}"
        );

        // max_waiters == 0 rejected when storage > 0.
        let err =
            TrxRetryConfig::resolve(1, 20, 120, 300, 0, 64, false, HttpReadMode::Head).unwrap_err();
        assert!(err.contains("transaction_retry_max_waiters"), "{err}");

        // Overflowing storage GB rejected.
        let err =
            TrxRetryConfig::resolve(u64::MAX, 20, 120, 300, 1024, 64, false, HttpReadMode::Head)
                .unwrap_err();
        assert!(
            err.contains("transaction_retry_max_storage_size_gb"),
            "{err}"
        );

        // Valid head and speculative configs succeed (including max_waiters_per_ip = 0 unlimited).
        let ok_head =
            TrxRetryConfig::resolve(1, 20, 120, 300, 1024, 0, false, HttpReadMode::Head).unwrap();
        assert!(ok_head.is_enabled());
        assert_eq!(ok_head.max_storage_bytes, BYTES_PER_GIB);
        assert_eq!(ok_head.max_waiters_per_ip, 0);
        let ok_spec =
            TrxRetryConfig::resolve(2, 25, 180, 420, 2048, 32, false, HttpReadMode::Speculative)
                .unwrap();
        assert_eq!(ok_spec.max_storage_bytes, 2 * BYTES_PER_GIB);
        assert_eq!(ok_spec.retry_interval, Duration::from_secs(25));
        assert_eq!(ok_spec.max_expiration, Duration::from_secs(180));
        assert_eq!(ok_spec.included_stall_timeout, Duration::from_secs(420));
        assert_eq!(ok_spec.max_tracked_transactions, 2048);
        assert_eq!(ok_spec.max_waiters_per_ip, 32);

        // Disabled (0 GB) skips companion validation and is allowed on producer/irreversible nodes.
        let disabled_prod =
            TrxRetryConfig::resolve(0, 10, 5, 1, 0, 0, true, HttpReadMode::Irreversible).unwrap();
        assert!(!disabled_prod.is_enabled());
    }

    #[test]
    fn max_allowed_expiration_matches_spring_rounding() {
        let db = TrxRetryDb::new(test_config());
        // Exact second: 1_700_000_000.000000 + 120s + 999_999us -> floor = 1_700_000_120.
        assert_eq!(
            db.max_allowed_expiration_sec(1_700_000_000_000_000),
            1_700_000_120
        );
        // 1 us past second: 1_700_000_000.000001 + 120s + 999_999us -> 1_700_000_121.
        assert_eq!(
            db.max_allowed_expiration_sec(1_700_000_000_000_001),
            1_700_000_121
        );
    }

    #[test]
    fn rejects_exp_too_far_duplicate_and_resource_limits() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut cfg = test_config();
        cfg.max_tracked_transactions = 2;
        let mut db = TrxRetryDb::new(cfg);

        // Expiration > now + 120s -> TxExpTooFarException (3040006).
        let err = db
            .track_transaction(
                tx_id_byte(1),
                vec![1; 64],
                1_700_000_121,
                Some(0),
                now_us,
                t0,
            )
            .unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_040_006);
        assert_eq!(err.to_spring_rpc_error().name(), "tx_exp_too_far_exception");

        // Exact boundary succeeds.
        let _rx1 = db
            .track_transaction(
                tx_id_byte(1),
                vec![1; 64],
                1_700_000_120,
                Some(0),
                now_us,
                t0,
            )
            .unwrap();
        assert_bytes_exact(&db);

        // Duplicate tx_id rejected immediately with TxDuplicate (3040008).
        let err = db
            .track_transaction(
                tx_id_byte(1),
                vec![1; 64],
                1_700_000_120,
                Some(0),
                now_us,
                t0,
            )
            .unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_040_008);
        assert_eq!(err.to_spring_rpc_error().name(), "tx_duplicate");

        // Second tx fits count cap (2).
        let _rx2 = db
            .track_transaction(
                tx_id_byte(2),
                vec![2; 64],
                1_700_000_120,
                Some(0),
                now_us,
                t0,
            )
            .unwrap();
        // Third tx hits count cap -> TxResourceExhaustion (3080000).
        let err = db
            .track_transaction(
                tx_id_byte(3),
                vec![3; 64],
                1_700_000_120,
                Some(0),
                now_us,
                t0,
            )
            .unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_080_000);
        assert_eq!(err.to_spring_rpc_error().name(), "tx_resource_exhaustion");

        // Memory cap also triggers TxResourceExhaustion (3080000).
        let mut small_cfg = test_config();
        small_cfg.max_storage_bytes = (TrackedRetryTx::base_bytes(64) + 10) as u64;
        let mut small_db = TrxRetryDb::new(small_cfg);
        let _r = small_db
            .track_transaction(
                tx_id_byte(9),
                vec![9; 64],
                1_700_000_060,
                Some(0),
                now_us,
                t0,
            )
            .unwrap();
        let err = small_db
            .track_transaction(
                tx_id_byte(10),
                vec![10; 64],
                1_700_000_060,
                Some(0),
                now_us,
                t0,
            )
            .unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_080_000);
        assert_eq!(err.to_spring_rpc_error().name(), "tx_resource_exhaustion");
        assert_eq!(small_db.metrics_snapshot().rejected_total, 1);
    }

    #[test]
    fn acks_for_zero_n_and_lib_modes_and_ignores_ineligible_traces() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut db = TrxRetryDb::new(test_config());

        let id0 = tx_id_byte(10);
        let id2 = tx_id_byte(11);
        let id_lib = tx_id_byte(12);
        let id_sched = tx_id_byte(13);
        let id_soft = tx_id_byte(14);

        let mut rx0 = db
            .track_transaction(id0, vec![0; 32], 1_700_000_100, Some(0), now_us, t0)
            .unwrap();
        let mut rx2 = db
            .track_transaction(id2, vec![0; 32], 1_700_000_100, Some(2), now_us, t0)
            .unwrap();
        let mut rx_lib = db
            .track_transaction(id_lib, vec![0; 32], 1_700_000_100, None, now_us, t0)
            .unwrap();
        let mut rx_sched = db
            .track_transaction(id_sched, vec![0; 32], 1_700_000_100, Some(0), now_us, t0)
            .unwrap();
        let mut rx_soft = db
            .track_transaction(id_soft, vec![0; 32], 1_700_000_100, Some(0), now_us, t0)
            .unwrap();

        let mut sched_trace = make_trace(id_sched, 100, TransactionStatus::Executed);
        sched_trace.scheduled = true;
        let soft_trace = make_trace(id_soft, 100, TransactionStatus::SoftFail);

        let traces = vec![
            make_trace(id0, 100, TransactionStatus::Executed),
            make_trace(id2, 100, TransactionStatus::Executed),
            make_trace(id_lib, 100, TransactionStatus::Executed),
            sched_trace,
            soft_trace,
        ];
        db.on_applied_block_transactions(100, &traces, t0, |t| {
            Ok(json!({
                "transaction_id": t.id.to_string(),
                "processed": { "block_num": t.block_num },
            }))
        });
        assert_bytes_exact(&db);

        // Block 100 accepted: num_blocks=0 acks immediately; num_blocks=2 and LIB wait;
        // scheduled and soft-fail traces were ignored.
        let rebroadcast = db.on_accepted_block(100, t0 + Duration::from_secs(1));
        assert!(rebroadcast.is_empty());
        let res0 = rx0.try_recv().unwrap().unwrap();
        assert_eq!(res0["processed"]["block_num"], 100);
        assert!(rx2.try_recv().is_err());
        assert!(rx_lib.try_recv().is_err());
        assert!(rx_sched.try_recv().is_err());
        assert!(rx_soft.try_recv().is_err());

        // Block 101 accepted: num_blocks=2 still waits (100 + 2 = 102).
        let _ = db.on_accepted_block(101, t0 + Duration::from_secs(2));
        assert!(rx2.try_recv().is_err());

        // Block 102 accepted: num_blocks=2 acks! LIB still waits.
        let _ = db.on_accepted_block(102, t0 + Duration::from_secs(3));
        let res2 = rx2.try_recv().unwrap().unwrap();
        assert_eq!(res2["processed"]["block_num"], 100);
        assert!(rx_lib.try_recv().is_err());

        // LIB advances to 99 -> still waiting.
        db.on_irreversible_block(99, 1_700_000_050);
        assert!(rx_lib.try_recv().is_err());

        // LIB advances to 100 -> acks!
        db.on_irreversible_block(100, 1_700_000_060);
        let res_lib = rx_lib.try_recv().unwrap().unwrap();
        assert_eq!(res_lib["processed"]["block_num"], 100);
        assert_eq!(db.metrics_snapshot().acked_total, 3);
        assert_bytes_exact(&db);
    }

    #[test]
    fn fork_rollback_resets_entry_applies_settle_grace_and_acks_on_new_branch() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut db = TrxRetryDb::new(test_config());

        let id = tx_id_byte(21);
        let raw = vec![0xAB; 48];
        let mut rx = db
            .track_transaction(id, raw.clone(), 1_700_000_100, Some(2), now_us, t0)
            .unwrap();
        let base_bytes = db.estimated_bytes();

        // Included in block 50 on old fork.
        db.on_applied_block_transactions(
            50,
            &[make_trace(id, 50, TransactionStatus::Executed)],
            t0 + Duration::from_secs(1),
            |t| {
                Ok(json!({ "transaction_id": t.id.to_string(), "processed": { "block_num": t.block_num } }))
            },
        );
        assert!(db.estimated_bytes() > base_bytes);
        assert_bytes_exact(&db);

        // Fork switch rolls back block 50 at t0 + 25s (past retry_interval = 20s).
        let t_rollback = t0 + Duration::from_secs(25);
        db.on_rollback_to(50, t_rollback);
        assert_eq!(db.estimated_bytes(), base_bytes);
        assert_bytes_exact(&db);

        // Block 52 on new branch does NOT ack old fork's inclusion and does NOT immediately
        // rebroadcast during the 10s fork-switch settle grace (t0 + 30s < t0 + 35s).
        let reb = db.on_accepted_block(52, t0 + Duration::from_secs(30));
        assert!(rx.try_recv().is_err());
        assert!(reb.is_empty());

        // Once the 10s settle grace finishes (t0 + 35s), unseen tx is re-broadcast.
        let reb = db.on_accepted_block(53, t0 + Duration::from_secs(35));
        assert_eq!(reb, vec![raw]);
        assert_eq!(db.metrics_snapshot().rebroadcasts_total, 1);

        // Next block immediately after (t0 + 36s) does NOT spam re-broadcast.
        let reb = db.on_accepted_block(54, t0 + Duration::from_secs(36));
        assert!(reb.is_empty());

        // Included on new canonical branch at block 55, acks at block 57.
        db.on_applied_block_transactions(
            55,
            &[make_trace(id, 55, TransactionStatus::Executed)],
            t0 + Duration::from_secs(36),
            |t| {
                Ok(json!({ "transaction_id": t.id.to_string(), "processed": { "block_num": t.block_num } }))
            },
        );
        let _ = db.on_accepted_block(56, t0 + Duration::from_secs(37));
        assert!(rx.try_recv().is_err());
        let _ = db.on_accepted_block(57, t0 + Duration::from_secs(38));
        let res = rx.try_recv().unwrap().unwrap();
        assert_eq!(res["processed"]["block_num"], 55);
        assert_eq!(db.len(), 0);
        assert_eq!(db.estimated_bytes(), 0);
    }

    #[test]
    fn expires_on_lib_timestamp_wall_clock_grace_and_shutdown() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut db = TrxRetryDb::new(test_config());

        let id_lib_exp = tx_id_byte(31);
        let id_unseen_wall_exp = tx_id_byte(32);
        let id_shutdown = tx_id_byte(33);

        let mut rx_lib_exp = db
            .track_transaction(id_lib_exp, vec![1; 16], 1_700_000_030, None, now_us, t0)
            .unwrap();
        let mut rx_unseen_wall_exp = db
            .track_transaction(
                id_unseen_wall_exp,
                vec![2; 16],
                1_700_000_060,
                None,
                now_us,
                t0,
            )
            .unwrap();
        let mut rx_shutdown = db
            .track_transaction(id_shutdown, vec![3; 16], 1_700_000_120, None, now_us, t0)
            .unwrap();

        // LIB timestamp reaches 1_700_000_030 -> unseen id_lib_exp expires with 3040005.
        db.on_irreversible_block(5, 1_700_000_030);
        let err = rx_lib_exp.try_recv().unwrap().unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_040_005);
        assert_eq!(err.to_spring_rpc_error().name(), "expired_tx_exception");
        assert!(rx_unseen_wall_exp.try_recv().is_err());

        // Wall-clock sweep before grace (1_700_000_089 < 60 + 30) does not expire unseen tx.
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_089, t0 + Duration::from_secs(89)),
            0
        );
        // At 1_700_000_090 (60 + 30) -> unseen tx expires with 3040005.
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_090, t0 + Duration::from_secs(90)),
            1
        );
        let err = rx_unseen_wall_exp.try_recv().unwrap().unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_040_005);
        assert_eq!(db.metrics_snapshot().expired_total, 2);
        assert_bytes_exact(&db);

        // Shutdown resolves remaining waiters with 503 ServiceUnavailable.
        db.fail_all_on_shutdown();
        let err = rx_shutdown.try_recv().unwrap().unwrap_err();
        assert_eq!(err.to_spring_rpc_error().http_status(), 503);
        assert_eq!(db.len(), 0);
        assert_eq!(db.estimated_bytes(), 0);
        assert_bytes_exact(&db);
    }

    #[test]
    fn included_tx_never_emits_expired_tx_exception_and_handles_finality_stall_and_rollback() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut db = TrxRetryDb::new(test_config());

        // 1. Legacy DPoS LIB lag scenario (~165s): tx expires at +30s, lands in block 10 at +1s,
        //    stays tracked well past expiration + 30s grace, and still acks 202 when LIB arrives.
        let id_slow_lib = tx_id_byte(41);
        let mut rx_slow_lib = db
            .track_transaction(id_slow_lib, vec![1; 16], 1_700_000_030, None, now_us, t0)
            .unwrap();
        db.on_applied_block_transactions(
            10,
            &[make_trace(id_slow_lib, 10, TransactionStatus::Executed)],
            t0 + Duration::from_secs(1),
            |t| Ok(json!({ "transaction_id": t.id.to_string(), "processed": { "block_num": t.block_num } })),
        );
        // Even at t = +180s (far past expiration 30s + grace 30s = 60s), sweep MUST NOT expire it!
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_180, t0 + Duration::from_secs(180)),
            0
        );
        assert!(rx_slow_lib.try_recv().is_err());
        // LIB arrives at block 10 -> acks 202!
        db.on_irreversible_block(10, 1_700_000_181);
        let res = rx_slow_lib.try_recv().unwrap().unwrap();
        assert_eq!(res["processed"]["block_num"], 10);

        // 2. Permanent finality stall past included_stall_timeout (300s): fails with HTTP 408
        //    deadline_exception mentioning reversible block #20, NEVER 3040005 expired_tx_exception.
        let id_stalled = tx_id_byte(42);
        let mut rx_stalled = db
            .track_transaction(id_stalled, vec![2; 16], 1_700_000_030, None, now_us, t0)
            .unwrap();
        let t_included = t0 + Duration::from_secs(2);
        db.on_applied_block_transactions(
            20,
            &[make_trace(id_stalled, 20, TransactionStatus::Executed)],
            t_included,
            |t| Ok(json!({ "transaction_id": t.id.to_string(), "processed": { "block_num": t.block_num } })),
        );
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_301, t_included + Duration::from_secs(299)),
            0
        );
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_302, t_included + Duration::from_secs(300)),
            1
        );
        let err = rx_stalled.try_recv().unwrap().unwrap_err();
        let rpc = err.to_spring_rpc_error();
        assert_eq!(rpc.http_status(), 408);
        assert_eq!(rpc.fc_code(), 3_080_006);
        assert_eq!(rpc.name(), "deadline_exception");
        assert!(
            rpc.detail().contains("reversible block #20"),
            "{}",
            rpc.detail()
        );

        // 3. Included tx that gets rolled back before stalling returns to unseen expiry semantics
        //    (expires with 3040005 expired_tx_exception once past expiration + grace).
        let id_rolled = tx_id_byte(43);
        let mut rx_rolled = db
            .track_transaction(id_rolled, vec![3; 16], 1_700_000_030, None, now_us, t0)
            .unwrap();
        db.on_applied_block_transactions(
            30,
            &[make_trace(id_rolled, 30, TransactionStatus::Executed)],
            t0 + Duration::from_secs(1),
            |t| Ok(json!({ "transaction_id": t.id.to_string(), "processed": { "block_num": t.block_num } })),
        );
        // Past expiration + grace while still included -> NOT expired.
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_070, t0 + Duration::from_secs(70)),
            0
        );
        // Fork rollback drops block 30 -> now unseen, so next sweep expires with 3040005!
        db.on_rollback_to(30, t0 + Duration::from_secs(71));
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_071, t0 + Duration::from_secs(71)),
            1
        );
        let err = rx_rolled.try_recv().unwrap().unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_040_005);
        assert_eq!(err.to_spring_rpc_error().name(), "expired_tx_exception");
        assert_bytes_exact(&db);
    }

    #[test]
    fn untrack_and_closed_waiter_pruning_free_slots_without_bumping_expired() {
        let now_us = 1_700_000_000_000_000u64;
        let t0 = Instant::now();
        let mut db = TrxRetryDb::new(test_config());

        let id_untrack = tx_id_byte(51);
        let id_closed = tx_id_byte(52);
        let id_live = tx_id_byte(53);

        let rx_untrack = db
            .track_transaction(id_untrack, vec![1; 32], 1_700_000_100, None, now_us, t0)
            .unwrap();
        let rx_closed = db
            .track_transaction(id_closed, vec![2; 32], 1_700_000_100, None, now_us, t0)
            .unwrap();
        let _rx_live = db
            .track_transaction(id_live, vec![3; 32], 1_700_000_100, None, now_us, t0)
            .unwrap();
        assert_eq!(db.len(), 3);
        assert_bytes_exact(&db);

        // Stale untrack while receiver is still live MUST be a no-op (returns false).
        assert!(!db.untrack(&id_untrack));
        assert!(db.contains(&id_untrack));
        assert_eq!(db.len(), 3);

        // Once the receiver is dropped/closed, untrack removes id_untrack cleanly.
        drop(rx_untrack);
        assert!(db.untrack(&id_untrack));
        assert!(!db.untrack(&id_untrack));
        assert!(!db.contains(&id_untrack));
        assert_eq!(db.len(), 2);
        assert_bytes_exact(&db);

        // Dropping rx_closed causes sweep_wall_clock_expired to prune id_closed even before
        // expiration, while keeping id_live intact and leaving expired_total == 0.
        drop(rx_closed);
        assert_eq!(
            db.sweep_wall_clock_expired(1_700_000_010, t0 + Duration::from_secs(10)),
            1
        );
        assert!(!db.contains(&id_closed));
        assert!(db.contains(&id_live));
        assert_eq!(db.len(), 1);
        assert_eq!(db.metrics_snapshot().expired_total, 0);
        assert_bytes_exact(&db);
    }
}
