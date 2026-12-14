//! Finalized read view for `[http] read_mode = "irreversible"` (PRR-045 phase 2).
//!
//! Spring's `read-mode = irreversible` makes every chain API read reflect the last
//! irreversible block, including the head fields of `get_info`. This node keeps applying
//! blocks to head either way; the setting only changes where the HTTP chain reads come from:
//!
//! - `head` (default): reads run on the chain writer's API query lane (head state).
//! - `irreversible`: reads run on the HTTP worker thread against the finalized backend, never
//!   on the chain writer. Each read pins one MVCC read snapshot of the backend
//!   ([`FinalizedBackend::begin_read_scope`]) and reads the finalized watermark inside it, so
//!   every row of one response comes from the same finalized block even while the writer
//!   commits newer LIBs. A response reports that block as its head.
//!
//! The view needs real snapshot reads ([`FinalizedBackend::supports_snapshot_reads`], MDBX and
//! Redb). A backend without them (the in-memory one) is refused at startup instead of
//! serving torn reads.
//!
//! Bounds: at most `[http] read_view_concurrency` reads hold a pinned snapshot at once (a
//! pinned MDBX reader delays page reuse), and every backend call of a read counts against the
//! request deadline and cancel flag through [`BudgetedBackend`], so a read that runs past its
//! request's 408 stops at once and releases its snapshot.

use std::ops::ControlFlow;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use antelope_chain::{
    ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX, ChainInfoSnapshot, ProtocolFeature,
    UltraProtocolFeature, WireProtocolFeature, alcor_mldsa_verify_feature_digest,
    state_pubkey_to_wire,
};
use antelope_finality::SavannaBootstrapState;
use antelope_primitives::{
    BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, Checksum256, KeyWeight, Name,
    ProducerAuthority, ProducerAuthoritySchedule, ProtocolProfile, TimingSpec,
};
use antelope_state::backend::SlotScanVisitor;
use antelope_state::keys::encode_table_key;
use antelope_state::{
    ChainState, FinalizedBackend, KeyValuePair, META_SNAPSHOT_LOADING_KEY, MvccWatermark,
    ReversibleLimits, SlotVisitor, StateError, StorageSlot, StorageWriteOp,
};
use serde::Deserialize;

use crate::http_api::{
    ActivatedProtocolFeatureInfo, ActivatedProtocolFeaturesRequest,
    ActivatedProtocolFeaturesResult, ApiError, ConsensusParameters, FinalizerInfoResult,
    ProducerScheduleInfo, SpringRpcError, TableByScopeRequest, TableByScopeResult, TableByScopeRow,
};

/// Default `[http] read_view_concurrency`.
pub const DEFAULT_READ_VIEW_CONCURRENCY: u32 = 8;

/// Largest `[http] read_view_concurrency`: a quarter of MDBX's default reader slots (126),
/// so pinned API readers never starve the writer's and the other subsystems' readers.
pub const MAX_READ_VIEW_CONCURRENCY: u32 = 31;

/// Backend calls between two deadline / cancel checks of a [`BudgetedBackend`].
const BUDGET_CHECK_INTERVAL: u64 = 256;

/// Where the HTTP chain API reads state from (`[http] read_mode`, `--http-read-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpReadMode {
    /// Head state, read on the chain writer's API query lane.
    #[default]
    Head,
    /// Finalized (LIB) state, read off the chain writer from a pinned backend snapshot
    /// (Spring `read-mode = irreversible` for API reads).
    Irreversible,
}

impl HttpReadMode {
    /// The configuration value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Head => "head",
            Self::Irreversible => "irreversible",
        }
    }
}

impl FromStr for HttpReadMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "head" => Ok(Self::Head),
            "irreversible" => Ok(Self::Irreversible),
            other => Err(format!(
                "unknown read mode '{other}' (expected \"head\" or \"irreversible\")"
            )),
        }
    }
}

impl std::fmt::Display for HttpReadMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validates `[http] read_view_concurrency`.
pub fn validate_read_view_concurrency(concurrency: u32) -> Result<(), String> {
    if concurrency == 0 || concurrency > MAX_READ_VIEW_CONCURRENCY {
        return Err(format!(
            "read_view_concurrency must be between 1 and {MAX_READ_VIEW_CONCURRENCY} (got {concurrency})"
        ));
    }
    Ok(())
}

/// Block facts of the finalized block a read view reports as its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFacts {
    /// Block timestamp slot.
    pub slot: BlockSlot,
    /// Block timestamp in microseconds since the Unix epoch.
    pub time_us: i64,
    /// Producer of the block.
    pub producer: Name,
}

/// Looks up the header of a block by id (the node's block log and recent block cache).
pub trait HeaderSource: Send + Sync {
    /// The header facts of block `id`, if the node still has it.
    fn header_by_id(&self, id: &Checksum256) -> Option<HeaderFacts>;
}

/// Counters and gauges of the read view, exported on Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct ReadViewMetrics {
    in_use: AtomicU64,
    served: AtomicU64,
    unavailable: AtomicU64,
    deadline: AtomicU64,
    budget_stops: AtomicU64,
    last_block: AtomicU64,
}

/// Point-in-time copy of [`ReadViewMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadViewStatsSnapshot {
    /// Reads holding a pinned snapshot right now.
    pub in_use: u64,
    /// Reads answered from the view.
    pub served: u64,
    /// Reads refused with 503 (no finalized state yet, snapshot import in progress, missing
    /// header of the finalized block).
    pub unavailable: u64,
    /// Reads that hit their request deadline or were cancelled (408).
    pub deadline: u64,
    /// Reads stopped by the [`BudgetedBackend`] deadline / cancel check.
    pub budget_stops: u64,
    /// Finalized block of the last read (`0` before the first).
    pub last_block: u64,
}

impl ReadViewMetrics {
    /// A copy of the current values.
    #[must_use]
    pub fn snapshot(&self) -> ReadViewStatsSnapshot {
        ReadViewStatsSnapshot {
            in_use: self.in_use.load(Ordering::Relaxed),
            served: self.served.load(Ordering::Relaxed),
            unavailable: self.unavailable.load(Ordering::Relaxed),
            deadline: self.deadline.load(Ordering::Relaxed),
            budget_stops: self.budget_stops.load(Ordering::Relaxed),
            last_block: self.last_block.load(Ordering::Relaxed),
        }
    }
}

/// Bounded pool of read permits (`[http] read_view_concurrency`).
#[derive(Debug)]
struct ReadPermits {
    available: Mutex<u32>,
    freed: Condvar,
}

impl ReadPermits {
    fn new(count: u32) -> Self {
        Self {
            available: Mutex::new(count),
            freed: Condvar::new(),
        }
    }

    /// Waits for a permit until `deadline` or until `cancel` is set (checked when a permit
    /// frees and at the deadline).
    fn acquire(&self, deadline: Instant, cancel: &AtomicBool) -> Option<ReadPermit<'_>> {
        let mut available = self
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            if *available > 0 {
                *available -= 1;
                return Some(ReadPermit { permits: self });
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            available = self
                .freed
                .wait_timeout(available, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

struct ReadPermit<'a> {
    permits: &'a ReadPermits,
}

impl Drop for ReadPermit<'_> {
    fn drop(&mut self) {
        let mut available = self
            .permits
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *available += 1;
        drop(available);
        self.permits.freed.notify_one();
    }
}

/// Read-only [`FinalizedBackend`] wrapper that counts every backend call (each row of a
/// cursor walk counts once) and checks the request deadline and cancel flag every
/// [`BUDGET_CHECK_INTERVAL`] calls. Once the budget is gone every call fails with
/// [`StateError::Backend`] and [`Self::exhausted`] turns true; a cursor walk stops at the next
/// row and also fails, so a query never mistakes a stopped walk for the end of a table.
/// Writes always fail.
pub struct BudgetedBackend {
    inner: Arc<dyn FinalizedBackend>,
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
    max_calls: Option<u64>,
    calls: AtomicU64,
    exhausted: AtomicBool,
}

impl BudgetedBackend {
    /// Wraps `inner` with a deadline, a cancel flag and an optional cap on backend calls.
    #[must_use]
    pub fn new(
        inner: Arc<dyn FinalizedBackend>,
        deadline: Option<Instant>,
        cancel: Option<Arc<AtomicBool>>,
        max_calls: Option<u64>,
    ) -> Self {
        Self {
            inner,
            deadline,
            cancel,
            max_calls,
            calls: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
        }
    }

    /// Whether the budget stopped a call.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Relaxed)
    }

    /// Backend calls made so far (cursor rows included).
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    fn exhausted_error() -> StateError {
        StateError::Backend("read view request budget exhausted".to_owned())
    }

    /// Counts one backend call and fails once the budget is gone.
    fn tick(&self) -> Result<(), StateError> {
        if self.exhausted() {
            return Err(Self::exhausted_error());
        }
        let n = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        let over_cap = self.max_calls.is_some_and(|max| n > max);
        let checked = n % BUDGET_CHECK_INTERVAL == 1;
        let stop = over_cap
            || (checked
                && (self
                    .cancel
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Relaxed))
                    || self.deadline.is_some_and(|d| Instant::now() >= d)));
        if stop {
            self.exhausted.store(true, Ordering::Relaxed);
            return Err(Self::exhausted_error());
        }
        Ok(())
    }

    /// Runs a cursor walk of `inner`, counting each row and stopping the walk (then failing)
    /// once the budget is gone.
    fn counted_walk(
        &self,
        f: SlotScanVisitor<'_>,
        walk: impl FnOnce(&dyn FinalizedBackend, SlotScanVisitor<'_>) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        self.tick()?;
        let mut stopped = false;
        walk(self.inner.as_ref(), &mut |k, v| {
            if self.tick().is_err() {
                stopped = true;
                return ControlFlow::Break(());
            }
            f(k, v)
        })?;
        if stopped {
            return Err(Self::exhausted_error());
        }
        Ok(())
    }

    fn read_only_error() -> StateError {
        StateError::Backend("the HTTP read view is read-only".to_owned())
    }
}

impl FinalizedBackend for BudgetedBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.tick()?;
        self.inner.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.tick()?;
        self.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.tick()?;
        self.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.tick()?;
        self.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.tick()?;
        self.inner.prev_le(slot, target)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.tick()?;
        self.inner.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.tick()?;
        self.inner.for_each_in_slot(slot, &mut |k, v| {
            self.tick()?;
            f(k, v)
        })
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.tick()?;
        self.inner.read_watermark()
    }

    fn supports_snapshot_reads(&self) -> bool {
        self.inner.supports_snapshot_reads()
    }

    fn apply_batch(
        &self,
        _ops: &[StorageWriteOp],
        _durability_override: Option<antelope_state::DurabilityMode>,
    ) -> Result<(), StateError> {
        Err(Self::read_only_error())
    }

    fn apply_batch_refs(
        &self,
        _ops: &[&StorageWriteOp],
        _durability_override: Option<antelope_state::DurabilityMode>,
    ) -> Result<(), StateError> {
        Err(Self::read_only_error())
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        self.tick()?;
        self.inner.get_with_bytes(slot, key, f)
    }

    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.tick()?;
        self.inner.lower_bound_with_bytes(slot, target, f)
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.tick()?;
        self.inner.upper_bound_with_bytes(slot, target, f)
    }

    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.tick()?;
        self.inner.prev_before_with_bytes(slot, target, f)
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.tick()?;
        self.inner.prev_le_with_bytes(slot, target, f)
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.counted_walk(f, |inner, g| inner.lower_bound_while(slot, target, g))
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.counted_walk(f, |inner, g| inner.upper_bound_while(slot, target, g))
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.counted_walk(f, |inner, g| inner.prev_before_while(slot, target, g))
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.counted_walk(f, |inner, g| inner.prev_le_while(slot, target, g))
    }

    /// The view already holds the pinned scope; nested scopes are not needed.
    fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        Ok(None)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        Err(Self::read_only_error())
    }

    fn sync(&self) -> Result<(), StateError> {
        Ok(())
    }

    fn sync_async(&self) -> Result<(), StateError> {
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        self.inner.disk_bytes()
    }
}

/// One read's view of finalized state: the chain state at [`Self::watermark`], read through
/// the pinned snapshot.
pub struct ReadViewScope<'a> {
    /// Finalized state (empty reversible overlay over the budgeted backend).
    pub state: &'a ChainState<BudgetedBackend>,
    /// The finalized block every read of this scope reflects.
    pub watermark: MvccWatermark,
    view: &'a FinalizedReadView,
}

impl ReadViewScope<'_> {
    /// Timestamp slot and time (microseconds) of the watermark block, from the finalized
    /// checkpoint (`ckpt:v2`) when present, else from the block's header. `None` if neither
    /// is available.
    #[must_use]
    pub fn head_time(&self) -> Option<(BlockSlot, i64)> {
        if let Some(time_us) = self.watermark.lib_block_time_us
            && let Ok(slot) = self
                .view
                .timing
                .timestamp_ms_to_slot(time_us.div_euclid(1_000))
        {
            return Some((slot, time_us));
        }
        self.view
            .header_facts(&self.watermark)
            .map(|facts| (facts.slot, facts.time_us))
    }

    /// Header facts of the watermark block (`None` if the node does not have the block).
    #[must_use]
    pub fn head_header(&self) -> Option<HeaderFacts> {
        self.view.header_facts(&self.watermark)
    }

    /// Answers 503 for a read that needs the watermark block's time or header.
    #[must_use]
    pub fn missing_head_header(&self) -> ApiError {
        self.view
            .metrics
            .unavailable
            .fetch_add(1, Ordering::Relaxed);
        ApiError::Spring(SpringRpcError::ServiceUnavailable(format!(
            "the header of finalized block #{} is not available yet",
            self.watermark.lib_block_num
        )))
    }
}

/// HTTP chain reads against finalized state, off the chain writer (PRR-045 phase 2).
pub struct FinalizedReadView {
    backend: Arc<dyn FinalizedBackend>,
    permits: ReadPermits,
    timing: TimingSpec,
    protocol_profile: ProtocolProfile,
    headers: Arc<dyn HeaderSource>,
    header_cache: Mutex<Option<(Checksum256, HeaderFacts)>>,
    metrics: Arc<ReadViewMetrics>,
}

impl FinalizedReadView {
    /// Builds the view over `backend`. Fails when the backend cannot pin a consistent
    /// snapshot across several reads.
    pub fn new(
        backend: Arc<dyn FinalizedBackend>,
        concurrency: u32,
        timing: TimingSpec,
        headers: Arc<dyn HeaderSource>,
    ) -> Result<Self, String> {
        validate_read_view_concurrency(concurrency)?;
        if !backend.supports_snapshot_reads() {
            return Err(
                "read_mode = \"irreversible\" needs a state backend with snapshot reads (mdbx or redb)"
                    .to_owned(),
            );
        }
        Ok(Self {
            backend,
            permits: ReadPermits::new(concurrency),
            timing,
            protocol_profile: ProtocolProfile::Spring,
            headers,
            header_cache: Mutex::new(None),
            metrics: Arc::new(ReadViewMetrics::default()),
        })
    }

    /// Sets the active runtime protocol profile (`Spring` vs `WireSysioV1`).
    #[must_use]
    pub const fn with_protocol_profile(mut self, profile: ProtocolProfile) -> Self {
        self.protocol_profile = profile;
        self
    }

    /// Returns the runtime protocol profile configured on this read view.
    #[must_use]
    pub const fn protocol_profile(&self) -> ProtocolProfile {
        self.protocol_profile
    }

    /// The view's counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<ReadViewMetrics> {
        Arc::clone(&self.metrics)
    }

    fn header_facts(&self, watermark: &MvccWatermark) -> Option<HeaderFacts> {
        let id = watermark.lib_block_id;
        {
            let cache = self
                .header_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((cached_id, facts)) = *cache
                && cached_id == id
            {
                return Some(facts);
            }
        }
        let facts = self.headers.header_by_id(&id)?;
        *self
            .header_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((id, facts));
        Some(facts)
    }

    fn unavailable(&self, msg: String) -> ApiError {
        self.metrics.unavailable.fetch_add(1, Ordering::Relaxed);
        ApiError::Spring(SpringRpcError::ServiceUnavailable(msg))
    }

    fn deadline(&self, msg: &str) -> ApiError {
        self.metrics.deadline.fetch_add(1, Ordering::Relaxed);
        ApiError::Spring(SpringRpcError::DeadlineException(msg.to_owned()))
    }

    /// Runs `f` against finalized state inside one pinned snapshot, on the calling thread.
    ///
    /// Waits for a read permit until `deadline` (408 after it). Answers 503 while a snapshot
    /// import is in progress or before any finalized state exists, and 408 when the read runs
    /// past `deadline` or `cancel` is set while it runs.
    pub fn with_view<T>(
        &self,
        deadline: Instant,
        cancel: &Arc<AtomicBool>,
        f: impl FnOnce(&ReadViewScope<'_>) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let Some(_permit) = self.permits.acquire(deadline, cancel) else {
            return Err(
                self.deadline("no finalized read view became free before the request deadline")
            );
        };
        self.metrics.in_use.fetch_add(1, Ordering::Relaxed);
        let result = self.with_pinned_scope(deadline, cancel, f);
        self.metrics.in_use.fetch_sub(1, Ordering::Relaxed);
        if result.is_ok() {
            self.metrics.served.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn with_pinned_scope<T>(
        &self,
        deadline: Instant,
        cancel: &Arc<AtomicBool>,
        f: impl FnOnce(&ReadViewScope<'_>) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let backend_err =
            |e: StateError| ApiError::Internal(format!("finalized state read failed: {e}"));
        // Everything below reads the same MVCC snapshot until `_scope` drops, on this thread.
        let _scope = self.backend.begin_read_scope().map_err(backend_err)?;
        if self
            .backend
            .get(StorageSlot::SnapshotMeta, META_SNAPSHOT_LOADING_KEY)
            .map_err(backend_err)?
            .is_some()
        {
            return Err(self.unavailable(
                "finalized state is not readable while a snapshot import is in progress".into(),
            ));
        }
        let watermark = self.backend.read_watermark().map_err(backend_err)?;
        if watermark.is_empty() {
            return Err(self.unavailable("no finalized state has been committed yet".into()));
        }
        self.metrics
            .last_block
            .store(u64::from(watermark.lib_block_num), Ordering::Relaxed);
        let state = ChainState::with_backend(
            BudgetedBackend::new(
                Arc::clone(&self.backend),
                Some(deadline),
                Some(Arc::clone(cancel)),
                None,
            ),
            ReversibleLimits::default(),
        );
        let scope = ReadViewScope {
            state: &state,
            watermark,
            view: self,
        };
        let result = f(&scope);
        if state.backend().exhausted() {
            self.metrics.budget_stops.fetch_add(1, Ordering::Relaxed);
            return Err(self.deadline(
                "the finalized state read reached the request deadline or was cancelled",
            ));
        }
        result
    }

    /// `get_info` for `read_mode = irreversible`: Spring reports the last irreversible block
    /// as head (and as LIB) and keeps `fork_db_head_*` at the real head. The resource fields
    /// come from the same finalized state; everything else from `published` (the writer's
    /// head snapshot).
    pub fn chain_info(
        &self,
        published: &ChainInfoSnapshot,
        deadline: Instant,
        cancel: &Arc<AtomicBool>,
    ) -> Result<ChainInfoSnapshot, ApiError> {
        self.with_view(deadline, cancel, |view| {
            let Some(header) = view.head_header() else {
                return Err(view.missing_head_header());
            };
            let wm = view.watermark;
            let chain_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
            let cfg = view
                .state
                .get_global_property()
                .map_err(chain_err)?
                .map(|g| g.configuration);
            let (block_cpu_limit, block_net_limit) = cfg.as_ref().map_or(
                // Core's `load_chain_config` defaults when no global property row exists.
                (200_000, 1_048_576),
                |c| (u64::from(c.max_block_cpu_usage), c.max_block_net_usage),
            );
            let (virtual_cpu, virtual_net, total_cpu, total_net) =
                match view.state.get_resource_limits_state().map_err(chain_err)? {
                    Some(s) => (
                        s.virtual_cpu_limit,
                        s.virtual_net_limit,
                        s.total_cpu_weight,
                        s.total_net_weight,
                    ),
                    None => (block_cpu_limit, block_net_limit, 0, 0),
                };
            Ok(ChainInfoSnapshot {
                head_block_num: wm.lib_block_num,
                head_block_id: wm.lib_block_id,
                head_block_slot: header.slot,
                head_block_time_us: header.time_us,
                head_block_producer: header.producer,
                last_irreversible_block_num: wm.lib_block_num,
                last_irreversible_block_id: wm.lib_block_id,
                last_irreversible_block_time_us: Some(header.time_us),
                virtual_block_cpu_limit: virtual_cpu,
                virtual_block_net_limit: virtual_net,
                block_cpu_limit,
                block_net_limit,
                total_cpu_weight: total_cpu,
                total_net_weight: total_net,
                ..published.clone()
            })
        })
    }
}

/// Decodes a 36-byte `StorageSlot::TableId` value (`code`, `scope`, `table`, `payer`, `count`).
fn decode_table_id_bytes(raw: &[u8]) -> Result<TableByScopeRow, ApiError> {
    if raw.len() < 36 {
        return Err(ApiError::Internal(format!(
            "corrupt table_id_object payload: expected >= 36 bytes, got {}",
            raw.len()
        )));
    }
    let code = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let scope = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let table = u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes"));
    let payer = u64::from_le_bytes(raw[24..32].try_into().expect("8 bytes"));
    let count = u32::from_le_bytes(raw[32..36].try_into().expect("4 bytes"));
    Ok(TableByScopeRow {
        code: Name::from_raw(code),
        scope: Name::from_raw(scope),
        table: Name::from_raw(table),
        payer: Name::from_raw(payer),
        count,
    })
}

/// Queries `StorageSlot::TableId` for `POST /v1/chain/get_table_by_scope` against any
/// [`ChainState`] (head or pinned finalized read view), mirroring Spring v1.2.2
/// `read_only::get_table_by_scope`.
pub fn query_table_by_scope<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &TableByScopeRequest,
    time_limit: Option<Duration>,
) -> Result<TableByScopeResult, ApiError> {
    let lower_scope = req.lower_bound.unwrap_or(0);
    let upper_scope = req.upper_bound.unwrap_or(u64::MAX);
    let lower_table = req.table.map_or(0, Name::as_u64);
    let upper_table = req.table.map_or(u64::MAX, Name::as_u64);

    let start_key = encode_table_key(req.code.as_u64(), lower_scope, lower_table);
    let end_key = encode_table_key(req.code.as_u64(), upper_scope, upper_table);
    if start_key > end_key {
        return Ok(TableByScopeResult::default());
    }

    let deadline = time_limit.map(|d| Instant::now() + d);
    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let limit = req.limit as usize;
    let mut rows = Vec::new();
    let mut more = String::new();

    let mut cursor = if req.reverse {
        state
            .prev_le_slot(StorageSlot::TableId, &end_key)
            .map_err(state_err)?
    } else {
        state
            .lower_bound_slot(StorageSlot::TableId, &start_key)
            .map_err(state_err)?
    };

    // Spring (`chain_plugin.cpp`, `get_table_by_scope`) counts `limit` over every index entry
    // it walks, including entries of other tables that the `table` filter skips.
    let mut walked: usize = 0;
    while let Some((key, val)) = cursor {
        let in_bounds = if req.reverse {
            key.as_slice() >= start_key.as_slice()
        } else {
            key.as_slice() <= end_key.as_slice()
        };
        if !in_bounds {
            break;
        }

        let row = decode_table_id_bytes(&val)?;
        if walked >= limit {
            more = row.scope.to_string();
            break;
        }
        // Enforce the deadline periodically even across non-matching `table` rows so a
        // filter matching zero rows cannot cause an unbounded scan over millions of scopes.
        if (walked & 0x3f) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
            more = row.scope.to_string();
            break;
        }
        walked += 1;

        let matches_table = req.table.is_none_or(|t| row.table == t);
        if matches_table {
            if !rows.is_empty() && deadline.is_some_and(|d| Instant::now() >= d) {
                more = row.scope.to_string();
                break;
            }
            rows.push(row);
        }

        cursor = if req.reverse {
            state
                .prev_before_slot(StorageSlot::TableId, &key)
                .map_err(state_err)?
        } else {
            state
                .upper_bound_slot(StorageSlot::TableId, &key)
                .map_err(state_err)?
        };
    }

    Ok(TableByScopeResult { rows, more })
}

/// Builds a Spring v1.2.2 [`ProducerScheduleInfo`] from a decoded [`SavannaBootstrapState`]
/// and optional legacy proposed schedule in `global_property_object`.
pub fn query_producer_schedule_from_bootstrap<B: FinalizedBackend>(
    boot: &SavannaBootstrapState,
    state: &ChainState<B>,
) -> Result<ProducerScheduleInfo, ApiError> {
    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let active = Some(boot.active_proposer_policy.proposer_schedule.clone());
    let pending = boot
        .latest_pending_proposer_policy
        .as_ref()
        .map(|p| p.proposer_schedule.clone());
    // Mirrors Spring v1.2.2 `read_only::get_producer_schedule`: `proposed` reflects
    // `proposed_producers_legacy()` (empty for Savanna unless `proposed_schedule_block_num` is set).
    let proposed = match state.get_global_property().map_err(state_err)? {
        Some(gpo)
            if gpo.proposed_schedule_block_num.is_some()
                && !gpo.proposed_schedule.producers.is_empty() =>
        {
            let producers = gpo
                .proposed_schedule
                .producers
                .iter()
                .map(|p| {
                    let antelope_state::types::BlockSigningAuthority::V0 { threshold, keys } =
                        &p.authority;
                    let wire_keys = keys
                        .iter()
                        .map(|kw| KeyWeight {
                            key: state_pubkey_to_wire(&kw.key),
                            weight: kw.weight,
                        })
                        .collect();
                    ProducerAuthority {
                        producer_name: Name::from_raw(p.producer_name),
                        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                            threshold: *threshold,
                            keys: wire_keys,
                        }),
                    }
                })
                .collect();
            Some(ProducerAuthoritySchedule {
                version: gpo.proposed_schedule.version,
                producers,
            })
        }
        _ => None,
    };
    Ok(ProducerScheduleInfo {
        active,
        pending,
        proposed,
    })
}

/// Decodes [`SavannaBootstrapState`] from `StorageSlot::BlockState` inside `state` (used by
/// `read_mode = "irreversible"`).
pub fn query_producer_schedule_from_state<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<ProducerScheduleInfo, ApiError> {
    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let Some(raw_bs) = state.get_block_state_raw().map_err(state_err)? else {
        return Ok(ProducerScheduleInfo::default());
    };
    let boot = SavannaBootstrapState::from_snapshot_v8_section_bytes(&raw_bs)
        .map_err(|e| ApiError::Internal(format!("decode finalized block_state failed: {e}")))?;
    query_producer_schedule_from_bootstrap(&boot, state)
}

/// Builds a Spring v1.2.2 [`FinalizerInfoResult`] from a decoded [`SavannaBootstrapState`].
#[must_use]
pub fn query_finalizer_info_from_bootstrap(boot: &SavannaBootstrapState) -> FinalizerInfoResult {
    let active_finalizer_policy = if boot.active_finalizer_policy.finalizers.is_empty()
        && boot.active_finalizer_policy.generation == 0
        && boot.active_finalizer_policy.threshold == 0
    {
        None
    } else {
        Some(boot.active_finalizer_policy.clone().into())
    };
    let pending_finalizer_policy = boot
        .pending_finalizer_policy
        .as_ref()
        .map(|(_, p)| p.clone().into());
    FinalizerInfoResult {
        active_finalizer_policy,
        pending_finalizer_policy,
        last_tracked_votes: Vec::new(),
    }
}

/// Decodes [`SavannaBootstrapState`] from `StorageSlot::BlockState` inside `state` for
/// `POST /v1/chain/get_finalizer_info` (used by `read_mode = "irreversible"`).
pub fn query_finalizer_info_from_state<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<FinalizerInfoResult, ApiError> {
    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let Some(raw_bs) = state.get_block_state_raw().map_err(state_err)? else {
        return Ok(FinalizerInfoResult::default());
    };
    let boot = SavannaBootstrapState::from_snapshot_v8_section_bytes(&raw_bs)
        .map_err(|e| ApiError::Internal(format!("decode finalized block_state failed: {e}")))?;
    Ok(query_finalizer_info_from_bootstrap(&boot))
}

/// Reads [`ConsensusParameters`] from `global_property_object`, with the activation of
/// `ACTION_RETURN_VALUE` and `CONFIGURABLE_WASM_LIMITS2` deciding which parts Spring shows.
pub fn query_consensus_parameters<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<ConsensusParameters, ApiError> {
    query_consensus_parameters_for_profile(state, ProtocolProfile::Spring)
}

/// Profile-aware variant of [`query_consensus_parameters`].
///
/// Under [`ProtocolProfile::WireSysioV1`], `ACTION_RETURN_VALUE` and `CONFIGURABLE_WASM_LIMITS2`
/// semantics are baked in from genesis even with zero activated protocol features.
pub fn query_consensus_parameters_for_profile<B: FinalizedBackend>(
    state: &ChainState<B>,
    profile: ProtocolProfile,
) -> Result<ConsensusParameters, ApiError> {
    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let gp = state
        .get_global_property()
        .map_err(state_err)?
        .ok_or_else(|| ApiError::Internal("global_property_object is not initialized".into()))?;
    if profile == ProtocolProfile::WireSysioV1 {
        return Ok(ConsensusParameters {
            chain_config: gp.configuration,
            action_return_value_active: true,
            wasm_config: Some(gp.wasm_configuration),
        });
    }
    let activated: Vec<Checksum256> = state
        .get_protocol_state()
        .map_err(state_err)?
        .map(|ps| {
            ps.activated_protocol_features
                .iter()
                .map(|row| Checksum256::from_bytes(row.feature_digest))
                .collect()
        })
        .unwrap_or_default();
    if profile == ProtocolProfile::UltraV1 {
        let is_ultra_active =
            |feature: UltraProtocolFeature| activated.contains(&feature.default_digest());
        return Ok(ConsensusParameters {
            chain_config: gp.configuration,
            action_return_value_active: is_ultra_active(UltraProtocolFeature::ActionReturnValue),
            wasm_config: is_ultra_active(UltraProtocolFeature::ConfigurableWasmLimits)
                .then_some(gp.wasm_configuration),
        });
    }
    let is_active = |feature: ProtocolFeature| activated.contains(&feature.default_digest());
    Ok(ConsensusParameters {
        chain_config: gp.configuration,
        action_return_value_active: is_active(ProtocolFeature::ActionReturnValue),
        wasm_config: is_active(ProtocolFeature::ConfigurableWasmLimits)
            .then_some(gp.wasm_configuration),
    })
}

/// Queries activated protocol features from `protocol_state_object` with Spring v1.2.2
/// `lower_bound` / `upper_bound` / `limit` / `search_by_block_num` / `reverse` semantics.
pub fn query_activated_protocol_features<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ActivatedProtocolFeaturesRequest,
) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
    query_activated_protocol_features_for_profile(state, req, ProtocolProfile::Spring)
}

/// Profile-aware variant of [`query_activated_protocol_features`] strictly partitioning
/// Spring builtin metadata from Wire `sysio` v1 builtin metadata.
pub fn query_activated_protocol_features_for_profile<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ActivatedProtocolFeaturesRequest,
    profile: ProtocolProfile,
) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
    let lower = req.lower_bound.unwrap_or(0);
    let upper = req.upper_bound.unwrap_or(u32::MAX);
    if upper < lower {
        return Ok(ActivatedProtocolFeaturesResult::default());
    }

    let state_err = |e: StateError| ApiError::from(antelope_chain::ChainError::from(e));
    let Some(ps) = state.get_protocol_state().map_err(state_err)? else {
        return Ok(ActivatedProtocolFeaturesResult::default());
    };

    let alcor_mldsa_digest = alcor_mldsa_verify_feature_digest();
    let alcor_mldsa_desc: Checksum256 = ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX
        .parse()
        .unwrap_or(Checksum256::ZERO);

    let mut matched: Vec<ActivatedProtocolFeatureInfo> = ps
        .activated_protocol_features
        .iter()
        .enumerate()
        .filter_map(|(idx, row)| {
            let ordinal = u32::try_from(idx).ok()?;
            let key = if req.search_by_block_num {
                row.activation_block_num
            } else {
                ordinal
            };
            if key < lower || key > upper {
                return None;
            }
            let digest = Checksum256::from_bytes(row.feature_digest);
            let (description_digest, dependencies, specification) = match profile {
                ProtocolProfile::WireSysioV1 => {
                    if let Some(builtin) = WireProtocolFeature::from_default_digest(&digest) {
                        let deps = builtin
                            .dependencies()
                            .iter()
                            .map(|d| d.default_digest())
                            .collect();
                        (
                            builtin.description_digest(),
                            deps,
                            vec![(
                                "builtin_feature_codename".to_owned(),
                                builtin.codename().to_owned(),
                            )],
                        )
                    } else {
                        (Checksum256::ZERO, Vec::new(), Vec::new())
                    }
                }
                ProtocolProfile::UltraV1 => {
                    if let Some(builtin) = UltraProtocolFeature::from_default_digest(&digest) {
                        let deps = builtin
                            .dependencies()
                            .iter()
                            .map(|d| d.default_digest())
                            .collect();
                        (
                            builtin.description_digest(),
                            deps,
                            vec![(
                                "builtin_feature_codename".to_owned(),
                                builtin.codename().to_owned(),
                            )],
                        )
                    } else {
                        (Checksum256::ZERO, Vec::new(), Vec::new())
                    }
                }
                ProtocolProfile::Spring => {
                    if let Some(builtin) = ProtocolFeature::from_default_digest(&digest) {
                        let deps = builtin
                            .dependencies()
                            .iter()
                            .map(|d| d.default_digest())
                            .collect();
                        (
                            builtin.description_digest(),
                            deps,
                            vec![(
                                "builtin_feature_codename".to_owned(),
                                builtin.codename().to_owned(),
                            )],
                        )
                    } else if digest == alcor_mldsa_digest {
                        (
                            alcor_mldsa_desc,
                            Vec::new(),
                            vec![(
                                "builtin_feature_codename".to_owned(),
                                "ALCOR_MLDSA_VERIFY".to_owned(),
                            )],
                        )
                    } else {
                        (Checksum256::ZERO, Vec::new(), Vec::new())
                    }
                }
            };
            Some(ActivatedProtocolFeatureInfo {
                feature_digest: digest,
                activation_ordinal: ordinal,
                activation_block_num: row.activation_block_num,
                description_digest,
                dependencies,
                protocol_feature_type: "builtin".to_owned(),
                specification,
            })
        })
        .collect();

    if req.reverse {
        matched.reverse();
    }

    let limit = req.limit as usize;
    let more = if matched.len() > limit {
        let next = &matched[limit];
        let next_key = if req.search_by_block_num {
            next.activation_block_num
        } else {
            next.activation_ordinal
        };
        matched.truncate(limit);
        Some(next_key)
    } else {
        None
    };

    Ok(ActivatedProtocolFeaturesResult {
        activated_protocol_features: matched,
        more,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_state::{
        FinalizedCheckpoint, META_CHECKPOINT_KEY, MdbxBackend, MemBackend, RedbBackend,
    };
    use std::time::Duration;

    const TIMING: TimingSpec = TimingSpec {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };

    struct NoHeaders;
    impl HeaderSource for NoHeaders {
        fn header_by_id(&self, _id: &Checksum256) -> Option<HeaderFacts> {
            None
        }
    }

    struct FixedHeader(Checksum256, HeaderFacts);
    impl HeaderSource for FixedHeader {
        fn header_by_id(&self, id: &Checksum256) -> Option<HeaderFacts> {
            (*id == self.0).then_some(self.1)
        }
    }

    fn block_id(num: u32) -> Checksum256 {
        let mut id = [0x5a_u8; 32];
        id[..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(id)
    }

    fn put(key: &[u8], value: &[u8]) -> StorageWriteOp {
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: key.to_vec(),
            value: value.to_vec(),
        }
    }

    fn checkpoint(num: u32) -> StorageWriteOp {
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_KEY.to_vec(),
            value: FinalizedCheckpoint {
                block_num: num,
                block_id: block_id(num).0,
            }
            .encode()
            .to_vec(),
        }
    }

    /// Commits finalized block `num`: `row = value` plus the checkpoint, atomically.
    fn commit(backend: &dyn FinalizedBackend, num: u32, value: &[u8]) {
        backend
            .apply_batch(&[put(b"row", value), checkpoint(num)], None)
            .expect("commit finalized block");
    }

    fn row(state: &ChainState<BudgetedBackend>) -> Vec<u8> {
        state
            .backend()
            .get(StorageSlot::KeyValue, b"row")
            .expect("read row")
            .expect("row present")
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn view(backend: Arc<dyn FinalizedBackend>, concurrency: u32) -> FinalizedReadView {
        FinalizedReadView::new(backend, concurrency, TIMING, Arc::new(NoHeaders))
            .expect("snapshot-capable backend")
    }

    fn mdbx(dir: &tempfile::TempDir) -> Arc<dyn FinalizedBackend> {
        Arc::new(
            MdbxBackend::open_or_create(
                dir.path().join("state-mdbx"),
                antelope_state::DurabilityMode::Durable,
            )
            .expect("open mdbx"),
        )
    }

    fn redb(dir: &tempfile::TempDir) -> Arc<dyn FinalizedBackend> {
        Arc::new(
            RedbBackend::open_or_create(
                dir.path().join("state.redb"),
                antelope_state::DurabilityMode::Durable,
            )
            .expect("open redb"),
        )
    }

    #[test]
    fn read_mode_parses_spring_values() {
        assert_eq!("head".parse::<HttpReadMode>(), Ok(HttpReadMode::Head));
        assert_eq!(
            " Irreversible ".parse::<HttpReadMode>(),
            Ok(HttpReadMode::Irreversible)
        );
        assert!("speculative".parse::<HttpReadMode>().is_err());
        assert_eq!(HttpReadMode::default(), HttpReadMode::Head);
        assert!(validate_read_view_concurrency(0).is_err());
        assert!(validate_read_view_concurrency(MAX_READ_VIEW_CONCURRENCY + 1).is_err());
        assert!(validate_read_view_concurrency(DEFAULT_READ_VIEW_CONCURRENCY).is_ok());
    }

    /// The in-memory backend cannot pin a snapshot across reads, so the view refuses it.
    #[test]
    fn view_refuses_backends_without_snapshot_reads() {
        let mem: Arc<dyn FinalizedBackend> = Arc::new(MemBackend::new());
        let err = FinalizedReadView::new(mem, 8, TIMING, Arc::new(NoHeaders))
            .err()
            .expect("mem backend refused");
        assert!(err.contains("snapshot reads"), "{err}");
    }

    /// A LIB committed while a read runs is invisible to it: the watermark and every row come
    /// from the snapshot pinned when the read began (MDBX and Redb).
    #[test]
    fn concurrent_lib_commit_does_not_change_a_running_read() {
        for kind in ["mdbx", "redb"] {
            let dir = tempfile::TempDir::new().expect("temp dir");
            let backend = if kind == "mdbx" {
                mdbx(&dir)
            } else {
                redb(&dir)
            };
            commit(backend.as_ref(), 10, b"v10");
            let view = view(Arc::clone(&backend), 2);
            let cancel = Arc::new(AtomicBool::new(false));
            let (wm, before, after) = view
                .with_view(far(), &cancel, |scope| {
                    let before = row(scope.state);
                    // The writer commits block 11 on another thread mid-read.
                    let writer_backend = Arc::clone(&backend);
                    std::thread::spawn(move || commit(writer_backend.as_ref(), 11, b"v11"))
                        .join()
                        .expect("writer thread");
                    let after = row(scope.state);
                    let wm_again = scope
                        .state
                        .backend()
                        .read_watermark()
                        .expect("watermark in scope");
                    assert_eq!(wm_again, scope.watermark, "{kind}");
                    Ok((scope.watermark, before, after))
                })
                .expect("read");
            assert_eq!(wm.lib_block_num, 10, "{kind}");
            assert_eq!(before, b"v10", "{kind}");
            assert_eq!(after, b"v10", "{kind}: the pinned snapshot must not move");
            // The next read sees the new LIB.
            let next = view
                .with_view(far(), &cancel, |scope| {
                    Ok((scope.watermark, row(scope.state)))
                })
                .expect("next read");
            assert_eq!(next.0.lib_block_num, 11, "{kind}");
            assert_eq!(next.1, b"v11", "{kind}");
            assert_eq!(view.metrics().snapshot().last_block, 11, "{kind}");
        }
    }

    /// 503 before any finalized state exists and while a snapshot import is in progress.
    #[test]
    fn view_is_unavailable_without_finalized_state_or_during_snapshot_import() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let backend = mdbx(&dir);
        let view = view(Arc::clone(&backend), 1);
        let cancel = Arc::new(AtomicBool::new(false));
        let err = view
            .with_view(far(), &cancel, |_| Ok(()))
            .expect_err("no finalized state yet");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::ServiceUnavailable(_))),
            "{err:?}"
        );
        commit(backend.as_ref(), 5, b"v5");
        backend
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                    value: vec![1],
                }],
                None,
            )
            .expect("set sentinel");
        let err = view
            .with_view(far(), &cancel, |_| Ok(()))
            .expect_err("snapshot import in progress");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::ServiceUnavailable(_))),
            "{err:?}"
        );
        assert_eq!(view.metrics().snapshot().unavailable, 2);
    }

    /// A cursor walk through the budgeted backend stops after its cap and fails, instead of
    /// reporting the walk's stopping point as the end of the table.
    #[test]
    fn budgeted_backend_stops_cursor_walks_and_reports_exhaustion() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let backend = mdbx(&dir);
        let ops: Vec<StorageWriteOp> = (0u32..5_000).map(|i| put(&i.to_be_bytes(), b"x")).collect();
        backend.apply_batch(&ops, None).expect("seed rows");
        let budgeted = BudgetedBackend::new(Arc::clone(&backend), None, None, Some(1_000));
        let mut seen = 0u64;
        let res = budgeted.lower_bound_while(StorageSlot::KeyValue, &[], &mut |_, _| {
            seen += 1;
            ControlFlow::Continue(())
        });
        assert!(res.is_err(), "a stopped walk must fail");
        assert!(budgeted.exhausted());
        assert!(seen < 1_000, "stopped after the cap, saw {seen}");
        assert!(budgeted.get(StorageSlot::KeyValue, b"row").is_err());

        // An unbounded walk sees every row.
        let open = BudgetedBackend::new(Arc::clone(&backend), None, None, None);
        let mut all = 0u64;
        open.lower_bound_while(StorageSlot::KeyValue, &[], &mut |_, _| {
            all += 1;
            ControlFlow::Continue(())
        })
        .expect("full walk");
        assert_eq!(all, 5_000);
        assert!(open.apply_batch(&[put(b"k", b"v")], None).is_err());
    }

    /// A cancelled request stops its read at the next check and answers 408.
    #[test]
    fn cancelled_read_answers_deadline_and_releases_its_permit() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let backend = mdbx(&dir);
        commit(backend.as_ref(), 3, b"v3");
        let ops: Vec<StorageWriteOp> = (0u32..2_000).map(|i| put(&i.to_be_bytes(), b"x")).collect();
        backend.apply_batch(&ops, None).expect("seed rows");
        let view = view(Arc::clone(&backend), 1);
        let cancel = Arc::new(AtomicBool::new(false));
        let err = view
            .with_view(far(), &cancel, |scope| {
                let mut rows = 0u64;
                let walk = scope.state.backend().lower_bound_while(
                    StorageSlot::KeyValue,
                    &[],
                    &mut |_, _| {
                        rows += 1;
                        if rows == 10 {
                            cancel.store(true, Ordering::Relaxed);
                        }
                        ControlFlow::Continue(())
                    },
                );
                walk.map_err(|e| ApiError::Internal(e.to_string()))?;
                Ok(rows)
            })
            .expect_err("cancelled read");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        assert_eq!(view.metrics().snapshot().budget_stops, 1);
        assert_eq!(view.metrics().snapshot().in_use, 0);
        // The only permit was released.
        let fresh = Arc::new(AtomicBool::new(false));
        view.with_view(far(), &fresh, |_| Ok(()))
            .expect("permit free again");
    }

    /// With every permit held, another read waits and answers 408 at its deadline.
    #[test]
    fn read_waits_for_a_permit_until_its_deadline() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let backend = mdbx(&dir);
        commit(backend.as_ref(), 3, b"v3");
        let view = Arc::new(view(Arc::clone(&backend), 1));
        let cancel = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let view = Arc::clone(&view);
            let cancel = Arc::clone(&cancel);
            std::thread::spawn(move || {
                view.with_view(far(), &cancel, |_| {
                    entered_tx.send(()).expect("signal");
                    let _ = release_rx.recv();
                    Ok(())
                })
            })
        };
        entered_rx.recv().expect("holder entered");
        let err = view
            .with_view(Instant::now() + Duration::from_millis(20), &cancel, |_| {
                Ok(())
            })
            .expect_err("no permit");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        release_tx.send(()).expect("release");
        holder.join().expect("holder").expect("holder read");
    }

    /// Head time comes from `ckpt:v2` when present, else from the block header; with neither
    /// the read answers 503.
    #[test]
    fn head_time_prefers_checkpoint_then_header() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let backend = mdbx(&dir);
        commit(backend.as_ref(), 7, b"v7");
        let cancel = Arc::new(AtomicBool::new(false));
        let none = view(Arc::clone(&backend), 1);
        let err = none
            .with_view(far(), &cancel, |scope| {
                scope.head_time().ok_or_else(|| scope.missing_head_header())
            })
            .expect_err("no header source");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::ServiceUnavailable(_))),
            "{err:?}"
        );

        let facts = HeaderFacts {
            slot: BlockSlot::new(1_000),
            time_us: TIMING
                .slot_to_timestamp_us(BlockSlot::new(1_000))
                .expect("time"),
            producer: Name::from_str("prod.a").expect("name"),
        };
        let with_header = FinalizedReadView::new(
            Arc::clone(&backend),
            1,
            TIMING,
            Arc::new(FixedHeader(block_id(7), facts)),
        )
        .expect("view");
        let got = with_header
            .with_view(far(), &cancel, |scope| Ok(scope.head_time()))
            .expect("read");
        assert_eq!(got, Some((facts.slot, facts.time_us)));

        // `ckpt:v2` carries the LIB time itself: no header lookup is needed.
        let v2_time = TIMING
            .slot_to_timestamp_us(BlockSlot::new(2_000))
            .expect("time");
        backend
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: antelope_state::META_CHECKPOINT_V2_KEY.to_vec(),
                    value: antelope_state::FinalizedCheckpointV2 {
                        block_num: 7,
                        block_id: block_id(7).0,
                        block_time_us: v2_time,
                    }
                    .encode()
                    .to_vec(),
                }],
                None,
            )
            .expect("write ckpt:v2");
        let got = none
            .with_view(far(), &cancel, |scope| Ok(scope.head_time()))
            .expect("read");
        assert_eq!(got, Some((BlockSlot::new(2_000), v2_time)));
    }

    #[test]
    fn query_table_by_scope_enforces_deadline_even_across_non_matching_tables() {
        let backend = MemBackend::new();
        let code = Name::from_str("eosio.token").unwrap();
        let table = Name::from_str("accounts").unwrap();
        let missing = Name::from_str("nonexistent").unwrap();

        let mut ops = Vec::with_capacity(128);
        for i in 1u64..=128 {
            let key = encode_table_key(code.as_u64(), i, table.as_u64());
            let mut val = Vec::with_capacity(36);
            val.extend_from_slice(&code.as_u64().to_le_bytes());
            val.extend_from_slice(&i.to_le_bytes());
            val.extend_from_slice(&table.as_u64().to_le_bytes());
            val.extend_from_slice(&code.as_u64().to_le_bytes());
            val.extend_from_slice(&1u32.to_le_bytes());
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::TableId,
                key: key.to_vec(),
                value: val,
            });
        }
        backend.apply_batch(&ops, None).expect("seed table ids");
        let state = ChainState::with_backend(backend, antelope_state::ReversibleLimits::default());

        // Zero time_limit with a non-matching table filter must stop immediately with `more`
        // populated instead of scanning every scope.
        let req = TableByScopeRequest {
            code,
            table: Some(missing),
            lower_bound: None,
            upper_bound: None,
            limit: 10,
            reverse: false,
            show_payer: false,
        };
        let res =
            query_table_by_scope(&state, &req, Some(Duration::ZERO)).expect("query_table_by_scope");
        assert!(res.rows.is_empty());
        assert_eq!(res.more, Name::from_raw(1).to_string());
    }
}
