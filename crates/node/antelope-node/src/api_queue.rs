//! Prioritized HTTP API work queue for the chain writer (PRR-012, PRR-045).
//!
//! Chain queries and speculative transactions from the HTTP API no longer share the writer's
//! FIFO command channel with blocks, votes and producer commands. They wait here, in three
//! bounded lanes, and the writer runs them only between its own commands:
//!
//! - **Priority.** The main channel always wins. The writer drains API work when its channel
//!   is empty, or when a `DrainApiQueue` doorbell reaches the head of the channel. Between two
//!   API jobs it checks the channel again and goes back to it as soon as a command is waiting.
//! - **Slices.** One drain runs queries (`query` lane) for up to [`QUERY_SLICE`], or else at
//!   most one transaction (`txn` lane). Lanes are served `query > txn > read_only`, as Spring
//!   serves `chain_ro` queries before HTTP transactions.
//! - **Read windows.** Read-only transactions run in a read window, as Spring's read-only
//!   threads do: at once while the writer is idle, otherwise after `write_window` of other
//!   writer work, for at most `read_window`, ending early when a block arrives. Each one gets
//!   a hard deadline at the window end, and one whose full budget no longer fits waits for
//!   the next window (Spring's exhausted-retry) instead of failing.
//! - **Deadlines.** Every envelope carries its request's deadline and cancel flag. One that has
//!   expired, or whose caller gave up (408), is answered [`ApiSkip::Expired`] without running.
//! - **Exit.** When the writer exits or panics, [`ApiQueue::close`] answers everything still
//!   queued with [`ApiSkip::Unavailable`] and later enqueues fail at once, so no caller blocks.
//!
//! The doorbell is a single pending flag: an enqueue rings (sends `DrainApiQueue` with
//! `try_send`) only when no doorbell is in flight, and the writer clears the flag when it
//! starts a drain. If the channel is full the flag is reset and the work is found when the
//! channel empties, so wakeups are never lost.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Wall-clock budget of one drain of the query lane.
pub const QUERY_SLICE: Duration = Duration::from_millis(5);

/// Default capacity of the transaction lane (`push_transaction`, `send_transaction`,
/// `compute_transaction`).
pub const DEFAULT_TXN_LANE_CAPACITY: usize = 256;

/// Default capacity of the query lane (every chain-state read of the HTTP API). It holds one
/// query per HTTP request slot, so a burst within the HTTP concurrency limit queues behind a
/// block instead of getting 503.
pub const DEFAULT_QUERY_LANE_CAPACITY: usize =
    crate::http_api::DEFAULT_HTTP_MAX_CONCURRENT_REQUESTS;

/// Read-only lane capacity per configured `read_only_threads`.
pub const READ_ONLY_LANE_CAPACITY_PER_THREAD: usize = 4;

/// Minimum interval between two "API queue" warnings.
const WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Number of lanes.
pub const LANE_COUNT: usize = 3;

/// One API queue lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiLane {
    /// Signed speculative transactions and `compute_transaction` dry runs.
    Txn,
    /// Chain-state queries.
    Query,
    /// `send_read_only_transaction`.
    ReadOnly,
}

impl ApiLane {
    /// Every lane, in metric index order. This is not the service order: a drain serves
    /// `Query`, then `Txn`, then `ReadOnly` (see [`drain_slice`]).
    pub const ALL: [Self; LANE_COUNT] = [Self::Txn, Self::Query, Self::ReadOnly];

    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txn => "txn",
            Self::Query => "query",
            Self::ReadOnly => "read_only",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Txn => 0,
            Self::Query => 1,
            Self::ReadOnly => 2,
        }
    }
}

/// Why a queued job was answered without running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiSkip {
    /// Its deadline passed, or its caller cancelled it, while it was queued.
    Expired,
    /// The chain writer has stopped.
    Unavailable,
}

/// A unit of API work for the chain writer.
pub trait ApiJob: Send {
    /// The lane the job waits in.
    fn lane(&self) -> ApiLane;
    /// Answers the job's caller without running it.
    fn skip(self, reason: ApiSkip);
}

/// A queued job with its request's deadline and cancel flag.
pub struct ApiEnvelope<J> {
    /// The work.
    pub job: J,
    /// When it was queued.
    pub enqueued: Instant,
    /// The request deadline: the caller answers 408 at this instant.
    pub deadline: Instant,
    /// Set by the caller once it has given up.
    pub cancel: Arc<AtomicBool>,
}

impl<J> ApiEnvelope<J> {
    /// Wraps `job` with a deadline and a cancel flag.
    pub fn new(job: J, enqueued: Instant, deadline: Instant, cancel: Arc<AtomicBool>) -> Self {
        Self {
            job,
            enqueued,
            deadline,
            cancel,
        }
    }

    /// `true` once the deadline has passed or the caller cancelled.
    #[must_use]
    pub fn is_stale(&self, now: Instant) -> bool {
        now >= self.deadline || self.cancel.load(Ordering::Relaxed)
    }
}

/// Why [`ApiQueue::enqueue`] refused a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    /// The lane is at capacity.
    Full {
        /// The full lane.
        lane: ApiLane,
        /// Its capacity.
        capacity: usize,
    },
    /// The chain writer has stopped.
    Closed,
}

/// Result of ringing the writer's doorbell (a `try_send` on its command channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorbellError {
    /// The command channel is full; the writer finds the work once it empties.
    Full,
    /// The writer's command channel is gone.
    Disconnected,
}

/// Lane capacities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiQueueCapacities {
    /// Transaction lane.
    pub txn: usize,
    /// Query lane.
    pub query: usize,
    /// Read-only lane.
    pub read_only: usize,
}

impl ApiQueueCapacities {
    /// Default capacities; the read-only lane holds
    /// [`READ_ONLY_LANE_CAPACITY_PER_THREAD`] jobs per configured read-only thread.
    #[must_use]
    pub fn for_read_only_threads(read_only_threads: u32) -> Self {
        Self {
            txn: DEFAULT_TXN_LANE_CAPACITY,
            query: DEFAULT_QUERY_LANE_CAPACITY,
            read_only: usize::try_from(read_only_threads)
                .unwrap_or(usize::MAX)
                .saturating_mul(READ_ONLY_LANE_CAPACITY_PER_THREAD),
        }
    }

    const fn get(&self, lane: ApiLane) -> usize {
        match lane {
            ApiLane::Txn => self.txn,
            ApiLane::Query => self.query,
            ApiLane::ReadOnly => self.read_only,
        }
    }
}

/// Counters of one lane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApiLaneStats {
    /// Jobs waiting now.
    pub depth: u64,
    /// Jobs started by the writer.
    pub executed: u64,
    /// Jobs answered [`ApiSkip::Expired`] at dequeue.
    pub expired: u64,
    /// Enqueues refused because the lane was full.
    pub rejected_full: u64,
    /// Enqueues refused, or queued jobs answered, because the writer had stopped.
    pub rejected_closed: u64,
}

/// Point-in-time copy of [`ApiQueueMetrics`], indexed like [`ApiLane::ALL`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApiQueueStatsSnapshot {
    /// Per-lane counters.
    pub lanes: [ApiLaneStats; LANE_COUNT],
}

impl ApiQueueStatsSnapshot {
    /// The counters of `lane`.
    #[must_use]
    pub const fn lane(&self, lane: ApiLane) -> ApiLaneStats {
        self.lanes[lane.index()]
    }
}

/// Lock-free API queue counters, exported on the monitor's Prometheus endpoint.
#[derive(Debug, Default)]
pub struct ApiQueueMetrics {
    depth: [AtomicU64; LANE_COUNT],
    executed: [AtomicU64; LANE_COUNT],
    expired: [AtomicU64; LANE_COUNT],
    rejected_full: [AtomicU64; LANE_COUNT],
    rejected_closed: [AtomicU64; LANE_COUNT],
    last_warn: Mutex<Option<Instant>>,
}

impl ApiQueueMetrics {
    /// Current counters.
    #[must_use]
    pub fn snapshot(&self) -> ApiQueueStatsSnapshot {
        let mut out = ApiQueueStatsSnapshot::default();
        for lane in ApiLane::ALL {
            let i = lane.index();
            out.lanes[i] = ApiLaneStats {
                depth: self.depth[i].load(Ordering::Relaxed),
                executed: self.executed[i].load(Ordering::Relaxed),
                expired: self.expired[i].load(Ordering::Relaxed),
                rejected_full: self.rejected_full[i].load(Ordering::Relaxed),
                rejected_closed: self.rejected_closed[i].load(Ordering::Relaxed),
            };
        }
        out
    }

    fn bump(counters: &[AtomicU64; LANE_COUNT], lane: ApiLane) {
        counters[lane.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Logs `what` at most once per [`WARN_INTERVAL`].
    fn warn_rate_limited(&self, lane: ApiLane, what: &str) {
        let now = Instant::now();
        let mut last = self
            .last_warn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| now.saturating_duration_since(at) < WARN_INTERVAL) {
            return;
        }
        *last = Some(now);
        drop(last);
        let s = self.snapshot();
        tracing::warn!(
            lane = lane.as_str(),
            txn_depth = s.lane(ApiLane::Txn).depth,
            query_depth = s.lane(ApiLane::Query).depth,
            read_only_depth = s.lane(ApiLane::ReadOnly).depth,
            expired_total = s.lanes.iter().map(|l| l.expired).sum::<u64>(),
            rejected_full_total = s.lanes.iter().map(|l| l.rejected_full).sum::<u64>(),
            "HTTP API queue {what}: the chain writer is busy with blocks or other API work"
        );
    }
}

/// The chain writer's API work queue. See the module documentation.
pub struct ApiQueue<J> {
    lanes: Mutex<[VecDeque<ApiEnvelope<J>>; LANE_COUNT]>,
    capacities: ApiQueueCapacities,
    doorbell_pending: AtomicBool,
    closed: AtomicBool,
    metrics: Arc<ApiQueueMetrics>,
}

impl<J: ApiJob> ApiQueue<J> {
    /// An empty, open queue.
    #[must_use]
    pub fn new(capacities: ApiQueueCapacities) -> Self {
        Self {
            lanes: Mutex::new([VecDeque::new(), VecDeque::new(), VecDeque::new()]),
            capacities,
            doorbell_pending: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            metrics: Arc::new(ApiQueueMetrics::default()),
        }
    }

    /// The queue's counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<ApiQueueMetrics> {
        Arc::clone(&self.metrics)
    }

    /// `true` once the writer has stopped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Jobs waiting in `lane`.
    #[must_use]
    pub fn len(&self, lane: ApiLane) -> usize {
        usize::try_from(self.metrics.depth[lane.index()].load(Ordering::Acquire))
            .unwrap_or(usize::MAX)
    }

    /// `true` when no lane holds a job.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        ApiLane::ALL.iter().all(|&lane| self.len(lane) == 0)
    }

    /// `true` when the query or transaction lane holds a job. Only a [`drain_slice`] serves
    /// those lanes; the read-only lane also has the read window.
    #[must_use]
    pub fn has_drain_work(&self) -> bool {
        self.len(ApiLane::Query) > 0 || self.len(ApiLane::Txn) > 0
    }

    /// Queues `envelope` and, unless a doorbell is already in flight, rings the writer with
    /// `ring` (a `try_send` of `DrainApiQueue`). Fails at once when the lane is full or the
    /// writer has stopped; the envelope is then dropped.
    pub fn enqueue(
        &self,
        envelope: ApiEnvelope<J>,
        ring: impl FnOnce() -> Result<(), DoorbellError>,
    ) -> Result<(), EnqueueError> {
        let lane = envelope.job.lane();
        let mut pruned = Vec::new();
        {
            let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
            // Checked under the lock: `close` sets the flag and then empties the lanes under
            // it, so nothing can be queued after the final sweep.
            if self.closed.load(Ordering::Acquire) {
                drop(lanes);
                ApiQueueMetrics::bump(&self.metrics.rejected_closed, lane);
                return Err(EnqueueError::Closed);
            }
            let capacity = self.capacities.get(lane);
            let queue = &mut lanes[lane.index()];
            if queue.len() >= capacity {
                // Requests whose caller already gave up (408) or whose deadline passed while
                // the writer was busy must not hold slots a live request needs: drop them from
                // the lane first. They are answered below, outside the lock.
                let now = Instant::now();
                let mut kept = VecDeque::with_capacity(queue.len());
                for queued in queue.drain(..) {
                    if queued.is_stale(now) {
                        pruned.push(queued);
                    } else {
                        kept.push_back(queued);
                    }
                }
                *queue = kept;
                self.metrics.depth[lane.index()]
                    .fetch_sub(u64::try_from(pruned.len()).unwrap_or(0), Ordering::AcqRel);
            }
            if queue.len() >= capacity {
                drop(lanes);
                self.answer_pruned(lane, pruned);
                ApiQueueMetrics::bump(&self.metrics.rejected_full, lane);
                self.metrics.warn_rate_limited(lane, "lane is full");
                return Err(EnqueueError::Full { lane, capacity });
            }
            queue.push_back(envelope);
            self.metrics.depth[lane.index()].fetch_add(1, Ordering::AcqRel);
        }
        self.answer_pruned(lane, pruned);
        if !self.doorbell_pending.swap(true, Ordering::AcqRel) {
            match ring() {
                Ok(()) => {}
                // The writer drains API work whenever its channel is empty, and a full
                // channel is never empty for long.
                Err(DoorbellError::Full) => self.doorbell_pending.store(false, Ordering::Release),
                // Answers this envelope too, with `Unavailable`.
                Err(DoorbellError::Disconnected) => self.close(),
            }
        }
        Ok(())
    }

    /// Answers envelopes dropped from a full lane by [`Self::enqueue`] as expired.
    fn answer_pruned(&self, lane: ApiLane, pruned: Vec<ApiEnvelope<J>>) {
        for stale in pruned {
            ApiQueueMetrics::bump(&self.metrics.expired, lane);
            stale.job.skip(ApiSkip::Expired);
        }
    }

    /// Called by the writer when it starts a drain: the next enqueue rings again.
    pub fn begin_drain(&self) {
        self.doorbell_pending.store(false, Ordering::Release);
    }

    /// Pops the next job of `lane` that is still wanted. Stale envelopes are answered
    /// [`ApiSkip::Expired`] on the way.
    pub fn pop_live(&self, lane: ApiLane, now: Instant) -> Option<ApiEnvelope<J>> {
        loop {
            let envelope = {
                let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
                let envelope = lanes[lane.index()].pop_front()?;
                self.metrics.depth[lane.index()].fetch_sub(1, Ordering::AcqRel);
                envelope
            };
            if envelope.is_stale(now) {
                ApiQueueMetrics::bump(&self.metrics.expired, lane);
                envelope.job.skip(ApiSkip::Expired);
                self.metrics
                    .warn_rate_limited(lane, "requests expired while queued");
                continue;
            }
            ApiQueueMetrics::bump(&self.metrics.executed, lane);
            return Some(envelope);
        }
    }

    /// Stops the queue: later enqueues fail with [`EnqueueError::Closed`] and every queued
    /// job is answered [`ApiSkip::Unavailable`]. Idempotent.
    pub fn close(&self) {
        let drained: Vec<ApiEnvelope<J>> = {
            let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
            self.closed.store(true, Ordering::Release);
            let mut drained = Vec::new();
            for lane in ApiLane::ALL {
                let queue = &mut lanes[lane.index()];
                self.metrics.depth[lane.index()].store(0, Ordering::Release);
                drained.extend(queue.drain(..));
            }
            drained
        };
        for envelope in drained {
            let lane = envelope.job.lane();
            ApiQueueMetrics::bump(&self.metrics.rejected_closed, lane);
            envelope.job.skip(ApiSkip::Unavailable);
        }
    }
}

/// Closes an [`ApiQueue`] when dropped, so a writer that exits or panics never leaves an API
/// caller waiting.
pub struct ApiQueueCloseGuard<J: ApiJob>(pub Arc<ApiQueue<J>>);

impl<J: ApiJob> Drop for ApiQueueCloseGuard<J> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Spring's read-only window schedule (`read-only-write-window-time-us`,
/// `read-only-read-window-time-us`), with an explicit clock so it is testable.
#[derive(Debug, Clone, Copy)]
pub struct ReadWindowPolicy {
    write_window: Duration,
    read_window: Duration,
    last_window_end: Instant,
}

impl ReadWindowPolicy {
    /// A policy whose first write window starts at `now`.
    #[must_use]
    pub fn new(write_window: Duration, read_window: Duration, now: Instant) -> Self {
        Self {
            write_window,
            read_window,
            last_window_end: now,
        }
    }

    /// `true` once a full write window has passed since the last read window.
    #[must_use]
    pub fn due(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_window_end) >= self.write_window
    }

    /// End of a read window starting at `start`.
    #[must_use]
    pub fn window_end(&self, start: Instant) -> Instant {
        start + self.read_window
    }

    /// Records that a read window ended at `now`.
    pub fn close(&mut self, now: Instant) {
        self.last_window_end = now;
    }
}

/// The writer side of a drain.
pub trait ApiDrainHost<J> {
    /// Runs one job. `window_end` is set for read-only jobs: the end of the read window.
    fn run(&mut self, envelope: ApiEnvelope<J>, window_end: Option<Instant>);
    /// `true` when a writer command is waiting (the host keeps it for the writer loop).
    fn main_pending(&mut self) -> bool;
    /// `true` when the waiting writer command is a block to apply: as Spring's read window
    /// ends when `net_plugin` receives a block, it ends every read window.
    fn block_pending(&mut self) -> bool;
    /// The budget of one read-only transaction (Spring `_ro_max_trx_time_us`).
    fn read_only_trx_budget(&self) -> Duration;
    /// The current time.
    fn now(&self) -> Instant;
}

/// One drain of the API queue. `idle` is `true` when the writer's channel was empty (the
/// writer would otherwise block), `false` when a `DrainApiQueue` doorbell triggered it.
///
/// Runs queries for up to [`QUERY_SLICE`]; otherwise at most one transaction; otherwise,
/// when `idle`, a read window. Queries come first as in Spring, where `chain_ro` queries run
/// at `priority::medium_low` and HTTP transactions at `priority::low`. Every job after the
/// first waits until the writer's channel is empty.
pub fn drain_slice<J: ApiJob, H: ApiDrainHost<J>>(
    queue: &ApiQueue<J>,
    host: &mut H,
    window: &mut ReadWindowPolicy,
    idle: bool,
) {
    queue.begin_drain();
    let slice_start = host.now();
    let mut ran = false;
    loop {
        if ran
            && (host.main_pending()
                || host.now().saturating_duration_since(slice_start) >= QUERY_SLICE)
        {
            return;
        }
        let Some(envelope) = queue.pop_live(ApiLane::Query, host.now()) else {
            break;
        };
        host.run(envelope, None);
        ran = true;
    }
    if ran {
        return;
    }
    if let Some(envelope) = queue.pop_live(ApiLane::Txn, host.now()) {
        host.run(envelope, None);
        return;
    }
    if idle && queue.len(ApiLane::ReadOnly) > 0 {
        run_read_window(queue, host, window, true);
    }
}

/// Runs read-only jobs until the read window ends or the lane is empty. A block waiting for
/// the writer ends any window, as in Spring (`switch_to_read_window` `should_exit`). While the
/// writer is idle (`interruptible`) any other waiting writer command ends it too; a window
/// opened because the write window elapsed otherwise runs to its end, as Spring's read window
/// excludes other writes.
///
/// After the first job a job starts only if its whole budget
/// ([`ApiDrainHost::read_only_trx_budget`]) fits before the window end; otherwise it stays
/// queued for the next window. This matches Spring, which never fails a read-only
/// transaction for running out of window but retries it in the next one
/// (`push_read_only_transaction`, `_ro_exhausted_trx_queue`). The first job always fits:
/// the budget is at most `read_window - 10 ms`.
pub fn run_read_window<J: ApiJob, H: ApiDrainHost<J>>(
    queue: &ApiQueue<J>,
    host: &mut H,
    window: &mut ReadWindowPolicy,
    interruptible: bool,
) {
    let start = host.now();
    let end = window.window_end(start);
    let budget = host.read_only_trx_budget();
    let mut ran = false;
    loop {
        if host.block_pending() || (interruptible && host.main_pending()) {
            break;
        }
        let now = host.now();
        if now >= end || (ran && end.saturating_duration_since(now) < budget) {
            break;
        }
        let Some(envelope) = queue.pop_live(ApiLane::ReadOnly, now) else {
            break;
        };
        host.run(envelope, Some(end));
        ran = true;
    }
    window.close(host.now());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::mpsc;

    /// A test job that reports how it ended on a channel.
    struct TestJob {
        id: u32,
        lane: ApiLane,
        done: mpsc::Sender<(u32, Result<(), ApiSkip>)>,
    }

    impl ApiJob for TestJob {
        fn lane(&self) -> ApiLane {
            self.lane
        }
        fn skip(self, reason: ApiSkip) {
            let _ = self.done.send((self.id, Err(reason)));
        }
    }

    struct Harness {
        queue: ApiQueue<TestJob>,
        done_tx: mpsc::Sender<(u32, Result<(), ApiSkip>)>,
        done_rx: mpsc::Receiver<(u32, Result<(), ApiSkip>)>,
        base: Instant,
    }

    impl Harness {
        fn new(capacities: ApiQueueCapacities) -> Self {
            let (done_tx, done_rx) = mpsc::channel();
            Self {
                queue: ApiQueue::new(capacities),
                done_tx,
                done_rx,
                base: Instant::now(),
            }
        }

        fn envelope(&self, id: u32, lane: ApiLane) -> ApiEnvelope<TestJob> {
            ApiEnvelope::new(
                TestJob {
                    id,
                    lane,
                    done: self.done_tx.clone(),
                },
                self.base,
                self.base + Duration::from_secs(3600),
                Arc::new(AtomicBool::new(false)),
            )
        }

        fn push(&self, id: u32, lane: ApiLane) {
            self.queue
                .enqueue(self.envelope(id, lane), || Ok(()))
                .expect("enqueue");
        }

        fn outcomes(&self) -> Vec<(u32, Result<(), ApiSkip>)> {
            self.done_rx.try_iter().collect()
        }
    }

    /// Records every event of a drain: jobs run and writer commands seen, on an injected clock.
    struct FakeWriter<'a> {
        clock: Cell<Instant>,
        /// Writer commands that arrive after the job with this index has run.
        main_after_job: Option<usize>,
        main_seen: bool,
        /// A block arrives after the job with this index has run.
        block_after_job: Option<usize>,
        /// Budget of one read-only transaction.
        ro_budget: Duration,
        cost_per_job: Duration,
        log: Vec<String>,
        done: &'a mpsc::Sender<(u32, Result<(), ApiSkip>)>,
        windows: Vec<Option<Instant>>,
    }

    impl<'a> FakeWriter<'a> {
        fn new(start: Instant, done: &'a mpsc::Sender<(u32, Result<(), ApiSkip>)>) -> Self {
            Self {
                clock: Cell::new(start),
                main_after_job: None,
                main_seen: false,
                block_after_job: None,
                ro_budget: Duration::ZERO,
                cost_per_job: Duration::from_micros(10),
                log: Vec::new(),
                done,
                windows: Vec::new(),
            }
        }

        fn jobs_run(&self) -> usize {
            self.log.iter().filter(|e| e.starts_with("job")).count()
        }
    }

    impl ApiDrainHost<TestJob> for FakeWriter<'_> {
        fn run(&mut self, envelope: ApiEnvelope<TestJob>, window_end: Option<Instant>) {
            self.log.push(format!("job {}", envelope.job.id));
            self.windows.push(window_end);
            let _ = self.done.send((envelope.job.id, Ok(())));
            self.clock.set(self.clock.get() + self.cost_per_job);
        }
        fn main_pending(&mut self) -> bool {
            if !self.main_seen && self.main_after_job.is_some_and(|n| self.jobs_run() >= n) {
                self.main_seen = true;
                self.log.push("main".to_owned());
            }
            self.main_seen
        }
        fn block_pending(&mut self) -> bool {
            let arrived = self.block_after_job.is_some_and(|n| self.jobs_run() >= n);
            if arrived && !self.log.iter().any(|e| e == "block") {
                self.log.push("block".to_owned());
            }
            arrived
        }
        fn read_only_trx_budget(&self) -> Duration {
            self.ro_budget
        }
        fn now(&self) -> Instant {
            self.clock.get()
        }
    }

    fn caps(txn: usize, query: usize, read_only: usize) -> ApiQueueCapacities {
        ApiQueueCapacities {
            txn,
            query,
            read_only,
        }
    }

    fn window(base: Instant) -> ReadWindowPolicy {
        ReadWindowPolicy::new(Duration::from_millis(200), Duration::from_millis(60), base)
    }

    /// A block (writer command) that arrives behind 100 queued queries runs after the first
    /// query, not after all 100: the old FIFO channel served them in arrival order.
    #[test]
    fn prr012_writer_command_preempts_queued_queries_after_one_job() {
        let h = Harness::new(caps(8, 128, 4));
        for id in 0..100 {
            h.push(id, ApiLane::Query);
        }
        let mut writer = FakeWriter::new(h.base, &h.done_tx);
        writer.main_after_job = Some(1);
        let mut win = window(h.base);
        drain_slice(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0".to_owned(), "main".to_owned()]);
        assert_eq!(h.queue.len(ApiLane::Query), 99);
    }

    /// Lanes are served query > txn > read-only, as Spring runs `chain_ro` queries at
    /// `priority::medium_low` before HTTP transactions at `priority::low`: queries stop at the
    /// 5 ms slice, a transaction runs only when no query waits, one per drain.
    #[test]
    fn prr012_drain_runs_a_query_slice_before_one_txn() {
        let h = Harness::new(caps(8, 128, 4));
        h.push(10, ApiLane::ReadOnly);
        h.push(100, ApiLane::Txn);
        h.push(101, ApiLane::Txn);
        for id in 0..4 {
            h.push(id, ApiLane::Query);
        }
        let mut writer = FakeWriter::new(h.base, &h.done_tx);
        writer.cost_per_job = Duration::from_millis(2);
        let mut win = window(h.base);

        // 2 ms per query: the third query starts at 4 ms, the fourth would start at 6 ms.
        drain_slice(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0", "job 1", "job 2"]);
        drain_slice(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log[3..], ["job 3"]);
        drain_slice(&h.queue, &mut writer, &mut win, false);
        drain_slice(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log[4..], ["job 100", "job 101"]);
        assert_eq!(
            h.queue.len(ApiLane::ReadOnly),
            1,
            "busy drains skip read-only work"
        );
        drain_slice(&h.queue, &mut writer, &mut win, true);
        assert_eq!(writer.log[6..], ["job 10"]);
    }

    /// An envelope whose deadline passed or whose caller cancelled is answered `Expired`
    /// without running.
    #[test]
    fn prr012_stale_envelopes_expire_without_running() {
        let h = Harness::new(caps(8, 8, 4));
        let mut expired = h.envelope(1, ApiLane::Query);
        expired.deadline = h.base + Duration::from_millis(1);
        h.queue.enqueue(expired, || Ok(())).expect("enqueue");
        let cancelled = h.envelope(2, ApiLane::Query);
        cancelled.cancel.store(true, Ordering::Relaxed);
        h.queue.enqueue(cancelled, || Ok(())).expect("enqueue");
        h.push(3, ApiLane::Query);

        let mut writer = FakeWriter::new(h.base + Duration::from_millis(5), &h.done_tx);
        let mut win = window(h.base);
        drain_slice(&h.queue, &mut writer, &mut win, true);
        assert_eq!(writer.log, vec!["job 3"]);
        let mut outcomes = h.outcomes();
        outcomes.sort_by_key(|(id, _)| *id);
        assert_eq!(
            outcomes,
            vec![
                (1, Err(ApiSkip::Expired)),
                (2, Err(ApiSkip::Expired)),
                (3, Ok(()))
            ]
        );
        let stats = h.queue.metrics().snapshot().lane(ApiLane::Query);
        assert_eq!((stats.expired, stats.executed, stats.depth), (2, 1, 0));
    }

    /// After the writer exits (the guard drops, as on a panic), queued callers are answered
    /// `Unavailable` and new enqueues fail at once.
    #[test]
    fn prr012_close_guard_answers_queued_callers_and_refuses_new_work() {
        let h = Harness::new(caps(8, 8, 4));
        let queue = Arc::new(ApiQueue::new(caps(8, 8, 4)));
        let (done_tx, done_rx) = mpsc::channel();
        for (id, lane) in [
            (1, ApiLane::Txn),
            (2, ApiLane::Query),
            (3, ApiLane::ReadOnly),
        ] {
            let env = ApiEnvelope::new(
                TestJob {
                    id,
                    lane,
                    done: done_tx.clone(),
                },
                h.base,
                h.base + Duration::from_secs(60),
                Arc::new(AtomicBool::new(false)),
            );
            queue.enqueue(env, || Ok(())).expect("enqueue");
        }
        let guard = ApiQueueCloseGuard(Arc::clone(&queue));
        let writer = std::thread::spawn(move || {
            let _guard = guard;
            panic!("writer panicked");
        });
        assert!(writer.join().is_err());
        let mut outcomes: Vec<_> = done_rx.try_iter().collect();
        outcomes.sort_by_key(|(id, _)| *id);
        assert_eq!(
            outcomes,
            vec![
                (1, Err(ApiSkip::Unavailable)),
                (2, Err(ApiSkip::Unavailable)),
                (3, Err(ApiSkip::Unavailable))
            ]
        );
        assert!(queue.is_closed() && queue.is_empty());
        let env = ApiEnvelope::new(
            TestJob {
                id: 4,
                lane: ApiLane::Query,
                done: done_tx,
            },
            h.base,
            h.base + Duration::from_secs(60),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(queue.enqueue(env, || Ok(())), Err(EnqueueError::Closed));
        let stats = queue.metrics().snapshot();
        assert_eq!(stats.lane(ApiLane::Query).rejected_closed, 2);
    }

    /// A full lane refuses at once; a full writer channel does not lose the wakeup (the
    /// doorbell flag resets, so the next enqueue rings again); a gone writer closes the queue.
    #[test]
    fn prr012_doorbell_rings_once_and_survives_a_full_channel() {
        let h = Harness::new(caps(8, 2, 4));
        let rings = Cell::new(0);
        let ring_ok = || {
            rings.set(rings.get() + 1);
            Ok(())
        };
        h.queue
            .enqueue(h.envelope(1, ApiLane::Query), ring_ok)
            .expect("enqueue");
        // A doorbell is in flight: no second ring.
        h.queue
            .enqueue(h.envelope(2, ApiLane::Query), || {
                rings.set(rings.get() + 1);
                Ok(())
            })
            .expect("enqueue");
        assert_eq!(rings.get(), 1);
        assert_eq!(
            h.queue.enqueue(h.envelope(3, ApiLane::Query), || Ok(())),
            Err(EnqueueError::Full {
                lane: ApiLane::Query,
                capacity: 2
            })
        );

        // The writer drains: the next enqueue rings again. The channel is full, so the
        // flag resets and the following enqueue rings once more.
        let mut writer = FakeWriter::new(h.base, &h.done_tx);
        let mut win = window(h.base);
        drain_slice(&h.queue, &mut writer, &mut win, true);
        assert_eq!(h.queue.len(ApiLane::Query), 0);
        h.queue
            .enqueue(h.envelope(4, ApiLane::Txn), || Err(DoorbellError::Full))
            .expect("queued despite a full writer channel");
        h.queue
            .enqueue(h.envelope(5, ApiLane::Txn), || {
                rings.set(rings.get() + 1);
                Ok(())
            })
            .expect("enqueue");
        assert_eq!(rings.get(), 2);
        // The work queued behind the full channel still runs once the channel empties.
        drain_slice(&h.queue, &mut writer, &mut win, true);
        drain_slice(&h.queue, &mut writer, &mut win, true);
        assert!(
            writer
                .log
                .ends_with(&["job 4".to_owned(), "job 5".to_owned()])
        );

        h.queue
            .enqueue(h.envelope(6, ApiLane::Query), || {
                Err(DoorbellError::Disconnected)
            })
            .expect("queued, then answered by close");
        assert!(h.queue.is_closed());
        assert!(h.outcomes().contains(&(6, Err(ApiSkip::Unavailable))));
    }

    /// Read-only jobs never run outside a read window while the writer is busy: the window
    /// opens after the write window, runs at most the read window, and every job gets the
    /// window end as its hard deadline. An idle writer opens one at once.
    #[test]
    fn prr012_read_only_jobs_run_only_inside_read_windows() {
        let h = Harness::new(caps(8, 8, 16));
        for id in 0..10 {
            h.push(id, ApiLane::ReadOnly);
        }
        let mut win = window(h.base);
        let mut writer = FakeWriter::new(h.base, &h.done_tx);
        writer.cost_per_job = Duration::from_millis(25);
        writer.ro_budget = Duration::from_millis(30);

        // Busy writer (doorbell drains): nothing runs, the write window has not elapsed.
        drain_slice(&h.queue, &mut writer, &mut win, false);
        assert!(writer.log.is_empty());
        assert!(!win.due(h.base + Duration::from_millis(199)));
        let opened = h.base + Duration::from_millis(200);
        assert!(win.due(opened));

        // The window opens at 200 ms and lasts 60 ms: jobs start at 200 and 225 ms.
        writer.clock.set(opened);
        run_read_window(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0", "job 1"]);
        let end = opened + Duration::from_millis(60);
        assert!(writer.windows.iter().all(|w| *w == Some(end)));
        // The next window is a full write window away.
        assert!(!win.due(writer.now() + Duration::from_millis(199)));

        // An idle writer runs read-only work at once, until a writer command arrives.
        writer.log.clear();
        writer.main_after_job = Some(2);
        drain_slice(&h.queue, &mut writer, &mut win, true);
        assert_eq!(writer.log, vec!["job 2", "job 3", "main"]);
    }

    /// A read-only job whose budget no longer fits in the window is not started with what is
    /// left of the window (where it could fail with a deadline error): it stays queued,
    /// unanswered, and runs first in the next window, as Spring retries an exhausted
    /// read-only transaction in the next read window. Before, job 2 started at 50 ms with only
    /// 10 ms of the window left.
    #[test]
    fn prr012_read_only_job_that_cannot_fit_waits_for_the_next_window() {
        let h = Harness::new(caps(8, 8, 16));
        for id in 0..3 {
            h.push(id, ApiLane::ReadOnly);
        }
        let mut win = window(h.base);
        let mut writer = FakeWriter::new(h.base, &h.done_tx);
        writer.cost_per_job = Duration::from_millis(25);
        writer.ro_budget = Duration::from_millis(30);

        let first = h.base + Duration::from_millis(200);
        writer.clock.set(first);
        run_read_window(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0", "job 1"]);
        assert_eq!(h.queue.len(ApiLane::ReadOnly), 1, "job 2 stays queued");
        let outcomes = h.outcomes();
        assert!(
            !outcomes.iter().any(|(id, _)| *id == 2),
            "job 2 is neither run nor answered: {outcomes:?}"
        );
        assert!(
            writer
                .windows
                .iter()
                .all(|w| *w == Some(first + Duration::from_millis(60)))
        );

        // The next window opens a write window later and runs job 2 with its full budget.
        let second = writer.now() + Duration::from_millis(200);
        assert!(win.due(second));
        writer.clock.set(second);
        run_read_window(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0", "job 1", "job 2"]);
        assert_eq!(
            writer.windows.last(),
            Some(&Some(second + Duration::from_millis(60)))
        );
        assert!(h.queue.is_empty());
    }

    /// A block waiting for the writer ends even a read window opened because the write window
    /// elapsed, as Spring's read window exits when `net_plugin` receives a block. Before, the
    /// block waited for the whole read window.
    #[test]
    fn prr012_block_ends_a_due_read_window() {
        let h = Harness::new(caps(8, 8, 16));
        for id in 0..10 {
            h.push(id, ApiLane::ReadOnly);
        }
        let mut win = window(h.base);
        let mut writer = FakeWriter::new(h.base + Duration::from_millis(200), &h.done_tx);
        writer.cost_per_job = Duration::from_millis(5);
        writer.block_after_job = Some(1);
        // Another writer command (a vote) does not end a due window.
        writer.main_after_job = Some(0);
        run_read_window(&h.queue, &mut writer, &mut win, false);
        assert_eq!(writer.log, vec!["job 0", "block"]);
        assert_eq!(h.queue.len(ApiLane::ReadOnly), 9);
    }

    /// Requests already answered 408 (cancelled) or past their deadline do not hold a full
    /// lane against a live request: the enqueue drops them from the lane and answers them
    /// `Expired`. Before, the live request got 503 while the lane held only dead entries.
    #[test]
    fn prr012_full_lane_drops_stale_entries_before_refusing() {
        let h = Harness::new(caps(8, 2, 4));
        h.push(2, ApiLane::Query);
        let gone = h.envelope(1, ApiLane::Query);
        h.queue.enqueue(gone, || Ok(())).expect("enqueue");
        // Cancelled after it was queued, behind a live entry.
        h.queue.lanes.lock().expect("lanes")[ApiLane::Query.index()][1]
            .cancel
            .store(true, Ordering::Relaxed);
        // The lane is full: entry 2 is live, entry 1 is dead.
        h.push(3, ApiLane::Query);
        assert_eq!(h.outcomes(), vec![(1, Err(ApiSkip::Expired))]);
        assert_eq!(h.queue.len(ApiLane::Query), 2);
        // Only live entries are left: the next one is refused.
        assert_eq!(
            h.queue.enqueue(h.envelope(4, ApiLane::Query), || Ok(())),
            Err(EnqueueError::Full {
                lane: ApiLane::Query,
                capacity: 2
            })
        );
        let stats = h.queue.metrics().snapshot().lane(ApiLane::Query);
        assert_eq!((stats.expired, stats.rejected_full, stats.depth), (1, 1, 2));
    }
}
