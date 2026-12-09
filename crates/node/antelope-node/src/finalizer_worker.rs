//! Local Savanna finalizer voting off the chain writer (PRR-069 phase 2).
//!
//! Spring votes asynchronously (`async_voting`, on by default): once a block is accepted the
//! controller posts `create_and_send_vote_msg` to its thread pool (`controller.cpp`), so the
//! safety file save and the BLS signature never hold up the next block. Before this module the
//! chain writer cast its own votes inline, so in `[ha_mesh]` mode every applied block waited
//! for the quorum `safety.dat` replication round trip or the threshold cosigning round trip
//! (up to `fsi_sync_timeout_ms` / `threshold_sign_timeout_ms` on a timeout).
//!
//! [`FinalizerWorker`] owns the [`FinalizerVoterPool`] on its own thread:
//!
//! - the writer submits one [`FinalizerJob`] per committed block and continues at once;
//! - safety reloads ([`FinalizerWorker::reload_safety`]) go through the same queue, so a reload
//!   (replicated `safety.dat`, HA promotion) is ordered with the votes around it;
//! - the worker persists every record before its signature (`SB-04`), gossips the votes through
//!   the local vote channel and leaves them in an inbox the writer drains into its fork tree
//!   (local QC aggregation);
//! - a vote failure is "no vote" from that key (rate-limited `finalizer` warning plus
//!   `antelope_finalizer_vote_failures_total`), never a block failure.
//!
//! The queue holds at most [`FINALIZER_VOTE_QUEUE_CAPACITY`] vote jobs. When it is full the
//! oldest vote job is dropped and counted (`antelope_finalizer_vote_jobs_dropped_total`): a
//! vote on an old block is worth less than one on the newest. In front of the first queued
//! vote job, between two vote jobs and behind the last one at most one fast-forward-only job
//! (no vote is wanted: startup replay, catch-up, paused finalizer, closed `[ha_mesh]` gate)
//! and one fire-and-forget safety reload wait: a newer fast-forward replaces the queued one,
//! a queued reload covers a newer request, and the jobs left in front of an evicted vote job
//! are coalesced again with the ones already in front of the next. Only blocking (promotion)
//! reloads are never coalesced. So the queue stays bounded even when the worker stalls (at
//! most `capacity` vote jobs plus `2 * (capacity + 1)` other jobs, besides blocking reloads
//! the writer waits on). On one branch the newest
//! verified strong QC claims at least as much as the older ones; across a fork switch the
//! replaced job may have claimed a higher QC target, which is only lost information, never a
//! safety risk (a fast-forward never signs and the strict persist rejects any regression).
//!
//! [`FinalizerWorker::pause_voting_and_wait`] is the hard stop of `pause_finalizer`, drains and
//! HA handoffs (PRR-069, PRR-067): once the pause is set no job that starts afterwards signs a
//! vote (queued vote jobs only fast-forward), and a round that is already running re-checks the
//! pause right before each signature, after its safety record was persisted, so it persists
//! but never signs. The call then waits for that round to end and reports whether it did: only
//! then does a `safety.dat` copied after the pause hold every vote the keys cast. A round still
//! running at the deadline (a stuck safety file disk, a quorum replication or cosign round
//! trip) makes the pause fail closed, and callers must not copy or hand off `safety.dat`.
//!
//! Peer votes are verified by the separate `vote_processor` pool, so a local vote never waits
//! behind peer vote verification.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use antelope_finality::{
    FinalityError, SafetyStoreError, SavannaBlockHeaderState, VoteMessage as FinalityVoteMessage,
};
use antelope_primitives::Qc;
use tokio::sync::mpsc as tokio_mpsc;

use crate::ha_mesh::{HaSafetyStore, HaSigningGate};
use crate::monitor::TelemetryHub;
use crate::p2p::VoteMessage as WireVoteMessage;
use crate::producer::{FinalizerVoterPool, VoteRound, finality_vote_to_wire};

/// Vote jobs the worker queue holds before the oldest one is dropped.
pub(crate) const FINALIZER_VOTE_QUEUE_CAPACITY: usize = 64;

/// Minimum interval between two `finalizer` vote-failure warnings; failures in between are
/// counted and reported with the next warning.
const VOTE_FAILURE_WARN_INTERVAL: Duration = Duration::from_secs(5);

/// What a [`FinalizerJob`] may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalizerJobMode {
    /// Vote on the block if the signing gate is open when the job runs (otherwise only
    /// fast-forward from its QC).
    Vote,
    /// Only fast-forward the safety info from the block's verified strong QC.
    FastForwardOnly,
}

/// Local finalizer work for one committed block, captured by the writer.
pub(crate) struct FinalizerJob {
    pub(crate) block_num: u32,
    /// Header state of the block to vote on (`Vote` jobs).
    pub(crate) latest_hs: Option<Arc<SavannaBlockHeaderState>>,
    /// Verified QC the block carried.
    pub(crate) received_qc: Option<Qc>,
    /// Header state of the QC's target block.
    pub(crate) qc_target_hs: Option<SavannaBlockHeaderState>,
    pub(crate) mode: FinalizerJobMode,
}

/// Result of a synchronous safety reload, `Err` with the reason.
type ReloadReply = std_mpsc::SyncSender<Result<bool, String>>;

enum Message {
    Job {
        job: Box<FinalizerJob>,
        enqueued: Instant,
    },
    ReloadSafety {
        reply: Option<ReloadReply>,
    },
}

impl Message {
    fn job_mode(&self) -> Option<FinalizerJobMode> {
        match self {
            Self::Job { job, .. } => Some(job.mode),
            Self::ReloadSafety { .. } => None,
        }
    }

    fn is_vote_job(&self) -> bool {
        self.job_mode() == Some(FinalizerJobMode::Vote)
    }

    fn is_fast_forward_job(&self) -> bool {
        self.job_mode() == Some(FinalizerJobMode::FastForwardOnly)
    }
}

struct Queued {
    seq: u64,
    msg: Message,
}

#[derive(Default)]
struct QueueState {
    queue: VecDeque<Queued>,
    /// Sequence number of the newest submitted message.
    submitted: u64,
    /// Every message up to this sequence number was processed (or dropped).
    completed: u64,
    /// No more messages are accepted (shutdown or a dead worker thread).
    closed: bool,
    /// A vote round that started while voting was not paused is running. Set and cleared by
    /// the worker under this lock, and the pause is set under it too, so a pause either keeps a
    /// job from voting or sees its round here (see [`FinalizerWorker::pause_voting_and_wait`]).
    vote_round_running: bool,
}

struct Shared {
    state: Mutex<QueueState>,
    /// Signals the worker that a message arrived or the queue closed.
    work: Condvar,
    /// Signals waiters that `completed` advanced or the queue closed.
    done: Condvar,
    /// Own votes not yet aggregated by the writer's fork tree.
    own_votes: Mutex<Vec<FinalityVoteMessage>>,
    own_votes_pending: AtomicBool,
    dropped_jobs: AtomicU64,
    /// Hard pause: jobs that start while set never sign (they only fast-forward), and every
    /// pool signer re-checks it right before each signature
    /// ([`FinalizerVoterPool::voting_pause_flag`]). Written under the `state` lock.
    voting_paused: Arc<AtomicBool>,
    /// A "local votes ready" nudge is queued on the writer channel and not handled yet.
    writer_nudge_pending: AtomicBool,
}

/// Index just after the last queued vote job (0 if there is none).
fn after_last_vote_job(queue: &VecDeque<Queued>) -> usize {
    queue
        .iter()
        .rposition(|q| q.msg.is_vote_job())
        .map_or(0, |i| i + 1)
}

/// Coalesces the messages in front of the first queued vote job (the whole queue if there is
/// none) after a vote job was evicted: keeps the newest fast-forward, the newest
/// fire-and-forget safety reload and every blocking (promotion) reload, in their order.
/// Dropping an older fast-forward follows the coalescing rule of [`FinalizerWorker::submit`]
/// and a later fire-and-forget reload covers an earlier one. The sequence numbers of the
/// dropped messages count as completed once a later message is processed.
fn compact_before_first_vote_job(queue: &mut VecDeque<Queued>) {
    let end = queue
        .iter()
        .position(|q| q.msg.is_vote_job())
        .unwrap_or(queue.len());
    let newest_fast_forward = queue
        .range(..end)
        .rposition(|q| q.msg.is_fast_forward_job());
    let newest_reload = queue
        .range(..end)
        .rposition(|q| matches!(q.msg, Message::ReloadSafety { reply: None }));
    let mut i = 0usize;
    queue.retain(|q| {
        let idx = i;
        i += 1;
        if idx >= end {
            return true;
        }
        match &q.msg {
            Message::Job { .. } if q.msg.is_fast_forward_job() => Some(idx) == newest_fast_forward,
            Message::ReloadSafety { reply: None } => Some(idx) == newest_reload,
            _ => true,
        }
    });
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    fn wait_idle(&self, timeout: Duration) -> bool {
        let target = lock(&self.state).submitted;
        self.wait_until(target, timeout)
    }

    /// Waits until every message up to sequence number `target` was processed (or dropped);
    /// `false` on timeout. A `timeout` too large for the clock means no deadline.
    fn wait_until(&self, target: u64, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut st = lock(&self.state);
        while st.completed < target && !st.closed {
            st = match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    self.done
                        .wait_timeout(st, deadline - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0
                }
                None => self
                    .done
                    .wait(st)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            };
        }
        true
    }

    /// Waits until no vote round that started before the current pause is running; `false`
    /// on timeout. A `timeout` too large for the clock means no deadline.
    fn wait_vote_round_ended(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut st = lock(&self.state);
        // Only the worker clears the flag (also when its thread exits), so a closed queue does
        // not end the wait: a round running during shutdown still runs.
        while st.vote_round_running {
            st = match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    self.done
                        .wait_timeout(st, deadline - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0
                }
                None => self
                    .done
                    .wait(st)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            };
        }
        true
    }

    fn close(&self) {
        let mut st = lock(&self.state);
        st.closed = true;
        st.queue.clear();
        st.completed = st.submitted;
        drop(st);
        self.work.notify_all();
        self.done.notify_all();
    }

    /// Called once the worker thread ended: no round runs any more.
    fn worker_exited(&self) {
        lock(&self.state).vote_round_running = false;
        self.close();
    }
}

/// Read-only view of a [`FinalizerWorker`] for callers outside the chain writer.
#[derive(Clone)]
pub(crate) struct FinalizerWorkerProbe {
    shared: Arc<Shared>,
}

impl FinalizerWorkerProbe {
    /// Waits until every job submitted so far was processed; `false` on timeout.
    #[must_use]
    pub(crate) fn wait_idle(&self, timeout: Duration) -> bool {
        self.shared.wait_idle(timeout)
    }

    /// Claims the right to nudge the writer to aggregate the own votes: `true` if no nudge is
    /// pending, and marks one pending, so the bounded writer channel holds at most one. Call
    /// [`Self::release_writer_nudge`] if the nudge could not be sent.
    pub(crate) fn claim_writer_nudge(&self) -> bool {
        !self
            .shared
            .writer_nudge_pending
            .swap(true, Ordering::AcqRel)
    }

    /// Gives back a claim of [`Self::claim_writer_nudge`] whose nudge was not sent.
    pub(crate) fn release_writer_nudge(&self) {
        self.shared
            .writer_nudge_pending
            .store(false, Ordering::Release);
    }
}

impl std::fmt::Debug for FinalizerWorkerProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinalizerWorkerProbe")
            .finish_non_exhaustive()
    }
}

/// Handle of the local finalizer voting thread, owned by the chain writer.
pub(crate) struct FinalizerWorker {
    shared: Arc<Shared>,
    telemetry: Arc<TelemetryHub>,
    capacity: usize,
    thread: Option<JoinHandle<()>>,
}

impl FinalizerWorker {
    /// Spawns the `antelope-finalizer` thread owning `pool`.
    ///
    /// Votes are gossiped through `gossip_tx`; `on_panic` is called with the panic message if
    /// the thread dies (the queue is closed and the node reports a critical failure).
    pub(crate) fn spawn(
        pool: FinalizerVoterPool<HaSafetyStore>,
        gate: HaSigningGate,
        telemetry: Arc<TelemetryHub>,
        gossip_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
        on_panic: Box<dyn FnOnce(String) + Send>,
    ) -> std::io::Result<Self> {
        Self::spawn_with_capacity(
            pool,
            gate,
            telemetry,
            gossip_tx,
            on_panic,
            FINALIZER_VOTE_QUEUE_CAPACITY,
        )
    }

    pub(crate) fn spawn_with_capacity(
        pool: FinalizerVoterPool<HaSafetyStore>,
        gate: HaSigningGate,
        telemetry: Arc<TelemetryHub>,
        gossip_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
        on_panic: Box<dyn FnOnce(String) + Send>,
        capacity: usize,
    ) -> std::io::Result<Self> {
        // The pool's signers re-check this flag right before each signature.
        let voting_paused = pool.voting_pause_flag();
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState::default()),
            work: Condvar::new(),
            done: Condvar::new(),
            own_votes: Mutex::new(Vec::new()),
            own_votes_pending: AtomicBool::new(false),
            dropped_jobs: AtomicU64::new(0),
            voting_paused,
            writer_nudge_pending: AtomicBool::new(false),
        });
        let mut runner = WorkerRunner {
            pool,
            gate,
            telemetry: Arc::clone(&telemetry),
            gossip_tx,
            shared: Arc::clone(&shared),
            votes_emitted_total: 0,
            last_failure_warn: None,
            suppressed_failures: 0,
        };
        let thread_shared = Arc::clone(&shared);
        let thread_telemetry = Arc::clone(&telemetry);
        let thread = std::thread::Builder::new()
            .name("antelope-finalizer".to_owned())
            .spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner.run()));
                // Whatever happened, nobody may wait on this queue any more.
                thread_shared.worker_exited();
                thread_telemetry.set_finalizer_vote_queue(0);
                if let Err(payload) = res {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_owned())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "non-string panic payload".to_owned());
                    tracing::error!(
                        target: "finalizer",
                        error = %msg,
                        "local finalizer worker thread panicked; this node casts no more votes"
                    );
                    on_panic(msg);
                }
            })?;
        Ok(Self {
            shared,
            telemetry,
            capacity: capacity.max(1),
            thread: Some(thread),
        })
    }

    /// Probe for waiting on the worker from outside the writer.
    pub(crate) fn probe(&self) -> FinalizerWorkerProbe {
        FinalizerWorkerProbe {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Queues `job` and returns at once with its sequence number (see
    /// [`Self::wait_for_job`]); `None` if the worker stopped.
    pub(crate) fn submit(&self, job: FinalizerJob) -> Option<u64> {
        let msg = Message::Job {
            job: Box::new(job),
            enqueued: Instant::now(),
        };
        let mut st = lock(&self.shared.state);
        if st.closed {
            return None;
        }
        st.submitted += 1;
        let seq = st.submitted;
        let mut dropped = 0u64;
        if msg.is_fast_forward_job() {
            // The newest fast-forward replaces the ones queued after the last vote job (none
            // is moved across a vote), so the queue stays bounded when the worker stalls on an
            // `[ha_mesh]` standby (one fast-forward plus one replicated-safety reload per block).
            let mut i = st.queue.len().min(after_last_vote_job(&st.queue));
            while i < st.queue.len() {
                if st.queue[i].msg.is_fast_forward_job() {
                    st.queue.remove(i);
                } else {
                    i += 1;
                }
            }
        } else if msg.is_vote_job() {
            let queued_votes = st.queue.iter().filter(|q| q.msg.is_vote_job()).count();
            if queued_votes >= self.capacity
                && let Some(oldest) = st.queue.iter().position(|q| q.msg.is_vote_job())
            {
                st.queue.remove(oldest);
                dropped = 1;
                // The jobs that waited in front of the evicted vote now sit in front of the
                // new first vote job, next to the ones already there: coalesce them again.
                compact_before_first_vote_job(&mut st.queue);
            }
        }
        st.queue.push_back(Queued { seq, msg });
        // Published under the queue lock so the gauge never goes backwards.
        self.telemetry
            .set_finalizer_vote_queue(st.queue.len() as u64);
        drop(st);
        self.shared.work.notify_one();
        if dropped > 0 {
            self.shared
                .dropped_jobs
                .fetch_add(dropped, Ordering::Relaxed);
            self.telemetry.record_finalizer_vote_jobs_dropped(dropped);
        }
        Some(seq)
    }

    /// Sets or clears the hard pause of local voting. While set, every job that starts only
    /// fast-forwards, and a round already running refuses each signature it has not created
    /// yet (its safety record is still persisted). Use [`Self::pause_voting_and_wait`] to
    /// pause: it also waits for the running round to end.
    pub(crate) fn set_voting_paused(&self, paused: bool) {
        // Under the queue lock: the worker reads the pause and marks its vote round running
        // under the same lock (see [`QueueState::vote_round_running`]).
        let _st = lock(&self.shared.state);
        self.shared.voting_paused.store(paused, Ordering::Release);
    }

    /// Hard pause of local voting (`pause_finalizer`, drain, HA handoff; PRR-069, PRR-067):
    /// sets the pause, then waits up to `timeout` until the vote round running when it was set
    /// ended (it persists its safety record but no longer signs). `true` once no round that may
    /// sign runs: a `safety.dat` copied afterwards holds every vote the keys cast. `false` if
    /// the round is still running (stuck in its safety persist, replication or cosign round
    /// trip): the pause stays set, but the caller must not report ready nor copy or hand off
    /// `safety.dat`; call [`Self::wait_vote_round_ended`] again later. Wait for the queue first
    /// ([`Self::wait_idle`]) to cast the votes on the blocks committed before the pause.
    #[must_use]
    pub(crate) fn pause_voting_and_wait(&self, timeout: Duration) -> bool {
        self.set_voting_paused(true);
        self.wait_vote_round_ended(timeout)
    }

    /// Waits up to `timeout` until no vote round that started while voting was not paused is
    /// running; `false` on timeout.
    #[must_use]
    pub(crate) fn wait_vote_round_ended(&self, timeout: Duration) -> bool {
        self.shared.wait_vote_round_ended(timeout)
    }

    /// Whether [`Self::set_voting_paused`] set the hard pause.
    pub(crate) fn is_voting_paused(&self) -> bool {
        self.shared.voting_paused.load(Ordering::Acquire)
    }

    /// Clears the "writer nudge pending" flag (see [`FinalizerWorkerProbe::claim_writer_nudge`])
    /// before the writer aggregates the own votes.
    pub(crate) fn clear_writer_nudge(&self) {
        self.shared
            .writer_nudge_pending
            .store(false, Ordering::Release);
    }

    /// Queues a monotonic reload of every key's safety info from the store (replicated
    /// `safety.dat` received), ordered after the jobs already queued.
    pub(crate) fn reload_safety(&self) {
        let mut st = lock(&self.shared.state);
        if st.closed {
            return;
        }
        // A reload queued after the last vote job reads the safety file when it runs, so it
        // covers this request too.
        let from = after_last_vote_job(&st.queue);
        if st
            .queue
            .iter()
            .skip(from)
            .any(|q| matches!(q.msg, Message::ReloadSafety { reply: None }))
        {
            return;
        }
        st.submitted += 1;
        let seq = st.submitted;
        st.queue.push_back(Queued {
            seq,
            msg: Message::ReloadSafety { reply: None },
        });
        self.telemetry
            .set_finalizer_vote_queue(st.queue.len() as u64);
        drop(st);
        self.shared.work.notify_one();
    }

    /// Reloads every key's safety info after the jobs already queued and waits up to
    /// `timeout` for the result (HA promotion). `Err` if the reload failed, timed out or the
    /// worker stopped.
    pub(crate) fn reload_safety_blocking(&self, timeout: Duration) -> Result<bool, String> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        {
            let mut st = lock(&self.shared.state);
            if st.closed {
                return Err("local finalizer worker stopped".to_owned());
            }
            st.submitted += 1;
            let seq = st.submitted;
            st.queue.push_back(Queued {
                seq,
                msg: Message::ReloadSafety { reply: Some(reply) },
            });
            self.telemetry
                .set_finalizer_vote_queue(st.queue.len() as u64);
        }
        self.shared.work.notify_one();
        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(std_mpsc::RecvTimeoutError::Timeout) => Err(format!(
                "local finalizer worker did not reload the safety file within {timeout:?}"
            )),
            Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                Err("local finalizer worker stopped".to_owned())
            }
        }
    }

    /// Waits until every job submitted so far was processed; `false` on timeout.
    pub(crate) fn wait_idle(&self, timeout: Duration) -> bool {
        self.shared.wait_idle(timeout)
    }

    /// Waits until the job with sequence number `seq` (from [`Self::submit`]) and every job
    /// before it was processed or dropped; `false` on timeout.
    pub(crate) fn wait_for_job(&self, seq: u64, timeout: Duration) -> bool {
        self.shared.wait_until(seq, timeout)
    }

    /// Whether any submitted job is not processed yet.
    #[cfg(test)]
    pub(crate) fn is_busy(&self) -> bool {
        let st = lock(&self.shared.state);
        st.completed < st.submitted && !st.closed
    }

    /// Takes the own votes cast since the last call, for the writer's fork tree.
    pub(crate) fn take_own_votes(&self) -> Vec<FinalityVoteMessage> {
        if !self.shared.own_votes_pending.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        std::mem::take(&mut *lock(&self.shared.own_votes))
    }
}

impl Drop for FinalizerWorker {
    fn drop(&mut self) {
        self.shared.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// State owned by the `antelope-finalizer` thread.
struct WorkerRunner {
    pool: FinalizerVoterPool<HaSafetyStore>,
    gate: HaSigningGate,
    telemetry: Arc<TelemetryHub>,
    gossip_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
    shared: Arc<Shared>,
    votes_emitted_total: u64,
    last_failure_warn: Option<Instant>,
    suppressed_failures: u64,
}

impl WorkerRunner {
    fn run(&mut self) {
        loop {
            let item = {
                let mut st = lock(&self.shared.state);
                loop {
                    if st.closed {
                        return;
                    }
                    if let Some(item) = st.queue.pop_front() {
                        // Published under the queue lock so the gauge never goes backwards.
                        self.telemetry
                            .set_finalizer_vote_queue(st.queue.len() as u64);
                        // Read under the lock the pause is set under: either this job sees
                        // the pause and never votes, or the pausing caller sees its round.
                        let may_vote = item.msg.is_vote_job()
                            && !self.shared.voting_paused.load(Ordering::Acquire);
                        st.vote_round_running = may_vote;
                        break (item, may_vote);
                    }
                    st = self
                        .shared
                        .work
                        .wait(st)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            let (item, may_vote) = item;
            match item.msg {
                Message::Job { job, enqueued } => self.run_job(*job, enqueued, may_vote),
                Message::ReloadSafety { reply } => {
                    let res = self
                        .pool
                        .reload_safety_from_store()
                        .map_err(|err| err.to_string());
                    if let Err(err) = &res
                        && reply.is_none()
                    {
                        tracing::warn!(
                            target: "finalizer",
                            error = %err,
                            "failed reloading the replicated finalizer safety file"
                        );
                    }
                    if let Some(reply) = reply {
                        let _ = reply.send(res);
                    }
                }
            }
            let mut st = lock(&self.shared.state);
            st.vote_round_running = false;
            if item.seq > st.completed {
                st.completed = item.seq;
            }
            drop(st);
            self.shared.done.notify_all();
        }
    }

    /// Runs one job: a vote (safety persist before signature, `SB-04`) when wanted, voting was
    /// not paused when the job started (`may_vote`) and the signing gate is open now, otherwise
    /// a fast-forward from the block's strong QC (ungated only while the gate is closed). The
    /// pool's signers re-check the pause and the gate right before each signature.
    fn run_job(&mut self, job: FinalizerJob, enqueued: Instant, may_vote: bool) {
        let gate_open = self.gate.is_signing_allowed_now();
        let voting = job.mode == FinalizerJobMode::Vote && gate_open && may_vote;
        let round = if voting {
            match job.latest_hs.as_deref() {
                Some(hs) => self.pool.on_block_accepted(
                    hs,
                    job.received_qc.as_ref(),
                    job.qc_target_hs.as_ref(),
                ),
                None => VoteRound::default(),
            }
        } else {
            match (job.received_qc.as_ref(), job.qc_target_hs.as_ref()) {
                (Some(qc), Some(target_hs)) => {
                    fast_forward_fsi_from_qc(&mut self.pool, gate_open, qc, target_hs)
                }
                _ => VoteRound::default(),
            }
        };
        let VoteRound {
            votes,
            fast_forwarded,
            failures,
        } = round;
        self.record_round_issues(job.block_num, fast_forwarded && !gate_open, &failures);
        if voting {
            self.telemetry
                .record_finalizer_vote_latency(enqueued.elapsed());
        }
        if votes.is_empty() {
            return;
        }

        let prev_total = self.votes_emitted_total;
        self.votes_emitted_total = prev_total.saturating_add(votes.len() as u64);
        self.telemetry.record_votes_emitted(votes.len() as u64);
        if prev_total == 0 {
            let msg = format!(
                "Finalizer active: emitted first Savanna vote on #{} (strong={})",
                job.block_num, votes[0].strong
            );
            eprintln!("VOTE   {msg}");
            self.telemetry.record_event("info", "finalizer", msg);
        }
        let wire: Vec<WireVoteMessage> = votes.iter().map(finality_vote_to_wire).collect();
        // Left for the writer's fork tree (local aggregation), then gossiped; the gossip task
        // nudges the writer after the broadcast, so peers may echo a vote back before the
        // writer drained it (the echo is a duplicate).
        lock(&self.shared.own_votes).extend(votes);
        self.shared.own_votes_pending.store(true, Ordering::Release);
        for vote in wire {
            let _ = self.gossip_tx.send(vote);
        }
    }

    /// Counts and reports the outcome of a round: ungated fast-forwards and per-key failures
    /// (rate-limited `finalizer` warning plus `antelope_finalizer_vote_failures_total`). In
    /// `[ha_mesh]` mode a failure also reloads the replicated safety file (monotonic), so the
    /// next round starts from the newest durable watermark.
    fn record_round_issues(
        &mut self,
        block_num: u32,
        ungated_fast_forward: bool,
        failures: &[(Option<antelope_crypto::BlsPublicKey>, FinalityError)],
    ) {
        if ungated_fast_forward {
            self.telemetry.record_ha_fsi_fast_forward();
        }
        if failures.is_empty() {
            return;
        }
        for (_, err) in failures {
            self.telemetry
                .record_vote_failure(classify_vote_failure(err));
        }
        let now = Instant::now();
        if self
            .last_failure_warn
            .is_none_or(|t| now.duration_since(t) >= VOTE_FAILURE_WARN_INTERVAL)
        {
            self.last_failure_warn = Some(now);
            let suppressed = std::mem::take(&mut self.suppressed_failures);
            for (key, err) in failures {
                tracing::warn!(
                    target: "finalizer",
                    block_num,
                    key = %key.map(|k| antelope_crypto::bls_public_key_to_str(&k)).unwrap_or_default(),
                    kind = classify_vote_failure(err),
                    error = %err,
                    suppressed_since_last_warning = suppressed,
                    "local finalizer cast no vote on this block; the block itself is unaffected"
                );
            }
        } else {
            self.suppressed_failures = self
                .suppressed_failures
                .saturating_add(failures.len() as u64);
        }
        if self.gate.is_managed()
            && let Err(err) = self.pool.reload_safety_from_store()
        {
            tracing::warn!(
                target: "finalizer",
                block_num,
                error = %err,
                "failed reloading the replicated finalizer safety file after a vote failure"
            );
        }
    }
}

/// Fast-forwards the local finalizers' safety info from a verified strong QC. With the
/// `[ha_mesh]` gate closed (standby, fenced) the persist runs inside
/// [`HaSafetyStore::fast_forward_scope`]: a monotonic, unreplicated merge, safe because a
/// fast-forward never signs (PRR-069). Otherwise it persists exactly like a vote. Runs only on
/// the finalizer worker thread, the single owner of that scope.
fn fast_forward_fsi_from_qc(
    pool: &mut FinalizerVoterPool<HaSafetyStore>,
    gate_open: bool,
    qc: &Qc,
    target_hs: &SavannaBlockHeaderState,
) -> VoteRound {
    if !qc.is_strong() {
        return VoteRound::default();
    }
    let _scope = (!gate_open).then(|| {
        pool.shared_store()
            .with_store(HaSafetyStore::fast_forward_scope)
    });
    pool.maybe_update_fsi_from_block_qc(qc, target_hs)
}

/// Metric label of a local finalizer vote failure
/// (`antelope_finalizer_vote_failures_total{kind}`): `gate` (closed `[ha_mesh]` signing gate,
/// or local voting paused while the round ran),
/// `quorum_timeout` (any quorum `safety.dat` replication failure), `cosign_timeout` (any
/// threshold BLS cosigning failure), `monotonicity` or `io`. Matches the exact messages the
/// `[ha_mesh]` safety store and threshold signer emit.
pub(crate) fn classify_vote_failure(err: &FinalityError) -> &'static str {
    use crate::ha_mesh::fsi_store::{
        FSI_GATE_REFUSED_MSG, FSI_QUORUM_REPLICATION_PREFIX, FSI_REPLICATION_STOPPED_MSG,
    };
    use crate::ha_mesh::gated::LOCAL_BLS_LEASE_EXPIRED_MSG;
    use crate::ha_mesh::threshold::{
        THRESHOLD_COORDINATOR_STOPPED_MSG, THRESHOLD_COSIGN_PREFIX, THRESHOLD_GATE_REFUSED_MSG,
        THRESHOLD_LEASE_LOST_AFTER_COSIGN_MSG,
    };
    use crate::producer::FINALIZER_VOTING_PAUSED_MSG;
    match err {
        FinalityError::Safety(SafetyStoreError::MonotonicityViolation { .. }) => "monotonicity",
        FinalityError::Safety(SafetyStoreError::Io(msg)) => {
            if msg == FSI_GATE_REFUSED_MSG
                || msg == THRESHOLD_GATE_REFUSED_MSG
                || msg == LOCAL_BLS_LEASE_EXPIRED_MSG
                || msg == THRESHOLD_LEASE_LOST_AFTER_COSIGN_MSG
                || msg == FINALIZER_VOTING_PAUSED_MSG
            {
                "gate"
            } else if msg == FSI_REPLICATION_STOPPED_MSG
                || msg.starts_with(FSI_QUORUM_REPLICATION_PREFIX)
            {
                "quorum_timeout"
            } else if msg == THRESHOLD_COORDINATOR_STOPPED_MSG
                || msg.starts_with(THRESHOLD_COSIGN_PREFIX)
            {
                "cosign_timeout"
            } else {
                "io"
            }
        }
        _ => "io",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use antelope_finality::{
        BlsSecretKey, FileSafetyStore, FinalizerSafetyInfo, FinalizerVoteSigner, SafetyStore,
    };
    use antelope_primitives::{BlockSlot, Checksum256, TimingSpec};
    use tempfile::TempDir;

    use super::*;
    use crate::ha_mesh::fsi_store::FsiReplicateCommand;
    use crate::ha_mesh::{FsiReplicationDispatcher, FsiSyncMode, ManualClock};
    use crate::monitor::TelemetryInit;
    use crate::producer::tests::{build_genesis_state, sign_empty_child};

    pub(crate) fn telemetry() -> Arc<TelemetryHub> {
        TelemetryHub::new(TelemetryInit {
            network: "test".to_owned(),
            chain_id: Checksum256::ZERO,
            backend: "mem",
            engine: "wasmi",
            timing: TimingSpec::ANTELOPE_500MS,
            boot_mode_label: "test".to_owned(),
            data_dir: PathBuf::from("unused"),
            state_path: None,
            blocks_dir: PathBuf::from("unused/blocks"),
            fork_db_path: PathBuf::from("unused/fork_db.dat"),
            configured_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            p2p_listen: None,
            monitor_listen: None,
            deep_api_listen: None,
            wormdb_endpoint: None,
            producer_names: Vec::new(),
            finalizer_keys_count: 1,
        })
    }

    /// Genesis plus `len` empty children (#101 ..).
    pub(crate) fn chain(
        len: u32,
    ) -> (
        SavannaBlockHeaderState,
        Vec<Arc<SavannaBlockHeaderState>>,
        Vec<BlsSecretKey>,
    ) {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let mut blocks = Vec::new();
        let (mut parent, mut valid) = (gen_hs.clone(), gen_valid);
        for i in 1..=len {
            let (hs, v, _) =
                sign_empty_child(&parent, BlockSlot(100 + i), &sk_a, None, &valid, &timing);
            blocks.push(Arc::new(hs.clone()));
            parent = hs;
            valid = v;
        }
        (gen_hs, blocks, fin_sks)
    }

    pub(crate) fn vote_job(hs: &Arc<SavannaBlockHeaderState>) -> FinalizerJob {
        FinalizerJob {
            block_num: hs.block_num(),
            latest_hs: Some(Arc::clone(hs)),
            received_qc: None,
            qc_target_hs: None,
            mode: FinalizerJobMode::Vote,
        }
    }

    const fn fast_forward_job(block_num: u32) -> FinalizerJob {
        FinalizerJob {
            block_num,
            latest_hs: None,
            received_qc: None,
            qc_target_hs: None,
            mode: FinalizerJobMode::FastForwardOnly,
        }
    }

    /// `[ha_mesh]` leader safety store in quorum mode whose replication ACKs the test controls.
    pub(crate) struct LeaderStore {
        _tmp: TempDir,
        pub(crate) store: HaSafetyStore,
        pub(crate) gate: HaSigningGate,
        pub(crate) replication: tokio_mpsc::UnboundedReceiver<FsiReplicateCommand>,
    }

    pub(crate) fn leader_store() -> LeaderStore {
        let tmp = TempDir::new().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(ManualClock::new(1_000)));
        gate.grant_lease(1, u64::MAX);
        let (tx, replication) = tokio_mpsc::unbounded_channel();
        // Long enough that only an explicit ACK ends a replication round in these tests.
        let dispatcher =
            FsiReplicationDispatcher::new(tx, FsiSyncMode::Quorum, Duration::from_secs(60));
        LeaderStore {
            _tmp: tmp,
            store: HaSafetyStore::managed(file, gate.clone(), dispatcher),
            gate,
            replication,
        }
    }

    pub(crate) fn spawn_worker(
        pool: FinalizerVoterPool<HaSafetyStore>,
        gate: HaSigningGate,
        capacity: usize,
    ) -> (
        FinalizerWorker,
        tokio_mpsc::UnboundedReceiver<WireVoteMessage>,
        Arc<TelemetryHub>,
    ) {
        let hub = telemetry();
        let (gossip_tx, gossip_rx) = tokio_mpsc::unbounded_channel();
        let worker = FinalizerWorker::spawn_with_capacity(
            pool,
            gate,
            Arc::clone(&hub),
            gossip_tx,
            Box::new(|_| {}),
            capacity,
        )
        .unwrap();
        (worker, gossip_rx, hub)
    }

    pub(crate) fn ack(cmd: FsiReplicateCommand) {
        cmd.ack_tx
            .expect("quorum replication waits for an ACK")
            .send(Ok(1))
            .unwrap();
    }

    /// Spring `async_voting`: a vote waiting for its quorum `safety.dat` replication round
    /// trip (or a cosign round trip) blocks only the finalizer worker. Before PRR-069 phase 2
    /// the chain writer ran this round inline, so the next block waited for the ACK.
    #[test]
    fn prr069_quorum_round_trip_blocks_only_the_worker_never_the_writer() {
        let (gen_hs, blocks, fin_sks) = chain(2);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, mut gossip, hub) =
            spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);

        worker.submit(vote_job(&blocks[0]));
        // The worker persisted the #101 record and now waits for its quorum ACK ...
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        // ... while the writer goes on: the next block's job is queued at once.
        worker.submit(vote_job(&blocks[1]));
        assert!(worker.is_busy());
        assert!(!worker.wait_idle(Duration::from_millis(20)));
        assert!(
            worker.take_own_votes().is_empty() && gossip.try_recv().is_err(),
            "no vote may escape before its safety record is replicated (SB-04)"
        );

        ack(first);
        ack(leader
            .replication
            .blocking_recv()
            .expect("replication of #102"));
        assert!(worker.wait_idle(Duration::from_secs(10)));
        let voted: Vec<Checksum256> = worker.take_own_votes().iter().map(|v| v.block_id).collect();
        assert_eq!(voted, vec![blocks[0].block_id(), blocks[1].block_id()]);
        assert_eq!(gossip.try_recv().unwrap().block_id, blocks[0].block_id());
        assert_eq!(gossip.try_recv().unwrap().block_id, blocks[1].block_id());
        let snap = hub.snapshot(0, 0, 0);
        assert_eq!(snap.savanna_votes.emitted, 2);
        assert_eq!(snap.savanna_votes.vote_queue, 0);
        assert!(worker.take_own_votes().is_empty());
    }

    #[test]
    fn prr069_full_queue_drops_the_oldest_vote_and_coalesces_fast_forwards() {
        let (gen_hs, blocks, fin_sks) = chain(4);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, _gossip, hub) = spawn_worker(pool, leader.gate.clone(), 2);

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        // The worker is busy with #101: everything below waits in the queue.
        worker.submit(vote_job(&blocks[1]));
        worker.submit(vote_job(&blocks[2]));
        worker.submit(fast_forward_job(103));
        worker.submit(fast_forward_job(104));
        let modes = |worker: &FinalizerWorker| -> Vec<(u32, bool)> {
            lock(&worker.shared.state)
                .queue
                .iter()
                .map(|q| match &q.msg {
                    Message::Job { job, .. } => (job.block_num, job.mode == FinalizerJobMode::Vote),
                    Message::ReloadSafety { .. } => (0, false),
                })
                .collect()
        };
        // Consecutive fast-forwards collapse into the newest.
        assert_eq!(modes(&worker), vec![(102, true), (103, true), (104, false)]);
        // A third queued vote job evicts the oldest; fast-forwards are never dropped.
        worker.submit(vote_job(&blocks[3]));
        assert_eq!(modes(&worker), vec![(103, true), (104, false), (104, true)]);
        assert_eq!(worker.shared.dropped_jobs.load(Ordering::Relaxed), 1);
        assert_eq!(hub.snapshot(0, 0, 0).savanna_votes.vote_jobs_dropped, 1);

        ack(first);
        ack(leader
            .replication
            .blocking_recv()
            .expect("replication of #103"));
        ack(leader
            .replication
            .blocking_recv()
            .expect("replication of #104"));
        assert!(worker.wait_idle(Duration::from_secs(10)));
        let voted: Vec<u32> = worker
            .take_own_votes()
            .iter()
            .map(|v| antelope_primitives::BlockHeader::num_from_id(&v.block_id))
            .collect();
        assert_eq!(voted, vec![101, 103, 104]);
    }

    /// `pause_finalizer` (and drains, HA handoffs) must stop voting once the writer replied:
    /// the operator then copies `safety.dat` to move the key. A vote job queued before the
    /// pause but started after it must not sign; before the fix the pause was only checked
    /// when a job was queued, so #102 below was still voted, persisted and gossiped.
    #[test]
    fn prr069_pause_stops_votes_queued_before_it() {
        let (gen_hs, blocks, fin_sks) = chain(3);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, mut gossip, _hub) =
            spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        ack(first);
        assert!(worker.wait_idle(Duration::from_secs(10)));
        // #103 waits behind the unACKed #102 when the pause is set.
        worker.submit(vote_job(&blocks[1]));
        let second = leader
            .replication
            .blocking_recv()
            .expect("replication of #102");
        worker.submit(vote_job(&blocks[2]));
        worker.set_voting_paused(true);
        ack(second);
        assert!(worker.wait_idle(Duration::from_secs(10)));

        let voted: Vec<Checksum256> = worker.take_own_votes().iter().map(|v| v.block_id).collect();
        assert_eq!(
            voted,
            vec![blocks[0].block_id()],
            "neither the running round nor the queued one votes after the pause"
        );
        assert_eq!(gossip.try_recv().unwrap().block_id, blocks[0].block_id());
        assert!(
            gossip.try_recv().is_err(),
            "no vote on #102 or #103 may be gossiped"
        );
        assert!(
            leader.replication.try_recv().is_err(),
            "no safety record for a #103 vote may be written"
        );

        // Resume: the next vote job signs again.
        worker.set_voting_paused(false);
        worker.submit(vote_job(&blocks[2]));
        ack(leader
            .replication
            .blocking_recv()
            .expect("replication of #103 after resume"));
        assert!(worker.wait_idle(Duration::from_secs(10)));
        let voted: Vec<Checksum256> = worker.take_own_votes().iter().map(|v| v.block_id).collect();
        assert_eq!(voted, vec![blocks[2].block_id()]);
    }

    /// PRR-069 / PRR-067 fail-closed pause: a vote round blocked inside its safety persist (here
    /// the quorum `safety.dat` replication ACK) past the pause deadline. Before the fix the
    /// worker checked the pause only when a job started, so once the persist finished the
    /// round signed and gossiped a vote after `pause_finalizer`, a drain or an HA handoff had
    /// already reported ready, i.e. after `safety.dat` may have been copied to the successor
    /// (a double vote). Now the pause reports the round as still running, and the round
    /// persists its record but refuses the signature. Covers the plain local key and the
    /// `[ha_mesh]` lease-gated signer.
    #[test]
    fn prr069_pause_refuses_the_signature_of_a_round_blocked_in_its_safety_persist() {
        for ha_gated_signer in [false, true] {
            let (gen_hs, blocks, fin_sks) = chain(2);
            let mut leader = leader_store();
            let pool = if ha_gated_signer {
                FinalizerVoterPool::new_with_signers(
                    leader.store.clone(),
                    &gen_hs,
                    Vec::new(),
                    vec![Arc::new(crate::ha_mesh::HaGatedLocalBlsSigner::new(
                        fin_sks[0].clone(),
                        leader.gate.clone(),
                    ))],
                )
            } else {
                FinalizerVoterPool::new_with_store(
                    leader.store.clone(),
                    &gen_hs,
                    vec![fin_sks[0].clone()],
                )
            }
            .unwrap();
            let (worker, mut gossip, hub) =
                spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);

            worker.submit(vote_job(&blocks[0]));
            // The #101 round is inside its safety persist, waiting for the quorum ACK.
            let first = leader
                .replication
                .blocking_recv()
                .expect("replication of #101");
            assert!(
                !worker.pause_voting_and_wait(Duration::from_millis(50)),
                "a round still running must not count as paused (signer {ha_gated_signer})"
            );
            assert!(worker.is_voting_paused());
            assert!(!worker.wait_vote_round_ended(Duration::ZERO));

            // The persist completes after the pause: the record is durable, no vote is signed.
            ack(first);
            assert!(worker.wait_vote_round_ended(Duration::from_secs(10)));
            assert!(worker.wait_idle(Duration::from_secs(10)));
            assert!(
                worker.take_own_votes().is_empty(),
                "the round must not sign after the pause (signer {ha_gated_signer})"
            );
            assert!(gossip.try_recv().is_err(), "no vote may be gossiped");
            let fsi = leader
                .store
                .load(&fin_sks[0].public_key())
                .unwrap()
                .expect("the #101 record was persisted before the refused signature");
            assert_eq!(
                fsi.last_vote.map(|v| v.block_id),
                Some(blocks[0].block_id())
            );
            assert_eq!(hub.snapshot(0, 0, 0).savanna_votes.vote_failures.gate, 1);
            assert_eq!(hub.snapshot(0, 0, 0).savanna_votes.emitted, 0);

            // A pause that finds no round running succeeds at once; resuming votes again.
            assert!(worker.pause_voting_and_wait(Duration::ZERO));
            worker.set_voting_paused(false);
            worker.submit(vote_job(&blocks[1]));
            ack(leader
                .replication
                .blocking_recv()
                .expect("replication of #102 after resume"));
            assert!(worker.wait_idle(Duration::from_secs(10)));
            let voted: Vec<Checksum256> =
                worker.take_own_votes().iter().map(|v| v.block_id).collect();
            assert_eq!(voted, vec![blocks[1].block_id()]);
        }
    }

    /// A stalled worker on an `[ha_mesh]` standby gets one fast-forward and one replicated
    /// safety reload per block. Before the fix only a fast-forward right at the queue tail was
    /// coalesced, so the alternating fast-forward / reload stream grew the queue without bound.
    #[test]
    fn prr069_stalled_worker_queue_stays_bounded_with_fast_forwards_and_reloads() {
        let (gen_hs, blocks, fin_sks) = chain(2);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, _gossip, _hub) =
            spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);
        let kinds = |worker: &FinalizerWorker| -> Vec<&'static str> {
            lock(&worker.shared.state)
                .queue
                .iter()
                .map(|q| match &q.msg {
                    Message::Job { job, .. } if job.mode == FinalizerJobMode::Vote => "vote",
                    Message::Job { .. } => "ff",
                    Message::ReloadSafety { .. } => "reload",
                })
                .collect()
        };

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        for n in 0..50 {
            worker.submit(fast_forward_job(200 + n));
            worker.reload_safety();
        }
        assert_eq!(kinds(&worker), vec!["reload", "ff"]);
        // Nothing moves across a vote job: the jobs before it keep their place.
        worker.submit(vote_job(&blocks[1]));
        for n in 0..50 {
            worker.submit(fast_forward_job(300 + n));
            worker.reload_safety();
        }
        assert_eq!(kinds(&worker), vec!["reload", "ff", "vote", "reload", "ff"]);
        assert_eq!(
            lock(&worker.shared.state)
                .queue
                .back()
                .map(|q| match &q.msg {
                    Message::Job { job, .. } => job.block_num,
                    Message::ReloadSafety { .. } => 0,
                }),
            Some(349),
            "the newest fast-forward is kept"
        );

        ack(first);
        ack(leader
            .replication
            .blocking_recv()
            .expect("replication of #102"));
        assert!(worker.wait_idle(Duration::from_secs(10)));
        assert_eq!(worker.take_own_votes().len(), 2);
    }

    /// A stalled worker on a voting node with fork or non-head blocks arriving (one
    /// fast-forward, one replicated safety reload and one vote job per block) evicts a vote job
    /// per block once the queue is full. Before the fix the fast-forward and reload left in
    /// front of each evicted vote job were never coalesced again, so the prefix grew by two
    /// entries per block for as long as the stall lasted.
    #[test]
    fn prr069_evicting_vote_jobs_keeps_the_prefix_coalesced() {
        const CAPACITY: usize = 2;
        let (gen_hs, blocks, fin_sks) = chain(2);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, _gossip, hub) = spawn_worker(pool, leader.gate.clone(), CAPACITY);

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        // The worker is stalled on #101's quorum ACK from here on.
        for n in 0..50 {
            worker.submit(fast_forward_job(200 + n));
            worker.reload_safety();
            worker.submit(vote_job(&blocks[1]));
        }
        {
            let st = lock(&worker.shared.state);
            assert!(
                st.queue.len() <= CAPACITY + 2 * (CAPACITY + 1),
                "queue grew to {} entries",
                st.queue.len()
            );
            let first_vote = st
                .queue
                .iter()
                .position(|q| q.msg.is_vote_job())
                .expect("vote jobs queued");
            let prefix = st.queue.range(..first_vote);
            let (ff, reloads) = prefix.fold((0, 0), |(ff, r), q| match &q.msg {
                Message::Job { .. } => (ff + 1, r),
                Message::ReloadSafety { .. } => (ff, r + 1),
            });
            assert!(
                ff <= 1 && reloads <= 1,
                "prefix holds {ff} ff, {reloads} reloads"
            );
            assert_eq!(
                st.queue.iter().filter(|q| q.msg.is_vote_job()).count(),
                CAPACITY
            );
            // Every job keeps its submission order.
            assert!(
                st.queue
                    .iter()
                    .zip(st.queue.iter().skip(1))
                    .all(|(a, b)| a.seq < b.seq)
            );
            // The kept fast-forward in front of the first vote job is the newest one there.
            let kept_ff = st.queue.range(..first_vote).find_map(|q| match &q.msg {
                Message::Job { job, .. } => Some(job.block_num),
                Message::ReloadSafety { .. } => None,
            });
            assert_eq!(kept_ff, Some(200 + 50 - CAPACITY as u32));
        }
        assert_eq!(worker.shared.dropped_jobs.load(Ordering::Relaxed), 48);
        assert_eq!(hub.snapshot(0, 0, 0).savanna_votes.vote_jobs_dropped, 48);

        // Unstall without casting the queued (repeated) votes; every sequence number,
        // including the coalesced ones, completes.
        worker.set_voting_paused(true);
        ack(first);
        assert!(worker.wait_idle(Duration::from_secs(10)));
        assert!(!worker.is_busy());
        assert_eq!(hub.snapshot(0, 0, 0).savanna_votes.vote_queue, 0);
    }

    /// `wait_idle` / `wait_for_job` with a timeout too large for the clock wait without a
    /// deadline instead of panicking (`Instant + Duration::MAX` overflows).
    #[test]
    fn prr069_wait_with_unbounded_timeout_does_not_panic() {
        let (gen_hs, blocks, fin_sks) = chain(1);
        let tmp = TempDir::new().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let pool = FinalizerVoterPool::new_with_store(
            HaSafetyStore::standalone(file),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, _gossip, _hub) = spawn_worker(
            pool,
            HaSigningGate::standalone_always_open(),
            FINALIZER_VOTE_QUEUE_CAPACITY,
        );
        assert!(worker.wait_idle(Duration::MAX));
        let seq = worker.submit(vote_job(&blocks[0])).expect("worker running");
        assert!(worker.wait_for_job(seq, Duration::MAX));
        assert!(worker.probe().wait_idle(Duration::MAX));
        assert_eq!(worker.take_own_votes().len(), 1);
    }

    /// HA promotion reloads the safety file only after every job queued before it, so the new
    /// leader never votes from in-memory safety info older than its own queued rounds.
    #[test]
    fn prr069_promotion_reload_is_ordered_after_queued_votes() {
        let (gen_hs, blocks, fin_sks) = chain(1);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, _gossip, _hub) =
            spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");
        let err = worker
            .reload_safety_blocking(Duration::from_millis(20))
            .expect_err("the reload must wait behind the queued vote");
        assert!(err.contains("did not reload"), "{err}");
        ack(first);
        worker
            .reload_safety_blocking(Duration::from_secs(10))
            .expect("reload after the queued vote");
        assert_eq!(worker.take_own_votes().len(), 1);
    }

    /// Signer that panics, standing in for any bug on the worker thread.
    struct PanickingSigner(antelope_crypto::BlsPublicKey);

    impl FinalizerVoteSigner for PanickingSigner {
        fn public_key(&self) -> antelope_crypto::BlsPublicKey {
            self.0
        }

        fn sign_vote(
            &self,
            _block_id: Checksum256,
            _finality_digest: &Checksum256,
            _strong: bool,
            _proposed_fsi: &FinalizerSafetyInfo,
        ) -> Result<antelope_crypto::BlsSignature, FinalityError> {
            panic!("injected finalizer signer panic");
        }
    }

    #[test]
    fn prr069_worker_panic_closes_the_queue_and_reports_a_critical_failure() {
        let (gen_hs, blocks, fin_sks) = chain(2);
        let tmp = TempDir::new().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let pool = FinalizerVoterPool::new_with_signers(
            HaSafetyStore::standalone(file),
            &gen_hs,
            Vec::new(),
            vec![Arc::new(PanickingSigner(fin_sks[0].public_key()))],
        )
        .unwrap();
        let (failure_tx, failure_rx) = std_mpsc::channel();
        let (gossip_tx, _gossip_rx) = tokio_mpsc::unbounded_channel();
        let worker = FinalizerWorker::spawn(
            pool,
            HaSigningGate::standalone_always_open(),
            telemetry(),
            gossip_tx,
            Box::new(move |msg| {
                let _ = failure_tx.send(msg);
            }),
        )
        .unwrap();

        worker.submit(vote_job(&blocks[0]));
        let msg = failure_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("critical failure reported");
        assert!(msg.contains("injected finalizer signer panic"), "{msg}");
        // Nobody can wait forever on a dead worker, and later jobs are ignored.
        assert!(worker.wait_idle(Duration::from_secs(10)));
        worker.submit(vote_job(&blocks[1]));
        assert!(!worker.is_busy());
        assert!(
            worker
                .reload_safety_blocking(Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn prr069_vote_failures_are_classified_for_metrics() {
        use antelope_finality::{FinalityError, SafetyStoreError};
        let io = |msg: &str| FinalityError::Safety(SafetyStoreError::Io(msg.to_owned()));
        assert_eq!(
            classify_vote_failure(&io(
                "ha_mesh signing gate is fenced/standby; refusing finalizer vote"
            )),
            "gate"
        );
        assert_eq!(
            classify_vote_failure(&io(
                "threshold BLS signing gate is fenced/standby; refusing vote"
            )),
            "gate"
        );
        assert_eq!(
            classify_vote_failure(&io(crate::producer::FINALIZER_VOTING_PAUSED_MSG)),
            "gate"
        );
        assert_eq!(
            classify_vote_failure(&io(
                "ha_mesh quorum safety.dat replication timed out after 50ms; refusing vote (SB-04 fail-closed)"
            )),
            "quorum_timeout"
        );
        assert_eq!(
            classify_vote_failure(&io(
                "threshold BLS cosigning timed out after 120ms (insufficient cosigners)"
            )),
            "cosign_timeout"
        );
        for (msg, kind) in [
            (
                "ha_mesh FSI replication service stopped; refusing vote (SB-04 fail-closed)",
                "quorum_timeout",
            ),
            (
                "ha_mesh quorum safety.dat channel disconnected; refusing vote",
                "quorum_timeout",
            ),
            (
                "ha_mesh quorum safety.dat replication failed: no quorum",
                "quorum_timeout",
            ),
            (
                "ha_mesh threshold signing coordinator stopped",
                "cosign_timeout",
            ),
            (
                "threshold BLS cosigning rejected: stale epoch",
                "cosign_timeout",
            ),
            (
                "threshold BLS cosigning channel disconnected",
                "cosign_timeout",
            ),
        ] {
            assert_eq!(classify_vote_failure(&io(msg)), kind, "{msg}");
        }
        assert_eq!(
            classify_vote_failure(&FinalityError::Safety(
                SafetyStoreError::MonotonicityViolation {
                    detail: "last_vote regressed".to_owned()
                }
            )),
            "monotonicity"
        );
        assert_eq!(
            classify_vote_failure(&io("failed to create safety directory: denied")),
            "io"
        );
    }
}
