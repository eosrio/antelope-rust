//! Async Tokio `[ha_mesh]` networking, quorum heartbeat/election loop, synchronous `safety.dat`
//! replication coordinator, and zero-missed-block handoff orchestration.
//!
//! The quorum loop never waits on the `safety.dat` store lock (which the writer holds across
//! its local `fsync`) for heartbeats or ACKs: `RequestVote` replies read the store's cached
//! snapshot, and replicated `FsiReplicate` merges and threshold cosign persists run on one
//! ordered `ha-safety-worker` thread whose completions return to the loop. An `FsiReplicateAck`
//! is sent only after its merge is durable (PRR-067).
//!
//! A remote `ThresholdSignRequest` reaches the safety worker only when its sender is the
//! producer this node recognises as leader of the current epoch and this node is not itself
//! leading or campaigning; the cosigner then bounds the proposed vote by its wall clock
//! (PRR-068). A validating cosigner (standby producer) first waits, on its own task and never
//! on the quorum loop or the safety worker, up to `threshold_cosign_wait_ms` for its chain
//! writer to validate the block (submitting the request's raw block trailer through the node's
//! [`HaBlockIngest`] when it lacks it), then re-checks the sender binding and decides the vote
//! on its own state (PRR-068 Stage B).
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::{
    BlsKeyShare, BlsPartialSignature, BlsPublicKey, MeshIdentityPublic, MeshIdentitySecret,
    bls_public_key_to_str,
};
use antelope_finality::{
    FileSafetyStore, FinalizerSafetyInfo, FinalizerVoteSigner, SavannaBlockHeaderState,
};
use antelope_primitives::Checksum256;
use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use super::fsi_store::{FsiReplicateCommand, FsiReplicationDispatcher, HaSafetyStore};
use super::protocol::{HaFenceStore, HaQuorumEngine, HaWireMessage, QuorumAction, QuorumEvent};
use super::threshold::{
    CosignBounds, CosignRejection, CosignRequest, ThresholdBlsVoteSigner, ThresholdCosigner,
    ThresholdSignCommand,
};
use super::transport::{MeshReader, MeshWriter, accept_authenticated, connect_authenticated};
use super::{
    COSIGN_MAX_BLOCK_AGE_MS, CosignRejectReason, HaBlockIngest, HaBlockIngestSlot, HaClock,
    HaHandoffRequest, HaHandoffResponse, HaMeshConfig, HaMeshStatus, HaMetricsSnapshot, HaNodeRole,
    HaRejectCounters, HaRoleState, HaSigningGate, HaSigningKind, HaValidatedBlockIndex,
    MonotonicClock, SystemWallClock, ThresholdTolerance,
};

/// Tick interval driving lease heartbeats, self-fencing, and standby election checks.
const MESH_TICK_INTERVAL: Duration = Duration::from_millis(50);
/// Base reconnect delay for primary outbound peer connectors (`local_node_id < peer.id`).
const RECONNECT_DELAY: Duration = Duration::from_millis(500);
/// TCP connect timeout for outbound primary and fallback peer dials.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Initial grace period before a larger-`node_id` peer initiates fallback outbound dialing,
/// giving the smaller-`node_id` primary dialer first shot on open networks.
const FALLBACK_INITIAL_GRACE: Duration = Duration::from_millis(1_500);
/// Base exponential backoff delay for fallback outbound retries while disconnected.
const FALLBACK_RETRY_BASE: Duration = Duration::from_millis(500);
/// Maximum exponential backoff delay for fallback outbound retries while disconnected.
const FALLBACK_RETRY_MAX: Duration = Duration::from_millis(4_000);
/// Polling cadence while a link is healthy (or within the fallback grace window) so disconnects
/// are detected promptly without busy-waiting.
const FALLBACK_LINK_CHECK_INTERVAL: Duration = Duration::from_millis(250);
/// Window during which an existing primary-initiated link beats a concurrent fallback-initiated
/// link so simultaneous inbound+outbound dials converge deterministically onto the same socket.
/// Once an existing primary link is older than this window, a freshly authenticated fallback
/// dial can only arrive if the remote peer no longer holds the primary link (e.g. restarted
/// behind NAT leaving a half-open socket), so replacing it heals connectivity cleanly.
const SIMULTANEOUS_DIAL_TIEBREAK_WINDOW: Duration = super::transport::HANDSHAKE_TIMEOUT;

/// Most cosign requests a validating cosigner keeps waiting for their block at once; further
/// requests are refused as `unknown_block` until one resolves.
const MAX_PENDING_COSIGN_RESOLUTIONS: usize = 16;
/// Most raw-block trailers a validating cosigner submits to its chain writer at once. A
/// trailer ingest can outlive its request's wait (slow writer), so it is bounded separately;
/// when full, the request still waits for the block to arrive over P2P.
const MAX_IN_FLIGHT_COSIGN_INGESTS: usize = 2;

/// Local chain health published from `NodeRuntime` to `[ha_mesh]` for chain-aware elections.
#[derive(Debug, Clone, Copy, Default)]
pub struct HaChainHealth {
    pub head_block_num: u32,
    pub head_age_ms: u64,
}

/// Role/safety transition events pushed from [`HaMeshService`] to `NodeRuntime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaRoleEvent {
    /// Node won a majority quorum lease at `epoch`; reload `safety.dat` and enable signing.
    Promoted { epoch: u64 },
    /// Node lost quorum or handed off; immediately pause local producer and finalizer.
    SteppedDown {
        epoch: u64,
        new_state: HaRoleState,
        reason: String,
    },
    /// Inbound replicated `safety.dat` advanced local disk watermarks; reload in-memory engines.
    SafetyUpdated { fsi_seq: u64 },
    /// Operator requested coordinated zero-missed-block handoff; `NodeRuntime` should wait for
    /// a safe quiet window / round end, pause local signing, and invoke
    /// [`HaMeshHandle::complete_handoff_drain`].
    HandoffDrainRequested {
        target_id: String,
        min_quiet_seconds: u64,
    },
}

enum ServiceControl {
    GetStatus(oneshot::Sender<HaMeshStatus>),
    RequestHandoff {
        req: HaHandoffRequest,
        reply: oneshot::Sender<Result<HaHandoffResponse>>,
    },
    CompleteHandoffDrain {
        reply: oneshot::Sender<Result<()>>,
    },
    UpdateChainHealth(HaChainHealth),
    /// Runs one quorum tick at the current clock time immediately (test driver).
    ForceTick(oneshot::Sender<()>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkDirection {
    Inbound,
    Outbound,
}

/// Returns `true` iff this socket was initiated by the lexicographically smaller `node_id`
/// (the primary dialer). Both endpoints independently compute the exact same boolean for any
/// given TCP connection without extra wire framing.
fn is_primary_initiated(local_id: &str, peer_id: &str, dir: LinkDirection) -> bool {
    match dir {
        LinkDirection::Outbound => local_id < peer_id,
        LinkDirection::Inbound => peer_id < local_id,
    }
}

/// Deterministic tie-breaker when a newly authenticated link arrives for a peer that already
/// has an active link in `peer_senders`.
fn should_replace_existing_link(
    existing_primary: bool,
    existing_age: Duration,
    incoming_primary: bool,
) -> bool {
    match (existing_primary, incoming_primary) {
        (true, true) | (false, false) => true,
        (false, true) => true,
        (true, false) => existing_age >= SIMULTANEOUS_DIAL_TIEBREAK_WINDOW,
    }
}

fn is_peer_active(links: &Mutex<BTreeSet<String>>, peer_id: &str) -> bool {
    links.lock().is_ok_and(|g| g.contains(peer_id))
}

async fn wait_shutdown(sd: &mut watch::Receiver<bool>) {
    let _ = sd.wait_for(|&v| v).await;
}

/// Most bytes a link's outbound queue may hold, written-out frames excluded, for the leader
/// to still attach a cosign raw block trailer to it. A trailer is only useful if it arrives
/// within the cosign wait; queued behind a backlog of a peer that stopped reading (paused
/// process, hung host, blackholed route with no RST) it never does, and each one would keep a
/// full block in memory until the socket finally fails. Past this bound the producer gets the
/// request without the trailer and waits for the block over P2P (PRR-068 Stage B).
const MAX_LINK_TRAILER_BACKLOG_BYTES: usize = 2 * super::transport::MAX_MESH_FRAME_BYTES;

/// Outbound frame queue of one mesh link, counting the bytes queued and not yet written.
struct LinkSender {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Bytes sent into `tx` that the link's writer has not finished writing yet.
    queued_bytes: Arc<AtomicUsize>,
}

impl LinkSender {
    fn new(tx: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self {
            tx,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Queues `frame` for the link's writer. Counted before it is queued, so the writer's
    /// release after the write can never run first.
    fn send(&self, frame: Vec<u8>) {
        let len = frame.len();
        self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        if self.tx.send(frame).is_err() {
            self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
        }
    }

    fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }
}

struct ActivePeerLink {
    conn_id: u64,
    tx: LinkSender,
    /// Dropping this sender immediately cancels the link's reader/writer tasks.
    _close_tx: oneshot::Sender<()>,
    /// `true` iff initiated by the lexicographically smaller `node_id`.
    primary_initiated: bool,
    /// Monotonic instant when this connection became the active link for the peer.
    connected_at: tokio::time::Instant,
}

struct OutboundConnectorCtx {
    cluster_id: String,
    local_id: String,
    secret: Arc<MeshIdentitySecret>,
    peer_id: String,
    peer_addr: String,
    peer_pub: MeshIdentityPublic,
    inbound_tx: mpsc::UnboundedSender<PeerInbound>,
    conn_ids: Arc<std::sync::atomic::AtomicU64>,
    links: Arc<Mutex<BTreeSet<String>>>,
    shutdown_rx: watch::Receiver<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOutcome {
    Shutdown,
    AlreadyConnected,
    RanConnection,
    Failed,
}

struct PeerInbound {
    peer_id: String,
    conn_id: u64,
    event: PeerInboundEvent,
}

enum PeerInboundEvent {
    Connected {
        tx: LinkSender,
        close_tx: oneshot::Sender<()>,
        primary_initiated: bool,
    },
    Message(Box<HaWireMessage>),
    Disconnected,
}

struct PendingFsiWaiter {
    epoch: u64,
    fsi_seq: u64,
    required_remote_acks: usize,
    acked_peers: BTreeSet<String>,
    ack_tx: std::sync::mpsc::SyncSender<Result<u64, String>>,
    deadline_ms: u64,
}

struct PendingThresholdWaiter {
    epoch: u64,
    request_id: u64,
    finality_digest: Checksum256,
    strong: bool,
    threshold: usize,
    partials: Vec<BlsPartialSignature>,
    seen_share_indices: BTreeSet<u16>,
    /// Peers the request was sent to.
    asked: BTreeSet<String>,
    /// Asked peers that answered with a verified partial signature.
    answered: BTreeSet<String>,
    /// Asked peers that refused it and have not answered with a partial since (each at most
    /// once, never after a partial), with their reasons.
    refusals: Vec<(String, String)>,
    reply_tx: std::sync::mpsc::SyncSender<Result<Vec<BlsPartialSignature>, String>>,
    deadline_ms: u64,
}

impl PendingThresholdWaiter {
    /// Records that `peer` answered with a verified partial signature. A refusal it sent
    /// earlier no longer counts: its share is in `partials` now, so keeping the refusal
    /// would take it off the outstanding peers twice.
    fn record_partial_from(&mut self, peer: &str) {
        if self.asked.contains(peer) {
            self.answered.insert(peer.to_owned());
            self.refusals.retain(|(p, _)| p != peer);
        }
    }

    /// Records a refusal from `peer`. Only a peer the request was sent to counts, once, and
    /// only if it has not already answered with a partial signature; returns whether it
    /// counted.
    fn record_refusal(&mut self, peer: &str, reason: String) -> bool {
        if !self.asked.contains(peer)
            || self.answered.contains(peer)
            || self.refusals.iter().any(|(p, _)| p == peer)
        {
            return false;
        }
        self.refusals.push((peer.to_owned(), reason));
        true
    }

    /// Whether the threshold can no longer be reached: the shares collected plus the asked
    /// peers that have not answered yet fall short of it.
    fn unreachable(&self) -> bool {
        let outstanding = self
            .asked
            .len()
            .saturating_sub(self.answered.len())
            .saturating_sub(self.refusals.len());
        self.partials.len() + outstanding < self.threshold
    }
}

/// Safety-store write handed from the quorum loop to the `ha-safety-worker` thread.
enum SafetyJob {
    /// Durable monotonic merge of replicated `safety.dat` bytes, answered with an
    /// `FsiReplicateAck` once complete.
    Merge {
        from_peer: String,
        epoch: u64,
        fsi_seq: u64,
        safety_bytes: Vec<u8>,
    },
    /// Threshold cosign request: independent `SB-04` persist, then the partial signature.
    Cosign(Box<CosignJob>),
}

struct CosignJob {
    from_peer: String,
    epoch: u64,
    local_epoch: u64,
    request_id: u64,
    group_public_key: BlsPublicKey,
    block_id: Checksum256,
    finality_digest: Checksum256,
    strong: bool,
    proposed_fsi: FinalizerSafetyInfo,
    /// Header state of `block_id` this node validated (validating cosigners, PRR-068 Stage B).
    validated: Option<Arc<SavannaBlockHeaderState>>,
}

/// Result of a [`SafetyJob`] returned to the quorum loop.
enum SafetyCompletion {
    Merged {
        from_peer: String,
        epoch: u64,
        fsi_seq: u64,
        result: Result<bool, String>,
    },
    Cosigned {
        from_peer: String,
        epoch: u64,
        request_id: u64,
        share_index: u16,
        result: Result<BlsPartialSignature, String>,
    },
}

/// Ordered single-thread executor of quorum-loop safety-store writes (`ha-safety-worker`).
///
/// One thread keeps every peer's jobs in arrival order (FIFO), so an `FsiReplicateAck` never
/// overtakes an earlier merge. The thread exits once the quorum loop drops the job sender.
struct HaSafetyWorker {
    jobs: std::sync::mpsc::Sender<SafetyJob>,
    /// The quorum engine's current epoch, published by the quorum loop and read when a cosign
    /// job *runs* (it may wait behind slow merges), so a stale leader's request is fenced by
    /// the epoch at execution time rather than the one at submit time.
    live_epoch: Arc<AtomicU64>,
    stopped_logged: AtomicBool,
}

impl HaSafetyWorker {
    fn spawn(
        safety_store: HaSafetyStore,
        cosigner: Option<ThresholdCosigner>,
        done_tx: mpsc::UnboundedSender<SafetyCompletion>,
    ) -> Result<Self> {
        let (jobs, rx) = std::sync::mpsc::channel::<SafetyJob>();
        let live_epoch = Arc::new(AtomicU64::new(0));
        let worker_epoch = Arc::clone(&live_epoch);
        std::thread::Builder::new()
            .name("ha-safety-worker".to_owned())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let done = run_safety_job_guarded(
                        &safety_store,
                        cosigner.as_ref(),
                        &worker_epoch,
                        job,
                    );
                    if done_tx.send(done).is_err() {
                        break;
                    }
                }
            })
            .context("failed spawning ha-safety-worker thread")?;
        Ok(Self {
            jobs,
            live_epoch,
            stopped_logged: AtomicBool::new(false),
        })
    }

    /// Publishes the quorum engine's current epoch to the worker.
    fn publish_epoch(&self, epoch: u64) {
        self.live_epoch.fetch_max(epoch, Ordering::AcqRel);
    }

    fn submit(&self, job: SafetyJob) {
        if self.jobs.send(job).is_err() && !self.stopped_logged.swap(true, Ordering::AcqRel) {
            tracing::error!(
                target: "ha_mesh",
                "ha-safety-worker stopped; replicated safety.dat merges and threshold cosigns are dropped until restart"
            );
        }
    }
}

/// Runs one job, turning a panic into a failed completion so one bad job never kills the
/// worker thread (which would silently stop every later `FsiReplicateAck` and cosign).
fn run_safety_job_guarded(
    safety_store: &HaSafetyStore,
    cosigner: Option<&ThresholdCosigner>,
    live_epoch: &AtomicU64,
    job: SafetyJob,
) -> SafetyCompletion {
    let failed = |msg: String| match &job {
        SafetyJob::Merge {
            from_peer,
            epoch,
            fsi_seq,
            ..
        } => SafetyCompletion::Merged {
            from_peer: from_peer.clone(),
            epoch: *epoch,
            fsi_seq: *fsi_seq,
            result: Err(msg),
        },
        SafetyJob::Cosign(c) => SafetyCompletion::Cosigned {
            from_peer: c.from_peer.clone(),
            epoch: c.epoch,
            request_id: c.request_id,
            share_index: cosigner.map_or(0, |c| c.share().share_index),
            result: Err(msg),
        },
    };
    let fallback = failed("ha-safety-worker job panicked".to_owned());
    let mut job = Some(job);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let job = job.take().expect("job present");
        run_safety_job(
            safety_store,
            cosigner,
            live_epoch.load(Ordering::Acquire),
            job,
        )
    }));
    outcome.unwrap_or_else(|_| {
        tracing::error!(
            target: "ha_mesh",
            "ha-safety-worker job panicked; replying with a failure"
        );
        fallback
    })
}

fn run_safety_job(
    safety_store: &HaSafetyStore,
    cosigner: Option<&ThresholdCosigner>,
    live_epoch: u64,
    job: SafetyJob,
) -> SafetyCompletion {
    match job {
        SafetyJob::Merge {
            from_peer,
            epoch,
            fsi_seq,
            safety_bytes,
        } => SafetyCompletion::Merged {
            from_peer,
            epoch,
            fsi_seq,
            result: safety_store
                .merge_inbound_bytes(&safety_bytes)
                .map_err(|e| e.to_string()),
        },
        SafetyJob::Cosign(job) => {
            let (share_index, result) = match cosigner {
                Some(cosigner) => (
                    cosigner.share().share_index,
                    cosigner
                        .evaluate_and_cosign(&CosignRequest {
                            req_epoch: job.epoch,
                            current_epoch: job.local_epoch.max(live_epoch),
                            group_public_key: &job.group_public_key,
                            block_id: job.block_id,
                            finality_digest: job.finality_digest,
                            strong: job.strong,
                            proposed_fsi: &job.proposed_fsi,
                            validated: job.validated.as_deref(),
                        })
                        .map_err(|rej| rej.to_string()),
                ),
                None => (
                    0,
                    Err("peer does not hold a threshold BLS share".to_owned()),
                ),
            };
            SafetyCompletion::Cosigned {
                from_peer: job.from_peer,
                epoch: job.epoch,
                request_id: job.request_id,
                share_index,
                result,
            }
        }
    }
}

/// Cloneable control handle to a running [`HaMeshService`].
#[derive(Clone)]
pub struct HaMeshHandle {
    local_addr: SocketAddr,
    gate: HaSigningGate,
    safety_store: HaSafetyStore,
    threshold_signer: Option<Arc<dyn FinalizerVoteSigner>>,
    ctrl_tx: mpsc::UnboundedSender<ServiceControl>,
    metrics_rx: watch::Receiver<HaMetricsSnapshot>,
    shutdown_tx: watch::Sender<bool>,
    rejects: Arc<HaRejectCounters>,
    threshold_tolerance: Option<ThresholdTolerance>,
    validated_block_index: Option<HaValidatedBlockIndex>,
    block_ingest: HaBlockIngestSlot,
}

impl std::fmt::Debug for HaMeshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaMeshHandle")
            .field("local_addr", &self.local_addr)
            .field("signing_allowed", &self.gate.is_signing_allowed_now())
            .finish()
    }
}

impl HaMeshHandle {
    /// Bound TCP listener address of this node's encrypted `[ha_mesh]` server.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Lock-free hardware-clock signing gate consulted synchronously before block/vote signing.
    #[must_use]
    pub fn signing_gate(&self) -> HaSigningGate {
        self.gate.clone()
    }

    /// Managed replicated [`HaSafetyStore`] to hand to `FinalizerVoterPool`.
    #[must_use]
    pub fn safety_store(&self) -> HaSafetyStore {
        self.safety_store.clone()
    }

    /// Optional Track P5 Phase 2 `t-of-n` Threshold BLS12-381 [`FinalizerVoteSigner`] when
    /// `ha_mesh.threshold_bls_share_file` is configured on a producer node.
    #[must_use]
    pub fn threshold_signer(&self) -> Option<Arc<dyn FinalizerVoteSigner>> {
        self.threshold_signer.clone()
    }

    /// Validated block index of this node's validating cosigner (PRR-068 Stage B): the node
    /// runtime feeds it every committed block's header state. `None` unless this node is a
    /// producer holding a threshold share.
    #[must_use]
    pub fn validated_block_index(&self) -> Option<HaValidatedBlockIndex> {
        self.validated_block_index.clone()
    }

    /// Installs the node's block hooks: the leader attaches the raw block it votes on to each
    /// cosign request, and a validating cosigner applies a block it lacks from that trailer.
    /// Only the first installation takes effect (`false` afterwards).
    pub fn set_block_ingest(&self, ingest: Arc<dyn HaBlockIngest>) -> bool {
        self.block_ingest.install(ingest)
    }

    /// Latest lightweight HA metrics snapshot for Prometheus `/metrics`.
    #[must_use]
    pub fn metrics_snapshot(&self) -> HaMetricsSnapshot {
        let mut snap = *self.metrics_rx.borrow();
        let now = self.gate.now_ms();
        snap.signing_allowed = self.gate.is_signing_allowed_at(now);
        snap.lease_remaining_ms = self.gate.lease_remaining_ms(now);
        snap.signing_refused_block = self.gate.refusal_count(HaSigningKind::Block);
        snap.signing_refused_vote = self.gate.refusal_count(HaSigningKind::Vote);
        snap.signing_refused_threshold = self.gate.refusal_count(HaSigningKind::Threshold);
        snap.safety_persist_latency_ms = self.safety_store.last_persist_latency_ms();
        snap.cosign_rejected = self.rejects.cosign_counts();
        snap.fsi_merge_rejected = self.rejects.fsi_merge_counts();
        snap.threshold_tolerance = self.threshold_tolerance;
        snap
    }

    /// Refused cosign / replicated-FSI counters of this service.
    #[must_use]
    pub fn reject_counters(&self) -> Arc<HaRejectCounters> {
        Arc::clone(&self.rejects)
    }

    /// Updates local chain head height & age for chain-aware failover eligibility.
    pub fn update_chain_health(&self, health: HaChainHealth) {
        let _ = self.ctrl_tx.send(ServiceControl::UpdateChainHealth(health));
    }

    /// Fetches full live [`HaMeshStatus`] (for `GET /v1/ha/status` and `antelope-node ha status`).
    pub async fn status(&self) -> Result<HaMeshStatus> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(ServiceControl::GetStatus(tx))
            .map_err(|_| anyhow::anyhow!("ha_mesh service stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("ha_mesh status query dropped"))
    }

    /// Initiates a coordinated zero-missed-block handoff (`POST /v1/ha/handoff`).
    pub async fn request_handoff(&self, req: HaHandoffRequest) -> Result<HaHandoffResponse> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(ServiceControl::RequestHandoff { req, reply: tx })
            .map_err(|_| anyhow::anyhow!("ha_mesh service stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("ha_mesh handoff request dropped"))?
    }

    /// Called by `NodeRuntime` once the producer has reached a safe quiet window / completed its
    /// active round and paused local signing, transferring final `safety.dat` & leadership.
    pub async fn complete_handoff_drain(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(ServiceControl::CompleteHandoffDrain { reply: tx })
            .map_err(|_| anyhow::anyhow!("ha_mesh service stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("ha_mesh handoff completion dropped"))?
    }

    /// Cleanly stops all mesh listener, peer connector, and quorum loop tasks.
    pub fn shutdown(&self) {
        self.gate.revoke();
        let _ = self.shutdown_tx.send(true);
    }

    /// Runs one quorum-loop tick (heartbeats, lease self-fencing, elections, waiter expiry) at
    /// the service clock's current time and returns once it has been processed.
    ///
    /// Test driver for services started with a manual clock via
    /// [`HaMeshService::start_with_clock`]; production never calls it.
    #[doc(hidden)]
    pub async fn force_tick(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(ServiceControl::ForceTick(tx))
            .map_err(|_| anyhow::anyhow!("ha_mesh service stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("ha_mesh force_tick dropped"))
    }

    /// Receiver notified after every quorum-loop step (tick, peer message, control request),
    /// so tests can re-check [`Self::status`] on progress instead of sleeping.
    #[doc(hidden)]
    #[must_use]
    pub fn state_changes(&self) -> watch::Receiver<HaMetricsSnapshot> {
        self.metrics_rx.clone()
    }

    /// Resolves once the quorum loop has exited (after [`Self::shutdown`]).
    #[doc(hidden)]
    pub async fn wait_stopped(&self) {
        self.ctrl_tx.closed().await;
    }
}

/// Running `[ha_mesh]` networking and quorum service.
pub struct HaMeshService;

impl HaMeshService {
    /// Starts the encrypted `[ha_mesh]` TCP listener, outbound peer connectors, and quorum loop.
    ///
    /// Returns `(handle, role_event_rx)`. For witness daemons, `safety_store_file` points to the
    /// witness's replicated `safety.dat` mirror; for producer nodes, it is the node's real
    /// `safety.dat` file (wrapped in [`HaSafetyStore`] and returned via `handle.safety_store()`).
    ///
    /// Lease, heartbeat and election timing use the process [`MonotonicClock`].
    pub async fn start(
        config: HaMeshConfig,
        safety_file: FileSafetyStore,
    ) -> Result<(HaMeshHandle, mpsc::UnboundedReceiver<HaRoleEvent>)> {
        Self::start_with_clock(config, safety_file, Arc::new(MonotonicClock)).await
    }

    /// Same as [`Self::start`], but all lease, heartbeat, election and FSI/threshold waiter
    /// timing (and the returned signing gate) read `clock`.
    ///
    /// Tests pass a shared `ManualClock` so time only advances when they drive it (together with
    /// [`HaMeshHandle::force_tick`]). No configuration path selects a non-monotonic clock.
    #[doc(hidden)]
    pub async fn start_with_clock(
        config: HaMeshConfig,
        safety_file: FileSafetyStore,
        clock: Arc<dyn HaClock>,
    ) -> Result<(HaMeshHandle, mpsc::UnboundedReceiver<HaRoleEvent>)> {
        Self::start_with_clocks(config, safety_file, clock, Arc::new(SystemWallClock)).await
    }

    /// Same as [`Self::start_with_clock`], but the wall-clock bound on cosigned and replicated
    /// vote timestamps (PRR-068) reads `wall_clock` (Unix epoch milliseconds) instead of the
    /// system time. Test-only entry point.
    #[doc(hidden)]
    pub async fn start_with_clocks(
        config: HaMeshConfig,
        safety_file: FileSafetyStore,
        clock: Arc<dyn HaClock>,
        wall_clock: Arc<dyn HaClock>,
    ) -> Result<(HaMeshHandle, mpsc::UnboundedReceiver<HaRoleEvent>)> {
        config.validate()?;

        let secret_raw = fs::read_to_string(&config.identity_key_file).with_context(|| {
            format!(
                "failed reading ha_mesh identity_key_file '{}'",
                config.identity_key_file.display()
            )
        })?;
        let local_secret = Arc::new(
            MeshIdentitySecret::from_str_hex(secret_raw.trim())
                .context("invalid Ed25519 key in ha_mesh.identity_key_file")?,
        );

        let mut pinned_peers = HashMap::new();
        for p in &config.peers {
            let pk = MeshIdentityPublic::from_str_hex(&p.public_key)?;
            pinned_peers.insert(p.id.clone(), pk);
        }
        let pinned_peers = Arc::new(pinned_peers);

        let fence = HaFenceStore::open(&config.state_file, config.allow_non_durable_state)?;
        let listener = TcpListener::bind(&config.listen)
            .await
            .with_context(|| format!("failed binding ha_mesh listener on '{}'", config.listen))?;
        let local_addr = listener.local_addr()?;

        let gate = HaSigningGate::new_managed_standby_with_clock(clock);
        let (fsi_tx, fsi_rx) = mpsc::unbounded_channel();
        let (thresh_tx, thresh_rx) = mpsc::unbounded_channel();

        // Load optional Track P5 Phase 2 Feldman-verified Threshold BLS12-381 share file.
        let loaded_share: Option<Arc<BlsKeyShare>> = match &config.threshold_bls_share_file {
            Some(path) => {
                let raw = fs::read_to_string(path).with_context(|| {
                    format!(
                        "failed reading ha_mesh.threshold_bls_share_file '{}'",
                        path.display()
                    )
                })?;
                let share = BlsKeyShare::from_json_str(&raw).map_err(|e| {
                    anyhow::anyhow!(
                        "invalid or corrupted threshold BLS share file '{}': {e}",
                        path.display()
                    )
                })?;
                Some(Arc::new(share))
            }
            None => None,
        };

        let safety_store = if loaded_share.is_some() {
            // Phase 2 DVT: ThresholdSignRequest itself carries `proposed_fsi` and persists it on
            // remote cosigners atomically in 1 RTT before they sign their partial share.
            HaSafetyStore::managed_threshold(safety_file, gate.clone())
        } else {
            let dispatcher = FsiReplicationDispatcher::new(
                fsi_tx,
                config.fsi_sync_mode,
                Duration::from_millis(config.fsi_sync_timeout_ms),
            );
            HaSafetyStore::managed(safety_file, gate.clone(), dispatcher)
        };

        let rejects = Arc::new(HaRejectCounters::default());
        if config.chain_timing.is_none() {
            tracing::warn!(
                target: "ha_mesh",
                node_id = %config.node_id,
                "ha_mesh.chain_timing is not set: replicated safety.dat bytes are checked for ordering only, not bounded by wall-clock time"
            );
        }
        let threshold_tolerance = loaded_share.as_ref().map(|share| {
            ThresholdTolerance::compute(
                share.total_shares,
                share.threshold,
                config.validating_threshold_share_holders(share.total_shares),
            )
        });
        if let Some(tol) = threshold_tolerance
            && !tol.compromise_tolerant
        {
            tracing::warn!(
                target: "ha_mesh",
                total_shares = tol.total_shares,
                threshold = tol.threshold,
                validating_shares = tol.validating_shares,
                crash_tolerance = tol.crash_tolerance,
                "threshold BLS layout is crash-fault tolerant with the key split at rest, NOT compromise tolerant: a compromised leader can collect conflicting signatures from disjoint cosigner sets (needs 2t > n + 1 + (n - validating shares))"
            );
        }

        // PRR-068 Stage B: a producer holding a share is a validating cosigner. Its index is
        // fed by the node runtime and its raw block hooks are installed once the writer runs.
        let block_ingest = HaBlockIngestSlot::default();
        // Blocks more than twice the cosign age bound behind the newest one can never be
        // cosigned; dropping them bounds the index during a finality stall.
        let validated_block_index = (loaded_share.is_some() && config.role.can_lead()).then(|| {
            config
                .chain_timing
                .map_or_else(HaValidatedBlockIndex::new, |t| {
                    let slots = (2 * COSIGN_MAX_BLOCK_AGE_MS).div_ceil(t.block_interval_ms.max(1));
                    HaValidatedBlockIndex::with_max_slot_age(
                        u32::try_from(slots).unwrap_or(u32::MAX),
                    )
                })
        });

        let (threshold_cosigner, threshold_signer): (
            Option<ThresholdCosigner>,
            Option<Arc<dyn FinalizerVoteSigner>>,
        ) = match loaded_share {
            Some(share) => {
                let Some(timing) = config.chain_timing else {
                    anyhow::bail!(
                        "ha_mesh.chain_timing is required with threshold_bls_share_file (producer nodes fill it from the chain spec)"
                    );
                };
                let mut cosigner = ThresholdCosigner::new(
                    Arc::clone(&share),
                    safety_store.clone(),
                    CosignBounds {
                        timing,
                        max_future_vote_ms: config.max_future_vote_ms,
                        wall_clock: Arc::clone(&wall_clock),
                    },
                    Arc::clone(&rejects),
                );
                if let Some(index) = validated_block_index.as_ref() {
                    cosigner = cosigner.with_validated_block_index(index.clone());
                }
                let signer: Option<Arc<dyn FinalizerVoteSigner>> = if config.role.can_lead() {
                    Some(Arc::new(
                        ThresholdBlsVoteSigner::new(
                            share,
                            gate.clone(),
                            thresh_tx,
                            Duration::from_millis(config.effective_threshold_sign_timeout_ms()),
                        )
                        .with_block_source(block_ingest.clone()),
                    ))
                } else {
                    None
                };
                (Some(cosigner), signer)
            }
            None => (None, None),
        };

        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (role_tx, role_rx) = mpsc::unbounded_channel();
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (cosign_ready_tx, cosign_ready_rx) = mpsc::unbounded_channel();

        let init_metrics = HaMetricsSnapshot {
            enabled: true,
            role_code: HaRoleState::Standby.metric_code(),
            epoch: fence.state().current_epoch,
            connected_voting_nodes: 1,
            quorum_size: config.quorum_size(),
            signing_allowed: false,
            lease_remaining_ms: 0,
            fsi_seq: fence.state().last_fsi_seq,
            ..HaMetricsSnapshot::default()
        };
        let (metrics_tx, metrics_rx) = watch::channel(init_metrics);

        let next_conn_id = Arc::new(std::sync::atomic::AtomicU64::new(1));

        // 1. Spawn inbound TCP accept loop.
        {
            let cluster_id = config.cluster_id.clone();
            let local_id = config.node_id.clone();
            let secret = Arc::clone(&local_secret);
            let pinned = Arc::clone(&pinned_peers);
            let inbound_tx = inbound_tx.clone();
            let conn_ids = Arc::clone(&next_conn_id);
            let mut sd = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = wait_shutdown(&mut sd) => None,
                        res = listener.accept() => Some(res),
                    };
                    let Some(res) = accepted else {
                        break;
                    };
                    let Ok((stream, _peer_addr)) = res else {
                        continue;
                    };
                    let cluster_id = cluster_id.clone();
                    let local_id = local_id.clone();
                    let secret = Arc::clone(&secret);
                    let pinned = Arc::clone(&pinned);
                    let inbound_tx = inbound_tx.clone();
                    let conn_id = conn_ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let mut sd_conn = sd.clone();
                    tokio::spawn(async move {
                        let auth_res = tokio::select! {
                            _ = wait_shutdown(&mut sd_conn) => return,
                            res = accept_authenticated(
                                stream,
                                &cluster_id,
                                &local_id,
                                &secret,
                                &pinned,
                            ) => res,
                        };
                        match auth_res {
                            Ok(conn) => {
                                let primary_initiated = is_primary_initiated(
                                    &local_id,
                                    &conn.peer_id,
                                    LinkDirection::Inbound,
                                );
                                run_peer_connection(
                                    conn.peer_id,
                                    conn_id,
                                    primary_initiated,
                                    conn.reader,
                                    conn.writer,
                                    inbound_tx,
                                    sd_conn,
                                )
                                .await;
                            }
                            Err(err) => {
                                tracing::warn!("ha_mesh rejected inbound connection: {err}");
                            }
                        }
                    });
                }
            });
        }

        // 2. Spawn persistent outbound connectors for all configured peers (skipping `:0`
        //    test-only listen placeholders):
        //    - Smaller `node_id` (`local_id < peer.id`) dials immediately as the primary dialer,
        //      preserving fast collision-free connect when both sides are open.
        //    - Larger `node_id` (`local_id > peer.id`) runs a fallback dialer after an initial
        //      grace period (`FALLBACK_INITIAL_GRACE`) with exponential backoff while disconnected,
        //      so NAT/firewall-isolated peers that block inbound TCP still achieve full pairwise
        //      mesh connectivity.
        let active_peer_links: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        for peer in &config.peers {
            if peer.address.trim().ends_with(":0") {
                continue;
            }
            let ctx = OutboundConnectorCtx {
                cluster_id: config.cluster_id.clone(),
                local_id: config.node_id.clone(),
                secret: Arc::clone(&local_secret),
                peer_id: peer.id.clone(),
                peer_addr: peer.address.clone(),
                peer_pub: *pinned_peers.get(&peer.id).expect("validated peer pk"),
                inbound_tx: inbound_tx.clone(),
                conn_ids: Arc::clone(&next_conn_id),
                links: Arc::clone(&active_peer_links),
                shutdown_rx: shutdown_rx.clone(),
            };
            if config.node_id < peer.id {
                tokio::spawn(run_primary_dialer(ctx));
            } else if config.node_id > peer.id {
                tokio::spawn(run_fallback_dialer(ctx));
            }
        }

        // 3. Spawn the ordered safety-store worker and the central quorum & FSI coordinator loop.
        let (safety_done_tx, safety_done_rx) = mpsc::unbounded_channel();
        let safety_worker = HaSafetyWorker::spawn(
            safety_store.clone(),
            threshold_cosigner.clone(),
            safety_done_tx,
        )?;
        let mut engine = HaQuorumEngine::new(config, fence, gate.now_ms());
        engine.set_wall_clock(wall_clock);
        engine.set_reject_counters(Arc::clone(&rejects));
        let gate_loop = gate.clone();
        let safety_loop = safety_store.clone();
        let links_loop = Arc::clone(&active_peer_links);
        let sd_loop = shutdown_rx.clone();
        let resolver = CosignResolver {
            ready_tx: cosign_ready_tx,
            ingest: block_ingest.clone(),
            wait: Duration::from_millis(engine.config().effective_threshold_cosign_wait_ms()),
            pending: Arc::new(AtomicUsize::new(0)),
            ingests: Arc::new(AtomicUsize::new(0)),
        };
        tokio::spawn(async move {
            run_quorum_loop(
                engine,
                gate_loop,
                safety_loop,
                safety_worker,
                threshold_cosigner,
                resolver,
                links_loop,
                QuorumLoopInputs {
                    inbound_rx,
                    fsi_rx,
                    thresh_rx,
                    ctrl_rx,
                    safety_done_rx,
                    cosign_ready_rx,
                },
                role_tx,
                metrics_tx,
                sd_loop,
            )
            .await;
        });

        Ok((
            HaMeshHandle {
                local_addr,
                gate,
                safety_store,
                threshold_signer,
                ctrl_tx,
                metrics_rx,
                shutdown_tx,
                rejects,
                threshold_tolerance,
                validated_block_index,
                block_ingest,
            },
            role_rx,
        ))
    }
}

async fn dial_once_if_disconnected(ctx: &mut OutboundConnectorCtx) -> DialOutcome {
    if *ctx.shutdown_rx.borrow() {
        return DialOutcome::Shutdown;
    }
    if is_peer_active(&ctx.links, &ctx.peer_id) {
        return DialOutcome::AlreadyConnected;
    }

    let connect_res = tokio::select! {
        _ = wait_shutdown(&mut ctx.shutdown_rx) => return DialOutcome::Shutdown,
        res = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&ctx.peer_addr)) => res,
    };

    let Ok(Ok(stream)) = connect_res else {
        return DialOutcome::Failed;
    };

    // Re-check after TCP connect so an inbound link that authenticated while our outbound SYN
    // was in flight is not disturbed by an unnecessary second handshake.
    if is_peer_active(&ctx.links, &ctx.peer_id) {
        return DialOutcome::AlreadyConnected;
    }

    let auth_res = tokio::select! {
        _ = wait_shutdown(&mut ctx.shutdown_rx) => return DialOutcome::Shutdown,
        res = connect_authenticated(
            stream,
            &ctx.cluster_id,
            &ctx.local_id,
            &ctx.secret,
            &ctx.peer_id,
            &ctx.peer_pub,
        ) => res,
    };

    let primary_initiated =
        is_primary_initiated(&ctx.local_id, &ctx.peer_id, LinkDirection::Outbound);
    match auth_res {
        Ok(conn) => {
            if !primary_initiated {
                tracing::info!(
                    "ha_mesh fallback outbound connected to '{}' ({})",
                    ctx.peer_id,
                    ctx.peer_addr
                );
            }
            let conn_id = ctx
                .conn_ids
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            run_peer_connection(
                conn.peer_id,
                conn_id,
                primary_initiated,
                conn.reader,
                conn.writer,
                ctx.inbound_tx.clone(),
                ctx.shutdown_rx.clone(),
            )
            .await;
            DialOutcome::RanConnection
        }
        Err(err) => {
            tracing::debug!(
                "ha_mesh {} outbound auth to '{}' ({}) failed: {err}",
                if primary_initiated {
                    "primary"
                } else {
                    "fallback"
                },
                ctx.peer_id,
                ctx.peer_addr
            );
            DialOutcome::Failed
        }
    }
}

async fn run_primary_dialer(mut ctx: OutboundConnectorCtx) {
    loop {
        match dial_once_if_disconnected(&mut ctx).await {
            DialOutcome::Shutdown => break,
            DialOutcome::AlreadyConnected | DialOutcome::RanConnection | DialOutcome::Failed => {}
        }
        tokio::select! {
            _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
        }
    }
}

async fn run_fallback_dialer(mut ctx: OutboundConnectorCtx) {
    let mut disconnected_since: Option<tokio::time::Instant> = Some(tokio::time::Instant::now());
    let mut retry_delay = FALLBACK_RETRY_BASE;

    loop {
        if *ctx.shutdown_rx.borrow() {
            break;
        }

        if is_peer_active(&ctx.links, &ctx.peer_id) {
            disconnected_since = None;
            retry_delay = FALLBACK_RETRY_BASE;
            tokio::select! {
                _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                _ = tokio::time::sleep(FALLBACK_LINK_CHECK_INTERVAL) => {}
            }
            continue;
        }

        let since = *disconnected_since.get_or_insert_with(tokio::time::Instant::now);
        let elapsed = since.elapsed();
        if elapsed < FALLBACK_INITIAL_GRACE {
            let wait = FALLBACK_INITIAL_GRACE
                .saturating_sub(elapsed)
                .min(FALLBACK_LINK_CHECK_INTERVAL);
            tokio::select! {
                _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                _ = tokio::time::sleep(wait) => {}
            }
            continue;
        }

        match dial_once_if_disconnected(&mut ctx).await {
            DialOutcome::Shutdown => break,
            DialOutcome::AlreadyConnected => {
                disconnected_since = None;
                retry_delay = FALLBACK_RETRY_BASE;
            }
            DialOutcome::RanConnection => {
                retry_delay = FALLBACK_RETRY_BASE;
                if is_peer_active(&ctx.links, &ctx.peer_id) {
                    disconnected_since = None;
                } else {
                    disconnected_since = Some(tokio::time::Instant::now());
                }
            }
            DialOutcome::Failed => {
                if is_peer_active(&ctx.links, &ctx.peer_id) {
                    disconnected_since = None;
                    retry_delay = FALLBACK_RETRY_BASE;
                    continue;
                }
                let sleep_dur = retry_delay;
                retry_delay = retry_delay.saturating_mul(2).min(FALLBACK_RETRY_MAX);
                tokio::select! {
                    _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
    }
}

async fn run_peer_connection(
    peer_id: String,
    conn_id: u64,
    primary_initiated: bool,
    mut reader: MeshReader,
    mut writer: MeshWriter,
    inbound_tx: mpsc::UnboundedSender<PeerInbound>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let out_tx = LinkSender::new(out_tx);
    let queued_bytes = Arc::clone(&out_tx.queued_bytes);
    let (close_tx, mut close_rx) = oneshot::channel::<()>();
    if inbound_tx
        .send(PeerInbound {
            peer_id: peer_id.clone(),
            conn_id,
            event: PeerInboundEvent::Connected {
                tx: out_tx,
                close_tx,
                primary_initiated,
            },
        })
        .is_err()
    {
        return;
    }

    let (write_err_tx, mut write_err_rx) = oneshot::channel::<()>();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let written = writer.write_frame(&frame).await;
            queued_bytes.fetch_sub(frame.len(), Ordering::AcqRel);
            if written.is_err() {
                let _ = write_err_tx.send(());
                break;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => {
                break;
            }
            _ = &mut close_rx => {
                // Superseded or rejected by deterministic connection deduplication.
                break;
            }
            _ = &mut write_err_rx => {
                // Outbound write failed or sender channel dropped; tear down reader promptly.
                break;
            }
            res = reader.read_frame() => {
                match res {
                    Ok(frame) => {
                        match HaWireMessage::decode(&frame) {
                            Ok(msg) => {
                                if inbound_tx.send(PeerInbound {
                                    peer_id: peer_id.clone(),
                                    conn_id,
                                    event: PeerInboundEvent::Message(Box::new(msg)),
                                }).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                tracing::warn!("ha_mesh malformed wire frame from '{}': {err}", peer_id);
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    writer_task.abort();
    let _ = writer_task.await;
    drop(reader);
    let _ = inbound_tx.send(PeerInbound {
        peer_id,
        conn_id,
        event: PeerInboundEvent::Disconnected,
    });
}

/// Inbound channels of the quorum loop.
struct QuorumLoopInputs {
    inbound_rx: mpsc::UnboundedReceiver<PeerInbound>,
    fsi_rx: mpsc::UnboundedReceiver<FsiReplicateCommand>,
    thresh_rx: mpsc::UnboundedReceiver<ThresholdSignCommand>,
    ctrl_rx: mpsc::UnboundedReceiver<ServiceControl>,
    safety_done_rx: mpsc::UnboundedReceiver<SafetyCompletion>,
    /// Cosign requests whose block a validating cosigner resolved (or gave up on).
    cosign_ready_rx: mpsc::UnboundedReceiver<Box<CosignJob>>,
}

/// Resolves the block of an admitted cosign request off the quorum loop (PRR-068 Stage B).
struct CosignResolver {
    ready_tx: mpsc::UnboundedSender<Box<CosignJob>>,
    ingest: HaBlockIngestSlot,
    wait: Duration,
    pending: Arc<AtomicUsize>,
    /// Trailer ingests still running (at most [`MAX_IN_FLIGHT_COSIGN_INGESTS`]).
    ingests: Arc<AtomicUsize>,
}

/// One of the [`MAX_IN_FLIGHT_COSIGN_INGESTS`] trailer-ingest slots, released on drop.
struct CosignIngestPermit(Arc<AtomicUsize>);

impl CosignIngestPermit {
    fn try_acquire(in_flight: &Arc<AtomicUsize>) -> Option<Self> {
        if in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_IN_FLIGHT_COSIGN_INGESTS {
            in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(Arc::clone(in_flight)))
    }
}

impl Drop for CosignIngestPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl CosignResolver {
    /// Waits (on its own task) up to `self.wait` for `job.block_id` to be validated locally,
    /// first submitting `raw_block` through the node's block ingest if the block is unknown,
    /// then hands the job back to the quorum loop with the header state (or without it, which
    /// the cosigner refuses as `unknown_block`). `false` when too many requests already wait.
    ///
    /// The trailer is ingested only when its header hashes to `job.block_id` (the leader cannot
    /// make a standby validate an unrelated block) and only while fewer than
    /// [`MAX_IN_FLIGHT_COSIGN_INGESTS`] trailer ingests run; otherwise the request just waits
    /// for the block to arrive over P2P.
    fn spawn(
        &self,
        index: HaValidatedBlockIndex,
        mut job: Box<CosignJob>,
        raw_block: Vec<u8>,
    ) -> bool {
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_COSIGN_RESOLUTIONS {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        let pending = Arc::clone(&self.pending);
        let ready_tx = self.ready_tx.clone();
        let ingest = self.ingest.get().cloned();
        let ingests = Arc::clone(&self.ingests);
        let wait = self.wait;
        tokio::spawn(async move {
            if !raw_block.is_empty()
                && !index.contains(&job.block_id)
                && let Some(ingest) = ingest
            {
                start_trailer_ingest(&ingest, &ingests, &job, raw_block);
            }
            job.validated = index.wait_for(&job.block_id, wait).await;
            pending.fetch_sub(1, Ordering::AcqRel);
            let _ = ready_tx.send(job);
        });
        true
    }
}

/// Submits the raw-block trailer of a cosign request to the node's block ingest on its own
/// task, holding a [`CosignIngestPermit`] until the ingest finishes. Skipped (the request then
/// waits for P2P) when the trailer is not the requested block or every permit is taken.
fn start_trailer_ingest(
    ingest: &Arc<dyn HaBlockIngest>,
    in_flight: &Arc<AtomicUsize>,
    job: &CosignJob,
    raw_block: Vec<u8>,
) {
    let block_num = antelope_primitives::BlockHeader::num_from_id(&job.block_id);
    match crate::block_log_spring::compute_block_id_from_raw(&raw_block) {
        Ok(id) if id == job.block_id => {}
        Ok(id) => {
            tracing::warn!(
                target: "ha_mesh",
                peer = %job.from_peer,
                block_num,
                requested = %job.block_id,
                trailer = %id,
                "ignored cosign request trailer: it is not the requested block"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(
                target: "ha_mesh",
                peer = %job.from_peer,
                block_num,
                error = %err,
                "ignored cosign request trailer: undecodable block header"
            );
            return;
        }
    }
    let Some(permit) = CosignIngestPermit::try_acquire(in_flight) else {
        tracing::debug!(
            target: "ha_mesh",
            block_num,
            "cosign request trailer not ingested: ingest slots busy, waiting for P2P"
        );
        return;
    };
    let fut = ingest.ingest_raw_block(raw_block);
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(err) = fut.await {
            tracing::debug!(
                target: "ha_mesh",
                block_num,
                error = %err,
                "cosign request block from the leader did not apply locally"
            );
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_quorum_loop(
    mut engine: HaQuorumEngine,
    gate: HaSigningGate,
    safety_store: HaSafetyStore,
    safety_worker: HaSafetyWorker,
    threshold_cosigner: Option<ThresholdCosigner>,
    cosign_resolver: CosignResolver,
    active_links: Arc<Mutex<BTreeSet<String>>>,
    inputs: QuorumLoopInputs,
    role_tx: mpsc::UnboundedSender<HaRoleEvent>,
    metrics_tx: watch::Sender<HaMetricsSnapshot>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let QuorumLoopInputs {
        mut inbound_rx,
        mut fsi_rx,
        mut thresh_rx,
        mut ctrl_rx,
        mut safety_done_rx,
        mut cosign_ready_rx,
    } = inputs;
    let mut peer_senders: HashMap<String, ActivePeerLink> = HashMap::new();
    let mut pending_fsi: Vec<PendingFsiWaiter> = Vec::new();
    let mut pending_thresh: Vec<PendingThresholdWaiter> = Vec::new();
    let mut next_thresh_req_id: u64 = 1;
    let mut loop_lag_ms: u64 = 0;
    let mut tick = tokio::time::interval(MESH_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => {
                gate.revoke();
                break;
            }
            scheduled = tick.tick() => {
                loop_lag_ms = u64::try_from(
                    tokio::time::Instant::now()
                        .saturating_duration_since(scheduled)
                        .as_millis(),
                )
                .unwrap_or(u64::MAX);
                let now = gate.now_ms();
                run_tick(
                    now,
                    &mut engine,
                    &gate,
                    &safety_store,
                    &safety_worker,
                    &peer_senders,
                    &mut pending_fsi,
                    &mut pending_thresh,
                    &role_tx,
                );
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
            Some(done) = safety_done_rx.recv() => {
                let now = gate.now_ms();
                handle_safety_completion(&mut engine, &peer_senders, &role_tx, done);
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
            Some(inb) = inbound_rx.recv() => {
                let now = gate.now_ms();
                match inb.event {
                    PeerInboundEvent::Connected {
                        tx,
                        close_tx,
                        primary_initiated,
                    } => {
                        let now_inst = tokio::time::Instant::now();
                        let accept = match peer_senders.get(&inb.peer_id) {
                            None => true,
                            Some(existing) => should_replace_existing_link(
                                existing.primary_initiated,
                                now_inst.saturating_duration_since(existing.connected_at),
                                primary_initiated,
                            ),
                        };
                        if accept {
                            if let Some(old) = peer_senders.insert(
                                inb.peer_id.clone(),
                                ActivePeerLink {
                                    conn_id: inb.conn_id,
                                    tx,
                                    _close_tx: close_tx,
                                    primary_initiated,
                                    connected_at: now_inst,
                                },
                            ) {
                                tracing::debug!(
                                    "ha_mesh replacing link conn_id={} (primary={}) with conn_id={} (primary={}) for peer '{}'",
                                    old.conn_id,
                                    old.primary_initiated,
                                    inb.conn_id,
                                    primary_initiated,
                                    inb.peer_id
                                );
                                // Dropping `old` drops its `_close_tx` and `tx`, tearing down the
                                // superseded socket without disturbing `active_links`.
                                drop(old);
                            }
                            if let Ok(mut g) = active_links.lock() {
                                g.insert(inb.peer_id.clone());
                            }
                            engine.set_peer_connected(&inb.peer_id, true);
                        } else {
                            tracing::debug!(
                                "ha_mesh rejecting duplicate link conn_id={} (primary={}) for already-connected peer '{}'",
                                inb.conn_id,
                                primary_initiated,
                                inb.peer_id
                            );
                            // Dropping `close_tx` and `tx` immediately closes the duplicate socket
                            // while keeping the surviving link untouched.
                            drop(close_tx);
                            drop(tx);
                        }
                    }
                    PeerInboundEvent::Disconnected => {
                        let remove = peer_senders
                            .get(&inb.peer_id)
                            .is_some_and(|link| link.conn_id == inb.conn_id);
                        if remove {
                            peer_senders.remove(&inb.peer_id);
                            if let Ok(mut g) = active_links.lock() {
                                g.remove(&inb.peer_id);
                            }
                            engine.set_peer_connected(&inb.peer_id, false);
                        }
                    }
                    PeerInboundEvent::Message(msg) => {
                        if !peer_senders
                            .get(&inb.peer_id)
                            .is_some_and(|link| link.conn_id == inb.conn_id)
                        {
                            continue;
                        }
                        match *msg {
                            HaWireMessage::ThresholdSignRequest {
                                epoch,
                                request_id,
                                group_public_key,
                                block_id,
                                finality_digest,
                                strong,
                                proposed_fsi,
                                has_block: _,
                                raw_block,
                            } => {
                                // PRR-068: sender and epoch binding before anything is queued.
                                if let Some(rej) = cosign_request_refusal(
                                    &engine,
                                    &inb.peer_id,
                                    epoch,
                                    threshold_cosigner.is_some(),
                                ) {
                                    refuse_cosign_request(
                                        &engine,
                                        &peer_senders,
                                        threshold_cosigner.as_ref(),
                                        &inb.peer_id,
                                        epoch,
                                        request_id,
                                        &rej,
                                    );
                                    publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
                                    continue;
                                }
                                let mut job = Box::new(CosignJob {
                                    from_peer: inb.peer_id.clone(),
                                    epoch,
                                    local_epoch: engine.current_epoch(),
                                    request_id,
                                    group_public_key,
                                    block_id,
                                    finality_digest,
                                    strong,
                                    proposed_fsi,
                                    validated: None,
                                });
                                // PRR-068 Stage B: a validating cosigner needs its own header
                                // state of the block; wait for it off the loop if it is not
                                // validated yet.
                                if let Some(index) = threshold_cosigner
                                    .as_ref()
                                    .and_then(ThresholdCosigner::validated_block_index)
                                {
                                    job.validated = index.get(&block_id);
                                    if job.validated.is_none() {
                                        if !cosign_resolver.spawn(index.clone(), job, raw_block) {
                                            let rej = CosignRejection::new(
                                                CosignRejectReason::UnknownBlock,
                                                "too many cosign requests waiting for their block",
                                            );
                                            refuse_cosign_request(
                                                &engine,
                                                &peer_senders,
                                                threshold_cosigner.as_ref(),
                                                &inb.peer_id,
                                                epoch,
                                                request_id,
                                                &rej,
                                            );
                                        }
                                        publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
                                        continue;
                                    }
                                }
                                // The cosigner's `SB-04` persist (fsync) runs on the safety
                                // worker; the partial signature is sent on completion.
                                safety_worker.submit(SafetyJob::Cosign(job));
                            }
                            HaWireMessage::ThresholdSignResponse {
                                epoch,
                                request_id,
                                share_index,
                                partial_sig,
                                error,
                                ..
                            } => {
                                if let Some(sig) = partial_sig
                                    && let Some(cosigner) = threshold_cosigner.as_ref()
                                {
                                    let partial = BlsPartialSignature {
                                        share_index,
                                        signature: sig,
                                    };
                                    let mut idx = 0;
                                    while idx < pending_thresh.len() {
                                        if pending_thresh[idx].epoch == epoch
                                            && pending_thresh[idx].request_id == request_id
                                            && !pending_thresh[idx]
                                                .seen_share_indices
                                                .contains(&share_index)
                                            && cosigner
                                                .verify_remote_partial(
                                                    &pending_thresh[idx].finality_digest,
                                                    pending_thresh[idx].strong,
                                                    &partial,
                                                )
                                                .is_ok()
                                        {
                                            pending_thresh[idx]
                                                .seen_share_indices
                                                .insert(share_index);
                                            pending_thresh[idx].partials.push(partial.clone());
                                            pending_thresh[idx]
                                                .record_partial_from(&inb.peer_id);
                                            if pending_thresh[idx].partials.len()
                                                >= pending_thresh[idx].threshold
                                            {
                                                let w = pending_thresh.remove(idx);
                                                let _ = w.reply_tx.send(Ok(w.partials));
                                                continue;
                                            }
                                        }
                                        idx += 1;
                                    }
                                } else if let Some(err_msg) = error {
                                    tracing::warn!(
                                        "ha_mesh cosigner '{}' rejected ThresholdSignRequest {}: {err_msg}",
                                        inb.peer_id,
                                        request_id
                                    );
                                    // Fail fast once the threshold can no longer be reached,
                                    // instead of holding the finalizer until the timeout.
                                    if let Some(idx) = pending_thresh.iter().position(|w| {
                                        w.epoch == epoch && w.request_id == request_id
                                    }) && pending_thresh[idx]
                                        .record_refusal(&inb.peer_id, err_msg)
                                        && pending_thresh[idx].unreachable()
                                    {
                                        let w = pending_thresh.remove(idx);
                                        let reasons = w
                                            .refusals
                                            .iter()
                                            .map(|(p, e)| format!("{p}: {e}"))
                                            .collect::<Vec<_>>()
                                            .join("; ");
                                        let _ = w.reply_tx.send(Err(format!(
                                            "{} of {} cosigners refused, threshold {} unreachable: {reasons}",
                                            w.refusals.len(),
                                            w.asked.len(),
                                            w.threshold
                                        )));
                                    }
                                }
                            }
                            other_msg => {
                                // A vote grant's safety bytes are filled in only after the
                                // step-down has revoked the gate (see `apply_engine_output`).
                                match engine.on_message(&inb.peer_id, other_msg, now, Vec::new()) {
                                    Ok((actions, events)) => {
                                        // A grant may have advanced the epoch: fence queued
                                        // cosign jobs on it right away.
                                        safety_worker.publish_epoch(engine.current_epoch());
                                        apply_engine_output(
                                            &gate,
                                            &safety_store,
                                            &safety_worker,
                                            &mut pending_fsi,
                                            &role_tx,
                                            &peer_senders,
                                            actions,
                                            events,
                                        );
                                    }
                                    Err(err) => {
                                        tracing::error!("ha_mesh message handling error: {err}");
                                        gate.revoke();
                                    }
                                }
                            }
                        }
                    }
                }
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
            Some(job) = cosign_ready_rx.recv() => {
                let now = gate.now_ms();
                // The leader or epoch may have changed while the block was awaited.
                if let Some(rej) = cosign_request_refusal(
                    &engine,
                    &job.from_peer,
                    job.epoch,
                    threshold_cosigner.is_some(),
                ) {
                    refuse_cosign_request(
                        &engine,
                        &peer_senders,
                        threshold_cosigner.as_ref(),
                        &job.from_peer,
                        job.epoch,
                        job.request_id,
                        &rej,
                    );
                } else {
                    let mut job = job;
                    job.local_epoch = engine.current_epoch();
                    safety_worker.submit(SafetyJob::Cosign(job));
                }
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
            Some(fsi_cmd) = fsi_rx.recv() => {
                let now = gate.now_ms();
                if fsi_cmd.epoch != engine.current_epoch()
                    || !matches!(engine.state(), HaRoleState::Active | HaRoleState::Draining)
                {
                    if let Some(ack_tx) = fsi_cmd.ack_tx {
                        let _ = ack_tx.send(Err(format!(
                            "fenced: local epoch {} state '{}' != request epoch {}",
                            engine.current_epoch(),
                            engine.state().as_str(),
                            fsi_cmd.epoch
                        )));
                    }
                    continue;
                }
                let fsi_seq = engine.next_fsi_seq();
                let required_remote = engine.config().quorum_size().saturating_sub(1);
                if let Some(ack_tx) = fsi_cmd.ack_tx {
                    if required_remote == 0 {
                        let _ = ack_tx.send(Ok(fsi_seq));
                    } else if peer_senders.len() < required_remote {
                        let _ = ack_tx.send(Err(format!(
                            "only {} connected peers, need {required_remote} for quorum FSI ACK",
                            peer_senders.len()
                        )));
                        continue;
                    } else {
                        pending_fsi.push(PendingFsiWaiter {
                            epoch: fsi_cmd.epoch,
                            fsi_seq,
                            required_remote_acks: required_remote,
                            acked_peers: BTreeSet::new(),
                            ack_tx,
                            deadline_ms: now.saturating_add(engine.config().fsi_sync_timeout_ms),
                        });
                    }
                }
                dispatch_actions(
                    &peer_senders,
                    vec![QuorumAction::Broadcast(HaWireMessage::FsiReplicate {
                        epoch: fsi_cmd.epoch,
                        fsi_seq,
                        safety_bytes: fsi_cmd.safety_bytes,
                    })],
                );
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
            Some(tcmd) = thresh_rx.recv() => {
                let now = gate.now_ms();
                let Some(cosigner) = threshold_cosigner.as_ref() else {
                    let _ = tcmd.reply_tx.send(Err("threshold BLS share not loaded".to_owned()));
                    continue;
                };
                if tcmd.epoch != engine.current_epoch()
                    || !matches!(engine.state(), HaRoleState::Active | HaRoleState::Draining)
                {
                    let _ = tcmd.reply_tx.send(Err(format!(
                        "fenced: epoch {} state '{}' != request epoch {}",
                        engine.current_epoch(),
                        engine.state().as_str(),
                        tcmd.epoch
                    )));
                    continue;
                }
                let threshold = usize::from(cosigner.share().threshold);
                let needed_remote = threshold.saturating_sub(1);
                if peer_senders.len() < needed_remote {
                    let _ = tcmd.reply_tx.send(Err(format!(
                        "only {} connected peers, need {needed_remote} cosigners for {}-of-{} threshold",
                        peer_senders.len(),
                        cosigner.share().threshold,
                        cosigner.share().total_shares
                    )));
                    continue;
                }
                let request_id = next_thresh_req_id;
                next_thresh_req_id = next_thresh_req_id.saturating_add(1);
                let mut seen = BTreeSet::new();
                seen.insert(tcmd.local_partial.share_index);
                pending_thresh.push(PendingThresholdWaiter {
                    epoch: tcmd.epoch,
                    request_id,
                    finality_digest: tcmd.finality_digest,
                    strong: tcmd.strong,
                    threshold,
                    partials: vec![tcmd.local_partial],
                    seen_share_indices: seen,
                    asked: peer_senders.keys().cloned().collect(),
                    answered: BTreeSet::new(),
                    refusals: Vec::new(),
                    reply_tx: tcmd.reply_tx,
                    deadline_ms: now
                        .saturating_add(engine.config().effective_threshold_sign_timeout_ms()),
                });
                let raw_block = tcmd.raw_block.unwrap_or_default();
                dispatch_threshold_sign_request(
                    &peer_senders,
                    engine.config(),
                    &HaWireMessage::ThresholdSignRequest {
                        epoch: tcmd.epoch,
                        request_id,
                        group_public_key: tcmd.group_public_key,
                        block_id: tcmd.block_id,
                        finality_digest: tcmd.finality_digest,
                        strong: tcmd.strong,
                        proposed_fsi: tcmd.proposed_fsi,
                        has_block: !raw_block.is_empty(),
                        raw_block,
                    },
                );
            }
            Some(ctrl) = ctrl_rx.recv() => {
                let now = gate.now_ms();
                match ctrl {
                    ServiceControl::GetStatus(reply) => {
                        let mut st = engine.status(now, gate.is_signing_allowed_at(now));
                        if let Some(cosigner) = threshold_cosigner.as_ref() {
                            let share = cosigner.share();
                            st.threshold_bls_enabled = true;
                            st.threshold_share_index = Some(share.share_index);
                            st.threshold_group_public_key =
                                Some(bls_public_key_to_str(&share.group_public_key));
                            let tol = ThresholdTolerance::compute(
                                share.total_shares,
                                share.threshold,
                                engine
                                    .config()
                                    .validating_threshold_share_holders(share.total_shares),
                            );
                            st.threshold_compromise_tolerant = tol.compromise_tolerant;
                            st.threshold_validating_cosigner =
                                cosigner.validated_block_index().is_some();
                            st.threshold_crash_tolerance = Some(tol.crash_tolerance);
                        }
                        let _ = reply.send(st);
                    }
                    ServiceControl::UpdateChainHealth(h) => {
                        engine.set_local_chain_health(h.head_block_num, h.head_age_ms);
                    }
                    ServiceControl::ForceTick(reply) => {
                        run_tick(
                            now,
                            &mut engine,
                            &gate,
                            &safety_store,
                            &safety_worker,
                            &peer_senders,
                            &mut pending_fsi,
                            &mut pending_thresh,
                            &role_tx,
                        );
                        let _ = reply.send(());
                    }
                    ServiceControl::RequestHandoff { req, reply } => {
                        match engine.arm_handoff(&req.target) {
                            Ok(()) => {
                                let _ = role_tx.send(HaRoleEvent::HandoffDrainRequested {
                                    target_id: req.target.clone(),
                                    min_quiet_seconds: req.min_quiet_seconds,
                                });
                                let _ = reply.send(Ok(HaHandoffResponse {
                                    accepted: true,
                                    state: engine.state(),
                                    from_node: engine.config().node_id.clone(),
                                    target_node: req.target,
                                    current_epoch: engine.current_epoch(),
                                    message: "coordinated handoff armed; draining safely after current round".to_owned(),
                                }));
                            }
                            Err(err) => {
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    ServiceControl::CompleteHandoffDrain { reply } => {
                        // Revoke signing gate strictly BEFORE sending HandoffTransfer! The writer
                        // persisted its final vote before requesting the transfer, and every
                        // persist refreshes the cached snapshot inside its critical section.
                        gate.revoke();
                        let safety_bytes = safety_store.snapshot_bytes().as_ref().clone();
                        match engine.execute_handoff_transfer(safety_bytes, now) {
                            Ok((actions, events)) => {
                                dispatch_actions(&peer_senders, actions);
                                process_events(
                                    &gate,
                                    &safety_store,
                                    &safety_worker,
                                    &mut pending_fsi,
                                    &role_tx,
                                    events,
                                );
                                let _ = reply.send(Ok(()));
                            }
                            Err(err) => {
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                }
                publish_metrics(&engine, &gate, &metrics_tx, now, loop_lag_ms);
            }
        }
        safety_worker.publish_epoch(engine.current_epoch());
    }
}

/// Counts, logs and answers a refused remote cosign request.
fn refuse_cosign_request(
    engine: &HaQuorumEngine,
    peer_senders: &HashMap<String, ActivePeerLink>,
    cosigner: Option<&ThresholdCosigner>,
    from_peer: &str,
    epoch: u64,
    request_id: u64,
    rej: &CosignRejection,
) {
    engine.reject_counters().record_cosign(rej.reason);
    if rej.reason == CosignRejectReason::NonLeader {
        tracing::warn!(
            target: "ha_mesh",
            from_peer = %from_peer,
            request_epoch = epoch,
            detail = %rej.detail,
            "refused threshold cosign request"
        );
    } else {
        tracing::debug!(
            target: "ha_mesh",
            from_peer = %from_peer,
            request_epoch = epoch,
            reason = rej.reason.as_str(),
            detail = %rej.detail,
            "refused threshold cosign request"
        );
    }
    dispatch_actions(
        peer_senders,
        vec![QuorumAction::SendTo {
            peer_id: from_peer.to_owned(),
            msg: HaWireMessage::ThresholdSignResponse {
                epoch,
                request_id,
                peer_id: engine.config().node_id.clone(),
                share_index: cosigner.map_or(0, |c| c.share().share_index),
                partial_sig: None,
                error: Some(rej.to_string()),
            },
        }],
    );
}

/// PRR-068 sender and epoch binding of a remote `ThresholdSignRequest`, checked on the quorum
/// loop before the request is queued for the safety worker. `None` admits the request.
///
/// Admitted only when this node holds a share, the sender is the producer this node recognises
/// as leader, the request epoch is exactly the local epoch (a higher one is never adopted from a
/// cosign request), and this node is not itself Active, Draining or a Candidate.
fn cosign_request_refusal(
    engine: &HaQuorumEngine,
    from_peer: &str,
    req_epoch: u64,
    has_share: bool,
) -> Option<CosignRejection> {
    if !has_share {
        return Some(CosignRejection::new(
            CosignRejectReason::NoShare,
            "peer does not hold a threshold BLS share",
        ));
    }
    if !engine.is_current_leader(from_peer) {
        return Some(CosignRejection::new(
            CosignRejectReason::NonLeader,
            format!(
                "sender '{from_peer}' is not the current leader producer ({:?})",
                engine.leader_id()
            ),
        ));
    }
    let cur = engine.current_epoch();
    if req_epoch != cur {
        return Some(CosignRejection::new(
            CosignRejectReason::Epoch,
            format!("leader epoch {req_epoch} != local epoch {cur}"),
        ));
    }
    if matches!(
        engine.state(),
        HaRoleState::Active | HaRoleState::Draining | HaRoleState::Candidate
    ) {
        return Some(CosignRejection::new(
            CosignRejectReason::LocalState,
            format!(
                "local node is '{}' and does not cosign for another leader",
                engine.state().as_str()
            ),
        ));
    }
    None
}

/// Applies a finished safety-worker job: sends the `FsiReplicateAck` (only now that the merge
/// is durable) or the threshold partial-signature reply.
fn handle_safety_completion(
    engine: &mut HaQuorumEngine,
    peer_senders: &HashMap<String, ActivePeerLink>,
    role_tx: &mpsc::UnboundedSender<HaRoleEvent>,
    done: SafetyCompletion,
) {
    match done {
        SafetyCompletion::Merged {
            from_peer,
            epoch,
            fsi_seq,
            result,
        } => {
            let merged = match result {
                Ok(advanced) => {
                    if advanced {
                        let _ = role_tx.send(HaRoleEvent::SafetyUpdated { fsi_seq });
                    }
                    true
                }
                Err(err) => {
                    tracing::error!("ha_mesh failed persisting replicated safety.dat: {err}");
                    false
                }
            };
            // A vote for a later epoch may have been granted while this merge waited on the
            // worker: never confirm a stale-epoch replication as persisted.
            let persisted = merged && epoch >= engine.current_epoch();
            dispatch_actions(
                peer_senders,
                vec![QuorumAction::SendTo {
                    peer_id: from_peer,
                    msg: HaWireMessage::FsiReplicateAck {
                        epoch,
                        peer_id: engine.config().node_id.clone(),
                        fsi_seq,
                        persisted,
                        current_epoch: engine.current_epoch(),
                    },
                }],
            );
        }
        SafetyCompletion::Cosigned {
            from_peer,
            epoch,
            request_id,
            share_index,
            result,
        } => {
            let reply = match result {
                Ok(partial) => {
                    let _ = engine.next_fsi_seq();
                    let _ = role_tx.send(HaRoleEvent::SafetyUpdated {
                        fsi_seq: engine.fsi_seq(),
                    });
                    HaWireMessage::ThresholdSignResponse {
                        epoch,
                        request_id,
                        peer_id: engine.config().node_id.clone(),
                        share_index: partial.share_index,
                        partial_sig: Some(partial.signature),
                        error: None,
                    }
                }
                Err(err_msg) => HaWireMessage::ThresholdSignResponse {
                    epoch,
                    request_id,
                    peer_id: engine.config().node_id.clone(),
                    share_index,
                    partial_sig: None,
                    error: Some(err_msg),
                },
            };
            dispatch_actions(
                peer_senders,
                vec![QuorumAction::SendTo {
                    peer_id: from_peer,
                    msg: reply,
                }],
            );
        }
    }
}

/// One quorum tick: expires timed-out FSI/threshold waiters, then lets the engine emit
/// heartbeats, self-fence on lease expiry, or start elections at `now`.
#[allow(clippy::too_many_arguments)]
fn run_tick(
    now: u64,
    engine: &mut HaQuorumEngine,
    gate: &HaSigningGate,
    safety_store: &HaSafetyStore,
    safety_worker: &HaSafetyWorker,
    peer_senders: &HashMap<String, ActivePeerLink>,
    pending_fsi: &mut Vec<PendingFsiWaiter>,
    pending_thresh: &mut Vec<PendingThresholdWaiter>,
    role_tx: &mpsc::UnboundedSender<HaRoleEvent>,
) {
    // Expire any timed-out FSI quorum or Threshold BLS signing waiters.
    pending_fsi.retain(|w| {
        if now >= w.deadline_ms {
            let _ = w
                .ack_tx
                .send(Err("quorum FSI ACK deadline exceeded".to_owned()));
            false
        } else {
            true
        }
    });
    pending_thresh.retain(|w| {
        if now >= w.deadline_ms {
            let _ = w
                .reply_tx
                .send(Err("threshold BLS cosign deadline exceeded".to_owned()));
            false
        } else {
            true
        }
    });
    match engine.on_tick(now) {
        Ok((actions, events)) => {
            // A campaign advances the epoch: fence queued cosign jobs on it right away.
            safety_worker.publish_epoch(engine.current_epoch());
            process_events(
                gate,
                safety_store,
                safety_worker,
                pending_fsi,
                role_tx,
                events,
            );
            dispatch_actions(peer_senders, actions);
        }
        Err(err) => {
            tracing::error!("ha_mesh tick persistence error (fencing): {err}");
            gate.revoke();
        }
    }
}

/// Applies the output of [`HaQuorumEngine::on_message`] in the order lease safety requires:
/// 1. events first, so a step-down (e.g. on a vote grant) revokes the signing gate;
/// 2. then every vote grant gets this node's `safety.dat` snapshot, read only now;
/// 3. then the actions are sent.
///
/// Reading the snapshot after the revoke is what makes a grant carry every vote this node
/// signed: a vote that passed a gate check before the revoke had its persist (which refreshes
/// the cache inside the store's critical section) finish before the gate check returned, and
/// the gate's Release/Acquire plus the snapshot mutex order that refresh before this read. A
/// snapshot read before the revoke could miss a vote signed in between, letting the new leader
/// vote against it with the same finalizer key.
#[allow(clippy::too_many_arguments)]
fn apply_engine_output(
    gate: &HaSigningGate,
    safety_store: &HaSafetyStore,
    safety_worker: &HaSafetyWorker,
    pending_fsi: &mut Vec<PendingFsiWaiter>,
    role_tx: &mpsc::UnboundedSender<HaRoleEvent>,
    peer_senders: &HashMap<String, ActivePeerLink>,
    mut actions: Vec<QuorumAction>,
    events: Vec<QuorumEvent>,
) {
    process_events(
        gate,
        safety_store,
        safety_worker,
        pending_fsi,
        role_tx,
        events,
    );
    fill_vote_grant_safety_bytes(&mut actions, safety_store);
    dispatch_actions(peer_senders, actions);
}

/// Sets the safety bytes of every granted `VoteResponse` in `actions` to the current cached
/// `safety.dat` snapshot. Must run after the events of the same engine step were processed
/// (see [`apply_engine_output`]).
fn fill_vote_grant_safety_bytes(actions: &mut [QuorumAction], safety_store: &HaSafetyStore) {
    let mut snapshot: Option<Arc<Vec<u8>>> = None;
    for action in actions {
        if let QuorumAction::SendTo {
            msg:
                HaWireMessage::VoteResponse {
                    vote_granted: true,
                    safety_bytes,
                    ..
                },
            ..
        } = action
        {
            let bytes = snapshot.get_or_insert_with(|| safety_store.snapshot_bytes());
            *safety_bytes = bytes.as_ref().clone();
        }
    }
}

/// Sends a `ThresholdSignRequest` to every connected peer. The raw block trailer (up to
/// [`super::protocol::MAX_COSIGN_BLOCK_TRAILER_BYTES`]) goes only to producer peers: a witness
/// cannot validate a block and never reads it, so it gets the request without the trailer. A
/// producer whose link backlog would pass [`MAX_LINK_TRAILER_BACKLOG_BYTES`] with the trailer
/// also gets it without, and resolves the block over P2P.
fn dispatch_threshold_sign_request(
    peer_senders: &HashMap<String, ActivePeerLink>,
    config: &HaMeshConfig,
    request: &HaWireMessage,
) {
    let HaWireMessage::ThresholdSignRequest {
        request_id,
        has_block: true,
        ..
    } = request
    else {
        dispatch_actions(peer_senders, vec![QuorumAction::Broadcast(request.clone())]);
        return;
    };
    let witnesses: BTreeSet<&str> = config
        .peers
        .iter()
        .filter(|p| p.role == HaNodeRole::Witness)
        .map(|p| p.id.as_str())
        .collect();
    let mut without_block = request.clone();
    if let HaWireMessage::ThresholdSignRequest {
        has_block,
        raw_block,
        ..
    } = &mut without_block
    {
        *has_block = false;
        *raw_block = Vec::new();
    }
    let (Ok(with_bytes), Ok(without_bytes)) = (request.encode(), without_block.encode()) else {
        return;
    };
    for (peer_id, link) in peer_senders {
        let bytes = if witnesses.contains(peer_id.as_str()) {
            &without_bytes
        } else {
            let backlog = link.tx.queued_bytes();
            if backlog.saturating_add(with_bytes.len()) <= MAX_LINK_TRAILER_BACKLOG_BYTES {
                &with_bytes
            } else {
                tracing::debug!(
                    "ha_mesh cosign request {} to '{}' sent without its block trailer: {} bytes already queued on the link",
                    request_id,
                    peer_id,
                    backlog
                );
                &without_bytes
            }
        };
        link.tx.send(bytes.clone());
    }
}

fn dispatch_actions(peer_senders: &HashMap<String, ActivePeerLink>, actions: Vec<QuorumAction>) {
    for action in actions {
        match action {
            QuorumAction::SendTo { peer_id, msg } => {
                if let Some(link) = peer_senders.get(&peer_id)
                    && let Ok(bytes) = msg.encode()
                {
                    link.tx.send(bytes);
                }
            }
            QuorumAction::Broadcast(msg) => {
                if let Ok(bytes) = msg.encode() {
                    for link in peer_senders.values() {
                        link.tx.send(bytes.clone());
                    }
                }
            }
        }
    }
}

fn process_events(
    gate: &HaSigningGate,
    safety_store: &HaSafetyStore,
    safety_worker: &HaSafetyWorker,
    pending_fsi: &mut Vec<PendingFsiWaiter>,
    role_tx: &mpsc::UnboundedSender<HaRoleEvent>,
    events: Vec<QuorumEvent>,
) {
    for ev in events {
        match ev {
            QuorumEvent::BecameActive {
                epoch,
                signing_deadline_ms,
            } => {
                gate.grant_lease(epoch, signing_deadline_ms);
                let _ = role_tx.send(HaRoleEvent::Promoted { epoch });
            }
            QuorumEvent::LeaseRenewed {
                epoch,
                signing_deadline_ms,
            } => {
                gate.grant_lease(epoch, signing_deadline_ms);
            }
            QuorumEvent::SteppedDown {
                epoch,
                new_state,
                reason,
            } => {
                gate.revoke();
                for w in pending_fsi.drain(..) {
                    let _ = w.ack_tx.send(Err(format!("stepped down: {reason}")));
                }
                let _ = role_tx.send(HaRoleEvent::SteppedDown {
                    epoch,
                    new_state,
                    reason,
                });
            }
            QuorumEvent::MergeSafetyBytes {
                from_peer,
                epoch,
                fsi_seq,
                safety_bytes,
                reply_ack: true,
            } => {
                // Replicated vote watermark (per-vote hot path): merged and fsynced on the
                // safety worker, ACKed only on completion.
                safety_worker.submit(SafetyJob::Merge {
                    from_peer,
                    epoch,
                    fsi_seq,
                    safety_bytes,
                });
            }
            QuorumEvent::MergeSafetyBytes {
                fsi_seq,
                safety_bytes,
                reply_ack: false,
                ..
            } => {
                // Election and handoff watermarks stay synchronous so a promotion later in this
                // same event batch always sees them (rare; never on the per-vote path).
                match safety_store.merge_inbound_bytes(&safety_bytes) {
                    Ok(true) => {
                        let _ = role_tx.send(HaRoleEvent::SafetyUpdated { fsi_seq });
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::error!("ha_mesh failed persisting replicated safety.dat: {err}");
                    }
                }
            }
            QuorumEvent::FsiAckReceived {
                peer_id,
                epoch,
                fsi_seq,
                persisted,
            } => {
                if !persisted {
                    continue;
                }
                let mut i = 0;
                while i < pending_fsi.len() {
                    if pending_fsi[i].epoch == epoch && pending_fsi[i].fsi_seq == fsi_seq {
                        pending_fsi[i].acked_peers.insert(peer_id.clone());
                        if pending_fsi[i].acked_peers.len() >= pending_fsi[i].required_remote_acks {
                            let w = pending_fsi.remove(i);
                            let _ = w.ack_tx.send(Ok(fsi_seq));
                            continue;
                        }
                    }
                    i += 1;
                }
            }
        }
    }
}

fn publish_metrics(
    engine: &HaQuorumEngine,
    gate: &HaSigningGate,
    metrics_tx: &watch::Sender<HaMetricsSnapshot>,
    now: u64,
    quorum_loop_lag_ms: u64,
) {
    let signing_allowed = gate.is_signing_allowed_at(now);
    let refusals = engine.heartbeat_refusals();
    let _ = metrics_tx.send(HaMetricsSnapshot {
        enabled: true,
        role_code: engine.state().metric_code(),
        epoch: engine.current_epoch(),
        connected_voting_nodes: engine.connected_voting_nodes(),
        quorum_size: engine.config().quorum_size(),
        signing_allowed,
        lease_remaining_ms: gate.lease_remaining_ms(now),
        fsi_seq: engine.fsi_seq(),
        lease_anchor_age_ms: engine.lease_anchor_age_ms(now).unwrap_or(0),
        max_peer_rtt_ms: engine.max_peer_rtt_ms(),
        quorum_loop_lag_ms,
        heartbeat_refused_not_sender: refusals.not_sender,
        heartbeat_refused_not_producer: refusals.not_producer,
        peer_lease_ttl_mismatch: engine.peer_lease_ttl_mismatches(),
        // Gate and safety-store counters are read live by `HaMeshHandle::metrics_snapshot`.
        ..HaMetricsSnapshot::default()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha_mesh::{
        FsiMergeRejectReason, FsiSyncMode, HaChainTiming, HaMeshPeerConfig, HaNodeRole, ManualClock,
    };
    use antelope_crypto::bls_public_key_from_secret;
    use antelope_finality::{BlockRef, FinalizerSafetyInfo, SafetyStore};
    use antelope_primitives::{BlockSlot, Checksum256};

    fn reserve_tcp_port() -> (tokio::net::TcpSocket, u16) {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = sock.local_addr().unwrap().port();
        (sock, port)
    }

    /// Failure bound for every await in the manual-clock mesh tests, counted in quorum-loop
    /// steps of a live "pacer" node (its 50 ms interval tick publishes at least one step) instead
    /// of wall time, so a host-wide stall that freezes the awaited work also freezes the bound.
    /// Nominally about 60 s. It only turns a hang into a failure; no step relies on it for
    /// synchronization (each waits on a role event or a published state change).
    const TEST_PROGRESS_BOUND_STEPS: u32 = 1_200;
    /// Wall-clock fallback bound, used only if the pacer node itself has stopped.
    const TEST_WALL_FALLBACK_BOUND: Duration = Duration::from_secs(60);
    /// Real-time limit of the writer-side blocking FSI wait in these tests. Effectively
    /// unbounded so the progress bound above is the only failure detector; the quorum-loop
    /// waiter deadline is on the frozen manual clock anyway.
    const TEST_FSI_SYNC_TIMEOUT_MS: u64 = 3_600_000;
    /// Arbitrary non-zero start time for the shared manual clock.
    const MANUAL_CLOCK_START_MS: u64 = 1_000_000;
    const TEST_HEARTBEAT_MS: u64 = 60;
    const TEST_LEASE_TTL_MS: u64 = 300;
    const TEST_ELECTION_TIMEOUT_MS: u64 = 420;
    const TEST_IDS: [&str; 3] = ["prod-1", "prod-2", "witness-1"];
    const TEST_ROLES: [HaNodeRole; 3] = [
        HaNodeRole::Producer,
        HaNodeRole::Producer,
        HaNodeRole::Witness,
    ];
    const TEST_PRIORITIES: [u32; 3] = [10, 20, 100];

    /// Election timeout of `TEST_IDS[idx]` including its priority backoff (`2 * priority`).
    fn effective_election_timeout_ms(idx: usize) -> u64 {
        TEST_ELECTION_TIMEOUT_MS + 2 * u64::from(TEST_PRIORITIES[idx])
    }

    struct ManualMesh {
        handles: Vec<HaMeshHandle>,
        events: Vec<mpsc::UnboundedReceiver<HaRoleEvent>>,
    }

    /// Starts `prod-1`, `prod-2` and `witness-1` over real encrypted loopback TCP, all driven by
    /// the shared `clock`, and waits until every node sees the full mesh.
    async fn start_manual_clock_mesh(
        dir: &std::path::Path,
        cluster: &str,
        clock: &ManualClock,
    ) -> ManualMesh {
        let mut reservations = Vec::new();
        let mut ports = Vec::new();
        for _ in 0..3 {
            let (sock, port) = reserve_tcp_port();
            reservations.push(Some(sock));
            ports.push(port);
        }
        let mut pubs = Vec::new();
        let mut key_files = Vec::new();
        for id in TEST_IDS {
            let sk = MeshIdentitySecret::generate().unwrap();
            let kf = dir.join(format!("{cluster}_{id}.key"));
            fs::write(&kf, sk.to_prefixed_hex()).unwrap();
            pubs.push(sk.public_key().to_prefixed_hex());
            key_files.push(kf);
        }
        let make_cfg = |idx: usize| -> HaMeshConfig {
            let peers = (0..3)
                .filter(|&j| j != idx)
                .map(|j| HaMeshPeerConfig {
                    id: TEST_IDS[j].to_owned(),
                    // Only the primary (smaller-id) side gets a dialable address. A `:0` address
                    // suppresses the larger-id fallback dialer, so each pair has exactly one link
                    // and no late fallback dial can replace it (dropping in-flight frames) while
                    // the clock is frozen. Fallback dialing is covered by the NAT/firewall test.
                    address: if TEST_IDS[idx] < TEST_IDS[j] {
                        format!("127.0.0.1:{}", ports[j])
                    } else {
                        "127.0.0.1:0".to_owned()
                    },
                    public_key: pubs[j].clone(),
                    role: TEST_ROLES[j],
                })
                .collect();
            HaMeshConfig {
                enabled: true,
                cluster_id: cluster.to_owned(),
                node_id: TEST_IDS[idx].to_owned(),
                role: TEST_ROLES[idx],
                listen: format!("127.0.0.1:{}", ports[idx]),
                identity_key_file: key_files[idx].clone(),
                state_file: dir.join(format!("{cluster}_{}_state.dat", TEST_IDS[idx])),
                safety_mirror_file: Some(
                    dir.join(format!("{cluster}_{}_mirror.dat", TEST_IDS[idx])),
                ),
                priority: TEST_PRIORITIES[idx],
                heartbeat_interval_ms: TEST_HEARTBEAT_MS,
                lease_ttl_ms: TEST_LEASE_TTL_MS,
                election_timeout_ms: TEST_ELECTION_TIMEOUT_MS,
                lease_safety_margin_ms: None,
                max_clock_drift_ppm: 1_000,
                fsi_sync_mode: FsiSyncMode::Quorum,
                fsi_sync_timeout_ms: TEST_FSI_SYNC_TIMEOUT_MS,
                max_head_lag_ms: 5_000,
                allow_non_durable_state: true,
                threshold_bls_share_file: None,
                threshold_sign_timeout_ms: 120,
                threshold_cosign_wait_ms: None,
                chain_timing: None,
                max_future_vote_ms: 5_000,
                peers,
            }
        };

        // Start each node after the nodes it primary-dials (`witness-1` is dialed by both
        // producers, `prod-2` by `prod-1`), so every primary dial finds a live listener.
        let mut started: Vec<Option<(HaMeshHandle, mpsc::UnboundedReceiver<HaRoleEvent>)>> =
            (0..3).map(|_| None).collect();
        for idx in (0..3).rev() {
            let sf = FileSafetyStore::open_without_dir_sync_for_dev(
                dir.join(format!("{cluster}_{}_safety.dat", TEST_IDS[idx])),
            )
            .unwrap();
            drop(reservations[idx].take());
            let clock_dyn: Arc<dyn HaClock> = Arc::new(clock.clone());
            started[idx] = Some(
                HaMeshService::start_with_clock(make_cfg(idx), sf, clock_dyn)
                    .await
                    .unwrap(),
            );
        }
        let mut handles = Vec::new();
        let mut events = Vec::new();
        for slot in started {
            let (h, rx) = slot.unwrap();
            handles.push(h);
            events.push(rx);
        }
        for h in &handles {
            wait_for_snapshot(h, "full three-node mesh connectivity", |s| {
                s.connected_voting_nodes == 3
            })
            .await;
        }
        ManualMesh { handles, events }
    }

    /// Resolves after `TEST_PROGRESS_BOUND_STEPS` published quorum-loop steps of `pacer`.
    async fn progress_bound(pacer: &HaMeshHandle) {
        let mut changes = pacer.state_changes();
        for _ in 0..TEST_PROGRESS_BOUND_STEPS {
            if changes.changed().await.is_err() {
                tokio::time::sleep(TEST_WALL_FALLBACK_BOUND).await;
                return;
            }
        }
    }

    /// Runs `fut` to completion, or returns `None` once `pacer` has made
    /// `TEST_PROGRESS_BOUND_STEPS` quorum-loop steps without `fut` completing.
    async fn bounded<F: std::future::Future>(pacer: &HaMeshHandle, fut: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            out = fut => Some(out),
            () = progress_bound(pacer) => None,
        }
    }

    /// Waits until the state `handle` publishes after a quorum-loop step satisfies `pred`.
    async fn wait_for_snapshot(
        handle: &HaMeshHandle,
        what: &str,
        pred: impl Fn(&HaMetricsSnapshot) -> bool,
    ) -> HaMetricsSnapshot {
        let mut changes = handle.state_changes();
        bounded(handle, async {
            *changes
                .wait_for(|s| pred(s))
                .await
                .expect("ha_mesh running")
        })
        .await
        .unwrap_or_else(|| panic!("no progress while waiting for {what}"))
    }

    /// Consumes role events until one matches `pred`, bounded by the progress of `diag[0]`
    /// (which must be running). On failure the panic lists the skipped events and the status of
    /// every node in `diag` to make a hang diagnosable.
    async fn wait_for_event(
        events: &mut mpsc::UnboundedReceiver<HaRoleEvent>,
        what: &str,
        diag: &[&HaMeshHandle],
        pred: impl Fn(&HaRoleEvent) -> bool,
    ) -> HaRoleEvent {
        let mut skipped = Vec::new();
        let res = bounded(diag[0], async {
            loop {
                let ev = events.recv().await.expect("role event channel open");
                if pred(&ev) {
                    return ev;
                }
                skipped.push(ev);
            }
        })
        .await;
        match res {
            Some(ev) => ev,
            None => {
                let mut statuses = Vec::new();
                for h in diag {
                    statuses.push(h.status().await.map_err(|e| e.to_string()));
                }
                panic!(
                    "no progress while waiting for {what}; skipped events: {skipped:?}; statuses: {statuses:#?}"
                )
            }
        }
    }

    /// Advances the shared manual clock by `ms` and runs one tick on each node at the new time.
    async fn step(clock: &ManualClock, handles: &[&HaMeshHandle], ms: u64) {
        clock.advance(ms);
        for h in handles {
            h.force_tick().await.expect("ha_mesh service running");
        }
    }

    fn sample_vote(slot: u32) -> (antelope_crypto::BlsPublicKey, FinalizerSafetyInfo) {
        let mut sk = [0u8; 32];
        sk[0] = 9;
        let pk = bls_public_key_from_secret(&sk).unwrap();
        let mut bid = [0u8; 32];
        bid[0..4].copy_from_slice(&slot.to_be_bytes());
        let br = BlockRef::new(
            Checksum256::from_bytes(bid),
            BlockSlot::new(slot),
            Checksum256::ZERO,
            1,
            0,
        );
        let fsi = FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        (pk, fsi)
    }

    /// Elects `prod-1` deterministically: its timeout (`420 + 2*10 = 440`) expires while
    /// `prod-2`'s (`420 + 2*20 = 460`) has not, and the clock then stays frozen.
    async fn elect_prod_1(
        clock: &ManualClock,
        handles: &[HaMeshHandle],
        events: &mut [mpsc::UnboundedReceiver<HaRoleEvent>],
    ) {
        let all: Vec<&HaMeshHandle> = handles.iter().collect();
        let diag = all.clone();
        let step_ms = effective_election_timeout_ms(0);
        assert!(step_ms < effective_election_timeout_ms(1));
        step(clock, &all, step_ms).await;
        wait_for_event(&mut events[0], "prod-1 Promoted at epoch 1", &diag, |e| {
            *e == HaRoleEvent::Promoted { epoch: 1 }
        })
        .await;
        let s0 = handles[0].status().await.unwrap();
        assert_eq!(s0.state, HaRoleState::Active);
        assert!(s0.signing_allowed);
        let s1 = handles[1].status().await.unwrap();
        assert!(
            !s1.signing_allowed,
            "prod-2 must not sign while prod-1 leads"
        );
        let s2 = handles[2].status().await.unwrap();
        assert_ne!(
            s2.state,
            HaRoleState::Active,
            "witness must never be active"
        );
    }

    /// Live encrypted-TCP wiring test for election, quorum `safety.dat` replication, coordinated
    /// handoff and crash failover.
    ///
    /// All lease/election timing runs on one shared `ManualClock` and every step waits on a role
    /// event or a status predicate, so CPU starvation can delay the test but cannot change its
    /// outcome (the earlier wall-clock version raced a 240 ms lease window on a single-threaded
    /// runtime). Timing-sensitive lease arithmetic is covered by the in-memory engine tests in
    /// `protocol.rs`.
    ///
    /// Manual stress check: run this test repeatedly (e.g. 200 runs with `--test-threads=32`)
    /// while a parallel `cargo build` or test suite saturates the CPU.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_three_node_tcp_mesh_failover_sync_fsi_and_coordinated_handoff() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(MANUAL_CLOCK_START_MS);
        let mut mesh = start_manual_clock_mesh(tmp.path(), "e2e-ha-live", &clock).await;
        let diag: Vec<&HaMeshHandle> = mesh.handles.iter().collect();

        // 1. Election: prod-1 (priority 10) wins epoch 1.
        elect_prod_1(&clock, &mesh.handles, &mut mesh.events).await;

        // 2. Synchronous quorum-ACK safety.dat persistence on prod-1 replicates to prod-2 and the
        //    witness. One remote ACK satisfies the 3-node quorum, so wait for each peer's own
        //    SafetyUpdated before reading its store.
        let (pk, fsi) = sample_vote(555);
        let mut p1_store = mesh.handles[0].safety_store();
        bounded(
            &mesh.handles[0],
            tokio::task::spawn_blocking(move || p1_store.persist_before_vote(&pk, &fsi)),
        )
        .await
        .expect("no progress while waiting for quorum-ACK persist_before_vote")
        .unwrap()
        .expect("quorum-ACK persist_before_vote must succeed over real encrypted TCP mesh");
        for idx in [1, 2] {
            wait_for_event(
                &mut mesh.events[idx],
                "SafetyUpdated after FsiReplicate",
                &diag,
                |e| matches!(e, HaRoleEvent::SafetyUpdated { .. }),
            )
            .await;
            let replicated = mesh.handles[idx]
                .safety_store()
                .load(&pk)
                .unwrap()
                .expect("peer has replicated safety.dat");
            assert_eq!(
                replicated.last_vote.unwrap().timestamp,
                BlockSlot::new(555),
                "{} must hold the replicated slot",
                TEST_IDS[idx]
            );
        }

        // 3. Coordinated zero-missed-block handoff prod-1 -> prod-2 (no clock movement needed).
        let resp = mesh.handles[0]
            .request_handoff(HaHandoffRequest {
                target: "prod-2".to_owned(),
                min_quiet_seconds: 0,
            })
            .await
            .unwrap();
        assert!(resp.accepted);
        wait_for_event(&mut mesh.events[0], "HandoffDrainRequested", &diag, |e| {
            matches!(e, HaRoleEvent::HandoffDrainRequested { target_id, .. } if target_id == "prod-2")
        })
        .await;
        mesh.handles[0].complete_handoff_drain().await.unwrap();
        wait_for_event(
            &mut mesh.events[0],
            "prod-1 SteppedDown on handoff",
            &diag,
            |e| {
                matches!(
                    e,
                    HaRoleEvent::SteppedDown {
                        epoch: 1,
                        new_state: HaRoleState::Standby,
                        ..
                    }
                )
            },
        )
        .await;
        assert!(
            !mesh.handles[0].signing_gate().is_signing_allowed_now(),
            "prod-1 gate must close before prod-2 can be promoted"
        );
        wait_for_event(
            &mut mesh.events[1],
            "prod-2 Promoted at epoch 2",
            &diag,
            |e| *e == HaRoleEvent::Promoted { epoch: 2 },
        )
        .await;
        let s1 = mesh.handles[1].status().await.unwrap();
        assert_eq!(s1.state, HaRoleState::Active);
        assert!(s1.signing_allowed);
        let s0 = mesh.handles[0].status().await.unwrap();
        assert_eq!(s0.state, HaRoleState::Standby);
        assert!(!s0.signing_allowed);
        assert_eq!(s0.leader_id.as_deref(), Some("prod-2"));

        // 4. Crash of the Active prod-2. Each survivor processes a peer's frames and then its
        //    disconnect in order, so once both have dropped prod-2 no stale heartbeat can refresh
        //    their leader contact after the clock moves. Then move the clock past prod-1's
        //    election timeout; prod-1 fails over with the witness vote.
        mesh.handles[1].shutdown();
        bounded(&mesh.handles[0], mesh.handles[1].wait_stopped())
            .await
            .expect("prod-2 quorum loop must stop after shutdown");
        let survivors = [&mesh.handles[0], &mesh.handles[2]];
        for h in survivors {
            wait_for_snapshot(h, "survivor drops crashed prod-2", |s| {
                s.connected_voting_nodes == 2
            })
            .await;
        }
        step(&clock, &survivors, effective_election_timeout_ms(1)).await;
        wait_for_event(
            &mut mesh.events[0],
            "prod-1 Promoted at epoch 3",
            &diag,
            |e| *e == HaRoleEvent::Promoted { epoch: 3 },
        )
        .await;
        let s0 = mesh.handles[0].status().await.unwrap();
        assert_eq!(s0.state, HaRoleState::Active);
        assert!(s0.signing_allowed);
        assert_eq!(s0.epoch, 3);

        // 5. The lease only expires when the clock says so. Stop the witness and wait until
        //    prod-1 has processed its disconnect (so no late HeartbeatAck can renew the lease),
        //    then advance past the signing window: the gate closes at once and the next tick
        //    self-fences.
        mesh.handles[2].shutdown();
        bounded(&mesh.handles[0], mesh.handles[2].wait_stopped())
            .await
            .expect("witness quorum loop must stop after shutdown");
        wait_for_snapshot(&mesh.handles[0], "prod-1 drops the witness", |s| {
            s.connected_voting_nodes == 1
        })
        .await;
        assert!(mesh.handles[0].signing_gate().is_signing_allowed_now());
        clock.advance(TEST_LEASE_TTL_MS);
        assert!(!mesh.handles[0].signing_gate().is_signing_allowed_now());
        mesh.handles[0].force_tick().await.unwrap();
        wait_for_event(
            &mut mesh.events[0],
            "prod-1 self-fences on lease expiry",
            &diag,
            |e| {
                matches!(
                    e,
                    HaRoleEvent::SteppedDown {
                        epoch: 3,
                        new_state: HaRoleState::Fenced,
                        ..
                    }
                )
            },
        )
        .await;
        assert!(!mesh.handles[0].status().await.unwrap().signing_allowed);

        mesh.handles[0].shutdown();
    }

    /// PRR-067: a slow local `safety.dat` fsync on the leader (the writer holds the store lock
    /// across it) must not stall heartbeat/ACK processing. Before the fix the quorum loop read
    /// `export_snapshot_bytes()` for every inbound message, blocked on that lock, and the leader
    /// lost its lease. Here prod-1's store lock is held for twice the lease TTL of clock time
    /// while heartbeats keep renewing the lease.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lease_survives_slow_safety_fsync() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(MANUAL_CLOCK_START_MS);
        let mut mesh = start_manual_clock_mesh(tmp.path(), "e2e-ha-slowfsync", &clock).await;
        elect_prod_1(&clock, &mesh.handles, &mut mesh.events).await;
        let margin = mesh.handles[0]
            .status()
            .await
            .unwrap()
            .lease_safety_margin_ms;
        // With the clock frozen right after a renewal, the remaining lease is the full window.
        let window = TEST_LEASE_TTL_MS - margin;

        // Simulate the writer stuck in a long fsync inside `persist_before_vote`.
        let store = mesh.handles[0].safety_store();
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = store.hold_lock_for_test();
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        held_rx.recv().unwrap();

        // prod-2 is never blocked, so it paces the failure bound even if prod-1's loop hangs.
        let all: Vec<&HaMeshHandle> = mesh.handles.iter().collect();
        let pacer = &mesh.handles[1];
        let steps = 2 * TEST_LEASE_TTL_MS / TEST_HEARTBEAT_MS;
        for i in 0..steps {
            bounded(pacer, step(&clock, &all, TEST_HEARTBEAT_MS))
                .await
                .unwrap_or_else(|| panic!("prod-1 quorum loop stalled at step {i}"));
            let mut changes = mesh.handles[0].state_changes();
            bounded(pacer, changes.wait_for(|s| s.lease_remaining_ms == window))
                .await
                .unwrap_or_else(|| {
                    panic!("prod-1 lease not renewed at step {i} while its store lock is held")
                })
                .expect("ha_mesh running");
            assert!(mesh.handles[0].signing_gate().is_signing_allowed_now());
        }
        let s0 = bounded(pacer, mesh.handles[0].status())
            .await
            .expect("status while the store lock is held")
            .unwrap();
        assert_eq!(s0.state, HaRoleState::Active);
        assert_eq!(s0.epoch, 1);

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let (pk, fsi) = sample_vote(888);
        let mut p1_store = mesh.handles[0].safety_store();
        bounded(
            pacer,
            tokio::task::spawn_blocking(move || p1_store.persist_before_vote(&pk, &fsi)),
        )
        .await
        .expect("no progress while waiting for persist_before_vote")
        .unwrap()
        .expect("the leader kept its lease through the slow fsync");
        for h in &mesh.handles {
            h.shutdown();
        }
    }

    /// Regression for the wall-clock flake: starving every quorum loop (single-threaded runtime
    /// blocked for 3x the lease TTL) must not expire a lease whose clock did not move. On the
    /// wall clock the same starvation expires the 240 ms signing window and `persist_before_vote`
    /// fails with "signing gate is fenced/standby".
    #[tokio::test]
    async fn manual_clock_freezes_lease_under_starvation() {
        let tmp = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(MANUAL_CLOCK_START_MS);
        let mut mesh = start_manual_clock_mesh(tmp.path(), "e2e-ha-starve", &clock).await;
        elect_prod_1(&clock, &mesh.handles, &mut mesh.events).await;

        let starve = Duration::from_millis(3 * TEST_LEASE_TTL_MS);
        let started = std::time::Instant::now();
        // Deliberately block the only runtime thread: no quorum loop, socket or timer can run.
        std::thread::sleep(starve);
        assert!(started.elapsed() >= starve);

        assert!(
            mesh.handles[0].signing_gate().is_signing_allowed_now(),
            "a frozen clock must keep the lease open across runtime starvation"
        );
        let (pk, fsi) = sample_vote(777);
        let mut p1_store = mesh.handles[0].safety_store();
        bounded(
            &mesh.handles[0],
            tokio::task::spawn_blocking(move || p1_store.persist_before_vote(&pk, &fsi)),
        )
        .await
        .expect("no progress while waiting for persist_before_vote")
        .unwrap()
        .expect("persist_before_vote must succeed after starvation with a frozen clock");
        let s0 = mesh.handles[0].status().await.unwrap();
        assert_eq!(s0.state, HaRoleState::Active);
        assert!(s0.signing_allowed);
        assert_eq!(s0.epoch, 1);

        for h in &mesh.handles {
            h.shutdown();
        }
    }

    /// Engine for `prod-2` (no network) whose only link is a captured channel to `prod-1`.
    fn offline_prod2_engine(
        dir: &std::path::Path,
    ) -> (
        HaQuorumEngine,
        HashMap<String, ActivePeerLink>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        offline_prod2_engine_with(dir, None)
    }

    /// [`offline_prod2_engine`] with `chain_timing` configured.
    fn offline_prod2_engine_with(
        dir: &std::path::Path,
        chain_timing: Option<HaChainTiming>,
    ) -> (
        HaQuorumEngine,
        HashMap<String, ActivePeerLink>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let peers = [
            ("prod-1", HaNodeRole::Producer),
            ("witness-1", HaNodeRole::Witness),
        ]
        .into_iter()
        .map(|(id, role)| HaMeshPeerConfig {
            id: id.to_owned(),
            address: "127.0.0.1:0".to_owned(),
            public_key: MeshIdentitySecret::generate()
                .unwrap()
                .public_key()
                .to_prefixed_hex(),
            role,
        })
        .collect();
        let cfg = HaMeshConfig {
            enabled: true,
            cluster_id: "offline".to_owned(),
            node_id: "prod-2".to_owned(),
            role: HaNodeRole::Producer,
            listen: "127.0.0.1:0".to_owned(),
            identity_key_file: dir.join("prod-2.key"),
            state_file: dir.join("prod-2_state.dat"),
            safety_mirror_file: None,
            priority: 20,
            heartbeat_interval_ms: TEST_HEARTBEAT_MS,
            lease_ttl_ms: TEST_LEASE_TTL_MS,
            election_timeout_ms: TEST_ELECTION_TIMEOUT_MS,
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 100,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            threshold_cosign_wait_ms: None,
            chain_timing,
            max_future_vote_ms: 5_000,
            peers,
        };
        let fence = HaFenceStore::open_for_test(cfg.state_file.clone());
        let engine = HaQuorumEngine::new(cfg, fence, 0);
        let (tx, rx) = mpsc::unbounded_channel();
        let (close_tx, _close_rx) = oneshot::channel();
        let mut links = HashMap::new();
        links.insert(
            "prod-1".to_owned(),
            ActivePeerLink {
                conn_id: 1,
                tx: LinkSender::new(tx),
                _close_tx: close_tx,
                primary_initiated: true,
                connected_at: tokio::time::Instant::now(),
            },
        );
        (engine, links, rx)
    }

    /// PRR-067: a leader that grants a higher-epoch vote steps down, and the grant's safety
    /// bytes must include every vote it signed before that step-down revoked its gate. The
    /// writer can persist (and then sign) a vote while the engine processes the `RequestVote`,
    /// so the bytes must be read after the revoke, not before `on_message` (the old order,
    /// which sent the stale snapshot here).
    #[tokio::test]
    async fn vote_grant_carries_safety_bytes_read_after_the_step_down_revokes_the_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, links, mut rx) = offline_prod2_engine(tmp.path());
        engine.set_peer_connected("prod-1", true);
        engine.set_peer_connected("witness-1", true);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(ManualClock::new(0)));
        let store = HaSafetyStore::standalone(
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap(),
        );
        let (done_tx, _done_rx) = mpsc::unbounded_channel();
        let worker = HaSafetyWorker::spawn(store.clone(), None, done_tx).unwrap();
        let (role_tx, _role_rx) = mpsc::unbounded_channel();
        let mut pending_fsi = Vec::new();
        let mut apply = |engine_out: (Vec<QuorumAction>, Vec<QuorumEvent>)| {
            apply_engine_output(
                &gate,
                &store,
                &worker,
                &mut pending_fsi,
                &role_tx,
                &links,
                engine_out.0,
                engine_out.1,
            );
        };

        // prod-2 campaigns for epoch 1 and wins it with the witness's vote.
        let t0 = 10_000;
        apply(engine.on_tick(t0).unwrap());
        assert_eq!(engine.state(), HaRoleState::Candidate);
        while rx.try_recv().is_ok() {}
        apply(
            engine
                .on_message(
                    "witness-1",
                    HaWireMessage::VoteResponse {
                        epoch: 1,
                        voter_id: "witness-1".to_owned(),
                        vote_granted: true,
                        current_epoch: 1,
                        fsi_seq: 0,
                        safety_bytes: Vec::new(),
                    },
                    t0,
                    Vec::new(),
                )
                .unwrap(),
        );
        assert_eq!(engine.state(), HaRoleState::Active);
        assert!(gate.is_signing_allowed_at(t0));
        while rx.try_recv().is_ok() {}

        let (pk, signed_before) = sample_vote(10);
        store
            .persist_cosigner_vote_strict(&pk, &signed_before)
            .unwrap();

        // The leader's own contact is stale, so it grants prod-1's higher-epoch request and
        // steps down.
        let t1 = t0 + TEST_LEASE_TTL_MS;
        let out = engine
            .on_message(
                "prod-1",
                HaWireMessage::RequestVote {
                    epoch: 2,
                    candidate_id: "prod-1".to_owned(),
                    priority: 10,
                    head_block_num: 0,
                    head_age_ms: 0,
                    fsi_seq: 0,
                    handoff_override: false,
                },
                t1,
                Vec::new(),
            )
            .unwrap();
        // The gate is still open here: the writer persists and signs one more vote.
        assert!(gate.is_signing_allowed_at(t0));
        let (_, signed_in_window) = sample_vote(11);
        store
            .persist_cosigner_vote_strict(&pk, &signed_in_window)
            .unwrap();
        apply(out);
        assert!(
            !gate.is_signing_allowed_at(t0),
            "the step-down must revoke the gate"
        );

        let granted_bytes = match HaWireMessage::decode(&rx.try_recv().unwrap()).unwrap() {
            HaWireMessage::VoteResponse {
                epoch: 2,
                vote_granted: true,
                safety_bytes,
                ..
            } => safety_bytes,
            other => panic!("expected a granted epoch-2 VoteResponse, got {other:?}"),
        };
        let mut received =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("received.dat"))
                .unwrap();
        assert!(received.merge_monotonic_from_bytes(&granted_bytes).unwrap());
        let carried = received
            .load(&pk)
            .unwrap()
            .expect("record for the finalizer key");
        let expected = signed_in_window.last_vote.unwrap();
        let carried_vote = carried.last_vote.unwrap();
        assert_eq!(
            (carried_vote.block_id, carried_vote.timestamp),
            (expected.block_id, expected.timestamp),
            "the grant must carry the vote signed before the gate was revoked"
        );
    }

    #[tokio::test]
    async fn stale_epoch_fsi_merge_is_not_acked_as_persisted() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, links, mut rx) = offline_prod2_engine(tmp.path());
        let (role_tx, _role_rx) = mpsc::unbounded_channel();
        let merged = |epoch| SafetyCompletion::Merged {
            from_peer: "prod-1".to_owned(),
            epoch,
            fsi_seq: 7,
            result: Ok(true),
        };
        let persisted_flag =
            |rx: &mut mpsc::UnboundedReceiver<Vec<u8>>| match HaWireMessage::decode(
                &rx.try_recv().unwrap(),
            )
            .unwrap()
            {
                HaWireMessage::FsiReplicateAck {
                    persisted,
                    current_epoch,
                    ..
                } => (persisted, current_epoch),
                other => panic!("unexpected {other:?}"),
            };

        // A merge for the current epoch is confirmed.
        handle_safety_completion(&mut engine, &links, &role_tx, merged(0));
        assert_eq!(persisted_flag(&mut rx), (true, 0));

        // While an epoch-1 merge waited on the worker, this node granted a vote for epoch 2.
        let (_, _) = engine
            .on_message(
                "witness-1",
                HaWireMessage::RequestVote {
                    epoch: 2,
                    candidate_id: "witness-1".to_owned(),
                    priority: 100,
                    head_block_num: 0,
                    head_age_ms: 0,
                    fsi_seq: 0,
                    handoff_override: false,
                },
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(engine.current_epoch(), 2);
        handle_safety_completion(&mut engine, &links, &role_tx, merged(1));
        assert_eq!(
            persisted_flag(&mut rx),
            (false, 2),
            "a stale-epoch replication must never count toward the old leader's FSI quorum"
        );
    }

    const ANTELOPE_500MS: HaChainTiming = HaChainTiming {
        block_timestamp_epoch_ms: 946_684_800_000,
        block_interval_ms: 500,
    };
    /// Wall-clock slot of the bounded-engine tests (any recent slot works).
    const NOW_SLOT: u32 = 1_000_000;

    fn test_cosigner(
        share: antelope_crypto::BlsKeyShare,
        store: HaSafetyStore,
        wall_clock: Arc<dyn HaClock>,
    ) -> ThresholdCosigner {
        ThresholdCosigner::new(
            Arc::new(share),
            store,
            CosignBounds {
                timing: ANTELOPE_500MS,
                max_future_vote_ms: crate::ha_mesh::DEFAULT_MAX_FUTURE_VOTE_MS,
                wall_clock,
            },
            Arc::default(),
        )
    }

    /// `prod-2` engine with 500 ms chain timing and a wall clock at the start of [`NOW_SLOT`].
    fn bounded_prod2_engine(
        dir: &std::path::Path,
    ) -> (
        HaQuorumEngine,
        HashMap<String, ActivePeerLink>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (mut engine, links, rx) = offline_prod2_engine_with(dir, Some(ANTELOPE_500MS));
        engine.set_wall_clock(Arc::new(ManualClock::new(
            ANTELOPE_500MS.slot_unix_ms(BlockSlot::new(NOW_SLOT)),
        )));
        (engine, links, rx)
    }

    fn safety_bytes_at(slot: u32) -> Vec<u8> {
        let (pk, fsi) = sample_vote(slot);
        antelope_finality::encode_safety_file_v1(&std::collections::BTreeMap::from([(pk, fsi)]))
            .unwrap()
    }

    fn heartbeat_from(leader: &str, epoch: u64, sent_at_ms: u64) -> HaWireMessage {
        HaWireMessage::Heartbeat {
            epoch,
            leader_id: leader.to_owned(),
            head_block_num: 0,
            head_age_ms: 0,
            fsi_seq: 0,
            lease_ttl_ms: TEST_LEASE_TTL_MS,
            sent_at_ms,
        }
    }

    fn fsi_replicate(epoch: u64, safety_bytes: Vec<u8>) -> HaWireMessage {
        HaWireMessage::FsiReplicate {
            epoch,
            fsi_seq: 3,
            safety_bytes,
        }
    }

    fn merges(events: &[QuorumEvent]) -> usize {
        events
            .iter()
            .filter(|e| matches!(e, QuorumEvent::MergeSafetyBytes { .. }))
            .count()
    }

    fn fsi_ack(actions: &[QuorumAction]) -> Option<(bool, u64)> {
        actions.iter().find_map(|a| match a {
            QuorumAction::SendTo {
                msg:
                    HaWireMessage::FsiReplicateAck {
                        persisted,
                        current_epoch,
                        ..
                    },
                ..
            } => Some((*persisted, *current_epoch)),
            _ => None,
        })
    }

    fn handoff_ack(actions: &[QuorumAction]) -> Option<bool> {
        actions.iter().find_map(|a| match a {
            QuorumAction::SendTo {
                msg: HaWireMessage::HandoffAck { accepted, .. },
                ..
            } => Some(*accepted),
            _ => None,
        })
    }

    /// PRR-068: a cosign request is admitted only from the producer recognised as leader of
    /// the current epoch, and never while this node leads or campaigns itself. Before, any
    /// authenticated peer (a witness included) at any epoch >= the local one was cosigned.
    #[test]
    fn cosigner_rejects_request_from_non_leader_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, _links, _rx) = offline_prod2_engine(tmp.path());
        engine.set_peer_connected("prod-1", true);
        engine.set_peer_connected("witness-1", true);
        let reason = |engine: &HaQuorumEngine, from: &str, epoch: u64| {
            cosign_request_refusal(engine, from, epoch, true).map(|r| r.reason)
        };

        // No leader known yet.
        assert_eq!(
            reason(&engine, "prod-1", 0),
            Some(CosignRejectReason::NonLeader)
        );
        assert_eq!(
            cosign_request_refusal(&engine, "prod-1", 0, false).map(|r| r.reason),
            Some(CosignRejectReason::NoShare)
        );

        // prod-1 announces itself as leader of epoch 1.
        engine
            .on_message("prod-1", heartbeat_from("prod-1", 1, 100), 100, Vec::new())
            .unwrap();
        assert_eq!(
            reason(&engine, "prod-1", 1),
            None,
            "leader request admitted"
        );
        assert_eq!(
            reason(&engine, "witness-1", 1),
            Some(CosignRejectReason::NonLeader),
            "a witness can never request a cosignature"
        );
        assert_eq!(
            reason(&engine, "prod-1", 2),
            Some(CosignRejectReason::Epoch),
            "a higher epoch is never adopted from a cosign request"
        );
        assert_eq!(engine.current_epoch(), 1);
        assert_eq!(
            reason(&engine, "prod-1", 0),
            Some(CosignRejectReason::Epoch)
        );

        // While this node campaigns it cosigns for nobody.
        let t = 100 + TEST_ELECTION_TIMEOUT_MS + TEST_LEASE_TTL_MS * 2;
        engine.on_tick(t).unwrap();
        assert_eq!(engine.state(), HaRoleState::Candidate);
        let epoch = engine.current_epoch();
        assert_eq!(
            reason(&engine, "prod-1", epoch),
            Some(CosignRejectReason::LocalState)
        );
    }

    /// PRR-068: `FsiReplicate` from a peer that is not the current leader, or for another
    /// epoch, is neither merged nor allowed to raise the local epoch. Before, any peer at a
    /// higher epoch raised the epoch durably and had its bytes merged.
    #[test]
    fn fsi_replicate_from_non_leader_is_not_merged_and_does_not_raise_epoch() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, _links, _rx) = bounded_prod2_engine(tmp.path());
        let bytes = safety_bytes_at(NOW_SLOT);

        let (actions, events) = engine
            .on_message("witness-1", fsi_replicate(5, bytes.clone()), 10, Vec::new())
            .unwrap();
        assert_eq!(fsi_ack(&actions), Some((false, 0)));
        assert_eq!(merges(&events), 0);
        assert_eq!(engine.current_epoch(), 0, "epoch must not be raised");

        engine
            .on_message("prod-1", heartbeat_from("prod-1", 1, 20), 20, Vec::new())
            .unwrap();
        let rejects = Arc::clone(engine.reject_counters());

        // The witness is still not the leader, even at the right epoch.
        let (actions, events) = engine
            .on_message("witness-1", fsi_replicate(1, bytes.clone()), 30, Vec::new())
            .unwrap();
        assert_eq!(fsi_ack(&actions), Some((false, 1)));
        assert_eq!(merges(&events), 0);
        // The leader cannot push a later epoch through replication either.
        let (actions, events) = engine
            .on_message("prod-1", fsi_replicate(2, bytes.clone()), 40, Vec::new())
            .unwrap();
        assert_eq!(fsi_ack(&actions), Some((false, 1)));
        assert_eq!(merges(&events), 0);
        assert_eq!(engine.current_epoch(), 1);

        // The leader's current-epoch replication is merged (and acked once durable).
        let (actions, events) = engine
            .on_message("prod-1", fsi_replicate(1, bytes), 50, Vec::new())
            .unwrap();
        assert_eq!(fsi_ack(&actions), None, "acked by the safety worker");
        assert_eq!(merges(&events), 1);

        assert_eq!(rejects.fsi_merge(FsiMergeRejectReason::NonLeader), 1);
        assert_eq!(rejects.fsi_merge(FsiMergeRejectReason::Epoch), 2);
    }

    /// PRR-068: replicated safety bytes holding a record beyond the wall-clock bound are
    /// refused on every inbound path: `FsiReplicate`, a `VoteResponse` grant and a
    /// `HandoffTransfer`. Before, all three were merged, so one record at `u32::MAX - 1`
    /// permanently blocked the key from voting.
    #[test]
    fn inbound_safety_bytes_with_future_timestamp_rejected() {
        let future = safety_bytes_at(u32::MAX - 1);
        let in_bounds = safety_bytes_at(NOW_SLOT);

        // FsiReplicate from the current leader.
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, _links, _rx) = bounded_prod2_engine(tmp.path());
        engine
            .on_message("prod-1", heartbeat_from("prod-1", 1, 10), 10, Vec::new())
            .unwrap();
        let (actions, events) = engine
            .on_message("prod-1", fsi_replicate(1, future.clone()), 20, Vec::new())
            .unwrap();
        assert_eq!(fsi_ack(&actions), Some((false, 1)));
        assert_eq!(merges(&events), 0);
        assert_eq!(
            engine
                .reject_counters()
                .fsi_merge(FsiMergeRejectReason::FutureSlot),
            1
        );

        // HandoffTransfer from the current leader: refused, and no campaign starts.
        let handoff = |bytes: Vec<u8>| HaWireMessage::HandoffTransfer {
            from_epoch: 1,
            next_epoch: 2,
            from_leader: "prod-1".to_owned(),
            target_id: "prod-2".to_owned(),
            fsi_seq: 4,
            safety_bytes: bytes,
        };
        let (actions, events) = engine
            .on_message("prod-1", handoff(future.clone()), 30, Vec::new())
            .unwrap();
        assert_eq!(handoff_ack(&actions), Some(false));
        assert_eq!(merges(&events), 0);
        assert_eq!(engine.state(), HaRoleState::Standby);
        assert_eq!(engine.current_epoch(), 1);
        let (actions, events) = engine
            .on_message("prod-1", handoff(in_bounds.clone()), 40, Vec::new())
            .unwrap();
        assert_eq!(handoff_ack(&actions), Some(true));
        assert_eq!(merges(&events), 1);
        assert_eq!(engine.state(), HaRoleState::Candidate);
        assert_eq!(
            engine
                .reject_counters()
                .fsi_merge(FsiMergeRejectReason::FutureSlot),
            2
        );

        // VoteResponse grants for this node's own campaign.
        let tmp = tempfile::tempdir().unwrap();
        let (mut engine, _links, _rx) = bounded_prod2_engine(tmp.path());
        engine.set_peer_connected("prod-1", true);
        engine.set_peer_connected("witness-1", true);
        engine.on_tick(10_000).unwrap();
        assert_eq!(engine.state(), HaRoleState::Candidate);
        let epoch = engine.current_epoch();
        let grant = |voter: &str, epoch: u64, bytes: Vec<u8>| HaWireMessage::VoteResponse {
            epoch,
            voter_id: voter.to_owned(),
            vote_granted: true,
            current_epoch: epoch,
            fsi_seq: 0,
            safety_bytes: bytes,
        };
        // Unsolicited bytes (a grant for an older epoch than this campaign) are ignored.
        let mut stale_grant = grant("witness-1", epoch, in_bounds.clone());
        if let HaWireMessage::VoteResponse { epoch: e, .. } = &mut stale_grant {
            *e = epoch - 1;
        }
        let (_, events) = engine
            .on_message("witness-1", stale_grant, 10_000, Vec::new())
            .unwrap();
        assert_eq!(merges(&events), 0);
        assert_eq!(engine.current_epoch(), epoch);
        // A grant with out-of-bounds bytes is not merged and not counted.
        let (_, events) = engine
            .on_message(
                "witness-1",
                grant("witness-1", epoch, future),
                10_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(merges(&events), 0);
        assert_eq!(engine.state(), HaRoleState::Candidate, "grant not counted");
        // A grant with in-bounds bytes wins the election and is merged.
        let (_, events) = engine
            .on_message(
                "prod-1",
                grant("prod-1", epoch, in_bounds),
                10_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(merges(&events), 1);
        assert_eq!(engine.state(), HaRoleState::Active);
        let rejects = engine.reject_counters();
        assert_eq!(rejects.fsi_merge(FsiMergeRejectReason::FutureSlot), 1);
        assert_eq!(rejects.fsi_merge(FsiMergeRejectReason::NonLeader), 1);
    }

    #[test]
    fn safety_worker_fences_cosign_on_the_epoch_at_execution_time() {
        let tmp = tempfile::tempdir().unwrap();
        let sf =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let store = HaSafetyStore::standalone(sf);
        let share = antelope_crypto::generate_threshold_bls_dealer(2, 3)
            .unwrap()
            .remove(0);
        let group_public_key = share.group_public_key;
        let cosigner = test_cosigner(share, store.clone(), Arc::new(SystemWallClock));
        let (_, fsi) = sample_vote(10);
        let last_vote = fsi.last_vote.clone().unwrap();
        let job = || {
            SafetyJob::Cosign(Box::new(CosignJob {
                from_peer: "prod-1".to_owned(),
                epoch: 4,
                // Captured when the job was queued, before the epoch advanced.
                local_epoch: 3,
                request_id: 9,
                group_public_key,
                block_id: last_vote.block_id,
                finality_digest: last_vote.finality_digest,
                strong: true,
                proposed_fsi: fsi.clone(),
                validated: None,
            }))
        };
        let result = |done| match done {
            SafetyCompletion::Cosigned {
                from_peer,
                epoch,
                request_id,
                result,
                ..
            } => {
                assert_eq!((from_peer.as_str(), epoch, request_id), ("prod-1", 4, 9));
                result
            }
            SafetyCompletion::Merged { .. } => panic!("wrong completion kind"),
        };

        // The epoch advanced to 5 while the job waited: the stale leader is refused.
        let live_epoch = AtomicU64::new(5);
        let err = result(run_safety_job_guarded(
            &store,
            Some(&cosigner),
            &live_epoch,
            job(),
        ))
        .unwrap_err();
        assert!(err.contains("leader epoch 4 != local epoch 5"), "{err}");

        // Without an epoch change the same request is cosigned.
        let live_epoch = AtomicU64::new(4);
        result(run_safety_job_guarded(
            &store,
            Some(&cosigner),
            &live_epoch,
            job(),
        ))
        .unwrap();
    }

    /// Test ingest that "validates" a trailer block after `delay` by indexing its header state.
    struct DelayedIngest {
        index: HaValidatedBlockIndex,
        hs: Arc<SavannaBlockHeaderState>,
        delay: Duration,
        received: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl HaBlockIngest for DelayedIngest {
        fn raw_block(&self, _block_id: &Checksum256) -> Option<Vec<u8>> {
            None
        }

        fn ingest_raw_block(&self, raw_signed_block: Vec<u8>) -> super::super::HaIngestFuture {
            self.received.lock().unwrap().push(raw_signed_block);
            let (index, hs, delay) = (self.index.clone(), Arc::clone(&self.hs), self.delay);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                index.insert(hs);
                Ok(())
            })
        }
    }

    fn cosign_job_for(
        hs: &SavannaBlockHeaderState,
        group_public_key: BlsPublicKey,
    ) -> Box<CosignJob> {
        let br = hs.make_block_ref();
        Box::new(CosignJob {
            from_peer: "prod-1".to_owned(),
            epoch: 1,
            local_epoch: 1,
            request_id: 7,
            group_public_key,
            block_id: hs.block_id(),
            finality_digest: hs.strong_digest(),
            strong: true,
            proposed_fsi: FinalizerSafetyInfo {
                last_vote: Some(br.clone()),
                lock: Some(br),
                other_branch_latest_time: BlockSlot::ZERO,
            },
            validated: None,
        })
    }

    /// PRR-068 Stage B: a standby that has not applied the block yet applies it from the
    /// request's raw trailer and cosigns once it validated it, within the cosign wait, even
    /// when the apply is slow. Without the block (no trailer) it refuses as `unknown_block`.
    #[tokio::test]
    async fn cosigner_applies_trailer_block_then_signs() {
        use crate::producer::tests::{build_genesis_state, sign_empty_child};
        let timing = antelope_primitives::TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, _, raw_a) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        let a = Arc::new(a);

        let tmp = tempfile::tempdir().unwrap();
        let store = HaSafetyStore::standalone(
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap(),
        );
        let share = antelope_crypto::generate_threshold_bls_dealer(2, 3)
            .unwrap()
            .remove(1);
        let group_public_key = share.group_public_key;
        let index = HaValidatedBlockIndex::new();
        index.insert(Arc::new(g.clone()));
        let wall = ManualClock::new(ANTELOPE_500MS.slot_unix_ms(BlockSlot::new(102)));
        let cosigner = test_cosigner(share, store.clone(), Arc::new(wall))
            .with_validated_block_index(index.clone());

        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = HaBlockIngestSlot::default();
        assert!(slot.install(Arc::new(DelayedIngest {
            index: index.clone(),
            hs: Arc::clone(&a),
            delay: Duration::from_millis(300),
            received: Arc::clone(&received),
        })));
        let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
        let resolver = CosignResolver {
            ready_tx,
            ingest: slot,
            // `2 * block_interval_ms` on a 500 ms chain.
            wait: Duration::from_millis(1_000),
            pending: Arc::new(AtomicUsize::new(0)),
            ingests: Arc::new(AtomicUsize::new(0)),
        };

        // 1. The block arrives only in the trailer; the slow apply still lands in the window.
        assert!(resolver.spawn(
            index.clone(),
            cosign_job_for(&a, group_public_key),
            raw_a.clone()
        ));
        let job = ready_rx.recv().await.expect("resolved job");
        assert_eq!(received.lock().unwrap().as_slice(), &[raw_a]);
        assert_eq!(
            job.validated.as_ref().map(|hs| hs.block_id()),
            Some(a.block_id())
        );
        let done = run_safety_job(&store, Some(&cosigner), 1, SafetyJob::Cosign(job));
        let SafetyCompletion::Cosigned { result, .. } = done else {
            panic!("wrong completion kind");
        };
        result.expect("cosigned after applying the trailer block");
        assert_eq!(
            store
                .load(&group_public_key)
                .unwrap()
                .and_then(|f| f.last_vote),
            Some(a.make_block_ref())
        );

        // 2. A request for a block that never validates locally (no trailer) is refused after
        //    the wait, without persisting anything.
        let (b, _, _) = sign_empty_child(&a, BlockSlot(102), &sk, None, &g_valid, &timing);
        let short = CosignResolver {
            wait: Duration::from_millis(30),
            ..resolver
        };
        assert!(short.spawn(
            index.clone(),
            cosign_job_for(&b, group_public_key),
            Vec::new()
        ));
        let job = ready_rx.recv().await.expect("resolved job");
        assert!(job.validated.is_none());
        let before = store.snapshot_bytes();
        let done = run_safety_job(&store, Some(&cosigner), 1, SafetyJob::Cosign(job));
        let SafetyCompletion::Cosigned { result, .. } = done else {
            panic!("wrong completion kind");
        };
        let err = result.unwrap_err();
        assert!(err.contains("unknown_block"), "{err}");
        assert_eq!(store.snapshot_bytes(), before);
        assert_eq!(received.lock().unwrap().len(), 1, "no trailer, no ingest");
    }

    /// Trailers handed to a [`DelayedIngest`].
    type ReceivedTrailers = Arc<Mutex<Vec<Vec<u8>>>>;

    /// Resolver for the trailer tests: `delay` is how long the test ingest takes to "apply".
    fn trailer_resolver(
        index: &HaValidatedBlockIndex,
        hs: &Arc<SavannaBlockHeaderState>,
        delay: Duration,
        wait: Duration,
    ) -> (
        CosignResolver,
        mpsc::UnboundedReceiver<Box<CosignJob>>,
        ReceivedTrailers,
    ) {
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = HaBlockIngestSlot::default();
        assert!(slot.install(Arc::new(DelayedIngest {
            index: index.clone(),
            hs: Arc::clone(hs),
            delay,
            received: Arc::clone(&received),
        })));
        let (ready_tx, ready_rx) = mpsc::unbounded_channel();
        let resolver = CosignResolver {
            ready_tx,
            ingest: slot,
            wait,
            pending: Arc::new(AtomicUsize::new(0)),
            ingests: Arc::new(AtomicUsize::new(0)),
        };
        (resolver, ready_rx, received)
    }

    /// PRR-068 Stage B: a trailer whose header is not the requested block is never submitted
    /// to the chain writer (the leader cannot make standbys validate unrelated blocks); the
    /// request resolves without a header state (`unknown_block`).
    #[tokio::test]
    async fn cosign_resolver_ignores_a_trailer_for_another_block() {
        use crate::producer::tests::{build_genesis_state, sign_empty_child};
        let timing = antelope_primitives::TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, _, raw_a) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        let (c, _, _) = sign_empty_child(&g, BlockSlot(102), &sk, None, &g_valid, &timing);
        let (a, c) = (Arc::new(a), Arc::new(c));
        let index = HaValidatedBlockIndex::new();
        let (resolver, mut ready_rx, received) =
            trailer_resolver(&index, &a, Duration::ZERO, Duration::from_millis(50));
        let gpk = sample_vote(10).0;

        // Request for C carrying A's bytes, then a request carrying garbage.
        assert!(resolver.spawn(index.clone(), cosign_job_for(&c, gpk), raw_a));
        let job = ready_rx.recv().await.expect("resolved job");
        assert!(job.validated.is_none());
        assert!(resolver.spawn(index.clone(), cosign_job_for(&c, gpk), vec![0xAB; 16]));
        let job = ready_rx.recv().await.expect("resolved job");
        assert!(job.validated.is_none());
        assert!(
            received.lock().unwrap().is_empty(),
            "no mismatched trailer reaches the block ingest"
        );
        assert!(!index.contains(&a.block_id()));
        assert_eq!(resolver.ingests.load(Ordering::Acquire), 0);
    }

    /// PRR-068 Stage B: trailer ingests that outlive their request's wait (slow or stalled
    /// writer) are bounded; once [`MAX_IN_FLIGHT_COSIGN_INGESTS`] run, further requests skip
    /// the ingest and only wait for the block over P2P.
    #[tokio::test]
    async fn cosign_resolver_bounds_in_flight_trailer_ingests() {
        use crate::producer::tests::{build_genesis_state, sign_empty_child};
        let timing = antelope_primitives::TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, _, raw_a) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        let a = Arc::new(a);
        let index = HaValidatedBlockIndex::new();
        let (resolver, mut ready_rx, received) = trailer_resolver(
            &index,
            &a,
            Duration::from_secs(3_600),
            Duration::from_millis(20),
        );
        let gpk = sample_vote(10).0;
        for _ in 0..MAX_IN_FLIGHT_COSIGN_INGESTS + 3 {
            assert!(resolver.spawn(index.clone(), cosign_job_for(&a, gpk), raw_a.clone()));
            let job = ready_rx.recv().await.expect("resolved job");
            assert!(job.validated.is_none(), "the stalled ingest never applies");
        }
        // Every request resolved (its slot is free again) while the ingests still run.
        assert_eq!(resolver.pending.load(Ordering::Acquire), 0);
        assert_eq!(
            resolver.ingests.load(Ordering::Acquire),
            MAX_IN_FLIGHT_COSIGN_INGESTS
        );
        assert_eq!(
            received.lock().unwrap().len(),
            MAX_IN_FLIGHT_COSIGN_INGESTS,
            "ingests beyond the bound are skipped"
        );
    }

    /// PRR-068 Stage B: the number of cosign requests waiting for their block is bounded.
    #[tokio::test]
    async fn cosign_resolver_bounds_pending_requests() {
        let (ready_tx, _ready_rx) = mpsc::unbounded_channel();
        let resolver = CosignResolver {
            ready_tx,
            ingest: HaBlockIngestSlot::default(),
            wait: Duration::from_secs(30),
            pending: Arc::new(AtomicUsize::new(0)),
            ingests: Arc::new(AtomicUsize::new(0)),
        };
        let index = HaValidatedBlockIndex::new();
        let (_, fsi) = sample_vote(10);
        let lv = fsi.last_vote.clone().unwrap();
        let job = || {
            Box::new(CosignJob {
                from_peer: "prod-1".to_owned(),
                epoch: 1,
                local_epoch: 1,
                request_id: 1,
                group_public_key: sample_vote(10).0,
                block_id: lv.block_id,
                finality_digest: lv.finality_digest,
                strong: true,
                proposed_fsi: fsi.clone(),
                validated: None,
            })
        };
        for _ in 0..MAX_PENDING_COSIGN_RESOLUTIONS {
            assert!(resolver.spawn(index.clone(), job(), Vec::new()));
        }
        assert!(!resolver.spawn(index.clone(), job(), Vec::new()));
        assert_eq!(
            resolver.pending.load(Ordering::Acquire),
            MAX_PENDING_COSIGN_RESOLUTIONS
        );
    }

    /// PRR-068 Stage B: the raw block trailer of a cosign request goes to producer peers only;
    /// a witness (which cannot validate it) gets the same request without the trailer.
    #[test]
    fn threshold_sign_request_trailer_goes_to_producer_peers_only() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, mut links, mut producer_rx) = offline_prod2_engine(dir.path());
        let (tx, mut witness_rx) = mpsc::unbounded_channel();
        let (close_tx, _close_rx) = oneshot::channel();
        links.insert(
            "witness-1".to_owned(),
            ActivePeerLink {
                conn_id: 2,
                tx: LinkSender::new(tx),
                _close_tx: close_tx,
                primary_initiated: true,
                connected_at: tokio::time::Instant::now(),
            },
        );
        let raw = vec![0xAB; 4_096];
        let request = cosign_request_with_trailer(9, raw.clone());
        dispatch_threshold_sign_request(&links, engine.config(), &request);
        let to_producer = HaWireMessage::decode(&producer_rx.try_recv().unwrap()).unwrap();
        assert_eq!(to_producer, request, "the producer gets the trailer");
        let witness_bytes = witness_rx.try_recv().unwrap();
        assert!(witness_bytes.len() < raw.len(), "no trailer to the witness");
        match HaWireMessage::decode(&witness_bytes).unwrap() {
            HaWireMessage::ThresholdSignRequest {
                request_id,
                has_block,
                raw_block,
                ..
            } => {
                assert_eq!(request_id, 9);
                assert!(!has_block);
                assert!(raw_block.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A `ThresholdSignRequest` for block 42 carrying `raw_block` as its trailer.
    fn cosign_request_with_trailer(request_id: u64, raw_block: Vec<u8>) -> HaWireMessage {
        let br = BlockRef::new(
            Checksum256::from_bytes([0x11; 32]),
            BlockSlot::new(42),
            Checksum256::from_bytes([0x22; 32]),
            1,
            0,
        );
        HaWireMessage::ThresholdSignRequest {
            epoch: 3,
            request_id,
            group_public_key: bls_public_key_from_secret(&[0x42; 32]).unwrap(),
            block_id: br.block_id,
            finality_digest: br.finality_digest,
            strong: true,
            proposed_fsi: FinalizerSafetyInfo {
                last_vote: Some(br.clone()),
                lock: Some(br),
                other_branch_latest_time: BlockSlot::ZERO,
            },
            has_block: true,
            raw_block,
        }
    }

    /// PRR-068 Stage B: a producer link whose writer has stopped draining (the peer stopped
    /// reading but the socket stays open) must not take one more block per cosign request.
    /// Once the trailer would push the queued bytes past the bound, the producer gets the
    /// request without it; it gets the trailer again once the backlog has drained.
    #[test]
    fn threshold_sign_request_trailer_is_skipped_on_a_backlogged_producer_link() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, links, mut producer_rx) = offline_prod2_engine(dir.path());
        let link = &links["prod-1"].tx;
        let raw = vec![0xCD; 64 * 1024];

        // Backlog just under the bound: one more trailer would pass it.
        let stalled = MAX_LINK_TRAILER_BACKLOG_BYTES - raw.len();
        link.queued_bytes.store(stalled, Ordering::Release);
        for request_id in 1..=3 {
            dispatch_threshold_sign_request(
                &links,
                engine.config(),
                &cosign_request_with_trailer(request_id, raw.clone()),
            );
            let frame = producer_rx.try_recv().unwrap();
            assert!(frame.len() < raw.len(), "no trailer on a backlogged link");
            match HaWireMessage::decode(&frame).unwrap() {
                HaWireMessage::ThresholdSignRequest {
                    request_id: got,
                    has_block,
                    raw_block,
                    ..
                } => {
                    assert_eq!(got, request_id);
                    assert!(!has_block);
                    assert!(raw_block.is_empty());
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(
            link.queued_bytes() < MAX_LINK_TRAILER_BACKLOG_BYTES,
            "the requests sent without trailer are still counted, and stay under the bound"
        );
        assert!(link.queued_bytes() > stalled);

        // The writer drained the link: the next request carries its trailer again.
        link.queued_bytes.store(0, Ordering::Release);
        let request = cosign_request_with_trailer(4, raw.clone());
        dispatch_threshold_sign_request(&links, engine.config(), &request);
        let frame = producer_rx.try_recv().unwrap();
        assert_eq!(HaWireMessage::decode(&frame).unwrap(), request);
        assert_eq!(link.queued_bytes(), frame.len(), "the trailer is counted");
    }

    /// The link writer of `run_peer_connection` releases each frame's bytes from the link's
    /// queued count once written, so the trailer backlog bound tracks only unwritten frames.
    #[tokio::test]
    async fn link_writer_releases_queued_bytes_once_frames_are_written() {
        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let pinned = HashMap::from([("node-a".to_owned(), pk_a)]);
            accept_authenticated(sock, "link-queue", "node-b", &sk_b, &pinned)
                .await
                .unwrap()
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let client = connect_authenticated(sock, "link-queue", "node-a", &sk_a, "node-b", &pk_b)
            .await
            .unwrap();
        let mut srv = server.await.unwrap();

        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let conn = tokio::spawn(run_peer_connection(
            "node-b".to_owned(),
            1,
            true,
            client.reader,
            client.writer,
            inbound_tx,
            shutdown_rx,
        ));
        let Some(PeerInbound {
            event: PeerInboundEvent::Connected { tx, close_tx, .. },
            ..
        }) = inbound_rx.recv().await
        else {
            panic!("expected the Connected event first");
        };
        // Dropping `close_tx` would close the link, as for a superseded one.
        let _close_tx = close_tx;

        let frames = [vec![1u8; 10_000], vec![2u8; 20_000], vec![3u8; 30_000]];
        for frame in &frames {
            tx.send(frame.clone());
        }
        for frame in &frames {
            let got = tokio::time::timeout(Duration::from_secs(5), srv.reader.read_frame())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got, frame);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tx.queued_bytes() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "written frames must be released, {} bytes still counted",
                tx.queued_bytes()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), conn)
            .await
            .unwrap()
            .unwrap();
    }

    /// PRR-068 Stage B: the leader stops waiting as soon as enough cosigners refused that the
    /// threshold cannot be reached.
    #[test]
    fn threshold_waiter_fails_fast_once_unreachable() {
        let (reply_tx, _reply_rx) = std::sync::mpsc::sync_channel(1);
        let mut w = PendingThresholdWaiter {
            epoch: 1,
            request_id: 1,
            finality_digest: Checksum256::ZERO,
            strong: true,
            threshold: 3,
            partials: vec![BlsPartialSignature {
                share_index: 1,
                signature: antelope_crypto::BlsSignature([0u8; antelope_crypto::BLS_SIGNATURE_LEN]),
            }],
            seen_share_indices: BTreeSet::new(),
            asked: ["s1", "s2", "s3"].map(str::to_owned).into(),
            answered: BTreeSet::new(),
            refusals: Vec::new(),
            reply_tx,
            deadline_ms: 0,
        };
        assert!(!w.unreachable(), "1 local + 3 outstanding");
        assert!(w.record_refusal("s1", "unknown_block".to_owned()));
        assert!(!w.unreachable(), "1 + 2 outstanding still reach 3");
        // A repeated refusal, one from a peer that was not asked (connected after the
        // broadcast) and one from a peer that already sent its partial do not count.
        assert!(!w.record_refusal("s1", "again".to_owned()));
        assert!(!w.record_refusal("late", "not asked".to_owned()));
        w.partials.push(BlsPartialSignature {
            share_index: 3,
            signature: antelope_crypto::BlsSignature([0u8; antelope_crypto::BLS_SIGNATURE_LEN]),
        });
        w.record_partial_from("s3");
        assert!(!w.record_refusal("s3", "after partial".to_owned()));
        assert!(!w.unreachable(), "2 shares + s2 outstanding still reach 3");
        assert!(w.record_refusal("s2", "decision_mismatch".to_owned()));
        assert!(w.unreachable(), "2 shares + 0 outstanding cannot reach 3");
    }

    /// PRR-068: a cosigner that refused and then sent a verified partial signature is
    /// counted once, as a share; its earlier refusal no longer takes it off the outstanding
    /// peers, so the leader does not give up one share early.
    #[test]
    fn threshold_waiter_drops_refusal_once_partial_arrives() {
        let share = |share_index| BlsPartialSignature {
            share_index,
            signature: antelope_crypto::BlsSignature([0u8; antelope_crypto::BLS_SIGNATURE_LEN]),
        };
        let (reply_tx, _reply_rx) = std::sync::mpsc::sync_channel(1);
        let mut w = PendingThresholdWaiter {
            epoch: 1,
            request_id: 1,
            finality_digest: Checksum256::ZERO,
            strong: true,
            threshold: 3,
            partials: Vec::new(),
            seen_share_indices: BTreeSet::new(),
            asked: ["s1", "s2", "s3"].map(str::to_owned).into(),
            answered: BTreeSet::new(),
            refusals: Vec::new(),
            reply_tx,
            deadline_ms: 0,
        };
        // s1 refuses: 0 shares + 2 outstanding cannot reach 3 any more.
        assert!(w.record_refusal("s1", "unknown_block".to_owned()));
        assert!(w.unreachable());
        // s1 changes its mind and its partial verifies: 1 share + s2, s3 outstanding.
        w.partials.push(share(1));
        w.record_partial_from("s1");
        assert!(w.refusals.is_empty(), "the refusal must no longer count");
        assert!(!w.unreachable(), "1 share + 2 outstanding still reach 3");
        assert!(!w.record_refusal("s1", "again".to_owned()));
        w.partials.push(share(2));
        w.record_partial_from("s2");
        assert!(!w.unreachable(), "2 shares + s3 outstanding still reach 3");
        assert!(w.record_refusal("s3", "decision_mismatch".to_owned()));
        assert!(w.unreachable(), "2 shares + 0 outstanding cannot reach 3");
        assert_eq!(w.refusals.len(), 1, "only s3's refusal is left");
    }

    #[test]
    fn primary_and_fallback_link_dedup_rules_are_symmetric_and_heal_zombies() {
        // Both endpoints must compute the exact same `primary_initiated` flag for any socket.
        assert!(is_primary_initiated(
            "alpha",
            "beta",
            LinkDirection::Outbound
        ));
        assert!(is_primary_initiated(
            "beta",
            "alpha",
            LinkDirection::Inbound
        ));
        assert!(!is_primary_initiated(
            "beta",
            "alpha",
            LinkDirection::Outbound
        ));
        assert!(!is_primary_initiated(
            "alpha",
            "beta",
            LinkDirection::Inbound
        ));

        let fresh = Duration::from_millis(50);
        let stale = SIMULTANEOUS_DIAL_TIEBREAK_WINDOW;

        // Simultaneous race: primary always wins regardless of arrival order.
        assert!(!should_replace_existing_link(true, fresh, false));
        assert!(should_replace_existing_link(false, fresh, true));

        // Same-direction reconnect always replaces a stale/half-open prior socket.
        assert!(should_replace_existing_link(true, fresh, true));
        assert!(should_replace_existing_link(false, fresh, false));

        // Beyond the simultaneous-dial tie-break window, a fresh fallback dial heals a
        // half-open zombie primary socket.
        assert!(should_replace_existing_link(true, stale, false));
    }

    #[tokio::test]
    async fn simultaneous_duplicate_connection_dedup_preserves_surviving_link_without_flapping() {
        let tmp = tempfile::tempdir().unwrap();
        let (reserve_a, port_a) = reserve_tcp_port();
        let (reserve_b, port_b) = reserve_tcp_port();

        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();
        let kf_a = tmp.path().join("alpha.key");
        let kf_b = tmp.path().join("beta.key");
        fs::write(&kf_a, sk_a.to_prefixed_hex()).unwrap();
        fs::write(&kf_b, sk_b.to_prefixed_hex()).unwrap();

        let make_two_node_cfg = |id: &str,
                                 listen_port: u16,
                                 key_file: std::path::PathBuf,
                                 peer_id: &str,
                                 peer_addr: String,
                                 peer_pub: &MeshIdentityPublic,
                                 prio: u32,
                                 tag: &str| HaMeshConfig {
            enabled: true,
            cluster_id: format!("dedup-race-{tag}"),
            node_id: id.to_owned(),
            role: HaNodeRole::Producer,
            listen: format!("127.0.0.1:{listen_port}"),
            identity_key_file: key_file,
            state_file: tmp.path().join(format!("{tag}_{id}_state.dat")),
            safety_mirror_file: Some(tmp.path().join(format!("{tag}_{id}_safety.dat"))),
            priority: prio,
            heartbeat_interval_ms: 50,
            lease_ttl_ms: 250,
            election_timeout_ms: 350,
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            threshold_cosign_wait_ms: None,
            chain_timing: None,
            max_future_vote_ms: 5_000,
            peers: vec![HaMeshPeerConfig {
                id: peer_id.to_owned(),
                address: peer_addr,
                public_key: peer_pub.to_prefixed_hex(),
                role: HaNodeRole::Producer,
            }],
        };

        // Part 1: `alpha` holds an active primary link to `beta`. A racing duplicate fallback
        // connection from `beta` -> `alpha` must be closed promptly without removing the
        // surviving primary `conn_id`. Start `beta` first so `port_b` is bound before `alpha`
        // primary-dials (avoiding OS late-bind SYN retry skewing 2-node election priority).
        let sf_a =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("p1_a_s.dat")).unwrap();
        let sf_b =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("p1_b_s.dat")).unwrap();
        drop(reserve_b);
        let (hb, _rxb) = HaMeshService::start(
            make_two_node_cfg(
                "beta",
                port_b,
                kf_b.clone(),
                "alpha",
                format!("127.0.0.1:{port_a}"),
                &pk_a,
                100,
                "p1",
            ),
            sf_b,
        )
        .await
        .unwrap();
        drop(reserve_a);
        let (ha, _rxa) = HaMeshService::start(
            make_two_node_cfg(
                "alpha",
                port_a,
                kf_a.clone(),
                "beta",
                format!("127.0.0.1:{port_b}"),
                &pk_b,
                10,
                "p1",
            ),
            sf_a,
        )
        .await
        .unwrap();

        let mut connected = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if ha.status().await.unwrap().connected_voting_nodes == 2
                && hb.status().await.unwrap().connected_voting_nodes == 2
            {
                connected = true;
                break;
            }
        }
        assert!(connected, "primary link alpha->beta must connect");

        // Inject a racing duplicate fallback connection (beta -> alpha) right after primary connect.
        let dup_stream = TcpStream::connect(format!("127.0.0.1:{port_a}"))
            .await
            .unwrap();
        let mut dup_conn =
            connect_authenticated(dup_stream, "dedup-race-p1", "beta", &sk_b, "alpha", &pk_a)
                .await
                .unwrap();
        let dup_closed = tokio::time::timeout(Duration::from_secs(1), dup_conn.reader.read_frame())
            .await
            .expect("duplicate fallback socket must be closed promptly by alpha");
        assert!(
            dup_closed.is_err(),
            "duplicate fallback socket must close with EOF/error, not stay open"
        );
        drop(dup_conn);

        // Allow any stale Disconnected event to drain and confirm the surviving AHAM01 link
        // stays connected and sustains live quorum lease traffic without flapping.
        let mut live_lease = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let sa = ha.status().await.unwrap();
            let sb = hb.status().await.unwrap();
            assert_eq!(sa.connected_voting_nodes, 2);
            assert_eq!(sb.connected_voting_nodes, 2);
            if (sa.state == HaRoleState::Active && sa.signing_allowed)
                || (sb.state == HaRoleState::Active && sb.signing_allowed)
            {
                live_lease = true;
                break;
            }
        }
        assert!(
            live_lease,
            "surviving encrypted AHAM01 link must remain live and sustain quorum lease after duplicate rejection"
        );
        ha.shutdown();
        hb.shutdown();

        // Part 2: `beta` holds a fallback link to `alpha` (because `alpha` has `:0` so it never
        // primary-dials). When a racing primary connection (`alpha` -> `beta`) completes, `beta`
        // must deterministically promote primary, close the old fallback socket, ignore the old
        // fallback socket's Disconnected event, and auto-reconnect via fallback once primary drops.
        let (reserve_a2, port_a2) = reserve_tcp_port();
        let (reserve_b2, port_b2) = reserve_tcp_port();
        let sf_a2 =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("p2_a_s.dat")).unwrap();
        let sf_b2 =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("p2_b_s.dat")).unwrap();
        drop(reserve_a2);
        let (ha2, _rxa2) = HaMeshService::start(
            make_two_node_cfg(
                "alpha",
                port_a2,
                kf_a,
                "beta",
                "127.0.0.1:0".to_owned(),
                &pk_b,
                10,
                "p2",
            ),
            sf_a2,
        )
        .await
        .unwrap();
        drop(reserve_b2);
        let (hb2, _rxb2) = HaMeshService::start(
            make_two_node_cfg(
                "beta",
                port_b2,
                kf_b,
                "alpha",
                format!("127.0.0.1:{port_a2}"),
                &pk_a,
                20,
                "p2",
            ),
            sf_b2,
        )
        .await
        .unwrap();

        let mut fallback_up = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if ha2.status().await.unwrap().connected_voting_nodes == 2
                && hb2.status().await.unwrap().connected_voting_nodes == 2
            {
                fallback_up = true;
                break;
            }
        }
        assert!(
            fallback_up,
            "beta must establish fallback link to alpha after initial grace period"
        );

        // Inject a primary-direction connection (`alpha` -> `beta`) into `beta`.
        let primary_stream = TcpStream::connect(format!("127.0.0.1:{port_b2}"))
            .await
            .unwrap();
        let primary_conn = connect_authenticated(
            primary_stream,
            "dedup-race-p2",
            "alpha",
            &sk_a,
            "beta",
            &pk_b,
        )
        .await
        .unwrap();

        // Wait for `alpha` to observe that `beta` closed the superseded fallback socket, while
        // `beta` retains `connected_voting_nodes == 2` on the promoted primary `conn_id`.
        let mut old_fallback_closed = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if ha2.status().await.unwrap().connected_voting_nodes == 1 {
                old_fallback_closed = true;
                break;
            }
        }
        assert!(
            old_fallback_closed,
            "beta must close superseded fallback socket when primary connection arrives"
        );
        assert_eq!(
            hb2.status().await.unwrap().connected_voting_nodes,
            2,
            "stale Disconnected from superseded fallback socket must never evict promoted primary conn_id"
        );

        // Close the injected primary connection and confirm `beta`'s fallback dialer heals the
        // link back to `alpha` cleanly after the grace window.
        drop(primary_conn);
        let mut healed = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if ha2.status().await.unwrap().connected_voting_nodes == 2
                && hb2.status().await.unwrap().connected_voting_nodes == 2
            {
                healed = true;
                break;
            }
        }
        assert!(
            healed,
            "beta fallback dialer must reconnect to alpha after primary socket drops"
        );

        ha2.shutdown();
        hb2.shutdown();
    }

    #[tokio::test]
    async fn simultaneous_bidirectional_startup_dial_converges_without_flapping() {
        let tmp = tempfile::tempdir().unwrap();
        let (reserve_a, port_a) = reserve_tcp_port();
        let (reserve_b, port_b) = reserve_tcp_port();

        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();
        let kf_a = tmp.path().join("alpha.key");
        let kf_b = tmp.path().join("beta.key");
        fs::write(&kf_a, sk_a.to_prefixed_hex()).unwrap();
        fs::write(&kf_b, sk_b.to_prefixed_hex()).unwrap();

        let cfg_b = HaMeshConfig {
            enabled: true,
            cluster_id: "sim-start".to_owned(),
            node_id: "beta".to_owned(),
            role: HaNodeRole::Producer,
            listen: format!("127.0.0.1:{port_b}"),
            identity_key_file: kf_b,
            state_file: tmp.path().join("b_state.dat"),
            safety_mirror_file: Some(tmp.path().join("b_safety.dat")),
            priority: 20,
            heartbeat_interval_ms: 50,
            lease_ttl_ms: 250,
            election_timeout_ms: 350,
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            threshold_cosign_wait_ms: None,
            chain_timing: None,
            max_future_vote_ms: 5_000,
            peers: vec![HaMeshPeerConfig {
                id: "alpha".to_owned(),
                address: format!("127.0.0.1:{port_a}"),
                public_key: pk_a.to_prefixed_hex(),
                role: HaNodeRole::Producer,
            }],
        };
        let cfg_a = HaMeshConfig {
            enabled: true,
            cluster_id: "sim-start".to_owned(),
            node_id: "alpha".to_owned(),
            role: HaNodeRole::Producer,
            listen: format!("127.0.0.1:{port_a}"),
            identity_key_file: kf_a,
            state_file: tmp.path().join("a_state.dat"),
            safety_mirror_file: Some(tmp.path().join("a_safety.dat")),
            priority: 10,
            heartbeat_interval_ms: 50,
            lease_ttl_ms: 250,
            election_timeout_ms: 350,
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            threshold_cosign_wait_ms: None,
            chain_timing: None,
            max_future_vote_ms: 5_000,
            peers: vec![HaMeshPeerConfig {
                id: "beta".to_owned(),
                address: format!("127.0.0.1:{port_b}"),
                public_key: pk_b.to_prefixed_hex(),
                role: HaNodeRole::Producer,
            }],
        };

        // Start `beta` first and wait until its fallback grace expires so both `beta` (fallback)
        // and `alpha` (primary) dial concurrently as soon as `alpha` starts. Keep `reserve_a`
        // bound (non-listening) during the sleep so parallel tests cannot steal `port_a` while
        // `beta`'s early fallback dials still receive immediate `ECONNREFUSED`.
        let sf_b =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("b_s.dat")).unwrap();
        drop(reserve_b);
        let (hb, _rxb) = HaMeshService::start(cfg_b, sf_b).await.unwrap();
        tokio::time::sleep(FALLBACK_INITIAL_GRACE + Duration::from_millis(50)).await;

        let sf_a =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("a_s.dat")).unwrap();
        drop(reserve_a);
        let (ha, _rxa) = HaMeshService::start(cfg_a, sf_a).await.unwrap();

        let mut converged = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if ha.status().await.unwrap().connected_voting_nodes == 2
                && hb.status().await.unwrap().connected_voting_nodes == 2
            {
                converged = true;
                break;
            }
        }
        assert!(
            converged,
            "concurrent primary+fallback startup must converge cleanly"
        );

        // Verify the converged link remains completely stable with zero flapping dips.
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(ha.status().await.unwrap().connected_voting_nodes, 2);
            assert_eq!(hb.status().await.unwrap().connected_voting_nodes, 2);
        }

        ha.shutdown();
        hb.shutdown();
    }
}
