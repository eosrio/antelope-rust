//! Async Tokio `[ha_mesh]` networking, quorum heartbeat/election loop, synchronous `safety.dat`
//! replication coordinator, and zero-missed-block handoff orchestration.
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::{
    BlsKeyShare, BlsPartialSignature, MeshIdentityPublic, MeshIdentitySecret, bls_public_key_to_str,
};
use antelope_finality::{FileSafetyStore, FinalizerVoteSigner};
use antelope_primitives::Checksum256;
use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use super::fsi_store::{FsiReplicateCommand, FsiReplicationDispatcher, HaSafetyStore};
use super::protocol::{HaFenceStore, HaQuorumEngine, HaWireMessage, QuorumAction, QuorumEvent};
use super::threshold::{ThresholdBlsVoteSigner, ThresholdCosigner, ThresholdSignCommand};
use super::transport::{MeshReader, MeshWriter, accept_authenticated, connect_authenticated};
use super::{
    HaHandoffRequest, HaHandoffResponse, HaMeshConfig, HaMeshStatus, HaMetricsSnapshot,
    HaRoleState, HaSigningGate, current_unix_ms_u64,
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

struct ActivePeerLink {
    conn_id: u64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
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
        tx: mpsc::UnboundedSender<Vec<u8>>,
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
    reply_tx: std::sync::mpsc::SyncSender<Result<Vec<BlsPartialSignature>, String>>,
    deadline_ms: u64,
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

    /// Latest lightweight HA metrics snapshot for Prometheus `/metrics`.
    #[must_use]
    pub fn metrics_snapshot(&self) -> HaMetricsSnapshot {
        let mut snap = *self.metrics_rx.borrow();
        let now = current_unix_ms_u64();
        snap.signing_allowed = self.gate.is_signing_allowed_at(now);
        snap.lease_remaining_ms = self.gate.lease_remaining_ms(now);
        snap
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
}

/// Running `[ha_mesh]` networking and quorum service.
pub struct HaMeshService;

impl HaMeshService {
    /// Starts the encrypted `[ha_mesh]` TCP listener, outbound peer connectors, and quorum loop.
    ///
    /// Returns `(handle, role_event_rx)`. For witness daemons, `safety_store_file` points to the
    /// witness's replicated `safety.dat` mirror; for producer nodes, it is the node's real
    /// `safety.dat` file (wrapped in [`HaSafetyStore`] and returned via `handle.safety_store()`).
    pub async fn start(
        config: HaMeshConfig,
        safety_file: FileSafetyStore,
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

        let gate = HaSigningGate::new_managed_standby();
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

        let (threshold_cosigner, threshold_signer): (
            Option<ThresholdCosigner>,
            Option<Arc<dyn FinalizerVoteSigner>>,
        ) = match loaded_share {
            Some(share) => {
                let cosigner = ThresholdCosigner::new(Arc::clone(&share), safety_store.clone());
                let signer: Option<Arc<dyn FinalizerVoteSigner>> = if config.role.can_lead() {
                    Some(Arc::new(ThresholdBlsVoteSigner::new(
                        share,
                        gate.clone(),
                        thresh_tx,
                        Duration::from_millis(config.threshold_sign_timeout_ms),
                    )))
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

        let init_metrics = HaMetricsSnapshot {
            enabled: true,
            role_code: HaRoleState::Standby.metric_code(),
            epoch: fence.state().current_epoch,
            connected_voting_nodes: 1,
            quorum_size: config.quorum_size(),
            signing_allowed: false,
            lease_remaining_ms: 0,
            fsi_seq: fence.state().last_fsi_seq,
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

        // 3. Spawn central quorum & FSI coordinator event loop.
        let engine = HaQuorumEngine::new(config, fence, current_unix_ms_u64());
        let gate_loop = gate.clone();
        let safety_loop = safety_store.clone();
        let links_loop = Arc::clone(&active_peer_links);
        let sd_loop = shutdown_rx.clone();
        tokio::spawn(async move {
            run_quorum_loop(
                engine,
                gate_loop,
                safety_loop,
                threshold_cosigner,
                links_loop,
                inbound_rx,
                fsi_rx,
                thresh_rx,
                ctrl_rx,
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
            if writer.write_frame(&frame).await.is_err() {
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

#[allow(clippy::too_many_arguments)]
async fn run_quorum_loop(
    mut engine: HaQuorumEngine,
    gate: HaSigningGate,
    safety_store: HaSafetyStore,
    threshold_cosigner: Option<ThresholdCosigner>,
    active_links: Arc<Mutex<BTreeSet<String>>>,
    mut inbound_rx: mpsc::UnboundedReceiver<PeerInbound>,
    mut fsi_rx: mpsc::UnboundedReceiver<FsiReplicateCommand>,
    mut thresh_rx: mpsc::UnboundedReceiver<ThresholdSignCommand>,
    mut ctrl_rx: mpsc::UnboundedReceiver<ServiceControl>,
    role_tx: mpsc::UnboundedSender<HaRoleEvent>,
    metrics_tx: watch::Sender<HaMetricsSnapshot>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut peer_senders: HashMap<String, ActivePeerLink> = HashMap::new();
    let mut pending_fsi: Vec<PendingFsiWaiter> = Vec::new();
    let mut pending_thresh: Vec<PendingThresholdWaiter> = Vec::new();
    let mut next_thresh_req_id: u64 = 1;
    let mut tick = tokio::time::interval(MESH_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => {
                gate.revoke();
                break;
            }
            _ = tick.tick() => {
                let now = current_unix_ms_u64();
                // Expire any timed-out FSI quorum or Threshold BLS signing waiters.
                pending_fsi.retain(|w| {
                    if now >= w.deadline_ms {
                        let _ = w.ack_tx.send(Err("quorum FSI ACK deadline exceeded".to_owned()));
                        false
                    } else {
                        true
                    }
                });
                pending_thresh.retain(|w| {
                    if now >= w.deadline_ms {
                        let _ = w.reply_tx.send(Err("threshold BLS cosign deadline exceeded".to_owned()));
                        false
                    } else {
                        true
                    }
                });
                match engine.on_tick(now) {
                    Ok((actions, events)) => {
                        dispatch_actions(&peer_senders, actions);
                        process_events(
                            &mut engine,
                            &gate,
                            &safety_store,
                            &peer_senders,
                            &mut pending_fsi,
                            &role_tx,
                            events,
                        );
                    }
                    Err(err) => {
                        tracing::error!("ha_mesh tick persistence error (fencing): {err}");
                        gate.revoke();
                    }
                }
                publish_metrics(&engine, &gate, &metrics_tx, now);
            }
            Some(inb) = inbound_rx.recv() => {
                let now = current_unix_ms_u64();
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
                            } => {
                                let reply = match threshold_cosigner.as_ref() {
                                    Some(cosigner) => match cosigner.evaluate_and_cosign(
                                        epoch,
                                        engine.current_epoch(),
                                        &group_public_key,
                                        block_id,
                                        finality_digest,
                                        strong,
                                        &proposed_fsi,
                                    ) {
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
                                            share_index: cosigner.share().share_index,
                                            partial_sig: None,
                                            error: Some(err_msg),
                                        },
                                    },
                                    None => HaWireMessage::ThresholdSignResponse {
                                        epoch,
                                        request_id,
                                        peer_id: engine.config().node_id.clone(),
                                        share_index: 0,
                                        partial_sig: None,
                                        error: Some(
                                            "peer does not hold a threshold BLS share".to_owned(),
                                        ),
                                    },
                                };
                                dispatch_actions(
                                    &peer_senders,
                                    vec![QuorumAction::SendTo {
                                        peer_id: inb.peer_id.clone(),
                                        msg: reply,
                                    }],
                                );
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
                                }
                            }
                            other_msg => {
                                let local_bytes =
                                    safety_store.export_snapshot_bytes().unwrap_or_default();
                                match engine.on_message(&inb.peer_id, other_msg, now, local_bytes) {
                                    Ok((actions, events)) => {
                                        dispatch_actions(&peer_senders, actions);
                                        process_events(
                                            &mut engine,
                                            &gate,
                                            &safety_store,
                                            &peer_senders,
                                            &mut pending_fsi,
                                            &role_tx,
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
                publish_metrics(&engine, &gate, &metrics_tx, now);
            }
            Some(fsi_cmd) = fsi_rx.recv() => {
                let now = current_unix_ms_u64();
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
                match engine.next_fsi_seq() {
                    Ok(fsi_seq) => {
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
                    }
                    Err(err) => {
                        if let Some(ack_tx) = fsi_cmd.ack_tx {
                            let _ = ack_tx.send(Err(format!("failed persisting fsi_seq: {err}")));
                        }
                    }
                }
                publish_metrics(&engine, &gate, &metrics_tx, now);
            }
            Some(tcmd) = thresh_rx.recv() => {
                let now = current_unix_ms_u64();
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
                    reply_tx: tcmd.reply_tx,
                    deadline_ms: now.saturating_add(engine.config().threshold_sign_timeout_ms),
                });
                dispatch_actions(
                    &peer_senders,
                    vec![QuorumAction::Broadcast(HaWireMessage::ThresholdSignRequest {
                        epoch: tcmd.epoch,
                        request_id,
                        group_public_key: tcmd.group_public_key,
                        block_id: tcmd.block_id,
                        finality_digest: tcmd.finality_digest,
                        strong: tcmd.strong,
                        proposed_fsi: tcmd.proposed_fsi,
                    })],
                );
            }
            Some(ctrl) = ctrl_rx.recv() => {
                let now = current_unix_ms_u64();
                match ctrl {
                    ServiceControl::GetStatus(reply) => {
                        let mut st = engine.status(now, gate.is_signing_allowed_at(now));
                        if let Some(cosigner) = threshold_cosigner.as_ref() {
                            st.threshold_bls_enabled = true;
                            st.threshold_share_index = Some(cosigner.share().share_index);
                            st.threshold_group_public_key =
                                Some(bls_public_key_to_str(&cosigner.share().group_public_key));
                        }
                        let _ = reply.send(st);
                    }
                    ServiceControl::UpdateChainHealth(h) => {
                        engine.set_local_chain_health(h.head_block_num, h.head_age_ms);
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
                        // Revoke signing gate strictly BEFORE sending HandoffTransfer!
                        gate.revoke();
                        let safety_bytes = safety_store.export_snapshot_bytes().unwrap_or_default();
                        match engine.execute_handoff_transfer(safety_bytes, now) {
                            Ok((actions, events)) => {
                                dispatch_actions(&peer_senders, actions);
                                process_events(
                                    &mut engine,
                                    &gate,
                                    &safety_store,
                                    &peer_senders,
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
                publish_metrics(&engine, &gate, &metrics_tx, now);
            }
        }
    }
}

fn dispatch_actions(peer_senders: &HashMap<String, ActivePeerLink>, actions: Vec<QuorumAction>) {
    for action in actions {
        match action {
            QuorumAction::SendTo { peer_id, msg } => {
                if let Some(link) = peer_senders.get(&peer_id)
                    && let Ok(bytes) = msg.encode()
                {
                    let _ = link.tx.send(bytes);
                }
            }
            QuorumAction::Broadcast(msg) => {
                if let Ok(bytes) = msg.encode() {
                    for link in peer_senders.values() {
                        let _ = link.tx.send(bytes.clone());
                    }
                }
            }
        }
    }
}

fn process_events(
    engine: &mut HaQuorumEngine,
    gate: &HaSigningGate,
    safety_store: &HaSafetyStore,
    peer_senders: &HashMap<String, ActivePeerLink>,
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
                reply_ack,
            } => {
                let merge_res = safety_store.merge_inbound_bytes(&safety_bytes);
                let persisted = match &merge_res {
                    Ok(advanced) => {
                        if *advanced {
                            let _ = role_tx.send(HaRoleEvent::SafetyUpdated { fsi_seq });
                        }
                        true
                    }
                    Err(err) => {
                        tracing::error!("ha_mesh failed persisting replicated safety.dat: {err}");
                        false
                    }
                };
                if reply_ack {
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
) {
    let signing_allowed = gate.is_signing_allowed_at(now);
    let _ = metrics_tx.send(HaMetricsSnapshot {
        enabled: true,
        role_code: engine.state().metric_code(),
        epoch: engine.current_epoch(),
        connected_voting_nodes: engine.connected_voting_nodes(),
        quorum_size: engine.config().quorum_size(),
        signing_allowed,
        lease_remaining_ms: gate.lease_remaining_ms(now),
        fsi_seq: engine.fsi_seq(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha_mesh::{FsiSyncMode, HaMeshPeerConfig, HaNodeRole};
    use antelope_crypto::bls_public_key_from_secret;
    use antelope_finality::{BlockRef, SafetyStore};
    use antelope_primitives::{BlockSlot, Checksum256};

    fn reserve_tcp_port() -> (tokio::net::TcpSocket, u16) {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = sock.local_addr().unwrap().port();
        (sock, port)
    }

    #[tokio::test]
    async fn live_three_node_tcp_mesh_failover_sync_fsi_and_coordinated_handoff() {
        let tmp = tempfile::tempdir().unwrap();
        let (r0, p0) = reserve_tcp_port();
        let (r1, p1) = reserve_tcp_port();
        let (r2, p2) = reserve_tcp_port();
        let ports = [p0, p1, p2];
        let mut reservations = [Some(r0), Some(r1), Some(r2)];
        let ids = ["prod-1", "prod-2", "witness-1"];
        let roles = [
            HaNodeRole::Producer,
            HaNodeRole::Producer,
            HaNodeRole::Witness,
        ];
        let prios = [10u32, 20, 100];

        let mut pubs = Vec::new();
        let mut key_files = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let sk = MeshIdentitySecret::generate().unwrap();
            let kf = tmp.path().join(format!("{id}.key"));
            fs::write(&kf, sk.to_prefixed_hex()).unwrap();
            pubs.push(sk.public_key().to_prefixed_hex());
            key_files.push(kf);
            let _ = i;
        }

        let make_cfg = |idx: usize| -> HaMeshConfig {
            let peers = (0..3)
                .filter(|&j| j != idx)
                .map(|j| HaMeshPeerConfig {
                    id: ids[j].to_owned(),
                    address: format!("127.0.0.1:{}", ports[j]),
                    public_key: pubs[j].clone(),
                    role: roles[j],
                })
                .collect();
            HaMeshConfig {
                enabled: true,
                cluster_id: "e2e-alcor-ha".to_owned(),
                node_id: ids[idx].to_owned(),
                role: roles[idx],
                listen: format!("127.0.0.1:{}", ports[idx]),
                identity_key_file: key_files[idx].clone(),
                state_file: tmp.path().join(format!("{}_state.dat", ids[idx])),
                safety_mirror_file: Some(tmp.path().join(format!("{}_safety.dat", ids[idx]))),
                priority: prios[idx],
                heartbeat_interval_ms: 60,
                lease_ttl_ms: 300,
                election_timeout_ms: 420,
                fsi_sync_mode: FsiSyncMode::Quorum,
                fsi_sync_timeout_ms: 500,
                max_head_lag_ms: 5_000,
                allow_non_durable_state: true,
                threshold_bls_share_file: None,
                threshold_sign_timeout_ms: 120,
                peers,
            }
        };

        let mut handles = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let cfg = make_cfg(i);
            let sf = FileSafetyStore::open_without_dir_sync_for_dev(
                tmp.path().join(format!("{id}_safety.dat")),
            )
            .unwrap();
            drop(reservations[i].take());
            let (h, _rx) = HaMeshService::start(cfg, sf).await.unwrap();
            handles.push(h);
        }

        // Wait until prod-1 wins Active lease (priority 10).
        let mut active_idx = None;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let s0 = handles[0].status().await.unwrap();
            let s1 = handles[1].status().await.unwrap();
            let s2 = handles[2].status().await.unwrap();
            assert_ne!(
                s2.state,
                HaRoleState::Active,
                "witness must never be active"
            );
            if s0.state == HaRoleState::Active && s0.signing_allowed {
                assert!(!s1.signing_allowed);
                active_idx = Some(0);
                break;
            }
        }
        assert_eq!(active_idx, Some(0), "prod-1 should become Active");

        // Synchronous quorum-ACK safety.dat persistence on prod-1 replicates to prod-2 + witness!
        let mut sk = [0u8; 32];
        sk[0] = 9;
        let pk = bls_public_key_from_secret(&sk).unwrap();
        let mut bid = [0u8; 32];
        bid[0..4].copy_from_slice(&555u32.to_be_bytes());
        let br = BlockRef::new(
            Checksum256::from_bytes(bid),
            BlockSlot::new(555),
            Checksum256::ZERO,
            1,
            0,
        );
        let fsi = antelope_finality::FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let mut p1_store = handles[0].safety_store();
        tokio::task::spawn_blocking(move || p1_store.persist_before_vote(&pk, &fsi))
            .await
            .unwrap()
            .expect("quorum-ACK persist_before_vote must succeed over real encrypted TCP mesh");

        // Verify prod-2 (or witness) immediately holds slot 555!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let p2_fsi = handles[1]
            .safety_store()
            .load(&pk)
            .unwrap()
            .expect("prod-2 has replicated safety.dat");
        assert_eq!(p2_fsi.last_vote.unwrap().timestamp, BlockSlot::new(555));

        // Coordinated zero-missed-block handoff from prod-1 -> prod-2!
        let resp = handles[0]
            .request_handoff(HaHandoffRequest {
                target: "prod-2".to_owned(),
                min_quiet_seconds: 0,
            })
            .await
            .unwrap();
        assert!(resp.accepted);
        handles[0].complete_handoff_drain().await.unwrap();

        let mut handed_off = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let s0 = handles[0].status().await.unwrap();
            let s1 = handles[1].status().await.unwrap();
            if s1.state == HaRoleState::Active
                && s1.signing_allowed
                && s0.state == HaRoleState::Standby
            {
                assert!(!s0.signing_allowed);
                handed_off = true;
                break;
            }
        }
        assert!(
            handed_off,
            "prod-2 must take over cleanly on coordinated handoff"
        );

        // Now simulate sudden crash (`shutdown`) of Active prod-2 -> prod-1 auto-fails-over via witness!
        handles[1].shutdown();
        let mut failed_over = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let s0 = handles[0].status().await.unwrap();
            if s0.state == HaRoleState::Active && s0.signing_allowed {
                failed_over = true;
                break;
            }
        }
        assert!(
            failed_over,
            "prod-1 must auto-fail-over after prod-2 crash with witness quorum"
        );

        handles[0].shutdown();
        handles[2].shutdown();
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
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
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
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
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
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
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
