//! Async Tokio `[ha_mesh]` networking, quorum heartbeat/election loop, synchronous `safety.dat`
//! replication coordinator, and zero-missed-block handoff orchestration.
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::{MeshIdentityPublic, MeshIdentitySecret};
use antelope_finality::FileSafetyStore;
use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use super::fsi_store::{FsiReplicateCommand, FsiReplicationDispatcher, HaSafetyStore};
use super::protocol::{HaFenceStore, HaQuorumEngine, HaWireMessage, QuorumAction, QuorumEvent};
use super::transport::{MeshReader, MeshWriter, accept_authenticated, connect_authenticated};
use super::{
    HaHandoffRequest, HaHandoffResponse, HaMeshConfig, HaMeshStatus, HaMetricsSnapshot,
    HaRoleState, HaSigningGate, current_unix_ms_u64,
};

/// Tick interval driving lease heartbeats, self-fencing, and standby election checks.
const MESH_TICK_INTERVAL: Duration = Duration::from_millis(50);
/// Base reconnect delay for outbound peer connectors.
const RECONNECT_DELAY: Duration = Duration::from_millis(500);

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

struct PeerInbound {
    peer_id: String,
    conn_id: u64,
    event: PeerInboundEvent,
}

enum PeerInboundEvent {
    Connected(mpsc::UnboundedSender<Vec<u8>>),
    Message(HaWireMessage),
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

/// Cloneable control handle to a running [`HaMeshService`].
#[derive(Clone)]
pub struct HaMeshHandle {
    local_addr: SocketAddr,
    gate: HaSigningGate,
    safety_store: HaSafetyStore,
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
        let dispatcher = FsiReplicationDispatcher::new(
            fsi_tx,
            config.fsi_sync_mode,
            Duration::from_millis(config.fsi_sync_timeout_ms),
        );
        let safety_store = HaSafetyStore::managed(safety_file, gate.clone(), dispatcher);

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
                    tokio::select! {
                        _ = sd.changed() => {
                            if *sd.borrow() { break; }
                        }
                        res = listener.accept() => {
                            let Ok((stream, _peer_addr)) = res else { continue; };
                            let cluster_id = cluster_id.clone();
                            let local_id = local_id.clone();
                            let secret = Arc::clone(&secret);
                            let pinned = Arc::clone(&pinned);
                            let inbound_tx = inbound_tx.clone();
                            let conn_id = conn_ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let sd_conn = sd.clone();
                            tokio::spawn(async move {
                                match accept_authenticated(stream, &cluster_id, &local_id, &secret, &pinned).await {
                                    Ok(conn) => {
                                        run_peer_connection(conn.peer_id, conn_id, conn.reader, conn.writer, inbound_tx, sd_conn).await;
                                    }
                                    Err(err) => {
                                        tracing::warn!("ha_mesh rejected inbound connection: {err}");
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        // 2. Spawn persistent outbound connector for peers where our node_id < peer.id
        //    (deterministic initiator tie-breaker avoids duplicate competing sockets; if a peer
        //    address has port 0 in tests, skip outbound and rely on the peer connecting to us).
        let active_peer_links: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        for peer in &config.peers {
            if config.node_id < peer.id && !peer.address.ends_with(":0") {
                let cluster_id = config.cluster_id.clone();
                let local_id = config.node_id.clone();
                let secret = Arc::clone(&local_secret);
                let peer_id = peer.id.clone();
                let peer_addr = peer.address.clone();
                let peer_pub = *pinned_peers.get(&peer.id).expect("validated peer pk");
                let inbound_tx = inbound_tx.clone();
                let conn_ids = Arc::clone(&next_conn_id);
                let links = Arc::clone(&active_peer_links);
                let mut sd = shutdown_rx.clone();

                tokio::spawn(async move {
                    loop {
                        if *sd.borrow() {
                            break;
                        }
                        let already_up = links.lock().is_ok_and(|g| g.contains(&peer_id));
                        if !already_up
                            && let Ok(Ok(stream)) = tokio::time::timeout(
                                Duration::from_secs(2),
                                TcpStream::connect(&peer_addr),
                            )
                            .await
                        {
                            match connect_authenticated(
                                stream,
                                &cluster_id,
                                &local_id,
                                &secret,
                                &peer_id,
                                &peer_pub,
                            )
                            .await
                            {
                                Ok(conn) => {
                                    let conn_id =
                                        conn_ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    run_peer_connection(
                                        conn.peer_id,
                                        conn_id,
                                        conn.reader,
                                        conn.writer,
                                        inbound_tx.clone(),
                                        sd.clone(),
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        "ha_mesh outbound auth to '{}' ({}) failed: {err}",
                                        peer_id,
                                        peer_addr
                                    );
                                }
                            }
                        }
                        tokio::select! {
                            _ = sd.changed() => {
                                if *sd.borrow() { break; }
                            }
                            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
                        }
                    }
                });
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
                links_loop,
                inbound_rx,
                fsi_rx,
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
                ctrl_tx,
                metrics_rx,
                shutdown_tx,
            },
            role_rx,
        ))
    }
}

async fn run_peer_connection(
    peer_id: String,
    conn_id: u64,
    mut reader: MeshReader,
    mut writer: MeshWriter,
    inbound_tx: mpsc::UnboundedSender<PeerInbound>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    if inbound_tx
        .send(PeerInbound {
            peer_id: peer_id.clone(),
            conn_id,
            event: PeerInboundEvent::Connected(out_tx),
        })
        .is_err()
    {
        return;
    }

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if writer.write_frame(&frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() { break; }
            }
            res = reader.read_frame() => {
                match res {
                    Ok(frame) => {
                        match HaWireMessage::decode(&frame) {
                            Ok(msg) => {
                                if inbound_tx.send(PeerInbound {
                                    peer_id: peer_id.clone(),
                                    conn_id,
                                    event: PeerInboundEvent::Message(msg),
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
    active_links: Arc<Mutex<BTreeSet<String>>>,
    mut inbound_rx: mpsc::UnboundedReceiver<PeerInbound>,
    mut fsi_rx: mpsc::UnboundedReceiver<FsiReplicateCommand>,
    mut ctrl_rx: mpsc::UnboundedReceiver<ServiceControl>,
    role_tx: mpsc::UnboundedSender<HaRoleEvent>,
    metrics_tx: watch::Sender<HaMetricsSnapshot>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut peer_senders: HashMap<String, (u64, mpsc::UnboundedSender<Vec<u8>>)> = HashMap::new();
    let mut pending_fsi: Vec<PendingFsiWaiter> = Vec::new();
    let mut tick = tokio::time::interval(MESH_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    gate.revoke();
                    break;
                }
            }
            _ = tick.tick() => {
                let now = current_unix_ms_u64();
                // Expire any timed-out FSI quorum waiters.
                pending_fsi.retain(|w| {
                    if now >= w.deadline_ms {
                        let _ = w.ack_tx.send(Err("quorum FSI ACK deadline exceeded".to_owned()));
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
                    PeerInboundEvent::Connected(tx) => {
                        peer_senders.insert(inb.peer_id.clone(), (inb.conn_id, tx));
                        if let Ok(mut g) = active_links.lock() {
                            g.insert(inb.peer_id.clone());
                        }
                        engine.set_peer_connected(&inb.peer_id, true);
                    }
                    PeerInboundEvent::Disconnected => {
                        let remove = peer_senders
                            .get(&inb.peer_id)
                            .is_some_and(|(cid, _)| *cid == inb.conn_id);
                        if remove {
                            peer_senders.remove(&inb.peer_id);
                            if let Ok(mut g) = active_links.lock() {
                                g.remove(&inb.peer_id);
                            }
                            engine.set_peer_connected(&inb.peer_id, false);
                        }
                    }
                    PeerInboundEvent::Message(msg) => {
                        let local_bytes = safety_store.export_snapshot_bytes().unwrap_or_default();
                        match engine.on_message(&inb.peer_id, msg, now, local_bytes) {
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
            Some(ctrl) = ctrl_rx.recv() => {
                let now = current_unix_ms_u64();
                match ctrl {
                    ServiceControl::GetStatus(reply) => {
                        let _ = reply.send(engine.status(now, gate.is_signing_allowed_at(now)));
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

fn dispatch_actions(
    peer_senders: &HashMap<String, (u64, mpsc::UnboundedSender<Vec<u8>>)>,
    actions: Vec<QuorumAction>,
) {
    for action in actions {
        match action {
            QuorumAction::SendTo { peer_id, msg } => {
                if let Some((_, tx)) = peer_senders.get(&peer_id)
                    && let Ok(bytes) = msg.encode()
                {
                    let _ = tx.send(bytes);
                }
            }
            QuorumAction::Broadcast(msg) => {
                if let Ok(bytes) = msg.encode() {
                    for (_, tx) in peer_senders.values() {
                        let _ = tx.send(bytes.clone());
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
    peer_senders: &HashMap<String, (u64, mpsc::UnboundedSender<Vec<u8>>)>,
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

    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn live_three_node_tcp_mesh_failover_sync_fsi_and_coordinated_handoff() {
        let tmp = tempfile::tempdir().unwrap();
        let ports = [free_port().await, free_port().await, free_port().await];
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
}
