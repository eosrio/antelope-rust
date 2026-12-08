//! Pure deterministic epoch-fenced quorum lease state machine (`HaQuorumEngine`) and
//! crash-safe durable fence storage (`HaFenceStore`, `ha_state.dat`) for `[ha_mesh]`.
//!
//! Safety guarantees:
//! - Universal majority quorum `floor(N/2) + 1`:
//!   - `N = 3` (`2` producers + `1` witness, or `3` producers): `quorum = 2`, automatic failover.
//!   - `N = 2` (`2` producers, no witness): `quorum = 2`, fail-closed on partition (no split-brain)
//!     while permitting coordinated `ha handoff` when both nodes are connected.
//! - Monotonic epoch voting persisted via atomic temp → `fsync` → rename → parent-dir `fsync`
//!   with IEEE CRC-32 checksum (`ha_state.dat`) so a rebooted witness or node never grants two
//!   votes in the same epoch.
//! - Strict `signing_lease_window_ms < election_timeout_ms` guarantees an active leader
//!   self-fences *before* any standby can win a new epoch.
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_crypto::{BlsPublicKey, BlsSignature};
use antelope_finality::{FinalizerSafetyInfo, crc32_ieee};
use antelope_primitives::Checksum256;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::{HaMeshConfig, HaNodeRole, HaPeerStatus, HaRoleState};

/// Durable fence file magic (`"HAMSH1\0\1"`).
const FENCE_MAGIC: u64 = 0x4841_4D53_4831_0001;
const FENCE_VERSION: u32 = 1;
static FENCE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persistent fencing metadata written to `ha_state.dat` before granting any election vote.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HaFenceState {
    pub current_epoch: u64,
    pub voted_for_epoch: u64,
    pub voted_for_node: Option<String>,
    pub last_known_leader: Option<String>,
    pub last_fsi_seq: u64,
}

/// Crash-safe atomic-`fsync` + CRC-32 store for [`HaFenceState`] (`ha_state.dat`).
#[derive(Debug)]
pub struct HaFenceStore {
    path: PathBuf,
    state: HaFenceState,
    allow_non_durable: bool,
}

impl HaFenceStore {
    /// Opens an existing `ha_state.dat` (verifying magic + CRC-32) or creates an empty state.
    pub fn open(path: impl Into<PathBuf>, allow_non_durable: bool) -> Result<Self> {
        let path = path.into();
        #[cfg(not(unix))]
        if !allow_non_durable {
            bail!(
                "durable ha_state.dat requires Unix parent-dir fsync (set ha_mesh.allow_non_durable_state = true on Windows dev/test hosts)"
            );
        }

        let state = match fs::read(&path) {
            Ok(bytes) => decode_fence_bytes(&bytes)
                .with_context(|| format!("corrupted ha_state.dat at {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HaFenceState::default(),
            Err(e) => {
                bail!("failed reading ha_state.dat '{}': {e}", path.display());
            }
        };

        Ok(Self {
            path,
            state,
            allow_non_durable,
        })
    }

    /// Returns an in-memory-backed store for deterministic unit tests (writes into a temp path).
    #[cfg(test)]
    pub fn open_for_test(path: PathBuf) -> Self {
        Self::open(path, true).expect("open test fence store")
    }

    /// Returns the currently persisted [`HaFenceState`].
    #[must_use]
    pub const fn state(&self) -> &HaFenceState {
        &self.state
    }

    /// Atomically persists an updated [`HaFenceState`] enforcing strict epoch monotonicity.
    pub fn persist(&mut self, next: HaFenceState) -> Result<()> {
        if next.current_epoch < self.state.current_epoch {
            bail!(
                "ha_state epoch regressed from {} to {}",
                self.state.current_epoch,
                next.current_epoch
            );
        }
        if next.voted_for_epoch == self.state.voted_for_epoch
            && self.state.voted_for_node.is_some()
            && next.voted_for_node != self.state.voted_for_node
        {
            bail!(
                "double-vote rejected in epoch {}: already voted for {:?}, refused {:?}",
                next.voted_for_epoch,
                self.state.voted_for_node,
                next.voted_for_node
            );
        }

        let payload = encode_fence_bytes(&next)?;
        self.write_atomic(&payload)?;
        self.state = next;
        Ok(())
    }

    fn write_atomic(&self, payload: &[u8]) -> Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).context("create ha_state parent directory")?;
        let base = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ha_state.dat");
        let seq = FENCE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!("{base}.tmp.{}.{seq}", std::process::id()));

        let res = (|| -> Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .context("create temp ha_state file")?;
            f.write_all(payload).context("write temp ha_state file")?;
            f.sync_all().context("fsync temp ha_state file")?;
            drop(f);
            fs::rename(&tmp, &self.path).context("rename ha_state file")?;
            #[cfg(unix)]
            if !self.allow_non_durable {
                let dir = fs::File::open(parent).context("open ha_state parent dir")?;
                dir.sync_all().context("fsync ha_state parent dir")?;
            }
            #[cfg(not(unix))]
            {
                let _ = self.allow_non_durable;
            }
            Ok(())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }
}

fn encode_fence_bytes(state: &HaFenceState) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(state).context("serialize HaFenceState")?;
    let mut buf = Vec::with_capacity(8 + 4 + 4 + json.len() + 4);
    buf.extend_from_slice(&FENCE_MAGIC.to_le_bytes());
    buf.extend_from_slice(&FENCE_VERSION.to_le_bytes());
    buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
    buf.extend_from_slice(&json);
    let crc = crc32_ieee(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

fn decode_fence_bytes(bytes: &[u8]) -> Result<HaFenceState> {
    if bytes.len() < 20 {
        bail!("truncated ha_state.dat ({} bytes)", bytes.len());
    }
    let body = &bytes[..bytes.len() - 4];
    let expected_crc = u32::from_le_bytes([
        bytes[bytes.len() - 4],
        bytes[bytes.len() - 3],
        bytes[bytes.len() - 2],
        bytes[bytes.len() - 1],
    ]);
    let actual_crc = crc32_ieee(body);
    if actual_crc != expected_crc {
        bail!(
            "ha_state.dat CRC-32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        );
    }
    let magic = u64::from_le_bytes(body[0..8].try_into().unwrap());
    if magic != FENCE_MAGIC {
        bail!("bad ha_state.dat magic {magic:#018x}");
    }
    let ver = u32::from_le_bytes(body[8..12].try_into().unwrap());
    if ver != FENCE_VERSION {
        bail!("unsupported ha_state.dat version {ver}");
    }
    let json_len = u32::from_le_bytes(body[12..16].try_into().unwrap()) as usize;
    if 16 + json_len != body.len() {
        bail!("ha_state.dat payload length mismatch");
    }
    serde_json::from_slice(&body[16..16 + json_len]).context("decode HaFenceState JSON")
}

/// Wire RPC messages exchanged over the authenticated encrypted `[ha_mesh]` channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HaWireMessage {
    /// Active leader lease renewal heartbeat.
    Heartbeat {
        epoch: u64,
        leader_id: String,
        head_block_num: u32,
        head_age_ms: u64,
        fsi_seq: u64,
        lease_ttl_ms: u64,
        sent_at_ms: u64,
    },
    /// Follower/witness acknowledgement of a leader heartbeat.
    HeartbeatAck {
        epoch: u64,
        peer_id: String,
        granted: bool,
        current_epoch: u64,
        fsi_seq: u64,
        echo_sent_at_ms: u64,
    },
    /// Candidate requesting quorum vote for `epoch`.
    RequestVote {
        epoch: u64,
        candidate_id: String,
        priority: u32,
        head_block_num: u32,
        head_age_ms: u64,
        fsi_seq: u64,
        handoff_override: bool,
    },
    /// Peer vote reply (optionally carrying the voter's latest `safety.dat` bytes so a newly
    /// elected leader immediately absorbs the highest watermark known to quorum!).
    VoteResponse {
        epoch: u64,
        voter_id: String,
        vote_granted: bool,
        current_epoch: u64,
        fsi_seq: u64,
        safety_bytes: Vec<u8>,
    },
    /// Synchronous or async replication of CRC-32-verified `safety.dat` bytes (`SB-04`).
    FsiReplicate {
        epoch: u64,
        fsi_seq: u64,
        safety_bytes: Vec<u8>,
    },
    /// Durable `fsync` acknowledgement of an `FsiReplicate` frame.
    FsiReplicateAck {
        epoch: u64,
        peer_id: String,
        fsi_seq: u64,
        persisted: bool,
        current_epoch: u64,
    },
    /// Coordinated zero-missed-block handoff transfer sent by a draining Active leader after
    /// pausing local production/voting and flushing final `safety.dat`.
    HandoffTransfer {
        from_epoch: u64,
        next_epoch: u64,
        from_leader: String,
        target_id: String,
        fsi_seq: u64,
        safety_bytes: Vec<u8>,
    },
    /// Acknowledgement of [`HaWireMessage::HandoffTransfer`].
    HandoffAck {
        next_epoch: u64,
        target_id: String,
        accepted: bool,
        reason: Option<String>,
    },
    /// Track P5 Phase 2: Active leader requesting `t - 1` remote partial BLS12-381 vote shares
    /// with embedded `proposed_fsi` so each cosigner independently enforces `SB-04` before signing.
    ThresholdSignRequest {
        epoch: u64,
        request_id: u64,
        group_public_key: BlsPublicKey,
        block_id: Checksum256,
        finality_digest: Checksum256,
        strong: bool,
        proposed_fsi: FinalizerSafetyInfo,
    },
    /// Track P5 Phase 2: Remote cosigner reply carrying its partial BLS12-381 signature share
    /// (or explicit rejection reason if `SB-04` / epoch / binding checks failed).
    ThresholdSignResponse {
        epoch: u64,
        request_id: u64,
        peer_id: String,
        share_index: u16,
        partial_sig: Option<BlsSignature>,
        error: Option<String>,
    },
}

impl HaWireMessage {
    /// Encodes a wire message cleanly (compact JSON envelope + optional raw binary `safety_bytes`
    /// omitted from base64 overhead via raw trailer).
    pub fn encode(&self) -> Result<Vec<u8>> {
        // Split out raw `safety_bytes` if present so binary safety.dat stays compact on the wire.
        let (stripped, raw_safety): (Self, Option<&[u8]>) = match self {
            Self::VoteResponse {
                epoch,
                voter_id,
                vote_granted,
                current_epoch,
                fsi_seq,
                safety_bytes,
            } => (
                Self::VoteResponse {
                    epoch: *epoch,
                    voter_id: voter_id.clone(),
                    vote_granted: *vote_granted,
                    current_epoch: *current_epoch,
                    fsi_seq: *fsi_seq,
                    safety_bytes: Vec::new(),
                },
                Some(safety_bytes.as_slice()),
            ),
            Self::FsiReplicate {
                epoch,
                fsi_seq,
                safety_bytes,
            } => (
                Self::FsiReplicate {
                    epoch: *epoch,
                    fsi_seq: *fsi_seq,
                    safety_bytes: Vec::new(),
                },
                Some(safety_bytes.as_slice()),
            ),
            Self::HandoffTransfer {
                from_epoch,
                next_epoch,
                from_leader,
                target_id,
                fsi_seq,
                safety_bytes,
            } => (
                Self::HandoffTransfer {
                    from_epoch: *from_epoch,
                    next_epoch: *next_epoch,
                    from_leader: from_leader.clone(),
                    target_id: target_id.clone(),
                    fsi_seq: *fsi_seq,
                    safety_bytes: Vec::new(),
                },
                Some(safety_bytes.as_slice()),
            ),
            other => (other.clone(), None),
        };

        let header = serde_json::to_vec(&stripped).context("encode HaWireMessage header")?;
        let raw = raw_safety.unwrap_or(&[]);
        let mut out = Vec::with_capacity(8 + header.len() + raw.len());
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(raw);
        Ok(out)
    }

    /// Decodes a wire message encoded by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            bail!("truncated HaWireMessage ({} bytes)", bytes.len());
        }
        let hdr_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let raw_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if 8 + hdr_len + raw_len != bytes.len() {
            bail!(
                "HaWireMessage length mismatch: hdr={hdr_len}, raw={raw_len}, total={}",
                bytes.len()
            );
        }
        let mut msg: Self =
            serde_json::from_slice(&bytes[8..8 + hdr_len]).context("decode HaWireMessage JSON")?;
        let raw = &bytes[8 + hdr_len..];
        match &mut msg {
            Self::VoteResponse { safety_bytes, .. }
            | Self::FsiReplicate { safety_bytes, .. }
            | Self::HandoffTransfer { safety_bytes, .. } => {
                safety_bytes.extend_from_slice(raw);
            }
            _ => {}
        }
        Ok(msg)
    }
}

/// Outgoing network message produced by [`HaQuorumEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumAction {
    /// Send `msg` to a specific peer `peer_id`.
    SendTo { peer_id: String, msg: HaWireMessage },
    /// Broadcast `msg` to all connected peers.
    Broadcast(HaWireMessage),
}

/// High-level state transitions emitted by [`HaQuorumEngine`] for runtime wiring & observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumEvent {
    /// Node won a majority quorum lease and is now Active leader at `epoch`.
    BecameActive {
        epoch: u64,
        signing_deadline_ms: u64,
    },
    /// Active leader renewed its quorum lease until `signing_deadline_ms`.
    LeaseRenewed {
        epoch: u64,
        signing_deadline_ms: u64,
    },
    /// Node lost quorum or stepped down; signing MUST be revoked immediately.
    SteppedDown {
        epoch: u64,
        new_state: HaRoleState,
        reason: String,
    },
    /// Inbound `safety.dat` bytes need monotonic merge + `fsync` into the local safety store.
    MergeSafetyBytes {
        from_peer: String,
        epoch: u64,
        fsi_seq: u64,
        safety_bytes: Vec<u8>,
        reply_ack: bool,
    },
    /// Quorum-tracked `FsiReplicateAck` arrived for `fsi_seq`.
    FsiAckReceived {
        peer_id: String,
        epoch: u64,
        fsi_seq: u64,
        persisted: bool,
    },
}

#[derive(Debug, Clone)]
struct PeerTracker {
    id: String,
    address: String,
    role: HaNodeRole,
    connected: bool,
    last_ack_ms: Option<u64>,
    last_rtt_ms: Option<u64>,
    last_fsi_seq: u64,
}

/// Deterministic Raft-lite epoch-fenced quorum engine (zero I/O, explicit timestamps).
pub struct HaQuorumEngine {
    config: HaMeshConfig,
    fence: HaFenceStore,
    state: HaRoleState,
    leader_id: Option<String>,
    peers: BTreeMap<String, PeerTracker>,
    /// Last time a valid leader heartbeat arrived (or engine initialized).
    last_leader_contact_ms: u64,
    /// Last time an election attempt was launched.
    last_election_attempt_ms: u64,
    /// Last time this Active leader broadcast a heartbeat.
    last_heartbeat_sent_ms: u64,
    /// Active signing lease expiry timestamp (`0` when not Active).
    signing_deadline_ms: u64,
    /// Voters that granted our Candidate vote in `current_epoch`.
    votes_received: BTreeSet<String>,
    /// Pending handoff target while `state == Draining`.
    pending_handoff_target: Option<String>,
    /// Target epoch for an immediate handoff election (skips priority backoff).
    handoff_target_epoch: Option<u64>,
    /// Local chain health updated by `NodeRuntime`.
    local_head_block_num: u32,
    local_head_age_ms: u64,
}

impl HaQuorumEngine {
    /// Initializes a new quorum engine in [`HaRoleState::Standby`] from persisted `ha_state.dat`.
    pub fn new(config: HaMeshConfig, fence: HaFenceStore, now_ms: u64) -> Self {
        let mut peers = BTreeMap::new();
        for p in &config.peers {
            peers.insert(
                p.id.clone(),
                PeerTracker {
                    id: p.id.clone(),
                    address: p.address.clone(),
                    role: p.role,
                    connected: false,
                    last_ack_ms: None,
                    last_rtt_ms: None,
                    last_fsi_seq: 0,
                },
            );
        }
        let leader_id = fence.state().last_known_leader.clone();
        Self {
            config,
            fence,
            state: HaRoleState::Standby,
            leader_id,
            peers,
            last_leader_contact_ms: now_ms,
            last_election_attempt_ms: 0,
            last_heartbeat_sent_ms: 0,
            signing_deadline_ms: 0,
            votes_received: BTreeSet::new(),
            pending_handoff_target: None,
            handoff_target_epoch: None,
            local_head_block_num: 0,
            local_head_age_ms: 0,
        }
    }

    /// Current cluster configuration.
    #[must_use]
    pub const fn config(&self) -> &HaMeshConfig {
        &self.config
    }

    /// Current live HA state.
    #[must_use]
    pub const fn state(&self) -> HaRoleState {
        self.state
    }

    /// Current monotonic epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.fence.state().current_epoch
    }

    /// Current monotonic FSI replication sequence.
    #[must_use]
    pub fn fsi_seq(&self) -> u64 {
        self.fence.state().last_fsi_seq
    }

    /// Current known cluster leader node ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<&str> {
        self.leader_id.as_deref()
    }

    /// Active signing lease deadline in Unix ms (`0` when not Active).
    #[must_use]
    pub const fn signing_deadline_ms(&self) -> u64 {
        self.signing_deadline_ms
    }

    /// Pending handoff target if currently draining.
    #[must_use]
    pub fn pending_handoff_target(&self) -> Option<&str> {
        self.pending_handoff_target.as_deref()
    }

    /// Advances local `last_fsi_seq` monotonically and persists to `ha_state.dat`.
    pub fn record_local_fsi_seq(&mut self, seq: u64) -> Result<u64> {
        let next_seq = self.fence.state().last_fsi_seq.max(seq);
        if next_seq > self.fence.state().last_fsi_seq {
            let mut st = self.fence.state().clone();
            st.last_fsi_seq = next_seq;
            self.fence.persist(st)?;
        }
        Ok(next_seq)
    }

    /// Allocates and persists the next monotonic `fsi_seq` for an outgoing `FsiReplicate`.
    pub fn next_fsi_seq(&mut self) -> Result<u64> {
        let next = self.fence.state().last_fsi_seq.saturating_add(1);
        self.record_local_fsi_seq(next)
    }

    /// Updates local chain head height & age (used for chain-aware election eligibility).
    pub fn set_local_chain_health(&mut self, head_block_num: u32, head_age_ms: u64) {
        self.local_head_block_num = head_block_num;
        self.local_head_age_ms = head_age_ms;
    }

    /// Records peer TCP link connectivity changes.
    pub fn set_peer_connected(&mut self, peer_id: &str, connected: bool) {
        if let Some(p) = self.peers.get_mut(peer_id) {
            p.connected = connected;
        }
    }

    /// Returns number of currently connected voting nodes (including `self`).
    #[must_use]
    pub fn connected_voting_nodes(&self) -> usize {
        1 + self.peers.values().filter(|p| p.connected).count()
    }

    /// Builds a full [`super::HaMeshStatus`] snapshot for HTTP/CLI/Prometheus.
    #[must_use]
    pub fn status(&self, now_ms: u64, signing_allowed: bool) -> super::HaMeshStatus {
        let peers = self
            .peers
            .values()
            .map(|p| HaPeerStatus {
                id: p.id.clone(),
                address: p.address.clone(),
                role: p.role,
                connected: p.connected,
                last_ack_age_ms: p.last_ack_ms.map(|ts| now_ms.saturating_sub(ts)),
                last_rtt_ms: p.last_rtt_ms,
                last_fsi_seq: p.last_fsi_seq,
            })
            .collect();
        super::HaMeshStatus {
            enabled: self.config.enabled,
            cluster_id: self.config.cluster_id.clone(),
            node_id: self.config.node_id.clone(),
            static_role: self.config.role,
            state: self.state,
            epoch: self.current_epoch(),
            leader_id: self.leader_id.clone(),
            quorum_size: self.config.quorum_size(),
            connected_voting_nodes: self.connected_voting_nodes(),
            signing_allowed,
            lease_remaining_ms: if signing_allowed {
                self.signing_deadline_ms.saturating_sub(now_ms)
            } else {
                0
            },
            fsi_sync_mode: self.config.fsi_sync_mode,
            fsi_seq: self.fsi_seq(),
            threshold_bls_enabled: self.config.threshold_bls_share_file.is_some(),
            threshold_share_index: None,
            threshold_group_public_key: None,
            pending_handoff_target: self.pending_handoff_target.clone(),
            peers,
        }
    }

    /// Marks this Active leader as `Draining` toward `target_id` (validates target exists & is a Producer).
    pub fn arm_handoff(&mut self, target_id: &str) -> Result<()> {
        if self.state != HaRoleState::Active {
            bail!(
                "cannot initiate ha handoff while node '{}' is in state '{}'",
                self.config.node_id,
                self.state.as_str()
            );
        }
        let Some(peer) = self.peers.get(target_id) else {
            bail!("unknown ha_mesh handoff target '{target_id}'");
        };
        if !peer.role.can_lead() {
            bail!("cannot hand off leadership to witness peer '{target_id}'");
        }
        if !peer.connected {
            bail!("handoff target '{target_id}' is not currently connected");
        }
        self.state = HaRoleState::Draining;
        self.pending_handoff_target = Some(target_id.to_owned());
        Ok(())
    }

    /// Completes the local step-down phase of a coordinated handoff once the producer round has
    /// safely ended and `safety.dat` has been flushed, returning the `HandoffTransfer` action.
    pub fn execute_handoff_transfer(
        &mut self,
        safety_bytes: Vec<u8>,
        now_ms: u64,
    ) -> Result<(Vec<QuorumAction>, Vec<QuorumEvent>)> {
        let Some(target_id) = self.pending_handoff_target.take() else {
            bail!("no pending handoff target armed");
        };
        let from_epoch = self.current_epoch();
        let next_epoch = from_epoch.saturating_add(1);
        let fsi_seq = self.next_fsi_seq()?;

        // Immediately step down & revoke local signing lease BEFORE sending HandoffTransfer!
        self.state = HaRoleState::Standby;
        self.signing_deadline_ms = 0;
        self.leader_id = Some(target_id.clone());
        self.last_leader_contact_ms = now_ms;

        let events = vec![QuorumEvent::SteppedDown {
            epoch: from_epoch,
            new_state: HaRoleState::Standby,
            reason: format!("coordinated handoff to '{target_id}' for epoch {next_epoch}"),
        }];
        let actions = vec![QuorumAction::SendTo {
            peer_id: target_id.clone(),
            msg: HaWireMessage::HandoffTransfer {
                from_epoch,
                next_epoch,
                from_leader: self.config.node_id.clone(),
                target_id,
                fsi_seq,
                safety_bytes,
            },
        }];
        Ok((actions, events))
    }

    /// Periodic timer tick driving heartbeats, active lease self-fencing, and standby elections.
    pub fn on_tick(&mut self, now_ms: u64) -> Result<(Vec<QuorumAction>, Vec<QuorumEvent>)> {
        let mut actions = Vec::new();
        let mut events = Vec::new();

        match self.state {
            HaRoleState::Active | HaRoleState::Draining => {
                // Hardware-clock self-fencing check: if quorum ACKs stopped renewing our lease,
                // step down into Fenced BEFORE any follower's election_timeout expires!
                if now_ms >= self.signing_deadline_ms {
                    let epoch = self.current_epoch();
                    self.state = HaRoleState::Fenced;
                    self.signing_deadline_ms = 0;
                    self.pending_handoff_target = None;
                    events.push(QuorumEvent::SteppedDown {
                        epoch,
                        new_state: HaRoleState::Fenced,
                        reason: "quorum lease expired (lost majority ACKs)".to_owned(),
                    });
                    return Ok((actions, events));
                }

                // Emit periodic heartbeats while Active or Draining.
                if now_ms.saturating_sub(self.last_heartbeat_sent_ms)
                    >= self.config.heartbeat_interval_ms
                {
                    self.last_heartbeat_sent_ms = now_ms;
                    actions.push(QuorumAction::Broadcast(HaWireMessage::Heartbeat {
                        epoch: self.current_epoch(),
                        leader_id: self.config.node_id.clone(),
                        head_block_num: self.local_head_block_num,
                        head_age_ms: self.local_head_age_ms,
                        fsi_seq: self.fsi_seq(),
                        lease_ttl_ms: self.config.lease_ttl_ms,
                        sent_at_ms: now_ms,
                    }));
                }
            }
            HaRoleState::Standby | HaRoleState::Fenced => {
                if !self.config.role.can_lead() {
                    // Witnesses never campaign for leadership.
                    return Ok((actions, events));
                }

                // Chain-aware eligibility: do not campaign if our local chain head is stale
                // (unless an explicit coordinated handoff targeted us!).
                let is_handoff = self.handoff_target_epoch.is_some();
                if !is_handoff && self.local_head_age_ms > self.config.max_head_lag_ms {
                    return Ok((actions, events));
                }

                // Do not start doomed elections when fewer than quorum peers are even connected!
                if self.connected_voting_nodes() < self.config.quorum_size() {
                    return Ok((actions, events));
                }

                // Priority-ordered election backoff so lower `priority` (preferred primary) campaigns
                // first without split-vote contention.
                let priority_backoff_ms = if is_handoff {
                    0
                } else {
                    u64::from(self.config.priority.min(200)).saturating_mul(2)
                };
                let effective_timeout = if is_handoff {
                    0
                } else {
                    self.config
                        .election_timeout_ms
                        .saturating_add(priority_backoff_ms)
                };

                let leader_timed_out =
                    now_ms.saturating_sub(self.last_leader_contact_ms) >= effective_timeout;
                let attempt_cooled_down = now_ms.saturating_sub(self.last_election_attempt_ms)
                    >= self.config.election_timeout_ms;

                if is_handoff || (leader_timed_out && attempt_cooled_down) {
                    let next_epoch = self
                        .handoff_target_epoch
                        .take()
                        .unwrap_or_else(|| self.current_epoch().saturating_add(1))
                        .max(self.current_epoch().saturating_add(1));
                    self.start_election(next_epoch, is_handoff, now_ms, &mut actions)?;
                }
            }
            HaRoleState::Candidate => {
                // Retry election if votes didn't reach quorum within election_timeout_ms.
                if now_ms.saturating_sub(self.last_election_attempt_ms)
                    >= self.config.election_timeout_ms
                {
                    if self.connected_voting_nodes() < self.config.quorum_size() {
                        self.state = HaRoleState::Standby;
                        self.votes_received.clear();
                    } else {
                        let next_epoch = self.current_epoch().saturating_add(1);
                        self.start_election(next_epoch, false, now_ms, &mut actions)?;
                    }
                }
            }
        }

        Ok((actions, events))
    }

    fn start_election(
        &mut self,
        next_epoch: u64,
        handoff_override: bool,
        now_ms: u64,
        actions: &mut Vec<QuorumAction>,
    ) -> Result<()> {
        let mut st = self.fence.state().clone();
        st.current_epoch = next_epoch;
        st.voted_for_epoch = next_epoch;
        st.voted_for_node = Some(self.config.node_id.clone());
        self.fence.persist(st)?;

        self.state = HaRoleState::Candidate;
        self.last_election_attempt_ms = now_ms;
        self.votes_received.clear();
        self.votes_received.insert(self.config.node_id.clone());

        actions.push(QuorumAction::Broadcast(HaWireMessage::RequestVote {
            epoch: next_epoch,
            candidate_id: self.config.node_id.clone(),
            priority: self.config.priority,
            head_block_num: self.local_head_block_num,
            head_age_ms: self.local_head_age_ms,
            fsi_seq: self.fsi_seq(),
            handoff_override,
        }));
        Ok(())
    }

    /// Handles an authenticated message received from `from_peer`.
    ///
    /// `local_safety_bytes` supplies this node's latest CRC-32-verified `safety.dat` bytes
    /// (empty if none persisted yet) so vote grants carry up-to-date watermarks to a new leader.
    pub fn on_message(
        &mut self,
        from_peer: &str,
        msg: HaWireMessage,
        now_ms: u64,
        local_safety_bytes: Vec<u8>,
    ) -> Result<(Vec<QuorumAction>, Vec<QuorumEvent>)> {
        let mut actions = Vec::new();
        let mut events = Vec::new();

        if let Some(p) = self.peers.get_mut(from_peer) {
            p.connected = true;
        }

        match msg {
            HaWireMessage::Heartbeat {
                epoch,
                leader_id,
                fsi_seq,
                sent_at_ms,
                ..
            } => {
                if let Some(p) = self.peers.get_mut(from_peer) {
                    p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                }
                let cur = self.current_epoch();
                if epoch < cur {
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::HeartbeatAck {
                            epoch,
                            peer_id: self.config.node_id.clone(),
                            granted: false,
                            current_epoch: cur,
                            fsi_seq: self.fsi_seq(),
                            echo_sent_at_ms: sent_at_ms,
                        },
                    });
                    return Ok((actions, events));
                }

                // Accept higher or equal epoch leader heartbeat; step down if we were Active/Candidate.
                if epoch > cur || self.leader_id.as_deref() != Some(leader_id.as_str()) {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = epoch;
                    st.last_known_leader = Some(leader_id.clone());
                    self.fence.persist(st)?;
                }
                if matches!(
                    self.state,
                    HaRoleState::Active | HaRoleState::Draining | HaRoleState::Candidate
                ) && leader_id != self.config.node_id
                {
                    self.state = HaRoleState::Standby;
                    self.signing_deadline_ms = 0;
                    self.pending_handoff_target = None;
                    self.votes_received.clear();
                    events.push(QuorumEvent::SteppedDown {
                        epoch,
                        new_state: HaRoleState::Standby,
                        reason: format!("recognized leader '{leader_id}' at epoch {epoch}"),
                    });
                } else if self.state == HaRoleState::Fenced {
                    self.state = HaRoleState::Standby;
                }

                self.leader_id = Some(leader_id);
                self.last_leader_contact_ms = now_ms;

                actions.push(QuorumAction::SendTo {
                    peer_id: from_peer.to_owned(),
                    msg: HaWireMessage::HeartbeatAck {
                        epoch,
                        peer_id: self.config.node_id.clone(),
                        granted: true,
                        current_epoch: epoch,
                        fsi_seq: self.fsi_seq(),
                        echo_sent_at_ms: sent_at_ms,
                    },
                });
            }

            HaWireMessage::HeartbeatAck {
                epoch,
                peer_id,
                granted,
                current_epoch,
                fsi_seq,
                echo_sent_at_ms,
            } => {
                if current_epoch > self.current_epoch() {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = current_epoch;
                    self.fence.persist(st)?;
                    if matches!(self.state, HaRoleState::Active | HaRoleState::Draining) {
                        self.state = HaRoleState::Fenced;
                        self.signing_deadline_ms = 0;
                        self.pending_handoff_target = None;
                        events.push(QuorumEvent::SteppedDown {
                            epoch: current_epoch,
                            new_state: HaRoleState::Fenced,
                            reason: format!(
                                "fenced by higher epoch {current_epoch} from '{peer_id}'"
                            ),
                        });
                    }
                    return Ok((actions, events));
                }

                if granted
                    && epoch == self.current_epoch()
                    && matches!(self.state, HaRoleState::Active | HaRoleState::Draining)
                {
                    if let Some(p) = self.peers.get_mut(from_peer) {
                        p.last_ack_ms = Some(now_ms);
                        p.last_rtt_ms = Some(now_ms.saturating_sub(echo_sent_at_ms));
                        p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                    }
                    // Renew signing lease if >= quorum (self + peers) ACKed within lease_ttl_ms!
                    let window = self.config.signing_lease_window_ms();
                    let fresh_acks = 1 + self
                        .peers
                        .values()
                        .filter(|p| {
                            p.last_ack_ms
                                .is_some_and(|ts| now_ms.saturating_sub(ts) < window)
                        })
                        .count();
                    if fresh_acks >= self.config.quorum_size() {
                        // Compute earliest fresh quorum ack timestamp so the lease deadline
                        // strictly reflects real quorum liveness.
                        let mut ack_times: Vec<u64> =
                            self.peers.values().filter_map(|p| p.last_ack_ms).collect();
                        ack_times.push(now_ms);
                        ack_times.sort_unstable_by(|a, b| b.cmp(a));
                        let quorum_anchor = ack_times[self.config.quorum_size() - 1];
                        let new_deadline = quorum_anchor.saturating_add(window);
                        if new_deadline > self.signing_deadline_ms {
                            self.signing_deadline_ms = new_deadline;
                            events.push(QuorumEvent::LeaseRenewed {
                                epoch,
                                signing_deadline_ms: new_deadline,
                            });
                        }
                    }
                }
            }

            HaWireMessage::RequestVote {
                epoch,
                candidate_id,
                handoff_override,
                ..
            } => {
                let cur = self.current_epoch();
                let active_lease_alive = !handoff_override
                    && self.leader_id.is_some()
                    && self.leader_id.as_deref() != Some(candidate_id.as_str())
                    && now_ms.saturating_sub(self.last_leader_contact_ms)
                        < self.config.lease_ttl_ms;

                let already_voted_other = self.fence.state().voted_for_epoch == epoch
                    && self
                        .fence
                        .state()
                        .voted_for_node
                        .as_deref()
                        .is_some_and(|v| v != candidate_id);

                let grant = epoch > cur && !active_lease_alive && !already_voted_other
                    || (epoch == cur
                        && !active_lease_alive
                        && self.fence.state().voted_for_epoch < epoch);

                if grant {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = epoch;
                    st.voted_for_epoch = epoch;
                    st.voted_for_node = Some(candidate_id.clone());
                    st.last_known_leader = Some(candidate_id.clone());
                    self.fence.persist(st)?;

                    if matches!(
                        self.state,
                        HaRoleState::Active | HaRoleState::Draining | HaRoleState::Candidate
                    ) {
                        self.state = HaRoleState::Standby;
                        self.signing_deadline_ms = 0;
                        self.pending_handoff_target = None;
                        self.votes_received.clear();
                        events.push(QuorumEvent::SteppedDown {
                            epoch,
                            new_state: HaRoleState::Standby,
                            reason: format!("granted vote to '{candidate_id}' in epoch {epoch}"),
                        });
                    }
                    self.last_leader_contact_ms = now_ms;
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::VoteResponse {
                            epoch,
                            voter_id: self.config.node_id.clone(),
                            vote_granted: true,
                            current_epoch: epoch,
                            fsi_seq: self.fsi_seq(),
                            safety_bytes: local_safety_bytes,
                        },
                    });
                } else {
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::VoteResponse {
                            epoch,
                            voter_id: self.config.node_id.clone(),
                            vote_granted: false,
                            current_epoch: self.current_epoch(),
                            fsi_seq: self.fsi_seq(),
                            safety_bytes: Vec::new(),
                        },
                    });
                }
            }

            HaWireMessage::VoteResponse {
                epoch,
                voter_id,
                vote_granted,
                current_epoch,
                fsi_seq,
                safety_bytes,
            } => {
                if current_epoch > self.current_epoch() {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = current_epoch;
                    self.fence.persist(st)?;
                    self.state = HaRoleState::Standby;
                    self.votes_received.clear();
                    return Ok((actions, events));
                }

                if !safety_bytes.is_empty() {
                    events.push(QuorumEvent::MergeSafetyBytes {
                        from_peer: from_peer.to_owned(),
                        epoch,
                        fsi_seq,
                        safety_bytes,
                        reply_ack: false,
                    });
                }

                if self.state == HaRoleState::Candidate
                    && epoch == self.current_epoch()
                    && vote_granted
                {
                    self.votes_received.insert(voter_id);
                    if let Some(p) = self.peers.get_mut(from_peer) {
                        p.last_ack_ms = Some(now_ms);
                        p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                    }
                    if self.votes_received.len() >= self.config.quorum_size() {
                        // Promoted to Active leader!
                        let signing_deadline_ms =
                            now_ms.saturating_add(self.config.signing_lease_window_ms());
                        self.state = HaRoleState::Active;
                        self.leader_id = Some(self.config.node_id.clone());
                        self.signing_deadline_ms = signing_deadline_ms;
                        self.last_heartbeat_sent_ms = now_ms;
                        let mut st = self.fence.state().clone();
                        st.last_known_leader = Some(self.config.node_id.clone());
                        self.fence.persist(st)?;

                        events.push(QuorumEvent::BecameActive {
                            epoch,
                            signing_deadline_ms,
                        });
                        actions.push(QuorumAction::Broadcast(HaWireMessage::Heartbeat {
                            epoch,
                            leader_id: self.config.node_id.clone(),
                            head_block_num: self.local_head_block_num,
                            head_age_ms: self.local_head_age_ms,
                            fsi_seq: self.fsi_seq(),
                            lease_ttl_ms: self.config.lease_ttl_ms,
                            sent_at_ms: now_ms,
                        }));
                    }
                }
            }

            HaWireMessage::FsiReplicate {
                epoch,
                fsi_seq,
                safety_bytes,
            } => {
                let cur = self.current_epoch();
                if epoch < cur {
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::FsiReplicateAck {
                            epoch,
                            peer_id: self.config.node_id.clone(),
                            fsi_seq,
                            persisted: false,
                            current_epoch: cur,
                        },
                    });
                    return Ok((actions, events));
                }
                if epoch > cur {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = epoch;
                    self.fence.persist(st)?;
                }
                self.record_local_fsi_seq(fsi_seq)?;
                events.push(QuorumEvent::MergeSafetyBytes {
                    from_peer: from_peer.to_owned(),
                    epoch,
                    fsi_seq,
                    safety_bytes,
                    reply_ack: true,
                });
            }

            HaWireMessage::FsiReplicateAck {
                epoch,
                peer_id,
                fsi_seq,
                persisted,
                current_epoch,
            } => {
                if current_epoch > self.current_epoch() {
                    let mut st = self.fence.state().clone();
                    st.current_epoch = current_epoch;
                    self.fence.persist(st)?;
                    if matches!(self.state, HaRoleState::Active | HaRoleState::Draining) {
                        self.state = HaRoleState::Fenced;
                        self.signing_deadline_ms = 0;
                        events.push(QuorumEvent::SteppedDown {
                            epoch: current_epoch,
                            new_state: HaRoleState::Fenced,
                            reason: format!(
                                "fenced during FSI replication by epoch {current_epoch} from '{peer_id}'"
                            ),
                        });
                    }
                }
                if persisted && let Some(p) = self.peers.get_mut(from_peer) {
                    p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                }
                events.push(QuorumEvent::FsiAckReceived {
                    peer_id,
                    epoch,
                    fsi_seq,
                    persisted,
                });
            }

            HaWireMessage::HandoffTransfer {
                next_epoch,
                target_id,
                fsi_seq,
                safety_bytes,
                ..
            } => {
                if target_id != self.config.node_id || !self.config.role.can_lead() {
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::HandoffAck {
                            next_epoch,
                            target_id: self.config.node_id.clone(),
                            accepted: false,
                            reason: Some("node is not the designated producer target".to_owned()),
                        },
                    });
                    return Ok((actions, events));
                }

                // Merge the handoff leader's final safety.dat BEFORE campaigning!
                if !safety_bytes.is_empty() {
                    self.record_local_fsi_seq(fsi_seq)?;
                    events.push(QuorumEvent::MergeSafetyBytes {
                        from_peer: from_peer.to_owned(),
                        epoch: next_epoch,
                        fsi_seq,
                        safety_bytes,
                        reply_ack: false,
                    });
                }
                actions.push(QuorumAction::SendTo {
                    peer_id: from_peer.to_owned(),
                    msg: HaWireMessage::HandoffAck {
                        next_epoch,
                        target_id: self.config.node_id.clone(),
                        accepted: true,
                        reason: None,
                    },
                });
                // Immediately kick off the handoff election (bypassing priority backoff).
                let elect_epoch = next_epoch.max(self.current_epoch().saturating_add(1));
                self.handoff_target_epoch = None;
                self.start_election(elect_epoch, true, now_ms, &mut actions)?;
            }

            HaWireMessage::HandoffAck { .. }
            | HaWireMessage::ThresholdSignRequest { .. }
            | HaWireMessage::ThresholdSignResponse { .. } => {}
        }

        Ok((actions, events))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha_mesh::{FsiSyncMode, HaMeshPeerConfig};
    use antelope_crypto::MeshIdentitySecret;

    fn make_3node_configs(dir: &Path) -> [HaMeshConfig; 3] {
        let keys = [
            MeshIdentitySecret::generate()
                .unwrap()
                .public_key()
                .to_prefixed_hex(),
            MeshIdentitySecret::generate()
                .unwrap()
                .public_key()
                .to_prefixed_hex(),
            MeshIdentitySecret::generate()
                .unwrap()
                .public_key()
                .to_prefixed_hex(),
        ];
        let specs = [
            ("prod-1", "127.0.0.1:10001", HaNodeRole::Producer, 10u32),
            ("prod-2", "127.0.0.1:10002", HaNodeRole::Producer, 20u32),
            ("witness-1", "127.0.0.1:10003", HaNodeRole::Witness, 100u32),
        ];
        std::array::from_fn(|i| {
            let peers = specs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(j, (id, addr, role, _))| HaMeshPeerConfig {
                    id: (*id).to_owned(),
                    address: (*addr).to_owned(),
                    public_key: keys[j].clone(),
                    role: *role,
                })
                .collect();
            HaMeshConfig {
                enabled: true,
                cluster_id: "test-cluster".to_owned(),
                node_id: specs[i].0.to_owned(),
                role: specs[i].2,
                listen: specs[i].1.to_owned(),
                identity_key_file: dir.join(format!("id-{i}.key")),
                state_file: dir.join(format!("ha_state-{i}.dat")),
                safety_mirror_file: None,
                priority: specs[i].3,
                heartbeat_interval_ms: 100,
                lease_ttl_ms: 600,
                election_timeout_ms: 800,
                fsi_sync_mode: FsiSyncMode::Quorum,
                fsi_sync_timeout_ms: 100,
                max_head_lag_ms: 5_000,
                allow_non_durable_state: true,
                threshold_bls_share_file: None,
                threshold_sign_timeout_ms: 120,
                peers,
            }
        })
    }

    fn deliver_all(
        nodes: &mut [HaQuorumEngine],
        isolated: &BTreeSet<usize>,
        now_ms: u64,
        queue: &mut Vec<(usize, QuorumAction)>,
    ) {
        while !queue.is_empty() {
            let batch = std::mem::take(queue);
            for (src_idx, act) in batch {
                if isolated.contains(&src_idx) {
                    continue;
                }
                let src_id = nodes[src_idx].config().node_id.clone();
                match act {
                    QuorumAction::SendTo { peer_id, msg } => {
                        if let Some(dst_idx) =
                            nodes.iter().position(|n| n.config().node_id == peer_id)
                            && !isolated.contains(&dst_idx)
                        {
                            let (acts, _) = nodes[dst_idx]
                                .on_message(&src_id, msg, now_ms, Vec::new())
                                .unwrap();
                            for a in acts {
                                queue.push((dst_idx, a));
                            }
                        }
                    }
                    QuorumAction::Broadcast(msg) => {
                        for (dst_idx, node) in nodes.iter_mut().enumerate() {
                            if dst_idx != src_idx && !isolated.contains(&dst_idx) {
                                let (acts, _) = node
                                    .on_message(&src_id, msg.clone(), now_ms, Vec::new())
                                    .unwrap();
                                for a in acts {
                                    queue.push((dst_idx, a));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn three_node_election_minority_partition_self_fence_and_failover_zero_split_brain() {
        let tmp = tempfile::tempdir().unwrap();
        let cfgs = make_3node_configs(tmp.path());
        let mut nodes: Vec<HaQuorumEngine> = cfgs
            .into_iter()
            .map(|c| {
                c.validate().unwrap();
                let fence = HaFenceStore::open_for_test(c.state_file.clone());
                let mut eng = HaQuorumEngine::new(c, fence, 1_000);
                for pid in ["prod-1", "prod-2", "witness-1"] {
                    eng.set_peer_connected(pid, true);
                }
                eng
            })
            .collect();

        let mut isolated = BTreeSet::new();
        let mut queue = Vec::new();

        // Advance time until prod-1 (priority 10) wins epoch 1.
        for t in (1_000u64..=2_500).step_by(50) {
            for (i, n) in nodes.iter_mut().enumerate() {
                let (acts, _) = n.on_tick(t).unwrap();
                for a in acts {
                    queue.push((i, a));
                }
            }
            deliver_all(&mut nodes, &isolated, t, &mut queue);
            // Assert invariant HA-01 at EVERY 50ms tick: at most 1 Active signing node!
            let active_count = nodes
                .iter()
                .filter(|n| n.state() == HaRoleState::Active && t < n.signing_deadline_ms())
                .count();
            assert!(active_count <= 1, "split-brain at t={t}");
        }
        assert_eq!(nodes[0].state(), HaRoleState::Active);
        assert_eq!(nodes[1].state(), HaRoleState::Standby);
        assert_eq!(nodes[2].state(), HaRoleState::Standby); // Witness never leads

        // Partition prod-1 away from {prod-2, witness-1}!
        isolated.insert(0);
        nodes[0].set_peer_connected("prod-2", false);
        nodes[0].set_peer_connected("witness-1", false);
        nodes[1].set_peer_connected("prod-1", false);
        nodes[2].set_peer_connected("prod-1", false);

        for t in (2_550u64..=5_000).step_by(50) {
            for (i, n) in nodes.iter_mut().enumerate() {
                let (acts, _) = n.on_tick(t).unwrap();
                for a in acts {
                    queue.push((i, a));
                }
            }
            deliver_all(&mut nodes, &isolated, t, &mut queue);
            // CRITICAL ZERO-SPLIT-BRAIN INVARIANT: prod-1 MUST self-fence BEFORE prod-2 becomes Active!
            let active_signers: Vec<_> = nodes
                .iter()
                .filter(|n| n.state() == HaRoleState::Active && t < n.signing_deadline_ms())
                .map(|n| n.config().node_id.as_str())
                .collect();
            assert!(
                active_signers.len() <= 1,
                "SPLIT-BRAIN DETECTED at t={t}: {active_signers:?}"
            );
        }
        assert_eq!(nodes[0].state(), HaRoleState::Fenced);
        assert_eq!(nodes[1].state(), HaRoleState::Active);
        assert!(nodes[1].current_epoch() > nodes[0].current_epoch());
        assert_eq!(nodes[2].state(), HaRoleState::Standby);
    }

    #[test]
    fn two_node_partition_fails_closed_without_split_brain() {
        let tmp = tempfile::tempdir().unwrap();
        let pk1 = MeshIdentitySecret::generate()
            .unwrap()
            .public_key()
            .to_prefixed_hex();
        let pk2 = MeshIdentitySecret::generate()
            .unwrap()
            .public_key()
            .to_prefixed_hex();
        let mk = |id: &str, peer_id: &str, peer_pk: &str, prio: u32| HaMeshConfig {
            enabled: true,
            cluster_id: "two-node".to_owned(),
            node_id: id.to_owned(),
            role: HaNodeRole::Producer,
            listen: "127.0.0.1:0".to_owned(),
            identity_key_file: tmp.path().join(format!("{id}.key")),
            state_file: tmp.path().join(format!("{id}.dat")),
            safety_mirror_file: None,
            priority: prio,
            heartbeat_interval_ms: 100,
            lease_ttl_ms: 600,
            election_timeout_ms: 800,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 100,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            peers: vec![HaMeshPeerConfig {
                id: peer_id.to_owned(),
                address: "127.0.0.1:0".to_owned(),
                public_key: peer_pk.to_owned(),
                role: HaNodeRole::Producer,
            }],
        };

        let c1 = mk("p1", "p2", &pk2, 10);
        let c2 = mk("p2", "p1", &pk1, 20);
        let mut n1 = HaQuorumEngine::new(
            c1.clone(),
            HaFenceStore::open_for_test(c1.state_file),
            1_000,
        );
        let mut n2 = HaQuorumEngine::new(
            c2.clone(),
            HaFenceStore::open_for_test(c2.state_file),
            1_000,
        );

        // Partitioned from start: neither side can reach quorum=2 -> both stay Standby!
        for t in (1_000u64..=4_000).step_by(100) {
            let _ = n1.on_tick(t).unwrap();
            let _ = n2.on_tick(t).unwrap();
            assert_ne!(n1.state(), HaRoleState::Active);
            assert_ne!(n2.state(), HaRoleState::Active);
        }
    }

    #[test]
    fn fence_store_persists_crc_and_blocks_double_vote_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ha_state.dat");
        {
            let mut store = HaFenceStore::open_for_test(path.clone());
            store
                .persist(HaFenceState {
                    current_epoch: 7,
                    voted_for_epoch: 7,
                    voted_for_node: Some("prod-1".to_owned()),
                    last_known_leader: Some("prod-1".to_owned()),
                    last_fsi_seq: 42,
                })
                .unwrap();
        }
        // Reopen after simulated crash: epoch 7 vote for prod-1 is durable; voting for prod-2 in epoch 7 fails!
        let mut reloaded = HaFenceStore::open_for_test(path);
        assert_eq!(reloaded.state().current_epoch, 7);
        assert_eq!(reloaded.state().last_fsi_seq, 42);
        let err = reloaded.persist(HaFenceState {
            current_epoch: 7,
            voted_for_epoch: 7,
            voted_for_node: Some("prod-2".to_owned()),
            last_known_leader: Some("prod-2".to_owned()),
            last_fsi_seq: 42,
        });
        assert!(err.is_err());
    }
}
