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
//! - Send-time lease anchoring (PRR-067): a leader's signing deadline is
//!   `anchor + lease_ttl_ms - margin`, where `anchor` is the newest heartbeat *send* time
//!   (leader clock, echoed back verbatim) acknowledged by a quorum, or the `RequestVote` send
//!   time on promotion. Each follower that acknowledged it (or granted the vote) refuses to vote
//!   for any other candidate, itself included, for `lease_ttl_ms` after *processing* it, so the
//!   old lease always ends before a new leader can win, whatever the ACK delay. The margin
//!   covers clock-rate drift between hosts.
//! - `lease_ttl_ms` and `election_timeout_ms` must be identical on every mesh node. A voter
//!   promises only its own `lease_ttl_ms` (or a longer one it already saw the candidate
//!   advertise in a heartbeat): `RequestVote` carries no TTL, so a candidate whose
//!   `lease_ttl_ms` exceeds a voter's by more than its own safety margin gets a promotion lease
//!   that outlives that voter's promise. A follower that hears a longer leader TTL honours
//!   `max(local, leader)`, but that only narrows the gap; a non-zero
//!   `antelope_ha_peer_lease_ttl_mismatch` means the configuration is unsafe. To change
//!   `lease_ttl_ms` by `D` without stopping the cluster, first raise `lease_safety_margin_ms`
//!   by at least `D` on every node, then roll the new `lease_ttl_ms`, then restore the margin.
//! - Heartbeats are accepted only from the producer they name as leader; a coordinated
//!   `HandoffTransfer` only from the current leader at the current epoch.
//! - Replicated `safety.dat` bytes are merged only from the current leader at the current epoch
//!   (`FsiReplicate`, `HandoffTransfer`) or from a voter granting this node's own campaign
//!   (`VoteResponse`), and only after every record passed the wall-clock and ordering bounds
//!   (PRR-068). A refused `FsiReplicate` never raises the local epoch.
//! - The `fsi_seq` replication counter lives in memory and is persisted lazily with the next
//!   fence write (it only orders FSI ACKs within one epoch).
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_crypto::{BlsPublicKey, BlsSignature};
use antelope_finality::{FinalizerSafetyInfo, crc32_ieee};
use antelope_primitives::Checksum256;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::fsi_store::{FsiWallBounds, validate_inbound_safety_bytes};
use super::{
    FsiMergeRejectReason, HaClock, HaMeshConfig, HaNodeRole, HaPeerStatus, HaRejectCounters,
    HaRoleState, MAX_LEASE_TTL_MS, SystemWallClock,
};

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
    /// Number of successful durable writes since open (observability and tests).
    persist_count: u64,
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
            persist_count: 0,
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

    /// Number of successful durable writes since this store was opened.
    #[must_use]
    pub const fn persist_count(&self) -> u64 {
        self.persist_count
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
        self.persist_count = self.persist_count.saturating_add(1);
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

/// Largest raw signed block carried in a `ThresholdSignRequest` trailer: one mesh frame minus
/// room for the JSON header.
pub const MAX_COSIGN_BLOCK_TRAILER_BYTES: usize =
    super::transport::MAX_MESH_FRAME_BYTES - 64 * 1024;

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
    /// with embedded `proposed_fsi`.
    ///
    /// A cosigner accepts it only from the producer it recognises as leader of its current
    /// epoch and bounds the proposed timestamps by its own wall clock. A validating cosigner (a
    /// standby producer, PRR-068 Stage B) then cosigns only a block it validated itself and
    /// persists the safety record it derives from its own state; `proposed_fsi` is only
    /// cross-checked. A witness cannot validate and persists `proposed_fsi` (see `threshold.rs`
    /// for the resulting guarantee).
    ///
    /// With `has_block` the raw signed block travels in the frame's raw trailer
    /// (`raw_block`, never in the JSON header), so a standby that has not applied the block yet
    /// can validate it first. Older receivers ignore both the field and the trailer.
    ThresholdSignRequest {
        epoch: u64,
        request_id: u64,
        group_public_key: BlsPublicKey,
        block_id: Checksum256,
        finality_digest: Checksum256,
        strong: bool,
        proposed_fsi: FinalizerSafetyInfo,
        #[serde(default)]
        has_block: bool,
        #[serde(skip)]
        raw_block: Vec<u8>,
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
            Self::ThresholdSignRequest {
                epoch,
                request_id,
                group_public_key,
                block_id,
                finality_digest,
                strong,
                proposed_fsi,
                has_block,
                raw_block,
            } => {
                // A block too large for one frame is dropped from the request; a cosigner that
                // lacks it then waits for it through P2P instead.
                let with_block = *has_block
                    && !raw_block.is_empty()
                    && raw_block.len() <= MAX_COSIGN_BLOCK_TRAILER_BYTES;
                (
                    Self::ThresholdSignRequest {
                        epoch: *epoch,
                        request_id: *request_id,
                        group_public_key: *group_public_key,
                        block_id: *block_id,
                        finality_digest: *finality_digest,
                        strong: *strong,
                        proposed_fsi: proposed_fsi.clone(),
                        has_block: with_block,
                        raw_block: Vec::new(),
                    },
                    with_block.then_some(raw_block.as_slice()),
                )
            }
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
            Self::ThresholdSignRequest {
                has_block,
                raw_block,
                ..
            } => {
                if *has_block && !raw.is_empty() {
                    raw_block.extend_from_slice(raw);
                } else {
                    *has_block = false;
                }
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
    /// Local receipt time of the last granted ACK (status only, never a lease anchor).
    last_ack_ms: Option<u64>,
    /// Newest echoed heartbeat send time (leader clock) this peer acknowledged in the current
    /// term. Lease deadlines are anchored on these send times.
    last_ack_echo_ms: Option<u64>,
    last_rtt_ms: Option<u64>,
    last_fsi_seq: u64,
    /// `lease_ttl_ms` advertised in this peer's last accepted heartbeat.
    advertised_lease_ttl_ms: Option<u64>,
    /// Engine time of the last `lease_ttl_ms` mismatch warning (rate limit).
    lease_ttl_mismatch_warned_ms: Option<u64>,
    /// Engine time of the last refused-heartbeat warning (rate limit).
    heartbeat_refusal_warned_ms: Option<u64>,
    /// Engine time of the last refused-safety-bytes warning (rate limit).
    fsi_reject_warned_ms: Option<u64>,
}

impl PeerTracker {
    fn new(cfg: &super::HaMeshPeerConfig) -> Self {
        Self {
            id: cfg.id.clone(),
            address: cfg.address.clone(),
            role: cfg.role,
            connected: false,
            last_ack_ms: None,
            last_ack_echo_ms: None,
            last_rtt_ms: None,
            last_fsi_seq: 0,
            advertised_lease_ttl_ms: None,
            lease_ttl_mismatch_warned_ms: None,
            heartbeat_refusal_warned_ms: None,
            fsi_reject_warned_ms: None,
        }
    }
}

/// Minimum interval between two warnings of the same kind about the same peer.
const HA_PEER_WARN_INTERVAL_MS: u64 = 60_000;

/// Counters of heartbeats refused by the sender checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeartbeatRefusals {
    /// The heartbeat named a leader other than the authenticated sender.
    pub not_sender: u64,
    /// The sender is not a configured producer peer.
    pub not_producer: u64,
}

/// Deterministic Raft-lite epoch-fenced quorum engine (zero I/O, explicit timestamps).
pub struct HaQuorumEngine {
    config: HaMeshConfig,
    fence: HaFenceStore,
    state: HaRoleState,
    leader_id: Option<String>,
    peers: BTreeMap<String, PeerTracker>,
    /// Last time a valid leader heartbeat arrived, a vote was granted (or engine initialized).
    last_leader_contact_ms: u64,
    /// Lease length promised to the leader at `last_leader_contact_ms`:
    /// `max(local lease_ttl_ms, leader's advertised lease_ttl_ms)`.
    promised_lease_ttl_ms: u64,
    /// Start of the current Active term (the winning `RequestVote` send time). Echoes older
    /// than this belong to an earlier term and never renew the lease.
    active_since_ms: u64,
    /// Heartbeat send time anchoring the current signing deadline.
    lease_anchor_ms: u64,
    /// In-memory `fsi_seq` (seeded from `ha_state.dat`, persisted lazily with fence writes).
    fsi_seq: u64,
    heartbeat_refusals: HeartbeatRefusals,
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
    /// Wall clock (Unix ms) bounding inbound replicated vote timestamps (PRR-068).
    wall_clock: Arc<dyn HaClock>,
    /// Refused cosign / replicated-FSI counters shared with the service.
    rejects: Arc<HaRejectCounters>,
}

impl HaQuorumEngine {
    /// Initializes a new quorum engine in [`HaRoleState::Standby`] from persisted `ha_state.dat`.
    pub fn new(config: HaMeshConfig, fence: HaFenceStore, now_ms: u64) -> Self {
        let mut peers = BTreeMap::new();
        for p in &config.peers {
            peers.insert(p.id.clone(), PeerTracker::new(p));
        }
        let leader_id = fence.state().last_known_leader.clone();
        let fsi_seq = fence.state().last_fsi_seq;
        let promised_lease_ttl_ms = config.lease_ttl_ms;
        Self {
            config,
            fence,
            state: HaRoleState::Standby,
            leader_id,
            peers,
            last_leader_contact_ms: now_ms,
            promised_lease_ttl_ms,
            active_since_ms: 0,
            lease_anchor_ms: 0,
            fsi_seq,
            heartbeat_refusals: HeartbeatRefusals::default(),
            last_election_attempt_ms: 0,
            last_heartbeat_sent_ms: 0,
            signing_deadline_ms: 0,
            votes_received: BTreeSet::new(),
            pending_handoff_target: None,
            handoff_target_epoch: None,
            local_head_block_num: 0,
            local_head_age_ms: 0,
            wall_clock: Arc::new(SystemWallClock),
            rejects: Arc::default(),
        }
    }

    /// Replaces the wall clock (Unix ms) used to bound inbound replicated vote timestamps.
    pub fn set_wall_clock(&mut self, wall_clock: Arc<dyn HaClock>) {
        self.wall_clock = wall_clock;
    }

    /// Shares `rejects` as this engine's refusal counters.
    pub fn set_reject_counters(&mut self, rejects: Arc<HaRejectCounters>) {
        self.rejects = rejects;
    }

    /// Refused cosign / replicated-FSI counters.
    #[must_use]
    pub const fn reject_counters(&self) -> &Arc<HaRejectCounters> {
        &self.rejects
    }

    /// Whether `peer_id` is a configured producer (eligible to lead).
    #[must_use]
    pub fn peer_can_lead(&self, peer_id: &str) -> bool {
        self.peers.get(peer_id).is_some_and(|p| p.role.can_lead())
    }

    /// Whether `from_peer` is the producer this node recognises as the current leader.
    #[must_use]
    pub fn is_current_leader(&self, from_peer: &str) -> bool {
        self.leader_id.as_deref() == Some(from_peer) && self.peer_can_lead(from_peer)
    }

    /// Counts and (rate-limited per peer) logs one refused replicated `safety.dat` frame.
    fn record_fsi_reject(
        &mut self,
        from_peer: &str,
        frame: &'static str,
        reason: FsiMergeRejectReason,
        detail: &str,
        now_ms: u64,
    ) {
        self.rejects.record_fsi_merge(reason);
        let warn_now = self.peers.get_mut(from_peer).is_none_or(|p| {
            let due = p
                .fsi_reject_warned_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= HA_PEER_WARN_INTERVAL_MS);
            if due {
                p.fsi_reject_warned_ms = Some(now_ms);
            }
            due
        });
        if warn_now {
            tracing::warn!(
                target: "ha_mesh",
                from_peer,
                frame,
                reason = reason.as_str(),
                detail,
                "refused replicated [ha_mesh] safety.dat bytes"
            );
        }
    }

    /// Checks inbound replicated `safety.dat` bytes against the wall-clock and ordering bounds,
    /// counting and logging a refusal.
    fn check_inbound_safety_bytes(
        &mut self,
        from_peer: &str,
        frame: &'static str,
        bytes: &[u8],
        now_ms: u64,
    ) -> bool {
        let bounds = FsiWallBounds {
            timing: self.config.chain_timing,
            wall_now_ms: self.wall_clock.now_ms(),
            max_future_ms: self.config.max_future_vote_ms,
        };
        match validate_inbound_safety_bytes(bytes, &bounds) {
            Ok(()) => true,
            Err(violation) => {
                let detail = match violation.skew_ahead_ms() {
                    Some(skew) => format!("{violation} (observed skew {skew} ms)"),
                    None => violation.to_string(),
                };
                self.record_fsi_reject(from_peer, frame, violation.merge_reason(), &detail, now_ms);
                false
            }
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
    pub const fn fsi_seq(&self) -> u64 {
        self.fsi_seq
    }

    /// Number of durable `ha_state.dat` writes since start.
    #[must_use]
    pub const fn fence_persist_count(&self) -> u64 {
        self.fence.persist_count()
    }

    /// Heartbeats refused by the sender checks since start.
    #[must_use]
    pub const fn heartbeat_refusals(&self) -> HeartbeatRefusals {
        self.heartbeat_refusals
    }

    /// Age of the heartbeat send time anchoring the current lease (`None` unless Active or
    /// Draining).
    #[must_use]
    pub fn lease_anchor_age_ms(&self, now_ms: u64) -> Option<u64> {
        matches!(self.state, HaRoleState::Active | HaRoleState::Draining)
            .then(|| now_ms.saturating_sub(self.lease_anchor_ms))
    }

    /// Highest last round-trip time across connected peers.
    #[must_use]
    pub fn max_peer_rtt_ms(&self) -> u64 {
        self.peers
            .values()
            .filter(|p| p.connected)
            .filter_map(|p| p.last_rtt_ms)
            .max()
            .unwrap_or(0)
    }

    /// Number of connected peers whose last advertised `lease_ttl_ms` differs from the local
    /// value. Disconnected peers are not counted, so the gauge clears once a misconfigured peer
    /// is restarted with a fixed value (its stale advertisement is still kept for the vote
    /// promise, which is the conservative choice).
    #[must_use]
    pub fn peer_lease_ttl_mismatches(&self) -> u64 {
        self.peers
            .values()
            .filter(|p| p.connected)
            .filter(|p| {
                p.advertised_lease_ttl_ms
                    .is_some_and(|ttl| ttl != self.config.lease_ttl_ms)
            })
            .count() as u64
    }

    /// Durably writes `next`, carrying the in-memory `fsi_seq` along (lazy persistence).
    fn persist_fence(&mut self, mut next: HaFenceState) -> Result<()> {
        next.last_fsi_seq = next.last_fsi_seq.max(self.fsi_seq);
        self.fence.persist(next)
    }

    /// Current known cluster leader node ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<&str> {
        self.leader_id.as_deref()
    }

    /// Active signing lease deadline on the service clock (`0` when not Active).
    #[must_use]
    pub const fn signing_deadline_ms(&self) -> u64 {
        self.signing_deadline_ms
    }

    /// Pending handoff target if currently draining.
    #[must_use]
    pub fn pending_handoff_target(&self) -> Option<&str> {
        self.pending_handoff_target.as_deref()
    }

    /// Advances the in-memory `fsi_seq` monotonically.
    ///
    /// No disk write: `fsi_seq` only pairs FSI ACKs with their request inside one epoch (vote
    /// grants and election eligibility ignore it), and a restarted node must win a new epoch
    /// before it can lead again. It is persisted with the next fence write.
    pub fn record_local_fsi_seq(&mut self, seq: u64) -> u64 {
        self.fsi_seq = self.fsi_seq.max(seq);
        self.fsi_seq
    }

    /// Allocates the next monotonic `fsi_seq` for an outgoing `FsiReplicate` (in memory).
    pub fn next_fsi_seq(&mut self) -> u64 {
        let next = self.fsi_seq.saturating_add(1);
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
                advertised_lease_ttl_ms: p.advertised_lease_ttl_ms,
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
            lease_safety_margin_ms: self.config.effective_lease_safety_margin_ms(),
            lease_anchor_age_ms: self.lease_anchor_age_ms(now_ms),
            heartbeats_refused: self
                .heartbeat_refusals
                .not_sender
                .saturating_add(self.heartbeat_refusals.not_producer),
            // Filled by the service, which owns the threshold share.
            threshold_compromise_tolerant: false,
            threshold_validating_cosigner: false,
            threshold_crash_tolerance: None,
            cosign_requests_rejected: self.rejects.cosign_counts().iter().sum(),
            fsi_merges_rejected: self.rejects.fsi_merge_counts().iter().sum(),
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
        let fsi_seq = self.next_fsi_seq();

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
                // A self-vote is a vote too: never campaign while the promise this node made to
                // the current leader (`promised_lease_ttl_ms` from the last heartbeat or grant)
                // is still live, even when that leader advertised a longer lease than ours.
                let effective_timeout = if is_handoff {
                    0
                } else {
                    self.config
                        .election_timeout_ms
                        .saturating_add(priority_backoff_ms)
                        .max(self.promised_lease_ttl_ms)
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
        self.persist_fence(st)?;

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

    /// Re-anchors the signing lease on the newest heartbeat send time that a quorum (self plus
    /// `quorum_size - 1` peers) has acknowledged in this term:
    /// `deadline = anchor + lease_ttl_ms - effective_lease_safety_margin_ms()`.
    fn maybe_renew_lease(&mut self, epoch: u64, events: &mut Vec<QuorumEvent>) {
        let needed = self.config.quorum_size().saturating_sub(1);
        if needed == 0 {
            return;
        }
        let active_since = self.active_since_ms;
        let mut echoes: Vec<u64> = self
            .peers
            .values()
            .filter_map(|p| p.last_ack_echo_ms)
            .filter(|&e| e >= active_since)
            .collect();
        if echoes.len() < needed {
            return;
        }
        echoes.sort_unstable_by(|a, b| b.cmp(a));
        let anchor = echoes[needed - 1];
        let new_deadline = anchor.saturating_add(self.config.signing_lease_window_ms());
        if new_deadline > self.signing_deadline_ms {
            self.signing_deadline_ms = new_deadline;
            self.lease_anchor_ms = anchor;
            events.push(QuorumEvent::LeaseRenewed {
                epoch,
                signing_deadline_ms: new_deadline,
            });
        }
    }

    /// Handles an authenticated message received from `from_peer`.
    ///
    /// `local_safety_bytes` supplies this node's latest CRC-32-verified `safety.dat` bytes
    /// (empty if none persisted yet) so vote grants carry up-to-date watermarks to a new leader.
    /// The `[ha_mesh]` service passes an empty vector and fills the bytes of a granted
    /// `VoteResponse` only after the returned events (a step-down revoking the signing gate)
    /// were processed, so the grant cannot miss a vote signed while this call ran.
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
                lease_ttl_ms,
                sent_at_ms,
                ..
            } => {
                let cur = self.current_epoch();
                // Only the authenticated producer that the heartbeat names as leader may renew
                // a lease. A witness or another producer relaying (or forging) a heartbeat for
                // someone else is refused and never resets the follower's promise.
                let refusal = if leader_id != from_peer {
                    self.heartbeat_refusals.not_sender =
                        self.heartbeat_refusals.not_sender.saturating_add(1);
                    Some("not_sender")
                } else if !self.peers.get(from_peer).is_some_and(|p| p.role.can_lead()) {
                    self.heartbeat_refusals.not_producer =
                        self.heartbeat_refusals.not_producer.saturating_add(1);
                    Some("not_producer")
                } else {
                    None
                };
                if let Some(reason) = refusal {
                    // Rate-limited per peer: a misconfigured peer sends one every heartbeat
                    // interval; the refusal counters carry the volume.
                    let warn_now = self.peers.get_mut(from_peer).is_none_or(|p| {
                        let due = p
                            .heartbeat_refusal_warned_ms
                            .is_none_or(|t| now_ms.saturating_sub(t) >= HA_PEER_WARN_INTERVAL_MS);
                        if due {
                            p.heartbeat_refusal_warned_ms = Some(now_ms);
                        }
                        due
                    });
                    if warn_now {
                        tracing::warn!(
                            target: "ha_mesh",
                            from_peer,
                            claimed_leader = %leader_id,
                            epoch,
                            reason,
                            "refused [ha_mesh] heartbeat: sender is not the producer it names as leader"
                        );
                    }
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
                if let Some(p) = self.peers.get_mut(from_peer) {
                    p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                }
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
                    self.persist_fence(st)?;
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
                // Honour the longer of the local and the leader's lease. This narrows, but does
                // not close, the gap a mismatched configuration opens: voters promise only
                // their own `lease_ttl_ms` on a vote grant (`RequestVote` carries no TTL), so
                // every mesh node must run the same `lease_ttl_ms` (see the module docs).
                // The advertised value is peer-controlled: it is capped at the largest value
                // `validate()` accepts, so one misconfigured producer cannot block all votes
                // for an unbounded time.
                let local_ttl = self.config.lease_ttl_ms;
                let honoured_ttl = lease_ttl_ms.min(MAX_LEASE_TTL_MS);
                self.promised_lease_ttl_ms = local_ttl.max(honoured_ttl);
                if let Some(p) = self.peers.get_mut(from_peer) {
                    p.advertised_lease_ttl_ms = Some(lease_ttl_ms);
                    if lease_ttl_ms != local_ttl
                        && p.lease_ttl_mismatch_warned_ms
                            .is_none_or(|t| now_ms.saturating_sub(t) >= HA_PEER_WARN_INTERVAL_MS)
                    {
                        p.lease_ttl_mismatch_warned_ms = Some(now_ms);
                        tracing::warn!(
                            target: "ha_mesh",
                            leader = from_peer,
                            leader_lease_ttl_ms = lease_ttl_ms,
                            local_lease_ttl_ms = local_ttl,
                            honoured_lease_ttl_ms = self.promised_lease_ttl_ms,
                            "[ha_mesh] leader's lease_ttl_ms differs from the local value; unsafe configuration: every mesh node must use one lease_ttl_ms"
                        );
                    }
                }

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
                    self.persist_fence(st)?;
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
                    // The echo is this leader's own clock reading at heartbeat send time. A
                    // value from the future or from before this term cannot anchor the lease.
                    let echo_valid =
                        echo_sent_at_ms <= now_ms && echo_sent_at_ms >= self.active_since_ms;
                    if let Some(p) = self.peers.get_mut(from_peer) {
                        p.last_ack_ms = Some(now_ms);
                        p.last_fsi_seq = p.last_fsi_seq.max(fsi_seq);
                        if echo_valid {
                            p.last_rtt_ms = Some(now_ms.saturating_sub(echo_sent_at_ms));
                            p.last_ack_echo_ms = Some(
                                p.last_ack_echo_ms
                                    .map_or(echo_sent_at_ms, |old| old.max(echo_sent_at_ms)),
                            );
                        }
                    }
                    if echo_valid {
                        self.maybe_renew_lease(epoch, &mut events);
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
                // The promise made to the current leader (last heartbeat processed, or last
                // vote granted) lasts `promised_lease_ttl_ms` from that moment.
                let active_lease_alive = !handoff_override
                    && self.leader_id.is_some()
                    && self.leader_id.as_deref() != Some(candidate_id.as_str())
                    && now_ms.saturating_sub(self.last_leader_contact_ms)
                        < self.promised_lease_ttl_ms;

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
                    self.persist_fence(st)?;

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
                    // A grant is a promise to the candidate: no other candidate gets a vote for
                    // a full lease from now, so an older leader cannot win a higher epoch from
                    // this voter before the new leader's first heartbeat arrives.
                    // The promise covers the candidate's own lease when it advertised a longer
                    // one in an earlier heartbeat; `RequestVote` itself carries no TTL, which is
                    // why every node must run the same `lease_ttl_ms`.
                    let candidate_ttl = self
                        .peers
                        .get(&candidate_id)
                        .and_then(|p| p.advertised_lease_ttl_ms)
                        .unwrap_or(0)
                        .min(MAX_LEASE_TTL_MS);
                    self.leader_id = Some(candidate_id.clone());
                    self.last_leader_contact_ms = now_ms;
                    self.promised_lease_ttl_ms = self.config.lease_ttl_ms.max(candidate_ttl);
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
                    self.persist_fence(st)?;
                    self.state = HaRoleState::Standby;
                    self.votes_received.clear();
                    return Ok((actions, events));
                }

                if !safety_bytes.is_empty() {
                    // Only a grant for this node's own campaign in the current epoch carries
                    // watermarks it must absorb; anything else is unsolicited.
                    let own_campaign = vote_granted
                        && epoch == self.current_epoch()
                        && self.fence.state().voted_for_epoch == epoch
                        && self.fence.state().voted_for_node.as_deref()
                            == Some(self.config.node_id.as_str());
                    if !own_campaign {
                        self.record_fsi_reject(
                            from_peer,
                            "vote_response",
                            FsiMergeRejectReason::NonLeader,
                            "safety bytes in a vote response that is not a grant for this node's current campaign",
                            now_ms,
                        );
                        return Ok((actions, events));
                    }
                    // A grant whose watermarks cannot be absorbed is not counted: becoming
                    // leader without them could let this node vote against a vote the voter
                    // already signed with the same key.
                    if !self.check_inbound_safety_bytes(
                        from_peer,
                        "vote_response",
                        &safety_bytes,
                        now_ms,
                    ) {
                        return Ok((actions, events));
                    }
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
                        // Promoted to Active leader. Every voter promised its lease no earlier
                        // than it received our RequestVote, so the deadline is anchored on the
                        // RequestVote send time, never on the (later) vote receipt time.
                        // Each voter promised only its own `lease_ttl_ms` (or a longer TTL it
                        // saw us advertise), so this is safe only while our `lease_ttl_ms`
                        // minus our safety margin does not exceed any voter's `lease_ttl_ms`:
                        // the reason every mesh node must run the same `lease_ttl_ms`.
                        let anchor = self.last_election_attempt_ms;
                        let signing_deadline_ms =
                            anchor.saturating_add(self.config.signing_lease_window_ms());
                        self.active_since_ms = anchor;
                        self.lease_anchor_ms = anchor;
                        for p in self.peers.values_mut() {
                            p.last_ack_echo_ms = None;
                        }
                        self.state = HaRoleState::Active;
                        self.leader_id = Some(self.config.node_id.clone());
                        self.signing_deadline_ms = signing_deadline_ms;
                        self.last_heartbeat_sent_ms = now_ms;
                        let mut st = self.fence.state().clone();
                        st.last_known_leader = Some(self.config.node_id.clone());
                        self.persist_fence(st)?;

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
                // PRR-068: merge only the current leader's replication of the current epoch.
                // A higher epoch is never adopted from this frame (a new leader announces itself
                // with a heartbeat first), so a peer cannot raise the epoch or push watermarks
                // by replicating.
                let refusal = if epoch != cur {
                    self.record_fsi_reject(
                        from_peer,
                        "fsi_replicate",
                        FsiMergeRejectReason::Epoch,
                        &format!("frame epoch {epoch} != local epoch {cur}"),
                        now_ms,
                    );
                    true
                } else if !self.is_current_leader(from_peer) {
                    self.record_fsi_reject(
                        from_peer,
                        "fsi_replicate",
                        FsiMergeRejectReason::NonLeader,
                        &format!("sender is not the current leader {:?}", self.leader_id),
                        now_ms,
                    );
                    true
                } else {
                    !self.check_inbound_safety_bytes(
                        from_peer,
                        "fsi_replicate",
                        &safety_bytes,
                        now_ms,
                    )
                };
                if refusal {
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
                self.record_local_fsi_seq(fsi_seq);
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
                    self.persist_fence(st)?;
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
                from_epoch,
                next_epoch,
                from_leader,
                target_id,
                fsi_seq,
                safety_bytes,
            } => {
                // Only the current leader of the current epoch may hand its lease over: the
                // handoff election skips every voter's lease check (`handoff_override`).
                let sender_is_leader = from_leader == from_peer
                    && self.leader_id.as_deref() == Some(from_peer)
                    && from_epoch == self.current_epoch()
                    && self.peers.get(from_peer).is_some_and(|p| p.role.can_lead());
                if !sender_is_leader {
                    tracing::warn!(
                        target: "ha_mesh",
                        from_peer,
                        from_leader = %from_leader,
                        from_epoch,
                        current_epoch = self.current_epoch(),
                        known_leader = ?self.leader_id,
                        "refused [ha_mesh] HandoffTransfer: sender is not the current leader"
                    );
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::HandoffAck {
                            next_epoch,
                            target_id: self.config.node_id.clone(),
                            accepted: false,
                            reason: Some(
                                "handoff sender is not the current leader of this epoch".to_owned(),
                            ),
                        },
                    });
                    return Ok((actions, events));
                }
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

                // The handoff leader's final safety.dat must pass the bounds: campaigning without
                // it could let this node vote against the old leader's last votes.
                if !self.check_inbound_safety_bytes(
                    from_peer,
                    "handoff_transfer",
                    &safety_bytes,
                    now_ms,
                ) {
                    actions.push(QuorumAction::SendTo {
                        peer_id: from_peer.to_owned(),
                        msg: HaWireMessage::HandoffAck {
                            next_epoch,
                            target_id: self.config.node_id.clone(),
                            accepted: false,
                            reason: Some(
                                "handoff safety.dat failed the wall-clock or ordering bounds"
                                    .to_owned(),
                            ),
                        },
                    });
                    return Ok((actions, events));
                }

                // Merge the handoff leader's final safety.dat BEFORE campaigning!
                if !safety_bytes.is_empty() {
                    self.record_local_fsi_seq(fsi_seq);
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

    fn sign_request(raw_block: Vec<u8>) -> HaWireMessage {
        let br = antelope_finality::BlockRef::new(
            Checksum256::from_bytes([3; 32]),
            antelope_primitives::BlockSlot::new(42),
            Checksum256::from_bytes([4; 32]),
            1,
            0,
        );
        HaWireMessage::ThresholdSignRequest {
            epoch: 2,
            request_id: 9,
            group_public_key: antelope_crypto::bls_public_key_from_secret(&[7u8; 32]).unwrap(),
            block_id: br.block_id,
            finality_digest: br.finality_digest,
            strong: true,
            proposed_fsi: FinalizerSafetyInfo {
                last_vote: Some(br.clone()),
                lock: Some(br),
                other_branch_latest_time: antelope_primitives::BlockSlot::ZERO,
            },
            has_block: !raw_block.is_empty(),
            raw_block,
        }
    }

    /// PRR-068 Stage B: the raw block rides in the frame trailer (never base64 in the JSON
    /// header), round-trips exactly, and a request without it still decodes as before.
    #[test]
    fn threshold_sign_request_carries_raw_block_in_trailer() {
        let raw = vec![0xA5u8; 3_000];
        let msg = sign_request(raw.clone());
        let bytes = msg.encode().unwrap();
        let hdr_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let raw_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        assert_eq!(raw_len, raw.len(), "block sent as the raw trailer");
        assert!(hdr_len < 2_000, "block not embedded in the JSON header");
        let header: serde_json::Value = serde_json::from_slice(&bytes[8..8 + hdr_len]).unwrap();
        assert_eq!(header["has_block"], serde_json::json!(true));
        assert!(header.get("raw_block").is_none());
        assert_eq!(HaWireMessage::decode(&bytes).unwrap(), msg);

        // A request without the block (and one from a sender that predates the field) decodes
        // with `has_block = false` and no trailer.
        let plain = sign_request(Vec::new());
        let bytes = plain.encode().unwrap();
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 0);
        assert_eq!(HaWireMessage::decode(&bytes).unwrap(), plain);
        let mut legacy: serde_json::Value = serde_json::from_slice(&bytes[8..]).unwrap();
        legacy.as_object_mut().unwrap().remove("has_block");
        let legacy_hdr = serde_json::to_vec(&legacy).unwrap();
        let mut legacy_frame = (legacy_hdr.len() as u32).to_le_bytes().to_vec();
        legacy_frame.extend_from_slice(&0u32.to_le_bytes());
        legacy_frame.extend_from_slice(&legacy_hdr);
        assert_eq!(HaWireMessage::decode(&legacy_frame).unwrap(), plain);
    }

    /// A block larger than one mesh frame is dropped from the request instead of making the
    /// whole request unsendable.
    #[test]
    fn threshold_sign_request_drops_oversized_block() {
        let msg = sign_request(vec![1u8; MAX_COSIGN_BLOCK_TRAILER_BYTES + 1]);
        let bytes = msg.encode().unwrap();
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 0);
        match HaWireMessage::decode(&bytes).unwrap() {
            HaWireMessage::ThresholdSignRequest {
                has_block,
                raw_block,
                ..
            } => {
                assert!(!has_block);
                assert!(raw_block.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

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
                lease_safety_margin_ms: None,
                max_clock_drift_ppm: 1_000,
                fsi_sync_mode: FsiSyncMode::Quorum,
                fsi_sync_timeout_ms: 100,
                max_head_lag_ms: 5_000,
                allow_non_durable_state: true,
                threshold_bls_share_file: None,
                threshold_sign_timeout_ms: 120,
                threshold_cosign_wait_ms: None,
                chain_timing: None,
                max_future_vote_ms: 5_000,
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
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 100,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: None,
            threshold_sign_timeout_ms: 120,
            threshold_cosign_wait_ms: None,
            chain_timing: None,
            max_future_vote_ms: 5_000,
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

    // ---- PRR-067 lease-safety regressions -------------------------------------------------

    const P1: usize = 0;
    const P2: usize = 1;
    const W: usize = 2;

    /// Three engines (`prod-1`, `prod-2`, `witness-1`) created at t=0 with every peer marked
    /// connected. Messages are delivered by hand so each test controls the timing exactly.
    fn three_engines(dir: &Path) -> Vec<HaQuorumEngine> {
        make_3node_configs(dir)
            .into_iter()
            .map(|c| {
                c.validate().unwrap();
                let fence = HaFenceStore::open_for_test(c.state_file.clone());
                let mut eng = HaQuorumEngine::new(c, fence, 0);
                for pid in ["prod-1", "prod-2", "witness-1"] {
                    eng.set_peer_connected(pid, true);
                }
                eng
            })
            .collect()
    }

    fn heartbeat(epoch: u64, leader: &str, lease_ttl_ms: u64, sent_at_ms: u64) -> HaWireMessage {
        HaWireMessage::Heartbeat {
            epoch,
            leader_id: leader.to_owned(),
            head_block_num: 0,
            head_age_ms: 0,
            fsi_seq: 0,
            lease_ttl_ms,
            sent_at_ms,
        }
    }

    fn request_vote(epoch: u64, candidate: &str) -> HaWireMessage {
        HaWireMessage::RequestVote {
            epoch,
            candidate_id: candidate.to_owned(),
            priority: 10,
            head_block_num: 0,
            head_age_ms: 0,
            fsi_seq: 0,
            handoff_override: false,
        }
    }

    fn granted_vote(epoch: u64, voter: &str) -> HaWireMessage {
        HaWireMessage::VoteResponse {
            epoch,
            voter_id: voter.to_owned(),
            vote_granted: true,
            current_epoch: epoch,
            fsi_seq: 0,
            safety_bytes: Vec::new(),
        }
    }

    fn ack(epoch: u64, peer: &str, echo_sent_at_ms: u64) -> HaWireMessage {
        HaWireMessage::HeartbeatAck {
            epoch,
            peer_id: peer.to_owned(),
            granted: true,
            current_epoch: epoch,
            fsi_seq: 0,
            echo_sent_at_ms,
        }
    }

    fn vote_granted(actions: &[QuorumAction]) -> Option<bool> {
        actions.iter().find_map(|a| match a {
            QuorumAction::SendTo {
                msg: HaWireMessage::VoteResponse { vote_granted, .. },
                ..
            } => Some(*vote_granted),
            _ => None,
        })
    }

    fn ack_granted(actions: &[QuorumAction]) -> Option<bool> {
        actions.iter().find_map(|a| match a {
            QuorumAction::SendTo {
                msg: HaWireMessage::HeartbeatAck { granted, .. },
                ..
            } => Some(*granted),
            _ => None,
        })
    }

    /// `prod-1` campaigns at `t` (its timeout `800 + 2*10` has expired since t=0) and wins with
    /// the witness vote delivered at `vote_at`.
    fn elect_p1(nodes: &mut [HaQuorumEngine], t: u64, vote_at: u64) {
        let (acts, _) = nodes[P1].on_tick(t).unwrap();
        assert!(
            acts.iter().any(|a| matches!(
                a,
                QuorumAction::Broadcast(HaWireMessage::RequestVote { epoch: 1, .. })
            )),
            "prod-1 must campaign at t={t}"
        );
        let (_, events) = nodes[P1]
            .on_message(
                "witness-1",
                granted_vote(1, "witness-1"),
                vote_at,
                Vec::new(),
            )
            .unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, QuorumEvent::BecameActive { epoch: 1, .. }))
        );
        assert_eq!(nodes[P1].state(), HaRoleState::Active);
    }

    #[test]
    fn lease_window_subtracts_heartbeat_margin_and_twice_the_clock_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = make_3node_configs(tmp.path())[0].clone();
        // hb 100, ttl 600, 1000 ppm: margin = 100 + ceil(2 * 600 * 1000 / 1e6) = 102.
        assert_eq!(cfg.effective_lease_safety_margin_ms(), 102);
        assert_eq!(cfg.signing_lease_window_ms(), 498);
        cfg.lease_safety_margin_ms = Some(40);
        cfg.max_clock_drift_ppm = 0;
        assert_eq!(cfg.signing_lease_window_ms(), 560);
        cfg.validate().unwrap();
        // The window must stay longer than one heartbeat interval.
        cfg.lease_safety_margin_ms = Some(500);
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("safety margin")
        );
        cfg.lease_safety_margin_ms = None;
        cfg.max_clock_drift_ppm = 200_000;
        assert!(cfg.validate().is_err());
        // The minimum legal lease (3 heartbeats) still validates with the default margin.
        cfg.max_clock_drift_ppm = 1_000;
        cfg.lease_ttl_ms = 300;
        cfg.election_timeout_ms = 400;
        cfg.validate().unwrap();
    }

    #[test]
    fn became_active_deadline_anchored_on_request_vote_send_time() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        let window = nodes[P1].config().signing_lease_window_ms();
        // RequestVote sent at 1000, the deciding vote only arrives at 1250.
        elect_p1(&mut nodes, 1_000, 1_250);
        assert_eq!(
            nodes[P1].signing_deadline_ms(),
            1_000 + window,
            "the lease starts when the voters could first have promised it (RequestVote send)"
        );
    }

    #[test]
    fn lease_deadline_anchored_on_heartbeat_send_time_not_ack_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        let ttl = nodes[P1].config().lease_ttl_ms;
        let margin = nodes[P1].config().effective_lease_safety_margin_ms();
        elect_p1(&mut nodes, 1_000, 1_000);

        // Heartbeat sent at 1100; the witness ACK (echoing 1100) is delivered at 1400.
        let (acts, _) = nodes[P1].on_tick(1_100).unwrap();
        assert!(acts.iter().any(|a| matches!(
            a,
            QuorumAction::Broadcast(HaWireMessage::Heartbeat {
                sent_at_ms: 1_100,
                ..
            })
        )));
        let (_, events) = nodes[P1]
            .on_message("witness-1", ack(1, "witness-1", 1_100), 1_400, Vec::new())
            .unwrap();
        assert_eq!(nodes[P1].signing_deadline_ms(), 1_100 + ttl - margin);
        assert!(events.contains(&QuorumEvent::LeaseRenewed {
            epoch: 1,
            signing_deadline_ms: 1_100 + ttl - margin,
        }));
        assert_eq!(nodes[P1].lease_anchor_age_ms(1_400), Some(300));

        // Echoes from the future or from before this term never anchor the lease.
        let before = nodes[P1].signing_deadline_ms();
        nodes[P1]
            .on_message("prod-2", ack(1, "prod-2", 9_999), 1_450, Vec::new())
            .unwrap();
        nodes[P1]
            .on_message("prod-2", ack(1, "prod-2", 900), 1_450, Vec::new())
            .unwrap();
        assert_eq!(nodes[P1].signing_deadline_ms(), before);
    }

    #[test]
    fn delayed_ack_never_extends_lease_past_follower_promise() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        elect_p1(&mut nodes, 1_000, 1_000);
        // The witness grant made its promise at 1000; prod-2 is partitioned from prod-1.
        nodes[W]
            .on_message("prod-1", request_vote(1, "prod-1"), 1_000, Vec::new())
            .unwrap();

        // r = 1100: prod-1's heartbeat reaches the witness at once, but the ACK takes 300 ms.
        let r = 1_100;
        let (acts, _) = nodes[W]
            .on_message("prod-1", heartbeat(1, "prod-1", 600, r), r, Vec::new())
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        nodes[P1]
            .on_message("witness-1", ack(1, "witness-1", r), r + 300, Vec::new())
            .unwrap();

        // The witness promise ends at r + ttl; one millisecond earlier it still refuses.
        let ttl = nodes[W].config().lease_ttl_ms;
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(2, "prod-2"), r + ttl - 1, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(false));
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(2, "prod-2"), r + ttl, Vec::new())
            .unwrap();
        assert_eq!(
            vote_granted(&acts),
            Some(true),
            "witness grants prod-2 at r + ttl"
        );

        // The old leader's lease must already have ended (it was 1400 + 500 before PRR-067).
        let margin = nodes[P1].config().effective_lease_safety_margin_ms();
        assert!(
            nodes[P1].signing_deadline_ms() <= r + ttl - margin,
            "deadline {} outlives the follower promise",
            nodes[P1].signing_deadline_ms()
        );
        let (_, events) = nodes[P1].on_tick(r + ttl).unwrap();
        assert!(events.iter().any(|e| matches!(
            e,
            QuorumEvent::SteppedDown {
                new_state: HaRoleState::Fenced,
                ..
            }
        )));
    }

    #[test]
    fn vote_grant_sets_leader_so_old_leader_cannot_reelect_within_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // The witness follows prod-1 at epoch 1.
        nodes[W]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        // After the promise expired, prod-2 wins the witness vote for epoch 2.
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(2, "prod-2"), 1_600, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(true));
        assert_eq!(nodes[W].leader_id(), Some("prod-2"));

        // Before prod-2's first heartbeat, the old leader asks for epoch 3: refused, because
        // the grant is itself a promise to prod-2 (granted before PRR-067).
        let (acts, _) = nodes[W]
            .on_message("prod-1", request_vote(3, "prod-1"), 1_700, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(false));
        assert_eq!(nodes[W].current_epoch(), 2);
        // A full lease after the grant, the witness may vote again.
        let (acts, _) = nodes[W]
            .on_message("prod-1", request_vote(3, "prod-1"), 2_200, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(true));
    }

    #[test]
    fn heartbeat_leader_id_must_match_sender() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // A witness relaying (or forging) a heartbeat that names prod-1 is refused.
        let (acts, events) = nodes[P2]
            .on_message(
                "witness-1",
                heartbeat(5, "prod-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(false));
        assert!(events.is_empty());
        assert_eq!(nodes[P2].leader_id(), None);
        assert_eq!(
            nodes[P2].current_epoch(),
            0,
            "a refused heartbeat changes nothing"
        );
        // ... and so is a witness naming itself: witnesses can never lead.
        let (acts, _) = nodes[P2]
            .on_message(
                "witness-1",
                heartbeat(5, "witness-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(false));
        assert_eq!(
            nodes[P2].heartbeat_refusals(),
            HeartbeatRefusals {
                not_sender: 1,
                not_producer: 1,
            }
        );
        // The refused heartbeats never started a promise: prod-2 still campaigns on time.
        let (acts, _) = nodes[P2].on_tick(1_000).unwrap();
        assert!(acts.iter().any(|a| matches!(
            a,
            QuorumAction::Broadcast(HaWireMessage::RequestVote { .. })
        )));
        // The real leader's heartbeat is accepted.
        let (acts, _) = nodes[W]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        assert_eq!(nodes[W].leader_id(), Some("prod-1"));
    }

    #[test]
    fn self_voted_candidate_accepts_same_epoch_winner_heartbeat() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // prod-1 self-votes in epoch 1 ...
        nodes[P1].on_tick(1_000).unwrap();
        assert_eq!(nodes[P1].state(), HaRoleState::Candidate);
        assert_eq!(nodes[P1].current_epoch(), 1);
        // ... but prod-2 won epoch 1 (split vote): prod-1 must follow it.
        let (acts, events) = nodes[P1]
            .on_message(
                "prod-2",
                heartbeat(1, "prod-2", 600, 1_050),
                1_050,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        assert_eq!(nodes[P1].state(), HaRoleState::Standby);
        assert_eq!(nodes[P1].leader_id(), Some("prod-2"));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, QuorumEvent::SteppedDown { epoch: 1, .. }))
        );
    }

    #[test]
    fn follower_honours_longer_of_local_and_leader_lease_ttl() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        assert_eq!(nodes[W].config().lease_ttl_ms, 600);
        // The leader runs a longer lease (a mismatched, unsafe configuration): still ACKed,
        // counted, and the longer promise is honoured.
        let (acts, _) = nodes[W]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 900, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        assert_eq!(nodes[W].peer_lease_ttl_mismatches(), 1);
        let status = nodes[W].status(1_000, false);
        let p1 = status.peers.iter().find(|p| p.id == "prod-1").unwrap();
        assert_eq!(p1.advertised_lease_ttl_ms, Some(900));
        // Past the local lease but inside the leader's: the promise still holds.
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(2, "prod-2"), 1_700, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(false));
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(2, "prod-2"), 1_900, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(true));
        // Once the misconfigured peer disconnects (e.g. to be restarted with a fixed value),
        // the gauge clears.
        nodes[W].set_peer_connected("prod-1", false);
        assert_eq!(nodes[W].peer_lease_ttl_mismatches(), 0);

        // A shorter leader lease never shortens the local promise.
        let (acts, _) = nodes[P2]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 300, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        let (acts, _) = nodes[P2]
            .on_message("witness-1", request_vote(2, "witness-1"), 1_500, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(false));
    }

    #[test]
    fn follower_never_self_votes_inside_its_promise_to_a_longer_lease_leader() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // prod-2: local ttl 600, election 800 (+40 priority backoff). prod-1 advertises 1500.
        let (acts, _) = nodes[P2]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 1_500, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(ack_granted(&acts), Some(true));
        // Past the local election timeout but inside the promise: a self-vote would be a vote
        // for a rival while prod-1 may still sign.
        let (acts, _) = nodes[P2].on_tick(1_900).unwrap();
        assert!(
            !acts.iter().any(|a| matches!(
                a,
                QuorumAction::Broadcast(HaWireMessage::RequestVote { .. })
            )),
            "prod-2 campaigned inside its own promise to prod-1"
        );
        assert_eq!(nodes[P2].state(), HaRoleState::Standby);
        // Once the promise ended, it may campaign.
        let (acts, _) = nodes[P2].on_tick(2_500).unwrap();
        assert!(acts.iter().any(|a| matches!(
            a,
            QuorumAction::Broadcast(HaWireMessage::RequestVote { epoch: 2, .. })
        )));
    }

    #[test]
    fn vote_grant_promises_the_candidates_advertised_longer_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // The witness saw prod-1 advertise a 1500 ms lease ...
        nodes[W]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 1_500, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        // ... then grants prod-1 a new term: the promise must cover prod-1's lease, not just
        // the local 600 ms.
        let (acts, _) = nodes[W]
            .on_message("prod-1", request_vote(2, "prod-1"), 1_100, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(true));
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(3, "prod-2"), 2_000, Vec::new())
            .unwrap();
        assert_eq!(
            vote_granted(&acts),
            Some(false),
            "the grant reset the promise to the shorter local lease"
        );
        let (acts, _) = nodes[W]
            .on_message("prod-2", request_vote(3, "prod-2"), 2_600, Vec::new())
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(true));
    }

    #[test]
    fn advertised_lease_ttl_is_capped_at_the_validated_maximum() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        // A misconfigured producer advertises one hour.
        nodes[W]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 3_600_000, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        let (acts, _) = nodes[W]
            .on_message(
                "prod-2",
                request_vote(2, "prod-2"),
                1_000 + MAX_LEASE_TTL_MS - 1,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(vote_granted(&acts), Some(false));
        let (acts, _) = nodes[W]
            .on_message(
                "prod-2",
                request_vote(2, "prod-2"),
                1_000 + MAX_LEASE_TTL_MS,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(
            vote_granted(&acts),
            Some(true),
            "one misconfigured producer must not block votes for longer than the maximum lease"
        );

        // validate() refuses a local lease above the maximum.
        let mut cfg = make_3node_configs(tmp.path())[0].clone();
        cfg.lease_ttl_ms = MAX_LEASE_TTL_MS + 1;
        cfg.election_timeout_ms = MAX_LEASE_TTL_MS + 1_000;
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("must be <= 60000")
        );
        cfg.lease_ttl_ms = MAX_LEASE_TTL_MS;
        cfg.validate().unwrap();
    }

    #[test]
    fn handoff_transfer_from_non_leader_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        nodes[P2]
            .on_message(
                "prod-1",
                heartbeat(1, "prod-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        let transfer = |from_epoch: u64, from_leader: &str| HaWireMessage::HandoffTransfer {
            from_epoch,
            next_epoch: from_epoch + 1,
            from_leader: from_leader.to_owned(),
            target_id: "prod-2".to_owned(),
            fsi_seq: 0,
            safety_bytes: Vec::new(),
        };
        let handoff_accepted = |acts: &[QuorumAction]| {
            acts.iter().find_map(|a| match a {
                QuorumAction::SendTo {
                    msg: HaWireMessage::HandoffAck { accepted, .. },
                    ..
                } => Some(*accepted),
                _ => None,
            })
        };
        // A witness cannot hand the lease over (it would make every voter skip its lease check).
        for (from, from_epoch, from_leader) in [
            ("witness-1", 1, "witness-1"),
            ("witness-1", 1, "prod-1"),
            // The leader itself, but for a stale epoch.
            ("prod-1", 0, "prod-1"),
        ] {
            let (acts, events) = nodes[P2]
                .on_message(from, transfer(from_epoch, from_leader), 1_100, Vec::new())
                .unwrap();
            assert_eq!(handoff_accepted(&acts), Some(false), "from {from}");
            assert!(events.is_empty());
            assert_eq!(nodes[P2].state(), HaRoleState::Standby);
            assert_eq!(nodes[P2].current_epoch(), 1);
        }
        // The current leader's transfer starts the handoff election.
        let (acts, _) = nodes[P2]
            .on_message("prod-1", transfer(1, "prod-1"), 1_100, Vec::new())
            .unwrap();
        assert_eq!(handoff_accepted(&acts), Some(true));
        assert_eq!(nodes[P2].state(), HaRoleState::Candidate);
        assert_eq!(nodes[P2].current_epoch(), 2);
    }

    #[test]
    fn fsi_seq_not_persisted_per_message() {
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = three_engines(tmp.path());
        let state_file = nodes[W].config().state_file.clone();
        // Replication is merged only from the recognised leader of the current epoch.
        nodes[W]
            .on_message("prod-1", heartbeat(1, "prod-1", 600, 900), 900, Vec::new())
            .unwrap();
        let before = nodes[W].fence_persist_count();
        let empty_file =
            antelope_finality::encode_safety_file_v1(&std::collections::BTreeMap::new()).unwrap();
        for seq in 1..=100u64 {
            let (_, events) = nodes[W]
                .on_message(
                    "prod-1",
                    HaWireMessage::FsiReplicate {
                        epoch: 1,
                        fsi_seq: seq,
                        safety_bytes: empty_file.clone(),
                    },
                    1_000,
                    Vec::new(),
                )
                .unwrap();
            assert!(matches!(
                events.as_slice(),
                [QuorumEvent::MergeSafetyBytes { .. }]
            ));
        }
        for _ in 0..100 {
            nodes[W].next_fsi_seq();
        }
        assert_eq!(nodes[W].fsi_seq(), 200);
        assert_eq!(
            nodes[W].fence_persist_count(),
            before,
            "no ha_state.dat fsync per replicated vote"
        );
        // The counter is persisted lazily with the next fence write.
        nodes[W]
            .on_message(
                "prod-1",
                heartbeat(2, "prod-1", 600, 1_000),
                1_000,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(nodes[W].fence_persist_count(), before + 1);
        assert_eq!(
            HaFenceStore::open_for_test(state_file).state().last_fsi_seq,
            200
        );
    }
}
