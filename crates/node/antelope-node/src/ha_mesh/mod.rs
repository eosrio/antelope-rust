//! Track P5 Phase 1: Native authenticated `[ha_mesh]` producer & Savanna finalizer
//! high-availability failover, lightweight stateless witness, synchronous `safety.dat`
//! (`SB-04`) replication, and zero-missed-block coordinated `ha handoff`.
//!
//! Architecture & Safety Invariants:
//! - **`HA-01` (Zero Split-Brain Quorum):** Universal `N`-node Raft-lite quorum
//!   (`quorum = floor(N / 2) + 1`) with durable atomic-`fsync` epoch fencing (`ha_state.dat`).
//!   For `N = 3` (e.g. `2` producers + `1` witness, or `3` producers), any single failure
//!   triggers automatic sub-second failover; for `N = 2`, partitions fail closed while
//!   coordinated `ha handoff` works seamlessly.
//! - **`HA-02` (Lease Self-Fencing):** a leader's signing lease is anchored on the *send* time of
//!   the heartbeat (or `RequestVote`) that a quorum acknowledged, and ends
//!   `lease_ttl_ms - lease_safety_margin` later on the leader's monotonic [`HaClock`]. Every
//!   follower that acknowledged it refuses to vote for another candidate for at least
//!   `lease_ttl_ms` after *processing* it, so with the margin covering clock-rate drift
//!   (`2 * max_clock_drift_ppm`) the old lease always ends before a new leader can be elected.
//!   This holds only when `lease_ttl_ms` and `election_timeout_ms` are identical on every mesh
//!   node: `RequestVote` carries no TTL, so a voter promises only its own `lease_ttl_ms`. A
//!   non-zero `antelope_ha_peer_lease_ttl_mismatch` gauge means an unsafe configuration. To
//!   change `lease_ttl_ms` by `D` while the cluster runs, first raise `lease_safety_margin_ms`
//!   by at least `D` on every node, then roll the new `lease_ttl_ms`, then restore the margin.
//!   [`HaSigningGate`] is checked when production or voting starts *and* again immediately
//!   before each block signature, local BLS vote signature and combined threshold signature.
//!   Residual risk: a process pause between that last check and the signature itself is only
//!   covered by the safety margin.
//! - **`HA-03` (Synchronous Quorum `SB-04` Durability):** In default `FsiSyncMode::Quorum`,
//!   [`HaSafetyStore`] persists `safety.dat` locally and awaits quorum peer `fsync` ACKs
//!   strictly *before* returning from `persist_before_vote`, blocking BLS signing if quorum
//!   is lost.
//! - **Zero `unsafe` code throughout.**

pub mod clock;
pub mod fsi_store;
pub mod gated;
pub mod protocol;
pub mod service;
pub mod threshold;
pub mod transport;
pub mod witness;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use antelope_crypto::MeshIdentityPublic;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

#[doc(hidden)]
pub use clock::ManualClock;
pub use clock::{HaClock, MonotonicClock};
pub use fsi_store::{FastForwardGuard, FsiReplicationDispatcher, HaSafetyStore};
pub use gated::{HA_BLOCK_SIGNING_REFUSED_MSG, HaGatedBlockSigner, HaGatedLocalBlsSigner};
pub use protocol::{HaFenceStore, HaQuorumEngine, HaWireMessage, QuorumAction, QuorumEvent};
pub use service::{HaChainHealth, HaMeshHandle, HaMeshService, HaRoleEvent};
pub use threshold::{
    DEFAULT_THRESHOLD_SIGN_TIMEOUT_MS, ThresholdBlsVoteSigner, ThresholdCosigner,
    ThresholdSignCommand,
};
pub use witness::run_witness_daemon;

/// Default mesh heartbeat interval in milliseconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 150;
/// Default active leader lease TTL in milliseconds (must be `>= 3 * heartbeat_interval_ms`).
pub const DEFAULT_LEASE_TTL_MS: u64 = 1_200;
/// Default follower election timeout in milliseconds (must be `>= lease_ttl_ms + heartbeat_interval_ms`).
pub const DEFAULT_ELECTION_TIMEOUT_MS: u64 = 1_500;
/// Largest accepted `lease_ttl_ms`. A peer-advertised lease is capped at this value, so one
/// misconfigured producer cannot make its followers refuse every vote for an unbounded time.
pub const MAX_LEASE_TTL_MS: u64 = 60_000;
/// Default synchronous `safety.dat` quorum replication timeout in milliseconds.
pub const DEFAULT_FSI_SYNC_TIMEOUT_MS: u64 = 120;
/// Default maximum local chain head lag eligible for automatic promotion.
pub const DEFAULT_MAX_HEAD_LAG_MS: u64 = 5_000;
/// Default assumed worst-case clock-rate drift between two mesh hosts, in parts per million.
pub const DEFAULT_MAX_CLOCK_DRIFT_PPM: u64 = 1_000;
/// Default cluster name when omitted.
pub const DEFAULT_CLUSTER_ID: &str = "antelope-ha";

/// Static role of a node participating in `[ha_mesh]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HaNodeRole {
    /// Full validating/producing node eligible to hold the Active lease.
    #[default]
    Producer,
    /// Lightweight stateless-chain tie-breaker witness (`can_lead == false`).
    Witness,
}

impl HaNodeRole {
    /// Returns `true` iff this node role is eligible to become Active leader.
    #[must_use]
    pub const fn can_lead(self) -> bool {
        matches!(self, Self::Producer)
    }

    /// Stable string tag for logs and JSON APIs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Witness => "witness",
        }
    }
}

/// Replication consistency mode for Savanna `safety.dat` (`SB-04`) across the HA mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FsiSyncMode {
    /// Block `persist_before_vote` until a quorum of mesh nodes durably `fsync` the updated
    /// `safety.dat` (fail-closed: aborts vote signing if quorum ACK times out).
    #[default]
    Quorum,
    /// Persist `safety.dat` locally with `fsync` and replicate asynchronously to peers
    /// (lower cross-region vote latency; relies on live async mirror + Savanna QC fast-forward).
    Async,
}

impl FsiSyncMode {
    /// Stable string tag for logs and JSON APIs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quorum => "quorum",
            Self::Async => "async",
        }
    }
}

/// Live consensus-lease role of this node in `[ha_mesh]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HaRoleState {
    /// Synchronized hot standby (or witness); signing & voting suppressed.
    #[default]
    Standby,
    /// Requesting votes from quorum for a new monotonic epoch.
    Candidate,
    /// Holding a valid quorum-backed signing lease; block production & finalizer voting enabled.
    Active,
    /// Voluntarily draining to finish current round and hand off lease to a peer.
    Draining,
    /// Lease lost / quorum unreachable; signing strictly fenced off.
    Fenced,
}

impl HaRoleState {
    /// Stable string tag for logs, JSON APIs, and Prometheus gauges.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::Candidate => "candidate",
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Fenced => "fenced",
        }
    }

    /// Numeric encoding for Prometheus `antelope_ha_role` gauge.
    #[must_use]
    pub const fn metric_code(self) -> i64 {
        match self {
            Self::Standby => 0,
            Self::Candidate => 1,
            Self::Active => 2,
            Self::Draining => 3,
            Self::Fenced => -1,
        }
    }
}

/// Static peer entry pinned in `[ha_mesh.peers]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaMeshPeerConfig {
    /// Unique stable identifier of the peer node (e.g. `"z790-primary"`, `"witness-1"`).
    pub id: String,
    /// Reachable `host:port` TCP endpoint of the peer's `[ha_mesh]` listener.
    pub address: String,
    /// Pinned Ed25519 public identity (`ed25519:<64-hex>` or raw 64-hex).
    pub public_key: String,
    /// Peer role (`producer` or `witness`).
    #[serde(default)]
    pub role: HaNodeRole,
}

/// Runtime configuration for `[ha_mesh]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaMeshConfig {
    /// Master enable flag. When `false`, node runs standalone with zero HA overhead.
    #[serde(default)]
    pub enabled: bool,
    /// Shared cluster identifier bound into handshake transcripts (prevents cross-cluster mixup).
    #[serde(default = "default_cluster_id")]
    pub cluster_id: String,
    /// Unique identifier of this node within the HA cluster.
    pub node_id: String,
    /// Static role (`producer` or `witness`).
    #[serde(default)]
    pub role: HaNodeRole,
    /// TCP bind address for inbound encrypted `[ha_mesh]` connections (e.g. `"0.0.0.0:19443"`).
    pub listen: String,
    /// Path to this node's Ed25519 identity secret file (`ed25519-priv:<64-hex>`).
    pub identity_key_file: PathBuf,
    /// Durable atomic-`fsync` epoch/vote fence state file (`ha_state.dat`).
    pub state_file: PathBuf,
    /// Path where a witness (or standby mirror) stores replicated `safety.dat` bytes.
    #[serde(default)]
    pub safety_mirror_file: Option<PathBuf>,
    /// Election preference priority (lower value = preferred primary; e.g. `10` beats `20`).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Active leader heartbeat cadence in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Quorum lease TTL in milliseconds.
    #[serde(default = "default_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    /// Standby election timeout in milliseconds (`>= lease_ttl_ms + heartbeat_interval_ms`).
    #[serde(default = "default_election_timeout_ms")]
    pub election_timeout_ms: u64,
    /// Base safety margin (ms) subtracted from `lease_ttl_ms` when the leader computes its signing
    /// deadline. Defaults to `heartbeat_interval_ms` (the pre-existing lease window). The
    /// effective margin adds the clock-drift allowance (see [`Self::effective_lease_safety_margin_ms`]).
    #[serde(default)]
    pub lease_safety_margin_ms: Option<u64>,
    /// Assumed worst-case clock-rate drift between mesh hosts in parts per million (default
    /// `1000`). Twice this rate over `lease_ttl_ms` is added to the lease safety margin.
    #[serde(default = "default_max_clock_drift_ppm")]
    pub max_clock_drift_ppm: u64,
    /// Savanna `safety.dat` replication mode (`quorum` or `async`).
    #[serde(default)]
    pub fsi_sync_mode: FsiSyncMode,
    /// Synchronous timeout in milliseconds waiting for quorum `safety.dat` ACKs in `quorum` mode.
    #[serde(default = "default_fsi_sync_timeout_ms")]
    pub fsi_sync_timeout_ms: u64,
    /// Maximum local chain head age (ms) allowed for automatic standby promotion.
    #[serde(default = "default_max_head_lag_ms")]
    pub max_head_lag_ms: u64,
    /// Allow non-durable `ha_state.dat` / `safety.dat` directory sync on Windows dev/test hosts.
    #[serde(default)]
    pub allow_non_durable_state: bool,
    /// Optional Track P5 Phase 2 Feldman-verified Threshold BLS12-381 share JSON file (`share-i.json`).
    /// When set on producers & witnesses, Savanna finalizer voting uses `t-of-n` distributed
    /// cosigning over `[ha_mesh]` with per-cosigner independent `SB-04` `safety.dat` enforcement.
    #[serde(default)]
    pub threshold_bls_share_file: Option<PathBuf>,
    /// Timeout in milliseconds for collecting `t - 1` remote cosigner partial shares (default `120`).
    #[serde(default = "default_threshold_sign_timeout_ms")]
    pub threshold_sign_timeout_ms: u64,
    /// Pinned peer list (excluding self).
    #[serde(default)]
    pub peers: Vec<HaMeshPeerConfig>,
}

fn default_cluster_id() -> String {
    DEFAULT_CLUSTER_ID.to_owned()
}
const fn default_priority() -> u32 {
    100
}
const fn default_heartbeat_interval_ms() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_MS
}
const fn default_lease_ttl_ms() -> u64 {
    DEFAULT_LEASE_TTL_MS
}
const fn default_election_timeout_ms() -> u64 {
    DEFAULT_ELECTION_TIMEOUT_MS
}
const fn default_max_clock_drift_ppm() -> u64 {
    DEFAULT_MAX_CLOCK_DRIFT_PPM
}
const fn default_fsi_sync_timeout_ms() -> u64 {
    DEFAULT_FSI_SYNC_TIMEOUT_MS
}
const fn default_max_head_lag_ms() -> u64 {
    DEFAULT_MAX_HEAD_LAG_MS
}
const fn default_threshold_sign_timeout_ms() -> u64 {
    DEFAULT_THRESHOLD_SIGN_TIMEOUT_MS
}

impl HaMeshConfig {
    /// Total voting nodes in the cluster (`self + peers`).
    #[must_use]
    pub fn total_nodes(&self) -> usize {
        1 + self.peers.len()
    }

    /// Strict majority quorum size (`floor(N / 2) + 1`).
    #[must_use]
    pub fn quorum_size(&self) -> usize {
        (self.total_nodes() / 2) + 1
    }

    /// Effective lease safety margin in milliseconds: the base margin
    /// (`lease_safety_margin_ms`, default `heartbeat_interval_ms`) plus
    /// `ceil(2 * lease_ttl_ms * max_clock_drift_ppm / 1e6)`.
    ///
    /// The factor 2 covers a leader clock running slow while a follower clock runs fast:
    /// `(ttl - m)(1 + r) <= ttl(1 - r)` requires `m >= 2 r ttl / (1 + r)`.
    #[must_use]
    pub fn effective_lease_safety_margin_ms(&self) -> u64 {
        let base = self
            .lease_safety_margin_ms
            .unwrap_or(self.heartbeat_interval_ms);
        let drift = u128::from(self.lease_ttl_ms)
            .saturating_mul(2)
            .saturating_mul(u128::from(self.max_clock_drift_ppm))
            .div_ceil(1_000_000);
        base.saturating_add(u64::try_from(drift).unwrap_or(u64::MAX))
    }

    /// Active signing lease window measured from the lease anchor
    /// (`lease_ttl_ms - effective_lease_safety_margin_ms()`).
    /// Strictly shorter than `election_timeout_ms` to preserve a non-overlapping safety margin.
    #[must_use]
    pub fn signing_lease_window_ms(&self) -> u64 {
        self.lease_ttl_ms
            .saturating_sub(self.effective_lease_safety_margin_ms())
    }

    /// Validates all structural, cryptographic, and safety timing invariants.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.cluster_id.trim().is_empty() {
            bail!("ha_mesh.cluster_id cannot be empty");
        }
        if self.node_id.trim().is_empty() {
            bail!("ha_mesh.node_id cannot be empty");
        }
        if self.listen.trim().is_empty() {
            bail!("ha_mesh.listen cannot be empty");
        }
        if self.peers.is_empty() {
            bail!("ha_mesh.peers must contain at least one peer when ha_mesh is enabled");
        }
        if self.heartbeat_interval_ms < 20 {
            bail!("ha_mesh.heartbeat_interval_ms must be >= 20 ms");
        }
        let min_lease = self.heartbeat_interval_ms.saturating_mul(3);
        if self.lease_ttl_ms < min_lease {
            bail!(
                "ha_mesh.lease_ttl_ms ({}) must be >= 3 * heartbeat_interval_ms ({min_lease})",
                self.lease_ttl_ms
            );
        }
        if self.lease_ttl_ms > MAX_LEASE_TTL_MS {
            bail!(
                "ha_mesh.lease_ttl_ms ({}) must be <= {MAX_LEASE_TTL_MS}",
                self.lease_ttl_ms
            );
        }
        let min_election = self.lease_ttl_ms.saturating_add(self.heartbeat_interval_ms);
        if self.election_timeout_ms < min_election {
            bail!(
                "ha_mesh.election_timeout_ms ({}) must be >= lease_ttl_ms + heartbeat_interval_ms ({min_election}) to guarantee zero split-brain overlap",
                self.election_timeout_ms
            );
        }
        if self.max_clock_drift_ppm > 100_000 {
            bail!(
                "ha_mesh.max_clock_drift_ppm ({}) must be <= 100000",
                self.max_clock_drift_ppm
            );
        }
        let margin = self.effective_lease_safety_margin_ms();
        if margin.saturating_add(self.heartbeat_interval_ms) >= self.lease_ttl_ms {
            bail!(
                "ha_mesh lease safety margin ({margin} ms incl. clock drift) must leave more than one heartbeat_interval_ms ({}) of signing window inside lease_ttl_ms ({})",
                self.heartbeat_interval_ms,
                self.lease_ttl_ms
            );
        }
        if margin < self.heartbeat_interval_ms / 2 {
            tracing::warn!(
                target: "ha_mesh",
                lease_safety_margin_ms = margin,
                heartbeat_interval_ms = self.heartbeat_interval_ms,
                "ha_mesh lease safety margin (incl. clock drift) is below half a heartbeat interval; a process pause between the signing-gate check and the signature has almost no slack before a rival leader can be elected"
            );
        }
        let window = self.signing_lease_window_ms();
        if window < self.heartbeat_interval_ms.saturating_mul(2) {
            tracing::warn!(
                target: "ha_mesh",
                signing_window_ms = window,
                heartbeat_interval_ms = self.heartbeat_interval_ms,
                "ha_mesh signing window (lease_ttl_ms minus the safety margin) is shorter than two heartbeat intervals; any round-trip delay makes lease renewal marginal and the lease may flap"
            );
        }
        if self.fsi_sync_timeout_ms < 10 {
            bail!("ha_mesh.fsi_sync_timeout_ms must be >= 10 ms");
        }
        if self.threshold_sign_timeout_ms < 10 {
            bail!("ha_mesh.threshold_sign_timeout_ms must be >= 10 ms");
        }

        let mut seen = BTreeSet::new();
        seen.insert(self.node_id.as_str());
        for peer in &self.peers {
            if peer.id.trim().is_empty() {
                bail!("ha_mesh peer id cannot be empty");
            }
            if !seen.insert(peer.id.as_str()) {
                bail!("duplicate ha_mesh node/peer id '{}'", peer.id);
            }
            if peer.address.trim().is_empty() {
                bail!("ha_mesh peer '{}' address cannot be empty", peer.id);
            }
            MeshIdentityPublic::from_str_hex(&peer.public_key).map_err(|e| {
                anyhow::anyhow!(
                    "ha_mesh peer '{}' has invalid Ed25519 public_key: {e}",
                    peer.id
                )
            })?;
        }

        Ok(())
    }
}

/// Kind of signature a [`HaSigningGate`] refused at signature-creation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaSigningKind {
    /// Block producer signature (`HaGatedBlockSigner`).
    Block,
    /// Local single-key BLS finalizer vote signature (`HaGatedLocalBlsSigner`).
    Vote,
    /// Combined threshold BLS finalizer vote signature (`ThresholdBlsVoteSigner`).
    Threshold,
}

impl HaSigningKind {
    /// Stable metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Vote => "vote",
            Self::Threshold => "threshold",
        }
    }
}

#[derive(Debug, Default)]
struct HaSigningRefusals {
    block: AtomicU64,
    vote: AtomicU64,
    threshold: AtomicU64,
}

/// Lock-free hardware-clock signing gate consulted synchronously by the consensus writer thread
/// before signing any block or Savanna BLS12-381 vote (`HA-02`).
///
/// Even if the async Tokio runtime stalls, `is_signing_allowed_now()` automatically self-fences
/// once the gate's [`HaClock`] passes `lease_deadline_ms`. The `[ha_mesh]` service computes the
/// deadline from the same clock, so both sides always agree on the time domain.
#[derive(Debug, Clone)]
pub struct HaSigningGate {
    enabled: bool,
    active: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    lease_deadline_ms: Arc<AtomicU64>,
    clock: Arc<dyn HaClock>,
    refusals: Arc<HaSigningRefusals>,
}

impl HaSigningGate {
    /// Creates an always-open standalone gate (used when `[ha_mesh]` is disabled).
    #[must_use]
    pub fn standalone_always_open() -> Self {
        Self {
            enabled: false,
            active: Arc::new(AtomicBool::new(true)),
            epoch: Arc::new(AtomicU64::new(0)),
            lease_deadline_ms: Arc::new(AtomicU64::new(u64::MAX)),
            clock: Arc::new(MonotonicClock),
            refusals: Arc::default(),
        }
    }

    /// Creates a closed `[ha_mesh]`-controlled gate (starts fenced/standby until lease granted)
    /// that reads the process [`MonotonicClock`].
    #[must_use]
    pub fn new_managed_standby() -> Self {
        Self::new_managed_standby_with_clock(Arc::new(MonotonicClock))
    }

    /// Creates a closed `[ha_mesh]`-controlled gate whose lease checks read `clock`.
    #[must_use]
    pub fn new_managed_standby_with_clock(clock: Arc<dyn HaClock>) -> Self {
        Self {
            enabled: true,
            active: Arc::new(AtomicBool::new(false)),
            epoch: Arc::new(AtomicU64::new(0)),
            lease_deadline_ms: Arc::new(AtomicU64::new(0)),
            clock,
            refusals: Arc::default(),
        }
    }

    /// Returns `true` iff this gate is actively managed by `[ha_mesh]`.
    #[must_use]
    pub const fn is_managed(&self) -> bool {
        self.enabled
    }

    /// Current time on the clock this gate checks leases against.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Grants or renews the signing lease for `epoch` until `deadline_ms` (gate clock ms).
    pub fn grant_lease(&self, epoch: u64, deadline_ms: u64) {
        self.epoch.store(epoch, Ordering::Release);
        self.lease_deadline_ms.store(deadline_ms, Ordering::Release);
        self.active.store(true, Ordering::Release);
    }

    /// Immediately revokes signing authority (`Standby` / `Fenced` / `Draining` completed).
    pub fn revoke(&self) {
        self.active.store(false, Ordering::Release);
        self.lease_deadline_ms.store(0, Ordering::Release);
    }

    /// Returns the currently granted lease epoch (`0` when unmanaged or never active).
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Checks whether signing is permitted at explicit timestamp `now_ms` (gate clock ms).
    #[must_use]
    pub fn is_signing_allowed_at(&self, now_ms: u64) -> bool {
        if !self.enabled {
            return true;
        }
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        now_ms < self.lease_deadline_ms.load(Ordering::Acquire)
    }

    /// Checks whether signing is permitted right now against the gate's [`HaClock`].
    #[must_use]
    pub fn is_signing_allowed_now(&self) -> bool {
        self.is_signing_allowed_at(self.now_ms())
    }

    /// Records that a signature of `kind` was refused at creation time because the lease had
    /// expired (`antelope_ha_signing_refused_total{kind}`).
    pub fn record_refusal(&self, kind: HaSigningKind) {
        let counter = match kind {
            HaSigningKind::Block => &self.refusals.block,
            HaSigningKind::Vote => &self.refusals.vote,
            HaSigningKind::Threshold => &self.refusals.threshold,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of signatures of `kind` refused at creation time.
    #[must_use]
    pub fn refusal_count(&self, kind: HaSigningKind) -> u64 {
        match kind {
            HaSigningKind::Block => self.refusals.block.load(Ordering::Relaxed),
            HaSigningKind::Vote => self.refusals.vote.load(Ordering::Relaxed),
            HaSigningKind::Threshold => self.refusals.threshold.load(Ordering::Relaxed),
        }
    }

    /// Remaining signing lease milliseconds at `now_ms` (`0` when fenced/expired).
    #[must_use]
    pub fn lease_remaining_ms(&self, now_ms: u64) -> u64 {
        if !self.enabled || !self.active.load(Ordering::Acquire) {
            return 0;
        }
        self.lease_deadline_ms
            .load(Ordering::Acquire)
            .saturating_sub(now_ms)
    }
}

/// Per-peer live health view exposed via `/v1/ha/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaPeerStatus {
    pub id: String,
    pub address: String,
    pub role: HaNodeRole,
    pub connected: bool,
    pub last_ack_age_ms: Option<u64>,
    pub last_rtt_ms: Option<u64>,
    pub last_fsi_seq: u64,
    /// `lease_ttl_ms` the peer advertised in its last accepted heartbeat (leaders only).
    #[serde(default)]
    pub advertised_lease_ttl_ms: Option<u64>,
}

/// Live cluster status snapshot exposed by `GET /v1/ha/status` and `antelope-node ha status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaMeshStatus {
    pub enabled: bool,
    pub cluster_id: String,
    pub node_id: String,
    pub static_role: HaNodeRole,
    pub state: HaRoleState,
    pub epoch: u64,
    pub leader_id: Option<String>,
    pub quorum_size: usize,
    pub connected_voting_nodes: usize,
    pub signing_allowed: bool,
    pub lease_remaining_ms: u64,
    pub fsi_sync_mode: FsiSyncMode,
    pub fsi_seq: u64,
    pub threshold_bls_enabled: bool,
    pub threshold_share_index: Option<u16>,
    pub threshold_group_public_key: Option<String>,
    pub pending_handoff_target: Option<String>,
    pub peers: Vec<HaPeerStatus>,
    /// Effective lease safety margin (ms) subtracted from `lease_ttl_ms` (incl. clock drift).
    #[serde(default)]
    pub lease_safety_margin_ms: u64,
    /// Age (ms) of the heartbeat send time that anchors the current signing lease (Active only).
    #[serde(default)]
    pub lease_anchor_age_ms: Option<u64>,
    /// Heartbeats refused because the sender was not the claimed leader or not a producer.
    #[serde(default)]
    pub heartbeats_refused: u64,
}

/// Request body for `POST /v1/ha/handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaHandoffRequest {
    /// Target standby producer node ID to promote.
    pub target: String,
    /// Minimum quiet window before our next production round (seconds). Default `10`.
    #[serde(default = "default_handoff_quiet_secs")]
    pub min_quiet_seconds: u64,
}

const fn default_handoff_quiet_secs() -> u64 {
    10
}

/// Response body for `POST /v1/ha/handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaHandoffResponse {
    pub accepted: bool,
    pub state: HaRoleState,
    pub from_node: String,
    pub target_node: String,
    pub current_epoch: u64,
    pub message: String,
}

/// Compact metrics snapshot exported to Prometheus `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HaMetricsSnapshot {
    pub enabled: bool,
    pub role_code: i64,
    pub epoch: u64,
    pub connected_voting_nodes: usize,
    pub quorum_size: usize,
    pub signing_allowed: bool,
    pub lease_remaining_ms: u64,
    pub fsi_seq: u64,
    /// Age (ms) of the heartbeat send time anchoring the current lease (`0` when not Active).
    pub lease_anchor_age_ms: u64,
    /// Highest last-heartbeat round-trip time (ms) across connected peers.
    pub max_peer_rtt_ms: u64,
    /// Lateness (ms) of the last quorum-loop tick against its 50 ms schedule.
    pub quorum_loop_lag_ms: u64,
    /// Duration (ms) of the last locked `safety.dat` persist or merge.
    pub safety_persist_latency_ms: u64,
    /// Block signatures refused at signing time because the lease had expired.
    pub signing_refused_block: u64,
    /// Local BLS vote signatures refused at signing time because the lease had expired.
    pub signing_refused_vote: u64,
    /// Combined threshold vote signatures dropped because the lease expired or changed epoch.
    pub signing_refused_threshold: u64,
    /// Heartbeats refused because the sender was not the leader it claimed.
    pub heartbeat_refused_not_sender: u64,
    /// Heartbeats refused because the sender is not a configured producer.
    pub heartbeat_refused_not_producer: u64,
    /// Peers whose advertised `lease_ttl_ms` differs from the local value.
    pub peer_lease_ttl_mismatch: u64,
}

/// Current wall-clock time as unsigned Unix epoch milliseconds.
#[must_use]
pub fn current_unix_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_gate_uses_injected_monotonic_clock() {
        // A gate on a manual clock ignores real elapsed time entirely: a starved runtime
        // cannot expire the lease, only an explicit clock advance can.
        let clock = ManualClock::new(10_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        assert!(!gate.is_signing_allowed_now(), "managed gate starts closed");
        gate.grant_lease(3, 10_240);
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            gate.is_signing_allowed_now(),
            "real time passing must not expire a manual-clock lease"
        );
        assert_eq!(gate.lease_remaining_ms(gate.now_ms()), 240);
        clock.advance(239);
        assert!(gate.is_signing_allowed_now());
        clock.advance(1);
        assert!(
            !gate.is_signing_allowed_now(),
            "lease closes exactly at the deadline on the injected clock"
        );
        assert_eq!(gate.current_epoch(), 3);

        // The production clock is real: the same starvation closes a short lease.
        let real = HaSigningGate::new_managed_standby();
        real.grant_lease(3, real.now_ms() + 50);
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(!real.is_signing_allowed_now());

        // Standalone gates stay open regardless of the clock.
        assert!(HaSigningGate::standalone_always_open().is_signing_allowed_now());
    }
}
