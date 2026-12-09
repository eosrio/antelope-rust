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
//! - **`HA-04` (Threshold BLS, honest scope):** with `threshold_bls_share_file`, no node holds
//!   the full finalizer key. Every cosigner accepts a `ThresholdSignRequest` only from the
//!   producer it recognises as leader of its current epoch and bounds the vote timestamps by its
//!   own wall clock ([`HaChainTiming`], `max_future_vote_ms`). A standby producer is a
//!   *validating* cosigner (PRR-068 Stage B): like a Spring finalizer it signs only a block its
//!   own chain writer validated ([`HaValidatedBlockIndex`]; the request carries the raw block so
//!   a lagging standby can apply it first), and persists the safety record it derives itself
//!   with `decide_vote_for_core` on its own `safety.dat`. A stateless witness cannot validate
//!   and persists the leader's proposed record (bounded) instead. [`ThresholdTolerance`] reports
//!   whether a layout tolerates a compromised leader: with `V` validating holders that needs
//!   `2t > n + 1 + (n - V)`, e.g. 4 producers at `t = 3`. `2` producers + `1` witness and `3`
//!   producers at `t = 2` remain crash-fault tolerant with the key split at rest only.
//! - **Zero `unsafe` code throughout.**

pub mod block_index;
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
use antelope_primitives::{BlockSlot, TimingSpec};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub use block_index::{
    HA_VALIDATED_BLOCK_INDEX_CAP, HaBlockIngest, HaBlockIngestSlot, HaIngestFuture,
    HaValidatedBlockIndex,
};
#[doc(hidden)]
pub use clock::ManualClock;
pub use clock::{HaClock, MonotonicClock, SystemWallClock};
pub use fsi_store::{
    FastForwardGuard, FsiBoundsViolation, FsiReplicationDispatcher, FsiWallBounds, HaSafetyStore,
    check_fsi_bounds, validate_inbound_safety_bytes,
};
pub use gated::{HA_BLOCK_SIGNING_REFUSED_MSG, HaGatedBlockSigner, HaGatedLocalBlsSigner};
pub use protocol::{HaFenceStore, HaQuorumEngine, HaWireMessage, QuorumAction, QuorumEvent};
pub use service::{HaChainHealth, HaMeshHandle, HaMeshService, HaRoleEvent};
pub use threshold::{
    CosignBounds, CosignRejection, DEFAULT_THRESHOLD_SIGN_TIMEOUT_MS, ThresholdBlsVoteSigner,
    ThresholdCosigner, ThresholdSignCommand,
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
/// Default bound (ms) on how far a cosigned or replicated vote timestamp may lie ahead of the
/// local wall clock (PRR-068).
pub const DEFAULT_MAX_FUTURE_VOTE_MS: u64 = 5_000;
/// Largest accepted `max_future_vote_ms`.
pub const MAX_MAX_FUTURE_VOTE_MS: u64 = 600_000;
/// Largest accepted `chain_timing.block_interval_ms`.
pub const MAX_CHAIN_BLOCK_INTERVAL_MS: u64 = 60_000;
/// Fallback `threshold_cosign_wait_ms` without `chain_timing` (two 500 ms blocks).
pub const DEFAULT_THRESHOLD_COSIGN_WAIT_MS: u64 = 1_000;
/// Largest accepted `threshold_cosign_wait_ms`.
pub const MAX_THRESHOLD_COSIGN_WAIT_MS: u64 = 60_000;
/// Round-trip allowance per cosign hop added to the cosign wait for the default
/// `threshold_sign_timeout_ms` (`threshold_cosign_wait_ms + 2 * this`).
pub const COSIGN_RTT_ALLOWANCE_MS: u64 = 100;
/// Longest age of a block a validating cosigner still cosigns. Matches this node's own local
/// voter window (`vote_only_when_live`, 15 s), so leader and cosigner agree; it is stricter
/// than Spring `block_state::is_recent()` (30 s).
pub const COSIGN_MAX_BLOCK_AGE_MS: u64 = 15_000;

/// Chain block-timestamp timing used by `[ha_mesh]` to map vote slots to wall-clock time.
///
/// Producer nodes fill it from the chain spec; a threshold witness (which has no chain spec)
/// must configure it explicitly, because a wrong block interval makes the wall-clock bound on
/// cosigned votes meaningless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HaChainTiming {
    /// Chain block-timestamp epoch in Unix milliseconds (`946684800000` on most Antelope chains).
    pub block_timestamp_epoch_ms: u64,
    /// Duration of one block slot in milliseconds (`500` on most Antelope chains).
    pub block_interval_ms: u64,
}

impl HaChainTiming {
    /// Converts the chain spec timing.
    pub fn from_timing_spec(spec: &TimingSpec) -> Result<Self> {
        let Ok(block_timestamp_epoch_ms) = u64::try_from(spec.epoch_ms) else {
            bail!(
                "chain timing epoch_ms ({}) is before the Unix epoch",
                spec.epoch_ms
            );
        };
        let timing = Self {
            block_timestamp_epoch_ms,
            block_interval_ms: spec.block_interval_ms,
        };
        timing.validate()?;
        Ok(timing)
    }

    /// Unix milliseconds at which `slot` starts (saturating).
    #[must_use]
    pub fn slot_unix_ms(&self, slot: BlockSlot) -> u64 {
        self.block_timestamp_epoch_ms
            .saturating_add(u64::from(slot.as_u32()).saturating_mul(self.block_interval_ms))
    }

    /// Checks the interval bounds.
    pub fn validate(&self) -> Result<()> {
        if self.block_interval_ms == 0 || self.block_interval_ms > MAX_CHAIN_BLOCK_INTERVAL_MS {
            bail!(
                "ha_mesh.chain_timing.block_interval_ms ({}) must be in 1..={MAX_CHAIN_BLOCK_INTERVAL_MS}",
                self.block_interval_ms
            );
        }
        Ok(())
    }
}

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
    /// Timeout in milliseconds for collecting `t - 1` remote cosigner partial shares. `0` (the
    /// default) derives it as `threshold_cosign_wait_ms + 2 * COSIGN_RTT_ALLOWANCE_MS`: the
    /// leader's cosigning wait runs on the finalizer thread, never on the chain writer.
    #[serde(default)]
    pub threshold_sign_timeout_ms: u64,
    /// How long a validating cosigner waits for the requested block to be validated locally
    /// before refusing the request (PRR-068). Default `2 * chain_timing.block_interval_ms`.
    #[serde(default)]
    pub threshold_cosign_wait_ms: Option<u64>,
    /// Chain block timing used to bound cosigned and replicated vote timestamps by wall-clock
    /// time (PRR-068). Filled from the chain spec on producer nodes (an explicit value must match
    /// it); REQUIRED on a witness holding a `threshold_bls_share_file`.
    #[serde(default)]
    pub chain_timing: Option<HaChainTiming>,
    /// Largest distance (ms) a cosigned or replicated vote timestamp may lie ahead of the local
    /// wall clock (default `5000`). Hosts must be NTP-synchronised well within this bound.
    #[serde(default = "default_max_future_vote_ms")]
    pub max_future_vote_ms: u64,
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
const fn default_max_future_vote_ms() -> u64 {
    DEFAULT_MAX_FUTURE_VOTE_MS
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

    /// Effective cosign wait of a validating cosigner: `threshold_cosign_wait_ms`, else two block
    /// intervals of `chain_timing` (at most [`MAX_THRESHOLD_COSIGN_WAIT_MS`], the bound of the
    /// explicit key), else [`DEFAULT_THRESHOLD_COSIGN_WAIT_MS`].
    #[must_use]
    pub fn effective_threshold_cosign_wait_ms(&self) -> u64 {
        self.threshold_cosign_wait_ms.unwrap_or_else(|| {
            self.chain_timing
                .map_or(DEFAULT_THRESHOLD_COSIGN_WAIT_MS, |t| {
                    t.block_interval_ms
                        .saturating_mul(2)
                        .min(MAX_THRESHOLD_COSIGN_WAIT_MS)
                })
        })
    }

    /// Effective leader-side cosigning timeout: `threshold_sign_timeout_ms` when set (non-zero),
    /// else `effective_threshold_cosign_wait_ms() + 2 * COSIGN_RTT_ALLOWANCE_MS`.
    #[must_use]
    pub fn effective_threshold_sign_timeout_ms(&self) -> u64 {
        if self.threshold_sign_timeout_ms != 0 {
            return self.threshold_sign_timeout_ms;
        }
        self.effective_threshold_cosign_wait_ms()
            .saturating_add(COSIGN_RTT_ALLOWANCE_MS.saturating_mul(2))
    }

    /// Threshold share holders assumed to validate blocks before cosigning (`V` of
    /// [`ThresholdTolerance`]): the producers of the mesh (standby producers are validating
    /// cosigners, PRR-068 Stage B), at most `total_shares`. Witnesses never validate. The
    /// figure counts configured producers, not actual share holders: it is optimistic when a
    /// producer holds no share (a witness then holds it) or runs a version that does not
    /// validate before cosigning, so `V` may be smaller than reported.
    #[must_use]
    pub fn validating_threshold_share_holders(&self, total_shares: u16) -> u16 {
        let producers = usize::from(self.role == HaNodeRole::Producer)
            + self
                .peers
                .iter()
                .filter(|p| p.role == HaNodeRole::Producer)
                .count();
        u16::try_from(producers)
            .unwrap_or(u16::MAX)
            .min(total_shares)
    }

    /// Binds `chain_timing` to the node's chain spec timing (producer nodes): fills it when
    /// absent and fails when an explicit value disagrees with the spec.
    pub fn bind_chain_timing(&mut self, spec: &TimingSpec) -> Result<()> {
        let from_spec = HaChainTiming::from_timing_spec(spec)?;
        match self.chain_timing {
            Some(explicit) if explicit != from_spec => bail!(
                "ha_mesh.chain_timing {explicit:?} disagrees with the chain spec timing {from_spec:?}"
            ),
            _ => self.chain_timing = Some(from_spec),
        }
        Ok(())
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
        if self.threshold_sign_timeout_ms != 0 && self.threshold_sign_timeout_ms < 10 {
            bail!("ha_mesh.threshold_sign_timeout_ms must be 0 (derived) or >= 10 ms");
        }
        if let Some(wait) = self.threshold_cosign_wait_ms
            && !(1..=MAX_THRESHOLD_COSIGN_WAIT_MS).contains(&wait)
        {
            bail!(
                "ha_mesh.threshold_cosign_wait_ms ({wait}) must be in 1..={MAX_THRESHOLD_COSIGN_WAIT_MS}"
            );
        }
        if self.threshold_bls_share_file.is_some()
            && self.effective_threshold_sign_timeout_ms()
                <= self.effective_threshold_cosign_wait_ms()
        {
            tracing::warn!(
                target: "ha_mesh",
                threshold_sign_timeout_ms = self.effective_threshold_sign_timeout_ms(),
                threshold_cosign_wait_ms = self.effective_threshold_cosign_wait_ms(),
                "ha_mesh.threshold_sign_timeout_ms does not exceed threshold_cosign_wait_ms: a leader gives up before a cosigner still applying the block can answer"
            );
        }
        if self.max_future_vote_ms == 0 || self.max_future_vote_ms > MAX_MAX_FUTURE_VOTE_MS {
            bail!(
                "ha_mesh.max_future_vote_ms ({}) must be in 1..={MAX_MAX_FUTURE_VOTE_MS}",
                self.max_future_vote_ms
            );
        }
        if let Some(timing) = &self.chain_timing {
            timing.validate()?;
            let min_future = timing.block_interval_ms.saturating_mul(2);
            if self.max_future_vote_ms < min_future {
                bail!(
                    "ha_mesh.max_future_vote_ms ({}) must be >= 2 * chain_timing.block_interval_ms ({min_future}): blocks are produced up to one interval ahead of their timestamp",
                    self.max_future_vote_ms
                );
            }
        }
        if self.role == HaNodeRole::Witness
            && self.threshold_bls_share_file.is_some()
            && self.chain_timing.is_none()
        {
            bail!(
                "ha_mesh.chain_timing (block_timestamp_epoch_ms, block_interval_ms) is required on a witness with threshold_bls_share_file: without it the cosigner cannot bound vote timestamps"
            );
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

/// Reason a remote `ThresholdSignRequest` was refused by this cosigner
/// (`antelope_ha_cosign_rejected_total{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CosignRejectReason {
    /// The sender is not the producer this node recognises as leader.
    NonLeader,
    /// The request epoch differs from this node's current epoch.
    Epoch,
    /// This node is itself Active, Draining or a Candidate.
    LocalState,
    /// A proposed vote timestamp lies beyond the wall-clock bound.
    FutureSlot,
    /// The proposed lock or other-branch time is newer than the proposed vote.
    LockOrder,
    /// Group key or `(block_id, finality_digest)` binding mismatch.
    Binding,
    /// The local `SB-04` safety store refused the record (regression, equivocation, I/O).
    Monotonicity,
    /// This node holds no threshold share.
    NoShare,
    /// A validating cosigner has not validated the block (or its QC-claim block) in time.
    UnknownBlock,
    /// The requested finality digest is not the validated block's strong digest.
    DigestMismatch,
    /// The validated block is older than [`COSIGN_MAX_BLOCK_AGE_MS`].
    NotRecent,
    /// The cosigner's own Savanna vote decision differs from the requested one (no vote, or
    /// strong vs weak).
    DecisionMismatch,
}

impl CosignRejectReason {
    /// Every reason, in metric export order.
    pub const ALL: [Self; 12] = [
        Self::NonLeader,
        Self::Epoch,
        Self::LocalState,
        Self::FutureSlot,
        Self::LockOrder,
        Self::Binding,
        Self::Monotonicity,
        Self::NoShare,
        Self::UnknownBlock,
        Self::DigestMismatch,
        Self::NotRecent,
        Self::DecisionMismatch,
    ];

    /// Stable metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonLeader => "non_leader",
            Self::Epoch => "epoch",
            Self::LocalState => "local_state",
            Self::FutureSlot => "future_slot",
            Self::LockOrder => "lock_order",
            Self::Binding => "binding",
            Self::Monotonicity => "monotonicity",
            Self::NoShare => "no_share",
            Self::UnknownBlock => "unknown_block",
            Self::DigestMismatch => "digest_mismatch",
            Self::NotRecent => "not_recent",
            Self::DecisionMismatch => "decision_mismatch",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Reason inbound replicated `safety.dat` bytes were not merged
/// (`antelope_ha_fsi_merge_rejected_total{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsiMergeRejectReason {
    /// The sender is not the current leader (or the vote response was not for our campaign).
    NonLeader,
    /// The frame's epoch differs from the current epoch.
    Epoch,
    /// A record timestamp lies beyond the wall-clock bound.
    FutureSlot,
    /// A record's lock or other-branch time is newer than its last vote.
    LockOrder,
    /// The bytes do not decode as a `safety.dat` file.
    Malformed,
}

impl FsiMergeRejectReason {
    /// Every reason, in metric export order.
    pub const ALL: [Self; 5] = [
        Self::NonLeader,
        Self::Epoch,
        Self::FutureSlot,
        Self::LockOrder,
        Self::Malformed,
    ];

    /// Stable metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonLeader => "non_leader",
            Self::Epoch => "epoch",
            Self::FutureSlot => "future_slot",
            Self::LockOrder => "lock_order",
            Self::Malformed => "malformed",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Number of [`CosignRejectReason`] values.
pub const COSIGN_REJECT_REASONS: usize = CosignRejectReason::ALL.len();
/// Number of [`FsiMergeRejectReason`] values.
pub const FSI_MERGE_REJECT_REASONS: usize = FsiMergeRejectReason::ALL.len();

/// Shared lock-free counters of refused cosign requests and replicated-FSI merges.
#[derive(Debug, Default)]
pub struct HaRejectCounters {
    cosign: [AtomicU64; COSIGN_REJECT_REASONS],
    fsi_merge: [AtomicU64; FSI_MERGE_REJECT_REASONS],
}

impl HaRejectCounters {
    /// Counts one refused cosign request.
    pub fn record_cosign(&self, reason: CosignRejectReason) {
        self.cosign[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one refused replicated-FSI merge.
    pub fn record_fsi_merge(&self, reason: FsiMergeRejectReason) {
        self.fsi_merge[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Refused cosign requests for `reason`.
    #[must_use]
    pub fn cosign(&self, reason: CosignRejectReason) -> u64 {
        self.cosign[reason.index()].load(Ordering::Relaxed)
    }

    /// Refused replicated-FSI merges for `reason`.
    #[must_use]
    pub fn fsi_merge(&self, reason: FsiMergeRejectReason) -> u64 {
        self.fsi_merge[reason.index()].load(Ordering::Relaxed)
    }

    /// Per-reason cosign refusals in [`CosignRejectReason::ALL`] order.
    #[must_use]
    pub fn cosign_counts(&self) -> [u64; COSIGN_REJECT_REASONS] {
        CosignRejectReason::ALL.map(|r| self.cosign(r))
    }

    /// Per-reason merge refusals in [`FsiMergeRejectReason::ALL`] order.
    #[must_use]
    pub fn fsi_merge_counts(&self) -> [u64; FSI_MERGE_REJECT_REASONS] {
        FsiMergeRejectReason::ALL.map(|r| self.fsi_merge(r))
    }
}

/// Fault tolerance of a threshold BLS layout (Stage C of PRR-068).
///
/// With `n` shares, threshold `t` and `V` share holders that validate the block themselves
/// (`W_eff = n - V` sign whatever in-bounds record the leader proposes), a single compromised
/// node can only be prevented from collecting two conflicting signatures when any two signing
/// sets share an honest validating node: `2t > n + 1 + W_eff`. Crash tolerance is `n - t`.
///
/// Standby producers validate (PRR-068 Stage B, `V` from
/// [`HaMeshConfig::validating_threshold_share_holders`]); witnesses do not. `2P+1W` and `3P` at
/// `t = 2` are crash-fault tolerant with the key split at rest, not compromise tolerant. `n = 3`
/// can never be both compromise tolerant and live (that needs `t = 3`, crash tolerance `0`); the
/// smallest layout with both is 4 validating producers at `t = 3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdTolerance {
    /// Total shares `n`.
    pub total_shares: u16,
    /// Signing threshold `t`.
    pub threshold: u16,
    /// Share holders that validate the block before cosigning (`V`).
    pub validating_shares: u16,
    /// `2t > n + 1 + (n - V)`.
    pub compromise_tolerant: bool,
    /// `n - t`: share holders that may be down while signing still succeeds.
    pub crash_tolerance: u16,
}

impl ThresholdTolerance {
    /// Computes the tolerance of `t`-of-`n` with `validating_shares` validating holders.
    #[must_use]
    pub fn compute(total_shares: u16, threshold: u16, validating_shares: u16) -> Self {
        let n = u32::from(total_shares);
        let t = u32::from(threshold);
        let v = u32::from(validating_shares.min(total_shares));
        let w_eff = n - v;
        Self {
            total_shares,
            threshold,
            validating_shares: validating_shares.min(total_shares),
            compromise_tolerant: 2 * t > n + 1 + w_eff,
            crash_tolerance: total_shares.saturating_sub(threshold),
        }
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
    /// Whether the threshold layout tolerates one compromised node (see [`ThresholdTolerance`]).
    #[serde(default)]
    pub threshold_compromise_tolerant: bool,
    /// Whether this node validates a block before cosigning it (a producer holding a share,
    /// PRR-068 Stage B); `false` on witnesses.
    #[serde(default)]
    pub threshold_validating_cosigner: bool,
    /// Threshold share holders that may be down while signing still succeeds (`n - t`).
    #[serde(default)]
    pub threshold_crash_tolerance: Option<u16>,
    /// Remote cosign requests this node refused since start.
    #[serde(default)]
    pub cosign_requests_rejected: u64,
    /// Inbound replicated `safety.dat` frames this node refused to merge since start.
    #[serde(default)]
    pub fsi_merges_rejected: u64,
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
    /// Refused remote cosign requests per [`CosignRejectReason::ALL`].
    pub cosign_rejected: [u64; COSIGN_REJECT_REASONS],
    /// Refused replicated-FSI merges per [`FsiMergeRejectReason::ALL`].
    pub fsi_merge_rejected: [u64; FSI_MERGE_REJECT_REASONS],
    /// Fault tolerance of the loaded threshold share (`None` without a share).
    pub threshold_tolerance: Option<ThresholdTolerance>,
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

    fn witness_cfg_toml(extra: &str) -> String {
        let pk = antelope_crypto::MeshIdentitySecret::generate()
            .unwrap()
            .public_key()
            .to_prefixed_hex();
        format!(
            r#"
enabled = true
node_id = "witness-1"
role = "witness"
listen = "127.0.0.1:0"
identity_key_file = "w.key"
state_file = "w_state.dat"
threshold_bls_share_file = "share-3.json"
{extra}

[[peers]]
id = "prod-1"
address = "127.0.0.1:1"
public_key = "{pk}"
role = "producer"
"#
        )
    }

    #[test]
    fn witness_with_share_requires_chain_timing() {
        let cfg: HaMeshConfig = toml::from_str(&witness_cfg_toml("")).unwrap();
        assert_eq!(cfg.chain_timing, None);
        assert_eq!(cfg.max_future_vote_ms, DEFAULT_MAX_FUTURE_VOTE_MS);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("chain_timing"), "{err}");

        let cfg: HaMeshConfig = toml::from_str(&witness_cfg_toml(
            "max_future_vote_ms = 3000
[chain_timing]
block_timestamp_epoch_ms = 1735689600000
block_interval_ms = 200",
        ))
        .unwrap();
        cfg.validate().expect("witness with chain timing");
        assert_eq!(
            cfg.chain_timing,
            Some(HaChainTiming {
                block_timestamp_epoch_ms: 1_735_689_600_000,
                block_interval_ms: 200,
            })
        );

        // A bound shorter than two block intervals would refuse honest early-produced blocks.
        let mut tight = cfg.clone();
        tight.max_future_vote_ms = 300;
        assert!(tight.validate().is_err());
        let mut zero_interval = cfg;
        zero_interval.chain_timing = Some(HaChainTiming {
            block_timestamp_epoch_ms: 0,
            block_interval_ms: 0,
        });
        assert!(zero_interval.validate().is_err());

        // A producer without the key fills it from the chain spec at startup instead.
        let mut producer: HaMeshConfig = toml::from_str(&witness_cfg_toml("")).unwrap();
        producer.role = HaNodeRole::Producer;
        producer
            .validate()
            .expect("producer timing comes from the spec");
    }

    #[test]
    fn producer_chain_timing_is_bound_to_the_chain_spec() {
        let mut cfg: HaMeshConfig = toml::from_str(&witness_cfg_toml("")).unwrap();
        cfg.role = HaNodeRole::Producer;
        cfg.bind_chain_timing(&TimingSpec::ALCOR_200MS).unwrap();
        assert_eq!(
            cfg.chain_timing,
            Some(HaChainTiming {
                block_timestamp_epoch_ms: 1_735_689_600_000,
                block_interval_ms: 200,
            })
        );
        // Re-binding to the same spec is fine; a disagreeing explicit value is refused.
        cfg.bind_chain_timing(&TimingSpec::ALCOR_200MS).unwrap();
        let err = cfg
            .bind_chain_timing(&TimingSpec::ANTELOPE_500MS)
            .unwrap_err()
            .to_string();
        assert!(err.contains("disagrees"), "{err}");
    }

    #[test]
    fn tolerance_formula() {
        // 2 producers + 1 witness, t = 2, nobody validates (today): crash tolerant only.
        let t = ThresholdTolerance::compute(3, 2, 0);
        assert!(!t.compromise_tolerant);
        assert_eq!(t.crash_tolerance, 1);
        // Even if both producers validated, 2P+1W at t = 2 is not compromise tolerant.
        assert!(!ThresholdTolerance::compute(3, 2, 2).compromise_tolerant);
        // 3 validating producers at t = 2: two signing sets can meet only at the leader.
        assert!(!ThresholdTolerance::compute(3, 2, 3).compromise_tolerant);
        // 3 validating producers at t = 3: tolerant but no crash tolerance.
        let t = ThresholdTolerance::compute(3, 3, 3);
        assert!(t.compromise_tolerant);
        assert_eq!(t.crash_tolerance, 0);
        // 4 validating producers at t = 3: tolerant and live with one node down.
        let t = ThresholdTolerance::compute(4, 3, 4);
        assert!(t.compromise_tolerant);
        assert_eq!(t.crash_tolerance, 1);
        // 4 producers + 1 witness needs t = 4 of 5.
        assert!(!ThresholdTolerance::compute(5, 3, 4).compromise_tolerant);
        assert!(ThresholdTolerance::compute(5, 4, 4).compromise_tolerant);
        // Without validating cosigners (witness-only share holders), no layout is tolerant.
        for n in 2..=8u16 {
            for t in 2..=n {
                assert!(
                    !ThresholdTolerance::compute(n, t, 0).compromise_tolerant,
                    "{t}-of-{n}"
                );
            }
        }
    }

    /// PRR-068 Stage B: `V` counts the mesh producers (validating cosigners), never witnesses.
    #[test]
    fn validating_share_holders_count_mesh_producers() {
        let mut cfg: HaMeshConfig = toml::from_str(&witness_cfg_toml("")).unwrap();
        let producer_peer = cfg.peers[0].clone();
        // A witness plus one producer peer: 1 validating holder.
        assert_eq!(cfg.validating_threshold_share_holders(3), 1);
        // 2P + 1W seen from a producer.
        cfg.role = HaNodeRole::Producer;
        cfg.peers.push(HaMeshPeerConfig {
            id: "witness-9".to_owned(),
            role: HaNodeRole::Witness,
            ..producer_peer.clone()
        });
        assert_eq!(cfg.validating_threshold_share_holders(3), 2);
        let tol = ThresholdTolerance::compute(3, 2, cfg.validating_threshold_share_holders(3));
        assert!(!tol.compromise_tolerant);
        // 4 producers at t = 3: tolerant.
        cfg.peers.retain(|p| p.role == HaNodeRole::Producer);
        for id in ["prod-7", "prod-8"] {
            cfg.peers.push(HaMeshPeerConfig {
                id: id.to_owned(),
                ..producer_peer.clone()
            });
        }
        assert_eq!(cfg.validating_threshold_share_holders(4), 4);
        assert!(ThresholdTolerance::compute(4, 3, 4).compromise_tolerant);
        // Never more than the shares.
        assert_eq!(cfg.validating_threshold_share_holders(2), 2);
    }

    /// PRR-068 Stage B: the cosign wait and the leader timeout follow the chain's block
    /// interval unless set explicitly.
    #[test]
    fn cosign_wait_and_sign_timeout_follow_block_interval() {
        let mut cfg: HaMeshConfig = toml::from_str(&witness_cfg_toml(
            "[chain_timing]
block_timestamp_epoch_ms = 1735689600000
block_interval_ms = 200",
        ))
        .unwrap();
        assert_eq!(cfg.threshold_sign_timeout_ms, 0, "derived by default");
        assert_eq!(cfg.threshold_cosign_wait_ms, None);
        assert_eq!(cfg.effective_threshold_cosign_wait_ms(), 400);
        assert_eq!(
            cfg.effective_threshold_sign_timeout_ms(),
            400 + 2 * COSIGN_RTT_ALLOWANCE_MS
        );
        cfg.chain_timing = Some(HaChainTiming {
            block_timestamp_epoch_ms: 946_684_800_000,
            block_interval_ms: 500,
        });
        assert_eq!(cfg.effective_threshold_cosign_wait_ms(), 1_000);
        assert_eq!(cfg.effective_threshold_sign_timeout_ms(), 1_200);
        // The derived wait never exceeds the bound of the explicit key (60 s blocks -> 60 s).
        cfg.chain_timing = Some(HaChainTiming {
            block_timestamp_epoch_ms: 946_684_800_000,
            block_interval_ms: MAX_CHAIN_BLOCK_INTERVAL_MS,
        });
        assert_eq!(
            cfg.effective_threshold_cosign_wait_ms(),
            MAX_THRESHOLD_COSIGN_WAIT_MS
        );
        cfg.chain_timing = Some(HaChainTiming {
            block_timestamp_epoch_ms: 946_684_800_000,
            block_interval_ms: 500,
        });
        cfg.threshold_cosign_wait_ms = Some(300);
        cfg.threshold_sign_timeout_ms = 450;
        assert_eq!(cfg.effective_threshold_cosign_wait_ms(), 300);
        assert_eq!(cfg.effective_threshold_sign_timeout_ms(), 450);
        cfg.validate().expect("explicit values");
        cfg.threshold_cosign_wait_ms = Some(0);
        assert!(cfg.validate().is_err());
        cfg.threshold_cosign_wait_ms = None;
        cfg.threshold_sign_timeout_ms = 5;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn ha_status_deserializes_legacy_json_without_new_fields() {
        let legacy = serde_json::json!({
            "enabled": true,
            "cluster_id": "c",
            "node_id": "prod-1",
            "static_role": "producer",
            "state": "standby",
            "epoch": 3,
            "leader_id": null,
            "quorum_size": 2,
            "connected_voting_nodes": 1,
            "signing_allowed": false,
            "lease_remaining_ms": 0,
            "fsi_sync_mode": "quorum",
            "fsi_seq": 0,
            "threshold_bls_enabled": false,
            "threshold_share_index": null,
            "threshold_group_public_key": null,
            "pending_handoff_target": null,
            "peers": []
        });
        let st: HaMeshStatus = serde_json::from_value(legacy).unwrap();
        assert!(!st.threshold_compromise_tolerant);
        assert!(!st.threshold_validating_cosigner);
        assert_eq!(st.threshold_crash_tolerance, None);
        assert_eq!(st.cosign_requests_rejected, 0);
        assert_eq!(st.fsi_merges_rejected, 0);
        assert_eq!(st.heartbeats_refused, 0);
    }

    #[test]
    fn reject_counters_count_per_reason() {
        let c = HaRejectCounters::default();
        c.record_cosign(CosignRejectReason::FutureSlot);
        c.record_cosign(CosignRejectReason::FutureSlot);
        c.record_fsi_merge(FsiMergeRejectReason::Malformed);
        assert_eq!(c.cosign(CosignRejectReason::FutureSlot), 2);
        assert_eq!(c.cosign_counts().iter().sum::<u64>(), 2);
        assert_eq!(c.fsi_merge_counts()[4], 1);
        assert_eq!(
            FsiMergeRejectReason::ALL[4],
            FsiMergeRejectReason::Malformed
        );
    }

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
