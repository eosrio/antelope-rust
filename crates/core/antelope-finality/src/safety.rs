//! Durable finalizer safety storage (`safety.dat`) contract and atomic-`fsync` implementation.
//!
//! # Mandatory Crash-Safety Invariant (`SB-04`)
//! Every vote decision MUST persist the updated [`FinalizerSafetyInfo`] via
//! **write-temp -> `fsync` (`File::sync_all`) -> atomic `rename` -> parent-dir `fsync`**
//! strictly *before* broadcasting the BLS vote signature over P2P. Flushing stdio buffers alone
//! (as in Spring `finalizer.cpp:267`) is explicitly forbidden.
//!
//! Binary layout matches Spring `safety.dat` v1 (`finalizer.hpp:40,87-89`,
//! `finalizer.cpp:198-378`):
//! - `magic: u64 LE` (`0x5AFE_1111_5AFE_1111`)
//! - `version: u64 LE` (`1`)
//! - `count: u64 LE`
//! - `count` records of `(BlsPublicKey, last_vote_v0, lock_v0, other_branch_latest_time: BlockSlot)`
//! - trailing IEEE 802.3 CRC-32 (`u32 LE`) computed over all preceding bytes.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_crypto::{BlsPublicKey, sha256};
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter,
    WireFinalizerPublicKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Spring `finalizer_safety_information::magic` (`finalizer.hpp:40`).
pub const SAFETY_FILE_MAGIC: u64 = 0x5AFE_1111_5AFE_1111;

/// Spring `my_finalizers_t::safety_file_version_0` (legacy read compatibility).
pub const SAFETY_FILE_VERSION_0: u64 = 0;

/// Spring `my_finalizers_t::safety_file_version_1` (current BLS-only format with IEEE CRC-32).
pub const SAFETY_FILE_VERSION_1: u64 = 1;

/// Post-quantum Savanna `safety.dat` v2 format extending v1 with per-key monotonic PQ leaf
/// counters (`next_leaf_index`, `max_leaves`) under the identical `SB-04` atomic-`fsync` +
/// trailing IEEE CRC-32 barrier.
pub const SAFETY_FILE_VERSION_2: u64 = 2;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Compact ancestor reference stored inside `finality_core.refs` and [`FinalizerSafetyInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct BlockRef {
    /// Canonical 32-byte block ID.
    pub block_id: Checksum256,
    /// Block height extracted from `block_id`.
    pub block_num: u32,
    /// Wire block slot (`block_timestamp_type`).
    pub timestamp: BlockSlot,
    /// Savanna finality digest committed by this block.
    pub finality_digest: Checksum256,
    /// Active finalizer policy generation at this block (added in Spring 1.0.1 / v8).
    pub active_policy_generation: u32,
    /// Pending finalizer policy generation at this block (0 if none).
    pub pending_policy_generation: u32,
}

impl BlockRef {
    /// Constructs a [`BlockRef`], deriving `block_num` directly from `block_id`
    /// (`block_header::num_from_id`).
    #[must_use]
    pub const fn new(
        block_id: Checksum256,
        timestamp: BlockSlot,
        finality_digest: Checksum256,
        active_policy_generation: u32,
        pending_policy_generation: u32,
    ) -> Self {
        Self {
            block_id,
            block_num: BlockHeader::num_from_id(&block_id),
            timestamp,
            finality_digest,
            active_policy_generation,
            pending_policy_generation,
        }
    }

    /// Returns `true` if this reference represents Spring's default empty `block_ref{}`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.block_id.is_zero()
    }

    /// Packs `(block_id, timestamp, finality_digest)` **omitting** policy generation numbers,
    /// matching Spring `finality_core::pack_for_digest` (`finality_core.hpp:205-209`)
    /// and `safety.dat` `pack_v0` (`finalizer.cpp:200-205`).
    pub fn pack_for_digest(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(writer)?;
        self.timestamp.fc_encode(writer)?;
        self.finality_digest.fc_encode(writer)
    }

    /// Unpacks `(block_id, timestamp, finality_digest)` from `pack_v0` format, deriving
    /// `block_num` from `block_id` and setting policy generations to `0`.
    pub fn unpack_v0(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let block_id = Checksum256::fc_decode(reader)?;
        let timestamp = BlockSlot::fc_decode(reader)?;
        let finality_digest = Checksum256::fc_decode(reader)?;
        Ok(Self::new(block_id, timestamp, finality_digest, 0, 0))
    }
}

impl FcEncode for BlockRef {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(writer)?;
        self.timestamp.fc_encode(writer)?;
        self.finality_digest.fc_encode(writer)?;
        self.active_policy_generation.fc_encode(writer)?;
        self.pending_policy_generation.fc_encode(writer)
    }
}

impl FcDecode for BlockRef {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let block_id = Checksum256::fc_decode(reader)?;
        let timestamp = BlockSlot::fc_decode(reader)?;
        let finality_digest = Checksum256::fc_decode(reader)?;
        let active_policy_generation = u32::fc_decode(reader)?;
        let pending_policy_generation = u32::fc_decode(reader)?;
        Ok(Self::new(
            block_id,
            timestamp,
            finality_digest,
            active_policy_generation,
            pending_policy_generation,
        ))
    }
}

/// Persistent per-key Savanna voting safety state (`eosio::chain::finalizer_safety_information`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerSafetyInfo {
    /// Most recent block this finalizer voted on (monotone timestamp guard).
    pub last_vote: Option<BlockRef>,
    /// Current safety lock block reference (updated on strong votes).
    pub lock: Option<BlockRef>,
    /// Latest timestamp voted on a competing branch (`block_timestamp_type{}` when clear).
    pub other_branch_latest_time: BlockSlot,
}

/// Canonical 32-byte key identifier (`SHA-256(finalizer_public_key_bytes)`) indexing post-quantum
/// (and tagged BLS) finalizer records inside `safety.dat` v2.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct PqFinalizerKeyId(pub [u8; 32]);

impl PqFinalizerKeyId {
    /// Wraps a raw 32-byte SHA-256 finalizer key identifier.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derives the canonical key identifier (`SHA-256(pk_bytes)`) from a [`WireFinalizerPublicKey`].
    #[must_use]
    pub fn from_wire_public_key(key: &WireFinalizerPublicKey) -> Self {
        Self(key.key_hint())
    }

    /// Derives the canonical key identifier (`SHA-256(pk_bytes)`) from arbitrary public key bytes.
    #[must_use]
    pub fn from_public_key_bytes(pk_bytes: &[u8]) -> Self {
        Self(sha256(pk_bytes).0)
    }

    /// Derives the canonical key identifier (`SHA-256(pk_bytes)`) from a 96-byte [`BlsPublicKey`].
    #[must_use]
    pub fn from_bls_public_key(key: &BlsPublicKey) -> Self {
        Self(sha256(key.as_bytes()).0)
    }

    /// Returns the raw 32-byte key identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl FcEncode for PqFinalizerKeyId {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for PqFinalizerKeyId {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_exact_array::<32>()?))
    }
}

/// Alert threshold classification for stateful LMS/HSS leaf utilization monitoring (`75%` warning,
/// `90%` critical, `100%` exhausted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PqLeafAlertLevel {
    /// Stateless scheme or `< 75%` of leaf capacity consumed.
    Normal,
    /// `>= 75%` and `< 90%` of one-time signature leaves consumed (warning alert).
    Warning75,
    /// `>= 90%` and `< 100%` of one-time signature leaves consumed (critical rotation alert).
    Critical90,
    /// `next_leaf_index >= max_leaves`; voting MUST halt cleanly rather than wrapping.
    Exhausted,
}

/// Monotonic one-time-signature leaf tracking state persisted in `safety.dat` v2 (`SB-04`).
///
/// For stateless schemes (`ML-DSA-87`, `BLS12-381`), `max_leaves == 0` and `next_leaf_index == 0`.
/// For stateful hash-based schemes (`LMS` / `HSS`), `max_leaves > 0` and `next_leaf_index` MUST
/// strictly advance before every vote and never exceed `max_leaves`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PqLeafState {
    /// Next unused one-time signature leaf index `q` (persisted as `q + 1` strictly before signing leaf `q`).
    pub next_leaf_index: u64,
    /// Total one-time signature capacity `2^h` (or `0` for stateless key schemes).
    pub max_leaves: u64,
}

impl PqLeafState {
    /// Creates a stateless leaf state (`next_leaf_index = 0, max_leaves = 0`).
    #[must_use]
    pub const fn stateless() -> Self {
        Self {
            next_leaf_index: 0,
            max_leaves: 0,
        }
    }

    /// Creates a stateful leaf state tracking `(next_leaf_index, max_leaves)`.
    #[must_use]
    pub const fn stateful(next_leaf_index: u64, max_leaves: u64) -> Self {
        Self {
            next_leaf_index,
            max_leaves,
        }
    }

    /// Returns `true` iff this record tracks a stateful one-time signature scheme (`max_leaves > 0`).
    #[must_use]
    pub const fn is_stateful(&self) -> bool {
        self.max_leaves > 0
    }

    /// Returns remaining unused leaves (`max_leaves - next_leaf_index`).
    #[must_use]
    pub const fn leaves_remaining(&self) -> u64 {
        self.max_leaves.saturating_sub(self.next_leaf_index)
    }

    /// Returns `true` iff this stateful key has zero remaining leaves (`next_leaf_index >= max_leaves`).
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.max_leaves > 0 && self.next_leaf_index >= self.max_leaves
    }

    /// Returns consumed leaf utilization in basis points (`0..=10_000`; `0` for stateless keys).
    #[must_use]
    pub const fn utilization_bps(&self) -> u64 {
        if self.max_leaves == 0 {
            return 0;
        }
        let used = if self.next_leaf_index >= self.max_leaves {
            self.max_leaves
        } else {
            self.next_leaf_index
        };
        ((used as u128 * 10_000) / (self.max_leaves as u128)) as u64
    }

    /// Classifies remaining leaf budget for `75%` warning / `90%` critical operational alerting.
    #[must_use]
    pub const fn alert_level(&self) -> PqLeafAlertLevel {
        if !self.is_stateful() {
            return PqLeafAlertLevel::Normal;
        }
        if self.next_leaf_index >= self.max_leaves {
            return PqLeafAlertLevel::Exhausted;
        }
        let bps = self.utilization_bps();
        if bps >= 9_000 {
            PqLeafAlertLevel::Critical90
        } else if bps >= 7_500 {
            PqLeafAlertLevel::Warning75
        } else {
            PqLeafAlertLevel::Normal
        }
    }
}

impl FcEncode for PqLeafState {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.next_leaf_index.fc_encode(writer)?;
        self.max_leaves.fc_encode(writer)
    }
}

impl FcDecode for PqLeafState {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            next_leaf_index: u64::fc_decode(reader)?,
            max_leaves: u64::fc_decode(reader)?,
        })
    }
}

/// Complete post-quantum Savanna finalizer safety record persisted atomically in `safety.dat` v2.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PqSafetyRecord {
    /// Standard Savanna BFT voting safety state (`last_vote`, `lock`, `other_branch_latest_time`).
    pub safety: FinalizerSafetyInfo,
    /// Monotonic one-time-signature leaf tracking (`max_leaves == 0` for stateless schemes).
    pub leaf_state: PqLeafState,
}

/// Decoded contents of a `safety.dat` file across v0, v1 (BLS-only), and v2 (BLS + PQ).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SafetyFileContents {
    /// Classical BLS12-381 finalizer records (present in v0, v1, and v2).
    pub bls_records: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    /// Post-quantum (and key-ID-indexed) finalizer records with monotonic leaf state (v2 only).
    pub pq_records: BTreeMap<PqFinalizerKeyId, PqSafetyRecord>,
}

/// Error returned by a [`SafetyStore`] or [`PqSafetyStore`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyStoreError {
    /// Persistence rejected a regression or same-slot equivocation in `last_vote`, `lock`,
    /// or stateful PQ `next_leaf_index`.
    #[error("safety monotonicity violation: {detail}")]
    MonotonicityViolation {
        /// Diagnostic description of the attempted regression.
        detail: String,
    },
    /// Stateful PQ key (LMS/HSS) has exhausted its one-time signature leaf capacity (`max_leaves`).
    #[error(
        "stateful PQ finalizer key exhausted: next_leaf_index {next_leaf_index} exceeds or reached max_leaves {max_leaves}"
    )]
    LeafExhausted {
        /// Attempted or current next leaf index.
        next_leaf_index: u64,
        /// Configured maximum one-time signature capacity.
        max_leaves: u64,
    },
    /// On-disk safety file checksum verification failed.
    #[error("safety store checksum mismatch")]
    CorruptedChecksum,
    /// Safety file version is newer than this binary understands.
    #[error("unsupported safety file version {0}")]
    UnsupportedVersion(u64),
    /// Host platform cannot guarantee crash-safe parent-directory `fsync` durability
    /// (e.g. Windows without explicit [`FileSafetyStore::open_without_dir_sync_for_dev`]).
    #[error(
        "unsupported safety store durability on this platform (parent-directory fsync unavailable)"
    )]
    UnsupportedDurability,
    /// Underlying filesystem or durability (`fsync`) error.
    #[error("safety store durability error: {0}")]
    Io(String),
}

/// Phase 0.5 frozen trait for durable Savanna finalizer safety persistence.
///
/// Production implementations MUST guarantee crash durability before returning `Ok(())`
/// by writing to a sibling temp file, calling `sync_all()` (`fsync`), atomically renaming
/// over `safety.dat`, and fsyncing the parent directory.
pub trait SafetyStore: Send + Sync {
    /// Loads the last durably persisted [`FinalizerSafetyInfo`] for `public_key`.
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError>;

    /// Atomically persists `info` for `public_key` with full `fsync` durability.
    ///
    /// Implementations MUST reject any update whose `last_vote` or `lock` timestamp
    /// moves backward relative to the previously persisted record.
    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError>;
}

/// Extension trait for `SB-04` `safety.dat` v2 post-quantum finalizer persistence with
/// strict monotonic one-time-signature leaf tracking (`LMS` / `HSS`) and crash-jump strides.
pub trait PqSafetyStore: SafetyStore {
    /// Loads the last durably persisted [`PqSafetyRecord`] for `key_id`.
    fn load_pq(
        &self,
        key_id: &PqFinalizerKeyId,
    ) -> Result<Option<PqSafetyRecord>, SafetyStoreError>;

    /// Atomically persists `record` for `key_id` strictly BEFORE signing or emitting a PQ vote.
    ///
    /// Enforces both Savanna BFT monotonicity (`last_vote`, `lock`) AND stateful PQ leaf
    /// monotonicity (`next.leaf_state.next_leaf_index > prev.leaf_state.next_leaf_index` and
    /// `next.leaf_state.next_leaf_index <= next.leaf_state.max_leaves`).
    fn persist_pq_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        record: &PqSafetyRecord,
    ) -> Result<(), SafetyStoreError>;

    /// Advances a stateful PQ key's persisted `next_leaf_index` by `stride` after an unclean
    /// shutdown/crash recovery (clamped at `max_leaves`) and commits atomically under `SB-04`.
    fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError>;

    /// Returns `Some((remaining_leaves, max_leaves))` for any tracked stateful PQ key (`max_leaves > 0`),
    /// or `None` if the key is unknown or stateless (e.g. `ML-DSA-87`).
    fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)>;

    /// Atomically reserves the next unused leaf index `q` for a stateful PQ key (`LMS`/`HSS`),
    /// persisting `next_leaf_index = q + 1` together with `next_safety` BEFORE returning `q`.
    ///
    /// Fails closed with [`SafetyStoreError::LeafExhausted`] once `q >= max_leaves`, and never
    /// hands out `q` if the underlying `SB-04` durability barrier fails.
    fn reserve_pq_leaf_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        next_safety: &FinalizerSafetyInfo,
        max_leaves: u64,
    ) -> Result<u64, SafetyStoreError> {
        if max_leaves == 0 {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: "cannot reserve stateful PQ leaf on stateless key (max_leaves == 0)".into(),
            });
        }
        let current = self.load_pq(key_id)?;
        let leaf_q = match &current {
            Some(rec) => {
                if rec.leaf_state.max_leaves != max_leaves {
                    return Err(SafetyStoreError::MonotonicityViolation {
                        detail: format!(
                            "PQ key max_leaves mismatch: persisted {}, requested {max_leaves}",
                            rec.leaf_state.max_leaves
                        ),
                    });
                }
                rec.leaf_state.next_leaf_index
            }
            None => 0,
        };
        if leaf_q >= max_leaves {
            return Err(SafetyStoreError::LeafExhausted {
                next_leaf_index: leaf_q,
                max_leaves,
            });
        }
        let next_record = PqSafetyRecord {
            safety: next_safety.clone(),
            leaf_state: PqLeafState {
                next_leaf_index: leaf_q + 1,
                max_leaves,
            },
        };
        self.persist_pq_before_vote(key_id, &next_record)?;
        Ok(leaf_q)
    }
}

/// Validates Savanna BFT voting monotonicity AND stateful PQ one-time-signature leaf
/// monotonicity/bounds (`SB-04` `safety.dat` v2).
pub fn validate_pq_monotonicity(
    prev: Option<&PqSafetyRecord>,
    next: &PqSafetyRecord,
) -> Result<(), SafetyStoreError> {
    if next.leaf_state.max_leaves == 0 {
        if next.leaf_state.next_leaf_index != 0 {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "stateless PQ key (max_leaves == 0) must have next_leaf_index == 0, got {}",
                    next.leaf_state.next_leaf_index
                ),
            });
        }
    } else if next.leaf_state.next_leaf_index > next.leaf_state.max_leaves {
        return Err(SafetyStoreError::LeafExhausted {
            next_leaf_index: next.leaf_state.next_leaf_index,
            max_leaves: next.leaf_state.max_leaves,
        });
    }

    if let Some(prev_rec) = prev {
        validate_monotonicity(&prev_rec.safety, &next.safety)?;

        if prev_rec.leaf_state.max_leaves != next.leaf_state.max_leaves {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "PQ key max_leaves cannot change from {} to {}",
                    prev_rec.leaf_state.max_leaves, next.leaf_state.max_leaves
                ),
            });
        }

        if next.leaf_state.max_leaves > 0
            && next.leaf_state.next_leaf_index <= prev_rec.leaf_state.next_leaf_index
        {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "PQ next_leaf_index {} must strictly exceed previous {}",
                    next.leaf_state.next_leaf_index, prev_rec.leaf_state.next_leaf_index
                ),
            });
        }
    }

    Ok(())
}

pub(crate) fn compute_crash_jump_leaf_state(
    prev: &PqSafetyRecord,
    stride: u64,
) -> Result<PqLeafState, SafetyStoreError> {
    if !prev.leaf_state.is_stateful() {
        return Ok(prev.leaf_state);
    }
    if prev.leaf_state.is_exhausted() {
        return Err(SafetyStoreError::LeafExhausted {
            next_leaf_index: prev.leaf_state.next_leaf_index,
            max_leaves: prev.leaf_state.max_leaves,
        });
    }
    if stride == 0 {
        return Ok(prev.leaf_state);
    }
    let next_idx = prev
        .leaf_state
        .next_leaf_index
        .saturating_add(stride)
        .min(prev.leaf_state.max_leaves);
    Ok(PqLeafState {
        next_leaf_index: next_idx,
        max_leaves: prev.leaf_state.max_leaves,
    })
}

pub(crate) fn validate_monotonicity(
    prev: &FinalizerSafetyInfo,
    next: &FinalizerSafetyInfo,
) -> Result<(), SafetyStoreError> {
    // Spring `finalizer.cpp:11`: `res.monotony_check = fsi.last_vote.empty() || bsp->timestamp() > fsi.last_vote.timestamp;`
    // Rejecting `<=` prevents double-voting/equivocation at the same slot with a competing block_id.
    match (&prev.last_vote, &next.last_vote) {
        (Some(prev_vote), Some(next_vote)) if next_vote.timestamp <= prev_vote.timestamp => {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "last_vote timestamp {} must strictly exceed previous vote timestamp {}",
                    next_vote.timestamp.as_u32(),
                    prev_vote.timestamp.as_u32()
                ),
            });
        }
        (Some(prev_vote), None) => {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "last_vote cannot be cleared once set at slot {}",
                    prev_vote.timestamp.as_u32()
                ),
            });
        }
        _ => {}
    }

    // Spring `finalizer.cpp:90-92`: lock advances strictly when `latest_qc_block_timestamp > fsi.lock.timestamp`,
    // or remains unchanged on the exact same block. Never allow regression or a conflicting block at the same slot.
    match (&prev.lock, &next.lock) {
        (Some(prev_lock), Some(next_lock)) if next_lock.timestamp < prev_lock.timestamp => {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "lock timestamp regressed from {} to {}",
                    prev_lock.timestamp.as_u32(),
                    next_lock.timestamp.as_u32()
                ),
            });
        }
        (Some(prev_lock), Some(next_lock))
            if next_lock.timestamp == prev_lock.timestamp
                && next_lock.block_id != prev_lock.block_id =>
        {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "lock at slot {} switched from {} to conflicting block {}",
                    prev_lock.timestamp.as_u32(),
                    prev_lock.block_id,
                    next_lock.block_id
                ),
            });
        }
        (Some(prev_lock), None) => {
            return Err(SafetyStoreError::MonotonicityViolation {
                detail: format!(
                    "lock cannot be cleared once set at slot {}",
                    prev_lock.timestamp.as_u32()
                ),
            });
        }
        _ => {}
    }

    Ok(())
}

/// Monotonically merges `incoming` into `local` without ever regressing `last_vote`, `lock`, or
/// `other_branch_latest_time` (`SB-04` replication safety invariant).
///
/// Returns `true` iff any watermark in `local` strictly advanced.
pub fn merge_safety_info_monotonic(
    local: &mut FinalizerSafetyInfo,
    incoming: &FinalizerSafetyInfo,
) -> bool {
    let mut changed = false;

    if let Some(inc_vote) = &incoming.last_vote {
        let should_advance = match &local.last_vote {
            None => true,
            Some(cur) => inc_vote.timestamp > cur.timestamp,
        };
        if should_advance {
            local.last_vote = Some(inc_vote.clone());
            changed = true;
        }
    }

    if let Some(inc_lock) = &incoming.lock {
        let should_advance = match &local.lock {
            None => true,
            Some(cur) => inc_lock.timestamp > cur.timestamp,
        };
        if should_advance {
            local.lock = Some(inc_lock.clone());
            changed = true;
        }
    }

    if incoming.other_branch_latest_time > local.other_branch_latest_time {
        local.other_branch_latest_time = incoming.other_branch_latest_time;
        changed = true;
    }

    changed
}

/// Deterministic in-memory [`SafetyStore`] + [`PqSafetyStore`] for unit tests and simulation harnesses.
///
/// Enforces the same monotonicity invariants as the on-disk atomic-fsync store.
#[derive(Debug, Default)]
pub struct InMemorySafetyStore {
    records: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    pq_records: BTreeMap<PqFinalizerKeyId, PqSafetyRecord>,
    persist_count: u64,
}

impl InMemorySafetyStore {
    /// Creates an empty in-memory safety store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of successful persistence calls (BLS + PQ).
    #[must_use]
    pub const fn persist_count(&self) -> u64 {
        self.persist_count
    }

    /// Returns all persisted PQ safety records tracked by this store.
    #[must_use]
    pub fn pq_records(&self) -> &BTreeMap<PqFinalizerKeyId, PqSafetyRecord> {
        &self.pq_records
    }
}

impl SafetyStore for InMemorySafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        Ok(self.records.get(public_key).cloned())
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        if let Some(prev) = self.records.get(public_key) {
            validate_monotonicity(prev, info)?;
        }
        self.records.insert(*public_key, info.clone());
        self.persist_count += 1;
        Ok(())
    }
}

impl PqSafetyStore for InMemorySafetyStore {
    fn load_pq(
        &self,
        key_id: &PqFinalizerKeyId,
    ) -> Result<Option<PqSafetyRecord>, SafetyStoreError> {
        Ok(self.pq_records.get(key_id).cloned())
    }

    fn persist_pq_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        record: &PqSafetyRecord,
    ) -> Result<(), SafetyStoreError> {
        validate_pq_monotonicity(self.pq_records.get(key_id), record)?;
        self.pq_records.insert(*key_id, record.clone());
        self.persist_count += 1;
        Ok(())
    }

    fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError> {
        let prev = self.pq_records.get(key_id).ok_or_else(|| {
            SafetyStoreError::Io("cannot apply crash jump stride to unknown PQ key_id".into())
        })?;
        let next_leaf = compute_crash_jump_leaf_state(prev, stride)?;
        if next_leaf != prev.leaf_state {
            let mut updated = prev.clone();
            updated.leaf_state = next_leaf;
            self.pq_records.insert(*key_id, updated);
            self.persist_count += 1;
        }
        Ok(next_leaf)
    }

    fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)> {
        let rec = self.pq_records.get(key_id)?;
        rec.leaf_state
            .is_stateful()
            .then_some((rec.leaf_state.leaves_remaining(), rec.leaf_state.max_leaves))
    }
}

/// Production crash-safe on-disk [`SafetyStore`] + [`PqSafetyStore`] supporting Spring
/// `safety.dat` v0/v1 (BLS-only, bit-identical) and v2 (BLS + monotonic PQ leaf counters)
/// with atomic temp-file + `fsync` + `rename` + parent-directory `fsync` durability (`SB-04`).
#[derive(Debug)]
pub struct FileSafetyStore {
    path: PathBuf,
    records: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    pq_records: BTreeMap<PqFinalizerKeyId, PqSafetyRecord>,
    persist_count: u64,
    allow_missing_dir_sync: bool,
    existed_on_open: bool,
}

impl FileSafetyStore {
    /// Opens an existing `safety.dat` file (validating magic, version, and IEEE CRC-32)
    /// or initializes an empty store bound to `path` if the file does not yet exist (`NotFound`).
    ///
    /// Unreadable files (`PermissionDenied`, directories, I/O errors) fail honestly instead of
    /// masquerading as a missing file. Production persistence enforces parent-directory `fsync`
    /// and returns [`SafetyStoreError::UnsupportedDurability`] on non-Unix platforms unless
    /// [`FileSafetyStore::open_without_dir_sync_for_dev`] is explicitly opted into.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, SafetyStoreError> {
        Self::open_inner(path.into(), false, false)
    }

    /// Opens an existing `safety.dat` file, returning [`SafetyStoreError::Io`] if the file is
    /// missing, unreadable, or truncated, and [`SafetyStoreError::CorruptedChecksum`] on CRC mismatch.
    pub fn open_existing(path: impl Into<PathBuf>) -> Result<Self, SafetyStoreError> {
        Self::open_inner(path.into(), false, true)
    }

    /// Explicit development/testing opt-in constructor that permits `persist_before_vote`
    /// on non-Unix platforms (e.g. Windows) where POSIX parent-directory `fsync` is unavailable.
    ///
    /// MUST NOT be used by production finalizers.
    pub fn open_without_dir_sync_for_dev(
        path: impl Into<PathBuf>,
    ) -> Result<Self, SafetyStoreError> {
        Self::open_inner(path.into(), true, false)
    }

    fn open_inner(
        path: PathBuf,
        allow_missing_dir_sync: bool,
        require_existing: bool,
    ) -> Result<Self, SafetyStoreError> {
        #[cfg(not(unix))]
        if !allow_missing_dir_sync {
            return Err(SafetyStoreError::UnsupportedDurability);
        }

        if path.as_os_str().is_empty() {
            return Err(SafetyStoreError::Io(
                "safety file path cannot be empty".into(),
            ));
        }

        match fs::read(&path) {
            Ok(bytes) => {
                let decoded = decode_safety_file_v2(&bytes)?;
                Ok(Self {
                    path,
                    records: decoded.bls_records,
                    pq_records: decoded.pq_records,
                    persist_count: 0,
                    allow_missing_dir_sync,
                    existed_on_open: true,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !require_existing => Ok(Self {
                path,
                records: BTreeMap::new(),
                pq_records: BTreeMap::new(),
                persist_count: 0,
                allow_missing_dir_sync,
                existed_on_open: false,
            }),
            Err(e) => Err(SafetyStoreError::Io(format!(
                "failed to read safety file '{}': {e}",
                path.display()
            ))),
        }
    }

    /// Returns `true` iff `safety.dat` already existed on disk and passed validation when opened.
    #[must_use]
    pub const fn existed_on_open(&self) -> bool {
        self.existed_on_open
    }

    /// Returns the filesystem path managed by this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the number of successful durable `persist_before_vote` operations in this session.
    #[must_use]
    pub const fn persist_count(&self) -> u64 {
        self.persist_count
    }

    /// Returns all persisted BLS safety records currently tracked by this store.
    #[must_use]
    pub fn records(&self) -> &BTreeMap<BlsPublicKey, FinalizerSafetyInfo> {
        &self.records
    }

    /// Returns all persisted PQ safety records currently tracked by this store (`safety.dat` v2).
    #[must_use]
    pub fn pq_records(&self) -> &BTreeMap<PqFinalizerKeyId, PqSafetyRecord> {
        &self.pq_records
    }

    /// Inherent convenience wrapper for [`PqSafetyStore::apply_crash_jump_stride`].
    pub fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError> {
        <Self as PqSafetyStore>::apply_crash_jump_stride(self, key_id, stride)
    }

    /// Inherent convenience wrapper for [`PqSafetyStore::leaves_remaining`].
    #[must_use]
    pub fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)> {
        <Self as PqSafetyStore>::leaves_remaining(self, key_id)
    }

    /// Serializes the current persisted records into canonical CRC-32-protected `safety.dat`
    /// bytes (v1 when no PQ records exist; v2 otherwise) for `[ha_mesh]` replication.
    pub fn export_bytes(&self) -> Result<Vec<u8>, SafetyStoreError> {
        if self.pq_records.is_empty() {
            encode_safety_file_v1(&self.records)
        } else {
            encode_safety_file_v2(&self.records, &self.pq_records)
        }
    }

    /// Monotonically merges CRC-32-verified `safety.dat` bytes received from a peer (or witness)
    /// into this store, persisting atomically with `fsync` iff any watermark advanced.
    ///
    /// Never regresses `last_vote`, `lock`, `other_branch_latest_time`, or PQ `next_leaf_index`.
    /// Returns `Ok(true)` if the on-disk state advanced, or `Ok(false)` if incoming bytes were
    /// already superseded or equal.
    pub fn merge_monotonic_from_bytes(&mut self, bytes: &[u8]) -> Result<bool, SafetyStoreError> {
        let decoded = decode_safety_file_v2(bytes)?;
        let mut candidate_bls = self.records.clone();
        let mut candidate_pq = self.pq_records.clone();
        let mut changed = false;

        for (pk, inc) in decoded.bls_records {
            match candidate_bls.get_mut(&pk) {
                Some(local) => {
                    changed |= merge_safety_info_monotonic(local, &inc);
                }
                None => {
                    candidate_bls.insert(pk, inc);
                    changed = true;
                }
            }
        }

        for (key_id, inc) in decoded.pq_records {
            match candidate_pq.get_mut(&key_id) {
                Some(local) => {
                    let s_chg = merge_safety_info_monotonic(&mut local.safety, &inc.safety);
                    let l_chg = inc.leaf_state.next_leaf_index > local.leaf_state.next_leaf_index
                        && inc.leaf_state.max_leaves == local.leaf_state.max_leaves;
                    if l_chg {
                        local.leaf_state.next_leaf_index = inc.leaf_state.next_leaf_index;
                    }
                    changed |= s_chg || l_chg;
                }
                None => {
                    candidate_pq.insert(key_id, inc);
                    changed = true;
                }
            }
        }

        if !changed {
            return Ok(false);
        }

        let encoded = if candidate_pq.is_empty() {
            encode_safety_file_v1(&candidate_bls)?
        } else {
            encode_safety_file_v2(&candidate_bls, &candidate_pq)?
        };
        self.write_atomic(&encoded)?;
        self.records = candidate_bls;
        self.pq_records = candidate_pq;
        self.persist_count = self.persist_count.saturating_add(1);
        Ok(true)
    }

    fn write_atomic(&self, payload: &[u8]) -> Result<(), SafetyStoreError> {
        // Fail BEFORE touching disk on platforms that lack crash-safe parent-directory fsync
        // unless the caller explicitly opted in via `open_without_dir_sync_for_dev`.
        #[cfg(not(unix))]
        if !self.allow_missing_dir_sync {
            return Err(SafetyStoreError::UnsupportedDurability);
        }

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        fs::create_dir_all(parent)
            .map_err(|e| SafetyStoreError::Io(format!("failed to create safety directory: {e}")))?;

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("safety.dat");
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!("{base_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), SafetyStoreError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| {
                    SafetyStoreError::Io(format!("failed to create temporary safety file: {e}"))
                })?;

            file.write_all(payload).map_err(|e| {
                SafetyStoreError::Io(format!("failed to write temporary safety file: {e}"))
            })?;

            file.sync_all().map_err(|e| {
                SafetyStoreError::Io(format!("failed to fsync temporary safety file: {e}"))
            })?;

            drop(file);

            fs::rename(&tmp_path, &self.path).map_err(|e| {
                SafetyStoreError::Io(format!("failed to atomically rename safety file: {e}"))
            })?;

            sync_parent_dir(parent, self.allow_missing_dir_sync)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result
    }
}

impl SafetyStore for FileSafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        Ok(self.records.get(public_key).cloned())
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        if let Some(prev) = self.records.get(public_key) {
            validate_monotonicity(prev, info)?;
        }

        let mut candidate = self.records.clone();
        candidate.insert(*public_key, info.clone());
        let encoded = if self.pq_records.is_empty() {
            // Preserve exact Spring v1 binary output whenever no PQ records exist (Non-Goal #2).
            encode_safety_file_v1(&candidate)?
        } else {
            encode_safety_file_v2(&candidate, &self.pq_records)?
        };

        self.write_atomic(&encoded)?;
        self.records = candidate;
        self.persist_count += 1;
        Ok(())
    }
}

impl PqSafetyStore for FileSafetyStore {
    fn load_pq(
        &self,
        key_id: &PqFinalizerKeyId,
    ) -> Result<Option<PqSafetyRecord>, SafetyStoreError> {
        Ok(self.pq_records.get(key_id).cloned())
    }

    fn persist_pq_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        record: &PqSafetyRecord,
    ) -> Result<(), SafetyStoreError> {
        validate_pq_monotonicity(self.pq_records.get(key_id), record)?;

        let mut candidate_pq = self.pq_records.clone();
        candidate_pq.insert(*key_id, record.clone());
        let encoded = encode_safety_file_v2(&self.records, &candidate_pq)?;

        self.write_atomic(&encoded)?;
        self.pq_records = candidate_pq;
        self.persist_count += 1;
        Ok(())
    }

    fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError> {
        let prev = self.pq_records.get(key_id).ok_or_else(|| {
            SafetyStoreError::Io("cannot apply crash jump stride to unknown PQ key_id".into())
        })?;
        let next_leaf = compute_crash_jump_leaf_state(prev, stride)?;
        if next_leaf == prev.leaf_state {
            return Ok(next_leaf);
        }

        let mut updated = prev.clone();
        updated.leaf_state = next_leaf;
        let mut candidate_pq = self.pq_records.clone();
        candidate_pq.insert(*key_id, updated);
        let encoded = encode_safety_file_v2(&self.records, &candidate_pq)?;

        self.write_atomic(&encoded)?;
        self.pq_records = candidate_pq;
        self.persist_count += 1;
        Ok(next_leaf)
    }

    fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)> {
        let rec = self.pq_records.get(key_id)?;
        rec.leaf_state
            .is_stateful()
            .then_some((rec.leaf_state.leaves_remaining(), rec.leaf_state.max_leaves))
    }
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path, _allow_missing_dir_sync: bool) -> Result<(), SafetyStoreError> {
    let handle = File::open(dir)
        .map_err(|e| SafetyStoreError::Io(format!("failed to open parent directory: {e}")))?;
    handle
        .sync_all()
        .map_err(|e| SafetyStoreError::Io(format!("failed to fsync parent directory: {e}")))
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path, allow_missing_dir_sync: bool) -> Result<(), SafetyStoreError> {
    if allow_missing_dir_sync {
        Ok(())
    } else {
        Err(SafetyStoreError::UnsupportedDurability)
    }
}

/// Computes standard IEEE 802.3 CRC-32 (polynomial `0xEDB8_8320`), matching Boost `crc_32_type`
/// used by Spring `fc::datastream_crc` (`libraries/libfc/include/fc/io/datastream_crc.hpp`).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn encode_opt_block_ref_v0(
    writer: &mut FcWriter,
    opt: Option<&BlockRef>,
) -> Result<(), CodecError> {
    match opt {
        Some(r) => r.pack_for_digest(writer),
        None => BlockRef::default().pack_for_digest(writer),
    }
}

fn decode_opt_block_ref_v0(reader: &mut FcReader<'_>) -> Result<Option<BlockRef>, CodecError> {
    let r = BlockRef::unpack_v0(reader)?;
    if r.is_empty() { Ok(None) } else { Ok(Some(r)) }
}

/// Encodes `records` in exact Spring `safety.dat` v1 binary format with trailing IEEE CRC-32.
pub fn encode_safety_file_v1(
    records: &BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
) -> Result<Vec<u8>, SafetyStoreError> {
    let mut writer = FcWriter::new();
    let map_codec = |e: CodecError| SafetyStoreError::Io(format!("encode failed: {e}"));

    SAFETY_FILE_MAGIC
        .fc_encode(&mut writer)
        .map_err(map_codec)?;
    SAFETY_FILE_VERSION_1
        .fc_encode(&mut writer)
        .map_err(map_codec)?;
    (records.len() as u64)
        .fc_encode(&mut writer)
        .map_err(map_codec)?;

    for (pubkey, fsi) in records {
        pubkey.fc_encode(&mut writer).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, fsi.last_vote.as_ref()).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, fsi.lock.as_ref()).map_err(map_codec)?;
        fsi.other_branch_latest_time
            .fc_encode(&mut writer)
            .map_err(map_codec)?;
    }

    let mut payload = writer.into_bytes();
    let checksum = crc32_ieee(&payload);
    payload.extend_from_slice(&checksum.to_le_bytes());
    Ok(payload)
}

/// Encodes BLS and PQ finalizer records in `safety.dat` v2 binary format with trailing IEEE CRC-32.
///
/// Layout:
/// - `magic: u64 LE` (`SAFETY_FILE_MAGIC`)
/// - `version: u64 LE` (`SAFETY_FILE_VERSION_2 = 2`)
/// - `bls_count: u64 LE` followed by `bls_count` v1 BLS records
/// - `pq_count: u64 LE` followed by `pq_count` PQ records:
///   `(PqFinalizerKeyId(32B), last_vote_v0, lock_v0, other_branch_latest_time, next_leaf_index: u64, max_leaves: u64)`
/// - trailing IEEE 802.3 CRC-32 (`u32 LE`) over all preceding bytes.
pub fn encode_safety_file_v2(
    bls_records: &BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    pq_records: &BTreeMap<PqFinalizerKeyId, PqSafetyRecord>,
) -> Result<Vec<u8>, SafetyStoreError> {
    let mut writer = FcWriter::new();
    let map_codec = |e: CodecError| SafetyStoreError::Io(format!("encode v2 failed: {e}"));

    SAFETY_FILE_MAGIC
        .fc_encode(&mut writer)
        .map_err(map_codec)?;
    SAFETY_FILE_VERSION_2
        .fc_encode(&mut writer)
        .map_err(map_codec)?;
    (bls_records.len() as u64)
        .fc_encode(&mut writer)
        .map_err(map_codec)?;

    for (pubkey, fsi) in bls_records {
        pubkey.fc_encode(&mut writer).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, fsi.last_vote.as_ref()).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, fsi.lock.as_ref()).map_err(map_codec)?;
        fsi.other_branch_latest_time
            .fc_encode(&mut writer)
            .map_err(map_codec)?;
    }

    (pq_records.len() as u64)
        .fc_encode(&mut writer)
        .map_err(map_codec)?;

    for (key_id, rec) in pq_records {
        key_id.fc_encode(&mut writer).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, rec.safety.last_vote.as_ref()).map_err(map_codec)?;
        encode_opt_block_ref_v0(&mut writer, rec.safety.lock.as_ref()).map_err(map_codec)?;
        rec.safety
            .other_branch_latest_time
            .fc_encode(&mut writer)
            .map_err(map_codec)?;
        rec.leaf_state.fc_encode(&mut writer).map_err(map_codec)?;
    }

    let mut payload = writer.into_bytes();
    let checksum = crc32_ieee(&payload);
    payload.extend_from_slice(&checksum.to_le_bytes());
    Ok(payload)
}

/// Decodes a Spring `safety.dat` file (v0, v1, or v2), returning the BLS finalizer records map.
///
/// For v2 files containing post-quantum finalizer records, prefer [`decode_safety_file_v2`].
pub fn decode_safety_file(
    bytes: &[u8],
) -> Result<BTreeMap<BlsPublicKey, FinalizerSafetyInfo>, SafetyStoreError> {
    Ok(decode_safety_file_v2(bytes)?.bls_records)
}

/// Decodes a `safety.dat` file across v0 (legacy), v1 (Spring BLS + CRC-32), and v2 (BLS + PQ
/// monotonic leaf state + CRC-32), verifying magic, version bounds, IEEE CRC-32 checksum,
/// PQ leaf bounds, and exact byte consumption.
pub fn decode_safety_file_v2(bytes: &[u8]) -> Result<SafetyFileContents, SafetyStoreError> {
    if bytes.len() < 24 {
        return Err(SafetyStoreError::Io(format!(
            "truncated safety file: expected at least 24 header bytes, got {}",
            bytes.len()
        )));
    }

    let mut header_reader = FcReader::new(bytes);
    let magic = u64::fc_decode(&mut header_reader)
        .map_err(|e| SafetyStoreError::Io(format!("failed reading safety magic: {e}")))?;
    if magic != SAFETY_FILE_MAGIC {
        return Err(SafetyStoreError::Io(format!(
            "bad safety file magic: expected {SAFETY_FILE_MAGIC:#018x}, got {magic:#018x}"
        )));
    }

    let version = u64::fc_decode(&mut header_reader)
        .map_err(|e| SafetyStoreError::Io(format!("failed reading safety version: {e}")))?;
    if version > SAFETY_FILE_VERSION_2 {
        return Err(SafetyStoreError::UnsupportedVersion(version));
    }

    let body_slice = if version >= SAFETY_FILE_VERSION_1 {
        if bytes.len() < 28 {
            return Err(SafetyStoreError::Io(format!(
                "truncated v{version} safety file: expected at least 28 bytes, got {}",
                bytes.len()
            )));
        }
        let split = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes([
            bytes[split],
            bytes[split + 1],
            bytes[split + 2],
            bytes[split + 3],
        ]);
        let computed_crc = crc32_ieee(&bytes[..split]);
        if computed_crc != expected_crc {
            return Err(SafetyStoreError::CorruptedChecksum);
        }
        &bytes[..split]
    } else {
        bytes
    };

    let mut reader = FcReader::new(body_slice);
    let _magic = u64::fc_decode(&mut reader)
        .map_err(|e| SafetyStoreError::Io(format!("safety decode error: {e}")))?;
    let _version = u64::fc_decode(&mut reader)
        .map_err(|e| SafetyStoreError::Io(format!("safety decode error: {e}")))?;
    let num_finalizers = u64::fc_decode(&mut reader)
        .map_err(|e| SafetyStoreError::Io(format!("failed reading finalizer count: {e}")))?;

    // Guard against absurd count values before looping.
    let count = usize::try_from(num_finalizers)
        .map_err(|_| SafetyStoreError::Io("finalizer count overflow".into()))?;
    if count > 65_536 {
        return Err(SafetyStoreError::Io(format!(
            "finalizer count {count} exceeds safety file limit"
        )));
    }

    let mut bls_records = BTreeMap::new();
    for _ in 0..count {
        let pubkey = BlsPublicKey::fc_decode(&mut reader)
            .map_err(|e| SafetyStoreError::Io(format!("failed reading BLS public key: {e}")))?;
        let last_vote = decode_opt_block_ref_v0(&mut reader)
            .map_err(|e| SafetyStoreError::Io(format!("failed reading last_vote: {e}")))?;
        let lock = decode_opt_block_ref_v0(&mut reader)
            .map_err(|e| SafetyStoreError::Io(format!("failed reading lock: {e}")))?;
        let other_branch_latest_time = if version == SAFETY_FILE_VERSION_0 {
            let forked = bool::fc_decode(&mut reader)
                .map_err(|e| SafetyStoreError::Io(format!("failed reading v0 forked flag: {e}")))?;
            if forked {
                last_vote.as_ref().map_or(BlockSlot::ZERO, |v| v.timestamp)
            } else {
                BlockSlot::ZERO
            }
        } else {
            BlockSlot::fc_decode(&mut reader).map_err(|e| {
                SafetyStoreError::Io(format!("failed reading other_branch_latest_time: {e}"))
            })?
        };

        bls_records.insert(
            pubkey,
            FinalizerSafetyInfo {
                last_vote,
                lock,
                other_branch_latest_time,
            },
        );
    }

    let mut pq_records = BTreeMap::new();
    if version == SAFETY_FILE_VERSION_2 {
        let num_pq = u64::fc_decode(&mut reader)
            .map_err(|e| SafetyStoreError::Io(format!("failed reading PQ finalizer count: {e}")))?;
        let pq_count = usize::try_from(num_pq)
            .map_err(|_| SafetyStoreError::Io("PQ finalizer count overflow".into()))?;
        if pq_count > 65_536 {
            return Err(SafetyStoreError::Io(format!(
                "PQ finalizer count {pq_count} exceeds safety file limit"
            )));
        }
        for _ in 0..pq_count {
            let key_id = PqFinalizerKeyId::fc_decode(&mut reader)
                .map_err(|e| SafetyStoreError::Io(format!("failed reading PQ key_id: {e}")))?;
            let last_vote = decode_opt_block_ref_v0(&mut reader)
                .map_err(|e| SafetyStoreError::Io(format!("failed reading PQ last_vote: {e}")))?;
            let lock = decode_opt_block_ref_v0(&mut reader)
                .map_err(|e| SafetyStoreError::Io(format!("failed reading PQ lock: {e}")))?;
            let other_branch_latest_time = BlockSlot::fc_decode(&mut reader).map_err(|e| {
                SafetyStoreError::Io(format!("failed reading PQ other_branch_latest_time: {e}"))
            })?;
            let leaf_state = PqLeafState::fc_decode(&mut reader)
                .map_err(|e| SafetyStoreError::Io(format!("failed reading PQ leaf_state: {e}")))?;
            let rec = PqSafetyRecord {
                safety: FinalizerSafetyInfo {
                    last_vote,
                    lock,
                    other_branch_latest_time,
                },
                leaf_state,
            };
            // Fail closed on corrupted on-disk leaf bounds (e.g. next_leaf_index > max_leaves).
            validate_pq_monotonicity(None, &rec)?;
            if pq_records.insert(key_id, rec).is_some() {
                return Err(SafetyStoreError::Io(
                    "duplicate PQ finalizer key_id in safety.dat v2".into(),
                ));
            }
        }
    }

    if reader.remaining() != 0 {
        return Err(SafetyStoreError::Io(format!(
            "unexpected {} trailing bytes in safety file",
            reader.remaining()
        )));
    }

    Ok(SafetyFileContents {
        bls_records,
        pq_records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ref(block_num: u32, slot: u32) -> BlockRef {
        let mut id = [0x11u8; 32];
        id[0..4].copy_from_slice(&block_num.to_be_bytes());
        BlockRef::new(
            Checksum256(id),
            BlockSlot::new(slot),
            Checksum256([0xAAu8; 32]),
            0,
            0,
        )
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "antelope-finality-safety-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn crc32_ieee_matches_standard_check_vector() {
        // Standard IEEE 802.3 CRC-32 check value for ASCII "123456789".
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    fn sample_bls_key(seed: u8) -> BlsPublicKey {
        let sk = [seed.max(1); 32];
        antelope_crypto::bls_public_key_from_secret(&sk).expect("valid bls pk")
    }

    #[test]
    fn safety_store_enforces_monotonicity() {
        let mut store = InMemorySafetyStore::new();
        let key = sample_bls_key(1);

        let initial = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(10, 100)),
            lock: Some(sample_ref(9, 99)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        store
            .persist_before_vote(&key, &initial)
            .expect("initial persist");
        assert_eq!(store.persist_count(), 1);
        assert_eq!(store.load(&key).expect("load"), Some(initial));

        let regressed = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(10, 99)),
            lock: Some(sample_ref(9, 99)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        assert!(matches!(
            store.persist_before_vote(&key, &regressed),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ));

        // Same-slot equivocation with a different block_id MUST also be rejected (`finalizer.cpp:11`).
        let mut alt_ref = sample_ref(10, 100);
        alt_ref.block_id.0[31] ^= 0xff;
        let same_slot_equiv = FinalizerSafetyInfo {
            last_vote: Some(alt_ref),
            lock: Some(sample_ref(9, 99)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        assert!(matches!(
            store.persist_before_vote(&key, &same_slot_equiv),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ));
        assert_eq!(store.persist_count(), 1);
    }

    #[test]
    fn file_safety_store_round_trip_and_reload() {
        let dir = temp_test_dir("roundtrip");
        let path = dir.join("safety.dat");
        let key_a = sample_bls_key(2);
        let key_b = sample_bls_key(3);

        let info_a1 = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(100, 500)),
            lock: Some(sample_ref(98, 498)),
            other_branch_latest_time: BlockSlot::new(495),
        };
        let info_b = FinalizerSafetyInfo {
            last_vote: None,
            lock: Some(sample_ref(90, 490)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let info_a2 = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(101, 501)),
            lock: Some(sample_ref(99, 499)),
            other_branch_latest_time: BlockSlot::ZERO,
        };

        {
            let mut store =
                FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("open fresh store");
            assert!(!store.existed_on_open());
            assert_eq!(store.load(&key_a).expect("empty load"), None);
            store
                .persist_before_vote(&key_a, &info_a1)
                .expect("persist a1");
            store
                .persist_before_vote(&key_b, &info_b)
                .expect("persist b");
            store
                .persist_before_vote(&key_a, &info_a2)
                .expect("persist a2");
            assert_eq!(store.persist_count(), 3);
        }

        // Verify no leftover temporary files remain after atomic rename.
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "safety.dat");

        // Reopen from disk and verify exact state persisted.
        let reopened = FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("reopen");
        assert!(reopened.existed_on_open());
        assert_eq!(reopened.load(&key_a).expect("load a"), Some(info_a2));
        assert_eq!(reopened.load(&key_b).expect("load b"), Some(info_b));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_safety_store_rejects_regression_without_mutating_disk() {
        let dir = temp_test_dir("monotonic");
        let path = dir.join("safety.dat");
        let key = sample_bls_key(4);

        let good = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(20, 200)),
            lock: Some(sample_ref(18, 198)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let mut store = FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("open");
        store.persist_before_vote(&key, &good).expect("persist");
        let disk_before = fs::read(&path).expect("read before");

        let bad_lock = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(21, 201)),
            lock: Some(sample_ref(17, 197)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        assert!(matches!(
            store.persist_before_vote(&key, &bad_lock),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ));

        let cleared_vote = FinalizerSafetyInfo {
            last_vote: None,
            lock: Some(sample_ref(18, 198)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        assert!(matches!(
            store.persist_before_vote(&key, &cleared_vote),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ));

        assert_eq!(fs::read(&path).expect("read after"), disk_before);
        assert_eq!(store.load(&key).expect("load"), Some(good));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_safety_store_detects_corrupted_checksum_truncation_and_future_version() {
        let dir = temp_test_dir("corrupt");
        let path = dir.join("safety.dat");
        let key = sample_bls_key(5);

        let info = FinalizerSafetyInfo {
            last_vote: Some(sample_ref(50, 1000)),
            lock: Some(sample_ref(49, 999)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let mut store = FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("open");
        store.persist_before_vote(&key, &info).expect("persist");
        let valid_bytes = fs::read(&path).expect("read valid");

        // 1. Single bit-flip triggers CorruptedChecksum.
        let mut flipped = valid_bytes.clone();
        flipped[30] ^= 0x01;
        fs::write(&path, &flipped).expect("write flipped");
        assert_eq!(
            FileSafetyStore::open_without_dir_sync_for_dev(&path).unwrap_err(),
            SafetyStoreError::CorruptedChecksum
        );

        // 2. Truncated file fails cleanly.
        fs::write(&path, &valid_bytes[..20]).expect("write truncated");
        assert!(matches!(
            FileSafetyStore::open_without_dir_sync_for_dev(&path),
            Err(SafetyStoreError::Io(_))
        ));

        // 3. Future version (v3) triggers UnsupportedVersion(3).
        let mut future = valid_bytes.clone();
        future[8..16].copy_from_slice(&3u64.to_le_bytes());
        fs::write(&path, &future).expect("write v3");
        assert_eq!(
            FileSafetyStore::open_without_dir_sync_for_dev(&path).unwrap_err(),
            SafetyStoreError::UnsupportedVersion(3)
        );

        // 4. Leftover sibling `.tmp` file from a simulated pre-rename crash does not affect reload.
        fs::write(&path, &valid_bytes).expect("restore valid");
        fs::write(dir.join("safety.dat.tmp.99999.0"), b"torn-partial-write")
            .expect("write leftover tmp");
        let recovered =
            FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("reopen ignores torn tmp");
        assert_eq!(recovered.load(&key).expect("load"), Some(info));

        let _ = fs::remove_dir_all(&dir);
    }
}
