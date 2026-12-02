//! Durable finalizer safety storage (`safety.dat`) contract.
//!
//! # Mandatory Crash-Safety Invariant
//! Every vote decision MUST persist the updated [`FinalizerSafetyInfo`] via
//! **write-temp -> `fsync` -> atomic rename -> parent-dir `fsync`** strictly *before*
//! broadcasting the BLS vote signature over P2P. Flushing stdio buffers alone
//! (as in Spring `finalizer.cpp:267`) is explicitly forbidden.

use std::collections::BTreeMap;

use antelope_crypto::BlsPublicKey;
use antelope_primitives::{BlockSlot, Checksum256};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Compact ancestor reference stored inside `finality_core.refs` and [`FinalizerSafetyInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Error returned by a [`SafetyStore`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyStoreError {
    /// Persistence rejected a regression in `last_vote` or `lock` timestamps.
    #[error("safety monotonicity violation: {detail}")]
    MonotonicityViolation {
        /// Diagnostic description of the attempted regression.
        detail: String,
    },
    /// On-disk safety file checksum verification failed.
    #[error("safety store checksum mismatch")]
    CorruptedChecksum,
    /// Safety file version is newer than this binary understands.
    #[error("unsupported safety file version {0}")]
    UnsupportedVersion(u64),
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

/// Deterministic in-memory [`SafetyStore`] for unit tests and simulation harnesses.
///
/// Enforces the same monotonicity invariants as the on-disk atomic-fsync store.
#[derive(Debug, Default)]
pub struct InMemorySafetyStore {
    records: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    persist_count: u64,
}

impl InMemorySafetyStore {
    /// Creates an empty in-memory safety store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of successful `persist_before_vote` calls.
    #[must_use]
    pub const fn persist_count(&self) -> u64 {
        self.persist_count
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
            if let (Some(prev_vote), Some(next_vote)) = (&prev.last_vote, &info.last_vote)
                && next_vote.timestamp < prev_vote.timestamp
            {
                return Err(SafetyStoreError::MonotonicityViolation {
                    detail: format!(
                        "last_vote timestamp regressed from {} to {}",
                        prev_vote.timestamp.as_u32(),
                        next_vote.timestamp.as_u32()
                    ),
                });
            }
            if let (Some(prev_lock), Some(next_lock)) = (&prev.lock, &info.lock)
                && next_lock.timestamp < prev_lock.timestamp
            {
                return Err(SafetyStoreError::MonotonicityViolation {
                    detail: format!(
                        "lock timestamp regressed from {} to {}",
                        prev_lock.timestamp.as_u32(),
                        next_lock.timestamp.as_u32()
                    ),
                });
            }
        }
        self.records.insert(*public_key, info.clone());
        self.persist_count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ref(block_num: u32, slot: u32) -> BlockRef {
        BlockRef {
            block_id: Checksum256([block_num as u8; 32]),
            block_num,
            timestamp: BlockSlot::new(slot),
            finality_digest: Checksum256([0xAAu8; 32]),
            active_policy_generation: 1,
            pending_policy_generation: 0,
        }
    }

    #[test]
    fn safety_store_enforces_monotonicity() {
        let mut store = InMemorySafetyStore::new();
        let key = BlsPublicKey([0x11u8; 96]);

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
        assert_eq!(store.persist_count(), 1);
    }
}
