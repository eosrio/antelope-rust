//! Core [`ChainController`] trait and [`BlockApplyOutcome`] consensus boundary.

use antelope_finality::FinalityError;
use antelope_primitives::{BlockSlot, ChainSpec, Checksum256, SpecError};
use antelope_snapshot::{SnapshotError, SnapshotVersion};
use antelope_state::StateError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::features::{FeatureError, FeatureSet};

/// Summary of the current head and irreversible watermark tracked by [`ChainController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HeadState {
    /// Current head block height.
    pub block_num: u32,
    /// Current head block ID.
    pub block_id: Checksum256,
    /// Current head wire block slot.
    pub slot: BlockSlot,
    /// Current last irreversible block height (Savanna LIB).
    pub last_irreversible_block_num: u32,
}

/// Consensus-relevant outcome returned after applying a signed block.
///
/// Explicitly separates the per-block receipt Merkle root (`action_mroot`) from
/// Savanna's header `finality_mroot_claim` (`validation_mroots[latest_qc_claim_block_num]`),
/// because under Savanna `header.action_mroot` commits to the *claimed* ancestor's
/// validation root rather than block `N`'s own action receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockApplyOutcome {
    /// Applied block height.
    pub block_num: u32,
    /// Canonical block ID.
    pub block_id: Checksum256,
    /// Wire block slot (`block_timestamp_type`).
    pub slot: BlockSlot,
    /// Local action-receipt Merkle root computed for block `N`.
    pub action_mroot: Checksum256,
    /// Savanna `finality_mroot_claim` committed in `header.action_mroot` (present post-Savanna).
    pub finality_mroot_claim: Option<Checksum256>,
    /// Updated last irreversible block number after applying this block.
    pub last_irreversible_block_num: u32,
    /// Number of transactions executed and included in this block.
    pub transactions_applied: u32,
    /// Total actions (top-level + inline + notifications) executed in this block.
    pub actions_executed: u32,
    /// Current number of reversible blocks above LIB.
    pub reversible_depth: u32,
}

/// Error returned by [`ChainController`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChainError {
    /// Chain specification validation error.
    #[error("chain spec error: {0}")]
    Spec(String),
    /// State store or undo-session error.
    #[error("state store error: {0}")]
    State(#[from] StateError),
    /// Portable snapshot load/export error.
    #[error("snapshot error: {0}")]
    Snapshot(#[from] SnapshotError),
    /// Savanna finality or QC verification error.
    #[error("finality error: {0}")]
    Finality(#[from] FinalityError),
    /// Protocol feature activation error.
    #[error("protocol feature error: {0}")]
    Feature(#[from] FeatureError),
    /// Incoming block does not link cleanly onto a known fork-DB parent.
    #[error("block {block_num} has unknown parent {previous}")]
    UnknownParent {
        /// Incoming block height.
        block_num: u32,
        /// Missing parent block ID.
        previous: Checksum256,
    },
    /// Action/transaction execution or block validation failed consensus rules.
    #[error("block validation failed at height {block_num}: {reason}")]
    ValidationFailed {
        /// Failing block height.
        block_num: u32,
        /// Diagnostic failure description.
        reason: String,
    },
    /// Placeholder stub not yet implemented in the current phase.
    #[error("chain controller operation '{0}' is not yet implemented")]
    Unimplemented(&'static str),
}

impl From<SpecError> for ChainError {
    fn from(err: SpecError) -> Self {
        Self::Spec(err.to_string())
    }
}

/// Phase 0.5 frozen trait for the single-threaded Antelope chain state machine.
pub trait ChainController: Send {
    /// Returns the active data-driven [`ChainSpec`].
    fn chain_spec(&self) -> &ChainSpec;

    /// Returns the active [`FeatureSet`] at the current head.
    fn features(&self) -> &FeatureSet;

    /// Returns the current head block and LIB summary.
    fn head(&self) -> HeadState;

    /// Validates and applies a raw `fc::raw`-encoded `signed_block` to the fork database
    /// and state store, returning the resulting [`BlockApplyOutcome`].
    fn apply_block(&mut self, raw_signed_block: &[u8]) -> Result<BlockApplyOutcome, ChainError>;

    /// Returns the portable snapshot version exported by this controller (`V8`).
    fn snapshot_version(&self) -> SnapshotVersion {
        SnapshotVersion::V8
    }
}
