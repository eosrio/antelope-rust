//! Core [`ChainController`] trait and [`BlockApplyOutcome`] consensus boundary.

use antelope_finality::FinalityError;
use antelope_primitives::{BlockSlot, ChainSpec, Checksum256, SpecError};
use antelope_snapshot::{SnapshotError, SnapshotVersion};
use antelope_state::StateError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::features::{FeatureError, FeatureSet};

/// Deterministic transaction failure code emitted when a profile module's receipt extension hook
/// returns a payload exceeding [`antelope_primitives::MAX_RECEIPT_EXTENSION_BYTES`].
pub const ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE: u64 = 3_050_011;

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
    /// Deterministic pre-dispatch action admission refusal returned by the active profile module's
    /// admission hook.
    ///
    /// Treated identically to [`Self::ValidationFailed`] as an ordinary deterministic transaction
    /// failure: never skips an action and continues, rolls back implicit `onblock` without
    /// stopping block production or validation, triggers `eosio::onerror`/`HardFail` on deferred
    /// transactions, and is never treated as a local fault.
    #[error("action admission refused at height {block_num} (code {code}): {reason}")]
    ActionAdmissionRefused {
        /// Failing block height.
        block_num: u32,
        /// Deterministic numeric refusal code returned by the profile admission hook.
        code: u64,
        /// Deterministic human-readable refusal reason.
        reason: String,
    },
    /// Deterministic transaction failure emitted when a profile module's receipt extension hook
    /// returns a payload exceeding [`antelope_primitives::MAX_RECEIPT_EXTENSION_BYTES`].
    ///
    /// Because payload size can depend on action data, this is strictly an ordinary deterministic
    /// transaction failure with an explicit code ([`ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE`]) —
    /// NEVER a local fault that stops the node: it fails input transactions deterministically,
    /// rolls back implicit `onblock` cleanly without halting block production or validation, and
    /// records `code` in deferred `failed_extras.error_code`.
    #[error(
        "action receipt extension too large at height {block_num} (code {code}, profile '{profile_id}'): {actual_bytes} bytes exceeds maximum {max_bytes}"
    )]
    ActionReceiptExtensionTooLarge {
        /// Failing block height.
        block_num: u32,
        /// Deterministic numeric error code ([`ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE`]).
        code: u64,
        /// Owning profile identifier.
        profile_id: String,
        /// Actual byte length returned by the receipt extension hook.
        actual_bytes: usize,
        /// Configured maximum byte length (`MAX_RECEIPT_EXTENSION_BYTES`).
        max_bytes: usize,
    },
    /// Local-policy actor/contract/action/key filter list rejection (`3130001..=3130006`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("transaction filter list rejected at height {block_num}: {kind}: {detail}")]
    FilterListRejected {
        /// Pending block height.
        block_num: u32,
        /// Exact Spring whitelist/blacklist exception category.
        kind: crate::filter_lists::FilterListViolation,
        /// Diagnostic failure detail.
        detail: String,
    },
    /// Greylisted account exceeded its capped virtual NET budget (`3080007`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("greylist net usage exceeded at height {block_num}: {reason}")]
    GreylistNetUsageExceeded {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Greylisted account exceeded its capped virtual CPU budget (`3080008`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("greylist cpu usage exceeded at height {block_num}: {reason}")]
    GreylistCpuUsageExceeded {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Account exceeded its subjective or per-transaction CPU limit / failure throttle (`3080004`).
    ///
    /// When emitted for subjective billing or failure throttling, this applies ONLY to
    /// speculative transaction admission and local block production (NEVER peer block validation,
    /// fork switches, or replay).
    #[error("tx_cpu_usage_exceeded at height {block_num}: {reason}")]
    TxCpuUsageExceeded {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Transaction exceeded the CPU left in the current block (`3080005`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("block_cpu_usage_exceeded at height {block_num}: {reason}")]
    BlockCpuUsageExceeded {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Transaction reached the node-imposed wall-clock block deadline (`3080006`, Spring
    /// `deadline_exception`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("deadline_exceeded at height {block_num}: {reason}")]
    DeadlineExceeded {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Transaction reached the deadline set by the billed account CPU limit plus leeway
    /// (`3081001`, Spring `leeway_deadline_exception`).
    ///
    /// Only emitted during speculative transaction admission and local block production;
    /// NEVER emitted during peer block validation, fork switches, or replay.
    #[error("leeway_deadline_exception at height {block_num}: {reason}")]
    LeewayDeadlineException {
        /// Pending block height.
        block_num: u32,
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Unrecoverable node-local fault (for example a panic caught inside a profile module
    /// native action override).
    ///
    /// Strictly a local fault that MUST stop the node — NEVER converted into a failed transaction
    /// receipt (`SoftFail`/`HardFail`), mempool rejection, subjective failure billing, or a
    /// consensus invalid-block rejection against a peer (other nodes would not agree).
    #[error("local fault at height {block_num} in {component}: {reason}")]
    LocalFault {
        /// Pending or applied block height where the fault occurred (`0` if outside a block).
        block_num: u32,
        /// Faulting component identifier (e.g. `"native_action_override(test_v0::setabi v0.1.0)"`).
        component: String,
        /// Captured fault diagnostic detail.
        reason: String,
    },
    /// Placeholder stub not yet implemented in the current phase.
    #[error("chain controller operation '{0}' is not yet implemented")]
    Unimplemented(&'static str),
}

impl ChainError {
    /// Returns `true` iff this error is a node-stopping local fault (never a consensus block
    /// rejection or soft transaction failure).
    #[must_use]
    pub const fn is_local_fault(&self) -> bool {
        matches!(self, Self::LocalFault { .. })
    }

    /// Returns `true` iff this error is an ordinary deterministic consensus transaction failure
    /// (as opposed to a local fault, storage error, or local policy filter rejection).
    #[must_use]
    pub const fn is_deterministic_tx_failure(&self) -> bool {
        matches!(
            self,
            Self::ValidationFailed { .. }
                | Self::ActionAdmissionRefused { .. }
                | Self::ActionReceiptExtensionTooLarge { .. }
        )
    }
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
