//! Savanna finality engine trait and core two-chain finality data types.
//!
//! Mirrors Spring `libraries/chain/finality_core.{hpp,cpp}`, `libraries/chain/qc.{hpp,cpp}`,
//! and `libraries/chain/finalizer.{hpp,cpp}` while adopting the TelosZero v1.4.1 /
//! Alcor testnet.4 fix: pending-policy QC vote bitsets MUST pass format/length validation
//! strictly *before* dual-finalizer cross-policy vote comparison.

use antelope_primitives::{
    BlockSlot, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, Name, TimeError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::quorum::{FinalizerPolicy, QuorumError};
use crate::safety::{BlockRef, SafetyStoreError};

/// Strength of a Savanna finalizer vote or quorum certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VoteStrength {
    /// Weak vote (`finality_digest || "WEAK"`). Cannot advance finality directly.
    Weak,
    /// Strong vote (`finality_digest`). Enables two-chain finality advancement.
    Strong,
}

/// Decision produced by a finalizer's vote evaluation (`finalizer::decide_vote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VoteDecision {
    /// Cast a strong vote and update `lock` if `latest_qc_block_timestamp > lock.timestamp`.
    Strong,
    /// Cast a weak vote without advancing `lock`.
    Weak,
    /// Abstain (monotony, liveness, or safety check failed).
    NoVote,
}

/// Quorum-certificate claim carried by a block header (`eosio::chain::qc_claim_t`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct QcClaim {
    /// Target ancestor block number covered by this QC claim.
    pub block_num: u32,
    /// `true` for a strong QC, `false` for a weak QC.
    pub is_strong: bool,
}

impl From<antelope_primitives::QcClaim> for QcClaim {
    fn from(wire: antelope_primitives::QcClaim) -> Self {
        Self {
            block_num: wire.block_num,
            is_strong: wire.is_strong_qc,
        }
    }
}

impl From<QcClaim> for antelope_primitives::QcClaim {
    fn from(claim: QcClaim) -> Self {
        Self {
            block_num: claim.block_num,
            is_strong_qc: claim.is_strong,
        }
    }
}

impl FcEncode for QcClaim {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.is_strong.fc_encode(writer)
    }
}

impl FcDecode for QcClaim {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_num: u32::fc_decode(reader)?,
            is_strong: bool::fc_decode(reader)?,
        })
    }
}

/// Directed QC link inside `finality_core.links` (`eosio::chain::qc_link`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct QcLink {
    /// Block height carrying the QC claim.
    pub source_block_num: u32,
    /// Ancestor block height justified by the QC (`<= source_block_num`).
    pub target_block_num: u32,
    /// Whether the QC justifying `target_block_num` was strong.
    pub is_strong: bool,
}

impl FcEncode for QcLink {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.source_block_num.fc_encode(writer)?;
        self.target_block_num.fc_encode(writer)?;
        self.is_strong.fc_encode(writer)
    }
}

impl FcDecode for QcLink {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            source_block_num: u32::fc_decode(reader)?,
            target_block_num: u32::fc_decode(reader)?,
            is_strong: bool::fc_decode(reader)?,
        })
    }
}

/// Result of advancing the Savanna finality core by one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FinalityAdvance {
    /// Updated last irreversible (final) block number.
    pub last_final_block_num: u32,
    /// Latest QC claim recorded by the finality core.
    pub latest_qc_claim: QcClaim,
}

/// Error returned by [`FinalityEngine`] validation or state transition methods.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FinalityError {
    /// Quorum threshold or finalizer policy validation failed.
    #[error("quorum error: {0}")]
    Quorum(#[from] QuorumError),
    /// Durable safety store rejected or failed to persist a vote record.
    #[error("safety store error: {0}")]
    Safety(#[from] SafetyStoreError),
    /// Quorum certificate failed structural format or weight checks.
    #[error("invalid quorum certificate at block {block_num}: {reason}")]
    InvalidQc {
        /// Block height referenced by the QC.
        block_num: u32,
        /// Exact validation failure reason.
        reason: String,
    },
    /// Aggregated BLS12-381 QC signature failed verification.
    #[error("invalid BLS aggregate QC signature at block {block_num}")]
    InvalidQcSignature {
        /// Block height referenced by the QC.
        block_num: u32,
    },
    /// Dual finalizer voted inconsistently between active and pending policies.
    #[error("dual finalizer mismatch between active and pending policies at block {block_num}")]
    DualPolicyMismatch {
        /// Block height referenced by the QC.
        block_num: u32,
    },
    /// QC claim violated `finality_core::next` preconditions.
    #[error("invalid finality core transition: {reason}")]
    InvalidTransition {
        /// Precondition violation detail.
        reason: &'static str,
    },
    /// Incoming block header did not link onto the expected parent block ID or height.
    #[error("invalid block linkage: expected previous {expected_previous}, got {actual_previous}")]
    InvalidLinkage {
        /// Expected parent block ID.
        expected_previous: Checksum256,
        /// Actual `header.previous` value.
        actual_previous: Checksum256,
    },
    /// Incoming block timestamp did not strictly advance beyond parent timestamp.
    #[error(
        "invalid block timestamp slot {}: must be strictly greater than parent slot {}",
        block_slot.as_u32(),
        prev_slot.as_u32()
    )]
    InvalidTimestamp {
        /// Parent block slot.
        prev_slot: BlockSlot,
        /// Incoming block slot.
        block_slot: BlockSlot,
    },
    /// Incoming block header was not marked as a Proper Savanna Block (`schedule_version != 1 << 31`).
    #[error(
        "block {block_num} is not a Proper Savanna Block (schedule_version={schedule_version:#x})"
    )]
    NotProperSavannaBlock {
        /// Incoming block number.
        block_num: u32,
        /// Observed schedule version field.
        schedule_version: u32,
    },
    /// Block producer account did not match the scheduled proposer for its slot.
    #[error("wrong producer: expected {expected}, got {actual}")]
    WrongProducer {
        /// Scheduled proposer account name.
        expected: Name,
        /// Producer account name declared in the header.
        actual: Name,
    },
    /// Producer signature(s) failed recovery, canonicality, uniqueness, or authority threshold checks.
    #[error("invalid producer signature at block {block_num}: {reason}")]
    InvalidProducerSignature {
        /// Block height whose producer signature failed.
        block_num: u32,
        /// Exact verification failure reason.
        reason: String,
    },
    /// Savanna two-step action inclusion proof failed binding or Merkle verification.
    #[error("invalid Savanna action proof at block {block_num}: {reason}")]
    InvalidActionProof {
        /// Target block number.
        block_num: u32,
        /// Exact verification failure reason.
        reason: String,
    },
    /// Block header or signed-block extension failed decoding or Savanna invariant checks.
    #[error("invalid extension at block {block_num}: {reason}")]
    InvalidExtension {
        /// Block height containing the invalid extension.
        block_num: u32,
        /// Exact validation failure reason.
        reason: String,
    },
    /// Header `qc_claim` failed monotonicity, range, or QC-presence consistency checks.
    #[error("invalid qc_claim at block {block_num}: {reason}")]
    InvalidQcClaim {
        /// Block height declaring the invalid claim.
        block_num: u32,
        /// Exact validation failure reason.
        reason: String,
    },
    /// Finalizer or proposer policy lookup or transition failed.
    #[error("invalid policy state at block {block_num}: {reason}")]
    InvalidPolicy {
        /// Block height where policy lookup or transition failed.
        block_num: u32,
        /// Exact diagnostic detail.
        reason: String,
    },
    /// Bootstrap header state or v8 snapshot section failed validation.
    #[error("invalid Savanna bootstrap state: {reason}")]
    InvalidBootstrap {
        /// Exact diagnostic detail.
        reason: String,
    },
    /// `fc::raw` binary encoding or decoding failed.
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    /// Chain timing specification validation failed.
    #[error("timing error: {0}")]
    Timing(#[from] TimeError),
}

/// Phase 0.5 frozen trait for Savanna finality core transitions and vote evaluation.
///
/// Implementations MUST store `finality_core.refs` via structural sharing ($O(N)$ across
/// stalled forks rather than Spring's $O(N^2)$ per-block vector cloning) and MUST validate
/// pending-policy QC vote bitset format/length *before* dual-finalizer comparison.
pub trait FinalityEngine: Send + Sync {
    /// Returns the current last irreversible (final) block number.
    fn last_final_block_num(&self) -> u32;

    /// Returns the latest QC claim recorded by the head finality core.
    fn latest_qc_claim(&self) -> QcClaim;

    /// Returns the currently active [`FinalizerPolicy`].
    fn active_policy(&self) -> &FinalizerPolicy;

    /// Returns the pending [`FinalizerPolicy`] during a dual-policy transition, if any.
    fn pending_policy(&self) -> Option<&FinalizerPolicy>;

    /// Evaluates whether the local finalizer may vote on `candidate` under Savanna's
    /// monotony, liveness, and safety rules (`finalizer.cpp:8-114`).
    fn evaluate_vote(
        &mut self,
        candidate: &BlockRef,
        latest_qc_block_timestamp: BlockSlot,
        extends_lock: bool,
        extends_last_vote: bool,
    ) -> Result<VoteDecision, FinalityError>;

    /// Advances the finality core with a newly validated block and its QC claim.
    fn advance_finality(
        &mut self,
        block_ref: BlockRef,
        claim: QcClaim,
    ) -> Result<FinalityAdvance, FinalityError>;
}
