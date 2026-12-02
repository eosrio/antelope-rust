//! Savanna instant-finality BFT quorum math, finality engine traits, and durable
//! atomic-fsync safety storage contracts.
//!
//! Layer 4 crate sitting directly above Layer 1 foundations (`antelope-primitives`,
//! `antelope-crypto`).

pub mod engine;
pub mod quorum;
pub mod safety;

pub use engine::{
    FinalityAdvance, FinalityEngine, FinalityError, QcClaim, QcLink, VoteDecision, VoteStrength,
};
pub use quorum::{FinalizerAuthority, FinalizerPolicy, QuorumError, QuorumThresholds};
pub use safety::{
    BlockRef, FinalizerSafetyInfo, InMemorySafetyStore, SafetyStore, SafetyStoreError,
};
