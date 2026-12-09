//! Error type shared by every module of the companion MPC engine.

use thiserror::Error;

/// Errors produced by the companion MPC engine. Every protocol step fails closed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MpcError {
    /// Invalid protocol parameters (threshold, participant set, lengths).
    #[error("invalid parameters: {0}")]
    InvalidParameters(String),
    /// A participant sent a share or message that failed Feldman / proof verification.
    #[error("participant {participant} misbehaved: {reason}")]
    Misbehavior {
        /// Offending participant identifier.
        participant: u16,
        /// Verbatim reason.
        reason: String,
    },
    /// `GHSA-wgq8-vr6r-mqxm`: refresh must never change the reconstruction threshold.
    #[error(
        "refresh rejected (GHSA-wgq8-vr6r-mqxm): new_threshold {new} != old_threshold {old}; changing the threshold requires a full reshare"
    )]
    ThresholdChangeRejected {
        /// Existing threshold.
        old: u16,
        /// Requested threshold.
        new: u16,
    },
    /// Generic protocol state-machine violation.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// Final output verification failed (fail-closed).
    #[error("verification failed: {0}")]
    Verification(String),
    /// Malformed encoding.
    #[error("encoding error: {0}")]
    Encoding(String),
    /// Light-client observer rejected a request proof.
    #[error("observer rejected request: {0}")]
    Observer(String),
    /// OS randomness failure.
    #[error("rng failure: {0}")]
    Rng(String),
}

/// Convenience result alias.
pub type MpcResult<T> = Result<T, MpcError>;
