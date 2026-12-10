//! Savanna instant-finality BFT light-client verifier, structurally shared $O(N)$
//! [`FinalityCore`], dual-policy BLS12-381 QC verifier & aggregator, and atomic-`fsync`
//! finalizer safety storage (`safety.dat`).
//!
//! Layer 4 crate sitting directly above Layer 1 foundations (`antelope-primitives`,
//! `antelope-crypto`), incorporating clean-room fixes `SB-01`, `SB-02`, `SB-04`, and `SB-05`.

pub mod core;
pub mod dst;
pub mod engine;
pub mod header_state;
pub mod qc;
pub mod quorum;
pub mod safety;
pub mod voting;

pub use core::{CoreMetadata, FinalityCore, PersistentChain};
pub use dst::{
    CrashablePqSafetyStore, CrashableSafetyStore, DstCampaignSummary, DstConfig, DstOutcome,
    PqDstConfig, PqDstOutcome, PqDstScheme, SafetyViolation, run_dst_campaign, run_dst_simulation,
    run_pq_dst_campaign, run_pq_dst_simulation,
};
pub use engine::{
    FinalityAdvance, FinalityEngine, FinalityError, QcClaim, QcLink, VoteDecision, VoteStrength,
};
pub use header_state::{
    AppliedHeader, LIGHT_HEADER_PROTOCOL_VERSION_MAJOR, LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
    NextHeaderBuildInput, PqFinalityBlockOutcome, PqFinalityDigestPreimage, PqFinalityState,
    SavannaActionProof, SavannaActionProofContext, SavannaBlockHeaderState, SavannaBootstrapState,
    compute_finality_digest_v1, verify_savanna_action_proof,
};
pub use qc::{
    AggregatingPqQc, AggregatingQc, PqQcPolicyAggregator, PqVoteMessage, QcAggregatorState,
    QcSigAggregator, ResolvedFinalizerPolicies, ResolvedPqFinalizerPolicies, VerifiedPqQcProof,
    VerifiedQcProof, VoteAggregateOutcome, VoteIngestOutcome, pq_sign_vote_bls,
    pq_sign_vote_fndsa512, pq_sign_vote_fndsa1024, pq_sign_vote_hss, pq_sign_vote_lms,
    pq_sign_vote_mldsa, pq_sign_vote_mldsa65, verify_dual_finalizers_votes,
    verify_pq_dual_finalizers_votes, verify_pq_qc, verify_pq_qc_basic, verify_pq_qc_parallel,
    verify_pq_qc_resolved, verify_pq_qc_resolved_returning_proof, verify_pq_qc_resolved_with_proof,
    verify_pq_qc_returning_proof, verify_pq_qc_sequential, verify_pq_qc_sig_format,
    verify_pq_qc_sig_weights, verify_pq_qc_with_proof, verify_qc, verify_qc_basic,
    verify_qc_returning_proof, verify_qc_sig_crypto, verify_qc_sig_format, verify_qc_sig_weights,
    verify_qc_with_proof,
};
pub use quorum::{
    FinalizerAuthority, FinalizerKeyScheme, FinalizerPolicy, PqFinalizerAuthority,
    PqFinalizerPolicy, QuorumError, QuorumThresholds,
};
pub use safety::{
    BlockRef, FileSafetyStore, FinalizerSafetyInfo, InMemorySafetyStore, PqFinalizerKeyId,
    PqLeafAlertLevel, PqLeafState, PqSafetyRecord, PqSafetyStore, SAFETY_FILE_MAGIC,
    SAFETY_FILE_VERSION_0, SAFETY_FILE_VERSION_1, SAFETY_FILE_VERSION_2, SafetyFileContents,
    SafetyStore, SafetyStoreError, crc32_ieee, decode_safety_file, decode_safety_file_v2,
    encode_safety_file_v1, encode_safety_file_v2, merge_safety_info_monotonic,
    validate_pq_monotonicity,
};
pub use voting::{
    BlsSecretKey, FinalizerVoteSigner, SavannaFinalityEngine, VoteEvaluation, VoteMessage,
    bls_sign_vote, decide_vote_for_core,
};
