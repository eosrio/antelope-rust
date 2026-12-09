//! Savanna dual-policy BLS12-381 Quorum Certificate verification and vote aggregation.
//!
//! Mirrors Spring `libraries/chain/qc.cpp` while enforcing two P0 security/liveness fixes
//! from `docs/SPRING-FORK-BACKPORTS.md`:
//! - **`SB-01` (QC Pending-Policy Validation Order):** Validates both `active_policy_sig`
//!   and `pending_policy_sig` format, exact bitset length, mutual exclusivity, and weight
//!   quorums strictly *before* comparing dual-finalizer votes across policies, using checked
//!   bitset indexing (eliminating Spring's heap OOB read / `assert()` abort on crafted QCs).
//! - **`SB-02` (64-Bit Weights & Strict `weak_sum > W - T` Boundary):** Computes all weight
//!   sums with checked `u64` arithmetic and transitions `WeakAchieved -> WeakFinal` strictly
//!   when `weak_sum > max_weak_sum_before_weak_final` (`W - T`), never prematurely freezing
//!   aggregation at `weak_sum == W - T`.

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use antelope_crypto::bls::{
    BlsG2VoteAccumulator, BlsVerifiedG2Vote, PreparedBlsMessage, bls_decompress_g2_verified,
    bls_verify_prepared_message_returning_vote, bls_verify_qc_sig_refs,
};
use antelope_crypto::{
    BlsPublicKey, BlsSignature, FnDsa512SecretKey, FnDsa1024SecretKey, HssSecretState,
    LmsSecretState, MlDsa65SecretKey, MlDsaSecretKey, bls_aggregate_signatures, bls_sign,
    bls_verify, fndsa512_verify_bytes, fndsa1024_verify_bytes, lms_verify_bytes,
    mldsa_verify_bytes, mldsa65_verify_bytes, savanna_weak_digest, sha256,
};
use antelope_primitives::{
    Checksum256, DynamicBitset, FcEncode, PqQc, PqQcPolicySig, PqQcSignatureEntry,
    PqQcVoteSignature, Qc, QcSig, WIRE_PQ_KEY_HINT_LEN, WireBlsSignature, WireFinalizerPublicKey,
};

use crate::engine::FinalityError;
use crate::quorum::{FinalizerPolicy, PqFinalizerPolicy, QuorumError};
use crate::voting::VoteMessage;

/// Active (and optional pending) finalizer policies resolved for a QC's target block height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFinalizerPolicies {
    /// Strong finality digest committed by the target block (`strong_digest`).
    pub finality_digest: Checksum256,
    /// Active finalizer policy at the target block.
    pub active_policy: Arc<FinalizerPolicy>,
    /// Pending finalizer policy during a policy transition at the target block, if any.
    pub pending_policy: Option<Arc<FinalizerPolicy>>,
}

/// Validates bitset presence, exact bitset length, and mutual exclusivity between strong
/// and weak votes (`qc.cpp:100-134`).
pub fn verify_qc_sig_format(
    block_num: u32,
    sig: &QcSig,
    policy: &FinalizerPolicy,
) -> Result<(), FinalityError> {
    let num_finalizers = policy.finalizers.len();

    if sig.strong_votes.is_none() && sig.weak_votes.is_none() {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "neither strong_votes nor weak_votes present for policy generation {}",
                policy.generation
            ),
        });
    }

    if let Some(strong) = &sig.strong_votes
        && strong.len() != num_finalizers
    {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "strong_votes bitset length {} does not match policy finalizer count {num_finalizers}",
                strong.len()
            ),
        });
    }

    if let Some(weak) = &sig.weak_votes
        && weak.len() != num_finalizers
    {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "weak_votes bitset length {} does not match policy finalizer count {num_finalizers}",
                weak.len()
            ),
        });
    }

    if let (Some(strong), Some(weak)) = (&sig.strong_votes, &sig.weak_votes) {
        for i in 0..num_finalizers {
            if strong.get(i) == Some(true) && weak.get(i) == Some(true) {
                return Err(FinalityError::InvalidQc {
                    block_num,
                    reason: format!("finalizer bit index {i} voted both strong and weak"),
                });
            }
        }
    }

    Ok(())
}

/// Validates that voted finalizer weights meet `policy.threshold` using checked 64-bit
/// accumulation (`SB-02`, matching `qc.cpp:136-166`).
pub fn verify_qc_sig_weights(
    block_num: u32,
    sig: &QcSig,
    policy: &FinalizerPolicy,
) -> Result<(), FinalityError> {
    let sum_votes = |bitset: &DynamicBitset| -> Result<u64, FinalityError> {
        let mut sum: u64 = 0;
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if bitset.get(idx) == Some(true) {
                sum = sum
                    .checked_add(fin.weight)
                    .ok_or(QuorumError::WeightOverflow)?;
            }
        }
        Ok(sum)
    };

    let strong_weight = match &sig.strong_votes {
        Some(bs) => sum_votes(bs)?,
        None => 0,
    };
    let weak_weight = match &sig.weak_votes {
        Some(bs) => sum_votes(bs)?,
        None => 0,
    };

    if sig.is_strong() {
        if strong_weight < policy.threshold {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: format!(
                    "strong quorum not met: strong_weight={strong_weight} < threshold={}",
                    policy.threshold
                ),
            });
        }
    } else {
        let combined = strong_weight
            .checked_add(weak_weight)
            .ok_or(QuorumError::WeightOverflow)?;
        if combined < policy.threshold {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: format!(
                    "weak quorum not met: strong_weight={strong_weight} + weak_weight={weak_weight} < threshold={}",
                    policy.threshold
                ),
            });
        }
    }

    Ok(())
}

fn vote_same_at(
    active_sig: &QcSig,
    pending_sig: &QcSig,
    active_idx: usize,
    pending_idx: usize,
) -> bool {
    let active_strong = active_sig
        .strong_votes
        .as_ref()
        .is_some_and(|bs| bs.get(active_idx) == Some(true));
    let pending_strong = pending_sig
        .strong_votes
        .as_ref()
        .is_some_and(|bs| bs.get(pending_idx) == Some(true));

    let active_weak = active_sig
        .weak_votes
        .as_ref()
        .is_some_and(|bs| bs.get(active_idx) == Some(true));
    let pending_weak = pending_sig
        .weak_votes
        .as_ref()
        .is_some_and(|bs| bs.get(pending_idx) == Some(true));

    active_strong == pending_strong && active_weak == pending_weak
}

/// Verifies every finalizer present in both active and pending policies cast the exact
/// same vote (strong, weak, or abstain) in both signatures (`qc.cpp:26-51`).
pub fn verify_dual_finalizers_votes(
    block_num: u32,
    active_policy: &FinalizerPolicy,
    pending_policy: &FinalizerPolicy,
    active_sig: &QcSig,
    pending_sig: &QcSig,
) -> Result<(), FinalityError> {
    for (active_idx, active_fin) in active_policy.finalizers.iter().enumerate() {
        for (pending_idx, pending_fin) in pending_policy.finalizers.iter().enumerate() {
            if active_fin.public_key == pending_fin.public_key {
                if !vote_same_at(active_sig, pending_sig, active_idx, pending_idx) {
                    return Err(FinalityError::DualPolicyMismatch { block_num });
                }
                break;
            }
        }
    }
    Ok(())
}

/// Performs all structural, weight, and dual-finalizer QC checks in strict **`SB-01`** order:
/// active format/weights -> pending format/weights -> dual-finalizer vote consistency.
pub fn verify_qc_basic(qc: &Qc, policies: &ResolvedFinalizerPolicies) -> Result<(), FinalityError> {
    verify_qc_sig_format(qc.block_num, &qc.active_policy_sig, &policies.active_policy)?;
    verify_qc_sig_weights(qc.block_num, &qc.active_policy_sig, &policies.active_policy)?;

    match (&qc.pending_policy_sig, &policies.pending_policy) {
        (Some(pending_sig), Some(pending_policy)) => {
            // SB-01: MUST validate pending bitset lengths & weights BEFORE comparing dual votes!
            verify_qc_sig_format(qc.block_num, pending_sig, pending_policy)?;
            verify_qc_sig_weights(qc.block_num, pending_sig, pending_policy)?;
            verify_dual_finalizers_votes(
                qc.block_num,
                &policies.active_policy,
                pending_policy,
                &qc.active_policy_sig,
                pending_sig,
            )?;
        }
        (Some(_), None) => {
            return Err(FinalityError::InvalidQc {
                block_num: qc.block_num,
                reason: "qc contains pending policy signature for nonexistent pending policy"
                    .into(),
            });
        }
        (None, Some(_)) => {
            return Err(FinalityError::InvalidQc {
                block_num: qc.block_num,
                reason: "qc missing pending policy signature for active pending policy".into(),
            });
        }
        (None, None) => {}
    }

    Ok(())
}

/// Verifies the aggregated BLS12-381 signature for a single policy (`qc.cpp:168-209`).
pub fn verify_qc_sig_crypto(
    block_num: u32,
    sig: &QcSig,
    policy: &FinalizerPolicy,
    strong_digest: &Checksum256,
) -> Result<(), FinalityError> {
    let mut strong_keys: Vec<&BlsPublicKey> = Vec::new();
    if let Some(strong_bits) = &sig.strong_votes {
        strong_keys.reserve(policy.finalizers.len());
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if strong_bits.get(idx) == Some(true) {
                strong_keys.push(&fin.public_key);
            }
        }
    }

    let mut weak_keys: Vec<&BlsPublicKey> = Vec::new();
    if let Some(weak_bits) = &sig.weak_votes {
        weak_keys.reserve(policy.finalizers.len());
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if weak_bits.get(idx) == Some(true) {
                weak_keys.push(&fin.public_key);
            }
        }
    }

    let bls_sig = BlsSignature::from(sig.sig);
    let ok = bls_verify_qc_sig_refs(&strong_keys, strong_digest, &weak_keys, &bls_sig)
        .map_err(|_| FinalityError::InvalidQcSignature { block_num })?;
    if !ok {
        return Err(FinalityError::InvalidQcSignature { block_num });
    }
    Ok(())
}

fn verify_qc_crypto_only(
    qc: &Qc,
    policies: &ResolvedFinalizerPolicies,
) -> Result<(), FinalityError> {
    verify_qc_sig_crypto(
        qc.block_num,
        &qc.active_policy_sig,
        &policies.active_policy,
        &policies.finality_digest,
    )?;
    if let (Some(pending_sig), Some(pending_policy)) =
        (&qc.pending_policy_sig, &policies.pending_policy)
    {
        verify_qc_sig_crypto(
            qc.block_num,
            pending_sig,
            pending_policy,
            &policies.finality_digest,
        )?;
    }
    Ok(())
}

fn compute_qc_digest(qc: &Qc) -> Result<Checksum256, FinalityError> {
    Ok(sha256(&qc.to_fc_bytes()?))
}

/// Opaque, cryptographically-bound proof that a specific [`Qc`] passed BLS12-381 signature
/// verification against an exact `(block_num, active_policy, pending_policy, finality_digest)`
/// tuple.
///
/// All fields are strictly private (and `Serialize`/`Deserialize`/`Default` are deliberately not
/// implemented) so callers outside `antelope-finality` cannot forge or mutate a proof. A
/// [`VerifiedQcProof`] can ONLY be obtained via:
/// 1. [`verify_qc_returning_proof`] (full `verify_qc` including BLS12-381 pairings),
/// 2. [`AggregatingQc::get_best_qc_with_proof`] (QC assembled solely from individually
///    `bls_verify`-validated votes, or backed by a matching verified received QC), or
/// 3. [`AggregatingQc::try_verify_incoming_qc_from_votes`] (incoming remote QC whose active and
///    optional pending aggregate signatures match bit-for-bit the exact G2 point sum of
///    individually `bls_verify`-validated votes already cached in [`AggregatingQc`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedQcProof {
    block_num: u32,
    active_policy_hash: Checksum256,
    pending_policy_hash: Option<Checksum256>,
    finality_digest: Checksum256,
    qc_digest: Checksum256,
}

impl VerifiedQcProof {
    /// Private trusted constructor binding all 5 consensus inputs. MUST only be called after
    /// cryptographic BLS12-381 verification of the QC or of every constituent vote.
    fn compute_binding(
        qc: &Qc,
        policies: &ResolvedFinalizerPolicies,
    ) -> Result<Self, FinalityError> {
        let active_policy_hash = policies.active_policy.digest()?;
        let pending_policy_hash = match &policies.pending_policy {
            Some(pending) => Some(pending.digest()?),
            None => None,
        };
        Self::from_policy_hashes(
            qc,
            active_policy_hash,
            pending_policy_hash,
            policies.finality_digest,
        )
    }

    /// Private trusted constructor reusing precomputed policy digests bound to an immutable
    /// [`AggregatingQc`]. MUST only be called after full BLS12-381 verification or bit-for-bit
    /// subset G2 vote summation verification.
    fn from_policy_hashes(
        qc: &Qc,
        active_policy_hash: Checksum256,
        pending_policy_hash: Option<Checksum256>,
        finality_digest: Checksum256,
    ) -> Result<Self, FinalityError> {
        let qc_digest = compute_qc_digest(qc)?;
        Ok(Self {
            block_num: qc.block_num,
            active_policy_hash,
            pending_policy_hash,
            finality_digest,
            qc_digest,
        })
    }

    /// Returns `true` iff ALL 5 bound consensus fields match `(qc, policies)` identically.
    pub fn matches(
        &self,
        qc: &Qc,
        policies: &ResolvedFinalizerPolicies,
    ) -> Result<bool, FinalityError> {
        if self.block_num != qc.block_num
            || self.finality_digest != policies.finality_digest
            || self.pending_policy_hash.is_some() != policies.pending_policy.is_some()
        {
            return Ok(false);
        }
        let active_policy_hash = policies.active_policy.digest()?;
        if self.active_policy_hash != active_policy_hash {
            return Ok(false);
        }
        if let (Some(expected_pending), Some(pending_policy)) =
            (self.pending_policy_hash, &policies.pending_policy)
            && expected_pending != pending_policy.digest()?
        {
            return Ok(false);
        }
        let qc_digest = compute_qc_digest(qc)?;
        Ok(self.qc_digest == qc_digest)
    }

    /// Block number certified by this proof.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// `SHA-256(fc::raw::pack(active_policy))` bound to this proof.
    #[must_use]
    pub const fn active_policy_hash(&self) -> Checksum256 {
        self.active_policy_hash
    }

    /// Optional `SHA-256(fc::raw::pack(pending_policy))` bound to this proof.
    #[must_use]
    pub const fn pending_policy_hash(&self) -> Option<Checksum256> {
        self.pending_policy_hash
    }

    /// Strong finality digest (`strong_digest`) bound to this proof.
    #[must_use]
    pub const fn finality_digest(&self) -> Checksum256 {
        self.finality_digest
    }

    /// `SHA-256(fc::raw::pack(qc))` bound to this proof.
    #[must_use]
    pub const fn qc_digest(&self) -> Checksum256 {
        self.qc_digest
    }
}

/// Runs complete Savanna QC verification: `SB-01` structural/weight/dual checks followed
/// by pure-Rust BLS12-381 aggregate pairing verification on active (and pending) policies.
pub fn verify_qc(qc: &Qc, policies: &ResolvedFinalizerPolicies) -> Result<(), FinalityError> {
    verify_qc_basic(qc, policies)?;
    verify_qc_crypto_only(qc, policies)
}

/// Runs complete Savanna QC verification ([`verify_qc`], including BLS12-381 pairing checks)
/// and returns an opaque [`VerifiedQcProof`] cryptographically bound to all 5 consensus inputs.
pub fn verify_qc_returning_proof(
    qc: &Qc,
    policies: &ResolvedFinalizerPolicies,
) -> Result<VerifiedQcProof, FinalityError> {
    verify_qc(qc, policies)?;
    VerifiedQcProof::compute_binding(qc, policies)
}

/// Verifies a Savanna [`Qc`] against `policies`, skipping redundant BLS12-381 pairing checks
/// **only** when `proof` is `Some(p)` and ALL 5 bound consensus fields match `(qc, policies)`.
///
/// Always executes [`verify_qc_basic`] synchronously (`SB-01` format, `SB-02` weights, and
/// dual-finalizer consistency). On `None` or **any** binding mismatch, falls back **fail-closed**
/// to full [`verify_qc_sig_crypto`].
pub fn verify_qc_with_proof(
    qc: &Qc,
    policies: &ResolvedFinalizerPolicies,
    proof: Option<&VerifiedQcProof>,
) -> Result<(), FinalityError> {
    verify_qc_basic(qc, policies)?;
    if let Some(p) = proof
        && p.matches(qc, policies)?
    {
        return Ok(());
    }
    verify_qc_crypto_only(qc, policies)
}

/// State machine for [`QcSigAggregator`] (`aggregating_qc_sig_t::state_t`, `qc.hpp:138`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QcAggregatorState {
    /// Neither strong nor weak quorum met; strong QC is still achievable.
    Unrestricted,
    /// `weak_sum > W - T`, so only a weak QC can ever be achieved.
    Restricted,
    /// Weak quorum met (`strong + weak >= T`), while `weak_sum <= W - T` so strong QC is still possible!
    WeakAchieved,
    /// Weak quorum met AND `weak_sum > W - T`, so strong QC is mathematically impossible.
    WeakFinal,
    /// Strong quorum met (`strong_sum >= T`).
    Strong,
}

/// Result of submitting a single finalizer vote to [`QcSigAggregator::add_vote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoteAggregateOutcome {
    /// Vote accepted and aggregated.
    Accepted,
    /// Finalizer at `index` already voted on this block.
    Duplicate,
}

fn bitset_is_subset(subset: &DynamicBitset, superset: &DynamicBitset) -> bool {
    if subset.len() != superset.len() {
        return false;
    }
    subset
        .as_bytes()
        .iter()
        .zip(superset.as_bytes().iter())
        .all(|(&s, &sup)| (s & !sup) == 0)
}

fn iter_set_bits(bitset: &DynamicBitset) -> impl Iterator<Item = usize> + '_ {
    let len = bitset.len();
    bitset
        .as_bytes()
        .iter()
        .enumerate()
        .flat_map(move |(byte_idx, &byte)| {
            let mut remaining = byte;
            let base = byte_idx * 8;
            std::iter::from_fn(move || {
                if remaining == 0 {
                    return None;
                }
                let tz = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                let bit_idx = base + tz;
                (bit_idx < len).then_some(bit_idx)
            })
        })
}

fn iter_diff_bits<'a>(
    superset: &'a DynamicBitset,
    subset: &'a DynamicBitset,
) -> impl Iterator<Item = usize> + 'a {
    let len = superset.len();
    superset
        .as_bytes()
        .iter()
        .zip(subset.as_bytes().iter())
        .enumerate()
        .flat_map(move |(byte_idx, (&sup, &sub))| {
            let mut remaining = sup & !sub;
            let base = byte_idx * 8;
            std::iter::from_fn(move || {
                if remaining == 0 {
                    return None;
                }
                let tz = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                let bit_idx = base + tz;
                (bit_idx < len).then_some(bit_idx)
            })
        })
}

/// Clean-room Savanna per-policy BLS vote aggregator with **`SB-02`** fixes:
/// - Checked 64-bit weight totals (`u64::checked_add`).
/// - Strict `weak_sum > max_weak_sum_before_weak_final` (`W - T`) transition across **all**
///   states (`Unrestricted`, `Restricted`, `WeakAchieved`) so `weak_sum == W - T` never
///   prematurely discards subsequent strong votes!
#[derive(Debug, Clone)]
pub struct QcSigAggregator {
    weights: Vec<u64>,
    quorum: u64,
    max_weak_sum_before_weak_final: u64,
    state: QcAggregatorState,
    strong_sum: u64,
    weak_sum: u64,
    strong_bits: DynamicBitset,
    weak_bits: DynamicBitset,
    strong_sigs: Vec<BlsSignature>,
    weak_sigs: Vec<BlsSignature>,
    /// Individually subgroup-checked strong `G2Affine` vote points keyed by voter index
    /// (`index < weights.len()`, strictly disjoint from `weak_g2_votes`).
    strong_g2_votes: BTreeMap<usize, BlsVerifiedG2Vote>,
    /// Running `G2Projective` sum of every entry currently in `strong_g2_votes`.
    strong_g2_sum: BlsG2VoteAccumulator,
    /// Individually subgroup-checked weak `G2Affine` vote points keyed by voter index
    /// (`index < weights.len()`, strictly disjoint from `strong_g2_votes`).
    weak_g2_votes: BTreeMap<usize, BlsVerifiedG2Vote>,
    /// Running `G2Projective` sum of every entry currently in `weak_g2_votes`.
    weak_g2_sum: BlsG2VoteAccumulator,
}

impl QcSigAggregator {
    /// Initializes a vote aggregator for `policy`, validating thresholds and checked 64-bit weights.
    pub fn new(policy: &FinalizerPolicy) -> Result<Self, QuorumError> {
        let thresholds = policy.validate()?;
        Ok(Self::from_validated_weights(
            policy.finalizers.iter().map(|f| f.weight).collect(),
            thresholds.threshold,
            thresholds.max_weak_sum_before_weak_final,
        ))
    }

    /// Initializes a vote aggregator from pre-validated policy weights & thresholds (used by
    /// high-throughput DST campaigns that already validated the policy once at genesis).
    pub(crate) fn from_validated_weights(
        weights: Vec<u64>,
        quorum: u64,
        max_weak_sum_before_weak_final: u64,
    ) -> Self {
        let num_finalizers = weights.len();
        Self {
            weights,
            quorum,
            max_weak_sum_before_weak_final,
            state: QcAggregatorState::Unrestricted,
            strong_sum: 0,
            weak_sum: 0,
            strong_bits: DynamicBitset::new(num_finalizers),
            weak_bits: DynamicBitset::new(num_finalizers),
            strong_sigs: Vec::new(),
            weak_sigs: Vec::new(),
            strong_g2_votes: BTreeMap::new(),
            strong_g2_sum: BlsG2VoteAccumulator::new(),
            weak_g2_votes: BTreeMap::new(),
            weak_g2_sum: BlsG2VoteAccumulator::new(),
        }
    }

    /// Returns the current [`QcAggregatorState`].
    #[must_use]
    pub const fn state(&self) -> QcAggregatorState {
        self.state
    }

    /// Returns `true` if a strong or weak quorum has been achieved.
    #[must_use]
    pub const fn is_quorum_met(&self) -> bool {
        matches!(
            self.state,
            QcAggregatorState::WeakAchieved
                | QcAggregatorState::WeakFinal
                | QcAggregatorState::Strong
        )
    }

    /// Returns accumulated strong vote weight.
    #[must_use]
    pub const fn strong_sum(&self) -> u64 {
        self.strong_sum
    }

    /// Returns accumulated weak vote weight.
    #[must_use]
    pub const fn weak_sum(&self) -> u64 {
        self.weak_sum
    }

    /// Returns `true` if finalizer `index` has already cast a strong or weak vote.
    #[must_use]
    pub fn has_voted(&self, index: usize) -> bool {
        self.strong_bits.get(index) == Some(true) || self.weak_bits.get(index) == Some(true)
    }

    /// Aggregates a validated finalizer vote at `index`, caching its subgroup-checked in-memory
    /// `G2Affine` vote point when valid.
    pub fn add_vote(
        &mut self,
        index: usize,
        strong: bool,
        sig: BlsSignature,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        if index >= self.weights.len() {
            return Err(FinalityError::InvalidTransition {
                reason: "finalizer index out of bounds in QcSigAggregator",
            });
        }
        if self.has_voted(index) {
            return Ok(VoteAggregateOutcome::Duplicate);
        }
        let verified_g2 = bls_decompress_g2_verified(&sig).ok();
        self.add_vote_inner(index, strong, Some(sig), verified_g2)
    }

    /// Aggregates an individually pairing-verified finalizer vote together with its already
    /// decoded and subgroup-checked [`BlsVerifiedG2Vote`], avoiding redundant 192-byte decoding
    /// or `is_torsion_free()` checks during [`AggregatingQc::ingest_vote`].
    pub(crate) fn add_verified_vote(
        &mut self,
        index: usize,
        strong: bool,
        sig: BlsSignature,
        verified_g2: BlsVerifiedG2Vote,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        self.add_vote_inner(index, strong, Some(sig), Some(verified_g2))
    }

    /// Aggregates a vote through the exact `SB-02` weight/state machine without buffering a
    /// 192-byte BLS signature (used in high-throughput DST when `verify_real_bls_crypto == false`).
    pub(crate) fn add_vote_without_sig(
        &mut self,
        index: usize,
        strong: bool,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        self.add_vote_inner(index, strong, None, None)
    }

    fn add_vote_inner(
        &mut self,
        index: usize,
        strong: bool,
        sig: Option<BlsSignature>,
        verified_g2: Option<BlsVerifiedG2Vote>,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        let weight = *self
            .weights
            .get(index)
            .ok_or(FinalityError::InvalidTransition {
                reason: "finalizer index out of bounds in QcSigAggregator",
            })?;

        if self.has_voted(index) {
            return Ok(VoteAggregateOutcome::Duplicate);
        }

        if strong {
            self.strong_bits.set(index, true);
            if let Some(s) = sig {
                self.strong_sigs.push(s);
            }
            if let Some(g2) = verified_g2 {
                self.strong_g2_votes.insert(index, g2);
                self.strong_g2_sum.add(&g2);
            }
            self.strong_sum = self
                .strong_sum
                .checked_add(weight)
                .ok_or(QuorumError::WeightOverflow)?;

            let combined = self
                .strong_sum
                .checked_add(self.weak_sum)
                .ok_or(QuorumError::WeightOverflow)?;

            match self.state {
                QcAggregatorState::Unrestricted => {
                    if self.strong_sum >= self.quorum {
                        self.state = QcAggregatorState::Strong;
                    } else if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakAchieved;
                    }
                }
                QcAggregatorState::Restricted => {
                    if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakFinal;
                    }
                }
                QcAggregatorState::WeakAchieved => {
                    if self.strong_sum >= self.quorum {
                        self.state = QcAggregatorState::Strong;
                    }
                }
                QcAggregatorState::WeakFinal | QcAggregatorState::Strong => {}
            }
        } else {
            self.weak_bits.set(index, true);
            if let Some(s) = sig {
                self.weak_sigs.push(s);
            }
            if let Some(g2) = verified_g2 {
                self.weak_g2_votes.insert(index, g2);
                self.weak_g2_sum.add(&g2);
            }
            self.weak_sum = self
                .weak_sum
                .checked_add(weight)
                .ok_or(QuorumError::WeightOverflow)?;

            let combined = self
                .strong_sum
                .checked_add(self.weak_sum)
                .ok_or(QuorumError::WeightOverflow)?;

            match self.state {
                QcAggregatorState::Unrestricted | QcAggregatorState::Restricted => {
                    if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakAchieved;
                    }
                    if self.weak_sum > self.max_weak_sum_before_weak_final {
                        if self.state == QcAggregatorState::WeakAchieved {
                            self.state = QcAggregatorState::WeakFinal;
                        } else if self.state == QcAggregatorState::Unrestricted {
                            self.state = QcAggregatorState::Restricted;
                        }
                    }
                }
                QcAggregatorState::WeakAchieved => {
                    // SB-02 fix: strict `>` (NOT `>=`) so `weak_sum == W - T` still allows
                    // remaining unvoted finalizers (weight T) to reach Strong quorum!
                    if self.weak_sum > self.max_weak_sum_before_weak_final {
                        self.state = QcAggregatorState::WeakFinal;
                    }
                }
                QcAggregatorState::WeakFinal | QcAggregatorState::Strong => {}
            }
        }

        Ok(VoteAggregateOutcome::Accepted)
    }

    fn aggregate_cached_or_wire(&self, include_weak: bool) -> Result<BlsSignature, FinalityError> {
        if !include_weak {
            if self.strong_g2_votes.len() == self.strong_sigs.len() {
                return Ok(self.strong_g2_sum.finalize());
            }
            return bls_aggregate_signatures(&self.strong_sigs)
                .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 });
        }

        if self.strong_g2_votes.len() == self.strong_sigs.len()
            && self.weak_g2_votes.len() == self.weak_sigs.len()
        {
            let mut acc = self.strong_g2_sum;
            acc.add_accumulator(&self.weak_g2_sum);
            return Ok(acc.finalize());
        }

        let mut all_sigs = Vec::with_capacity(self.strong_sigs.len() + self.weak_sigs.len());
        all_sigs.extend_from_slice(&self.strong_sigs);
        all_sigs.extend_from_slice(&self.weak_sigs);
        bls_aggregate_signatures(&all_sigs)
            .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })
    }

    fn accumulate_leg_from_cache(
        incoming_bits: &DynamicBitset,
        cached_bits: &DynamicBitset,
        cached_votes: &BTreeMap<usize, BlsVerifiedG2Vote>,
        cached_sum: &BlsG2VoteAccumulator,
        other_kind_votes: &BTreeMap<usize, BlsVerifiedG2Vote>,
        acc: &mut BlsG2VoteAccumulator,
    ) -> Option<usize> {
        let incoming_count = incoming_bits.count_ones();
        if incoming_count == 0 {
            return Some(0);
        }

        let cached_count = cached_votes.len();
        if cached_count == cached_bits.count_ones()
            && cached_sum.count() == cached_count
            && cached_count.saturating_sub(incoming_count) < incoming_count
        {
            // Complement fast-path: `sum(subset) = total - sum(cached \ subset)` uses
            // `cached_count - incoming_count` mixed G2 subtractions (e.g., 3 ops for 15-of-18!).
            acc.add_accumulator(cached_sum);
            for idx in iter_diff_bits(cached_bits, incoming_bits) {
                let vote = cached_votes.get(&idx)?;
                acc.sub(vote);
            }
            return Some(incoming_count);
        }

        for idx in iter_set_bits(incoming_bits) {
            if other_kind_votes.contains_key(&idx) {
                return None;
            }
            let vote = cached_votes.get(&idx)?;
            acc.add(vote);
        }
        Some(incoming_count)
    }

    /// Checks whether every strong bit in `incoming_sig.strong_votes` exists in `strong_g2_votes`
    /// and every weak bit in `incoming_sig.weak_votes` exists in `weak_g2_votes` (strictly never
    /// mixing strong and weak votes), sums those exact cached `G2Affine` points in `G2Projective`,
    /// and returns `true` **iff** the canonical 192-byte result matches `incoming_sig.sig`
    /// bit-for-bit.
    pub(crate) fn verify_sig_from_cached_votes(&self, incoming_sig: &QcSig) -> bool {
        if let Some(strong_bits) = &incoming_sig.strong_votes
            && !bitset_is_subset(strong_bits, &self.strong_bits)
        {
            return false;
        }
        if let Some(weak_bits) = &incoming_sig.weak_votes
            && !bitset_is_subset(weak_bits, &self.weak_bits)
        {
            return false;
        }

        let mut acc = BlsG2VoteAccumulator::new();
        let mut expected_count = 0usize;

        if let Some(strong_bits) = &incoming_sig.strong_votes {
            let Some(n) = Self::accumulate_leg_from_cache(
                strong_bits,
                &self.strong_bits,
                &self.strong_g2_votes,
                &self.strong_g2_sum,
                &self.weak_g2_votes,
                &mut acc,
            ) else {
                return false;
            };
            expected_count += n;
        }

        if let Some(weak_bits) = &incoming_sig.weak_votes {
            let Some(n) = Self::accumulate_leg_from_cache(
                weak_bits,
                &self.weak_bits,
                &self.weak_g2_votes,
                &self.weak_g2_sum,
                &self.strong_g2_votes,
                &mut acc,
            ) else {
                return false;
            };
            expected_count += n;
        }

        if expected_count == 0 || acc.count() != expected_count {
            return false;
        }

        let expected_sig = acc.finalize();
        expected_sig.as_bytes() == &incoming_sig.sig.0
    }

    /// Extracts an aggregated [`QcSig`] once quorum is met, returning `None` if quorum is not yet met.
    pub fn extract_qc_sig(&self) -> Result<Option<QcSig>, FinalityError> {
        if !self.is_quorum_met() {
            return Ok(None);
        }

        if self.state == QcAggregatorState::Strong {
            let agg = self.aggregate_cached_or_wire(false)?;
            return Ok(Some(QcSig {
                strong_votes: Some(self.strong_bits.clone()),
                weak_votes: None,
                sig: WireBlsSignature::from(agg),
            }));
        }

        let agg = self.aggregate_cached_or_wire(true)?;

        let strong_votes = if self.strong_bits.as_bytes().iter().all(|&b| b == 0) {
            None
        } else {
            Some(self.strong_bits.clone())
        };
        let weak_votes = Some(self.weak_bits.clone());

        Ok(Some(QcSig {
            strong_votes,
            weak_votes,
            sig: WireBlsSignature::from(agg),
        }))
    }

    /// Extracts a combined (`strong + weak`) [`QcSig`] whenever quorum is met, even if strong
    /// quorum has already been achieved. Used during dual-policy transitions when one policy is
    /// Strong and the other is Weak with overlapping weak voters so every dual finalizer bit
    /// remains identical across `active_policy_sig` and `pending_policy_sig`.
    pub fn extract_combined_qc_sig(&self) -> Result<Option<QcSig>, FinalityError> {
        if !self.is_quorum_met() {
            return Ok(None);
        }
        if self.weak_sigs.is_empty() {
            return self.extract_qc_sig();
        }
        let agg = self.aggregate_cached_or_wire(true)?;
        let strong_votes = if self.strong_bits.as_bytes().iter().all(|&b| b == 0) {
            None
        } else {
            Some(self.strong_bits.clone())
        };
        Ok(Some(QcSig {
            strong_votes,
            weak_votes: Some(self.weak_bits.clone()),
            sig: WireBlsSignature::from(agg),
        }))
    }

    /// Extracts an aggregated [`QcSig`] with the exact same quorum bitsets and strong/weak
    /// classification as [`Self::extract_qc_sig`], omitting the BLS12-381 G2 point addition
    /// for high-throughput DST campaigns when `verify_real_bls_crypto == false`.
    pub(crate) fn extract_qc_sig_unaggregated(&self) -> Option<QcSig> {
        if !self.is_quorum_met() {
            return None;
        }
        let zero_sig = WireBlsSignature::from(
            BlsSignature::from_slice(&[0u8; 192]).expect("192-byte zero BLS signature"),
        );
        if self.state == QcAggregatorState::Strong {
            return Some(QcSig {
                strong_votes: Some(self.strong_bits.clone()),
                weak_votes: None,
                sig: zero_sig,
            });
        }
        let strong_votes = if self.strong_bits.as_bytes().iter().all(|&b| b == 0) {
            None
        } else {
            Some(self.strong_bits.clone())
        };
        Some(QcSig {
            strong_votes,
            weak_votes: Some(self.weak_bits.clone()),
            sig: zero_sig,
        })
    }
}

/// Outcome of submitting a gossiped or local [`VoteMessage`] into [`AggregatingQc::ingest_vote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoteIngestOutcome {
    /// Vote passed BLS12-381 signature verification and was newly aggregated into active and/or
    /// pending policy aggregators. Safe to gossip to peers.
    Accepted {
        /// `true` iff this vote caused overall (active + optional pending) quorum to be met.
        quorum_newly_met: bool,
        /// `true` iff this vote caused overall strong quorum to be met.
        strong_newly_met: bool,
    },
    /// Finalizer already cast a vote on this block (no-op; do NOT re-gossip).
    Duplicate,
    /// `vote.finalizer_key` is not in the active or pending finalizer policy (do NOT gossip).
    UnknownFinalizer,
    /// BLS12-381 signature failed verification over `strong_digest` / `weak_digest` (do NOT gossip).
    InvalidSignature,
}

/// Thread-compatible dual-policy Savanna QC vote aggregator mirroring Spring
/// `eosio::chain::aggregating_qc_t` (`libraries/chain/qc.cpp:365-532`).
///
/// Enforces:
/// - Cheap unknown-key and duplicate checks *before* BLS12-381 pairing verification.
/// - Strict BLS12-381 signature verification *before* mutating any bitset or aggregate signature.
/// - Dual-policy quorum gating: when `pending_policy` is present, BOTH active and pending
///   policies must satisfy quorum AND every dual finalizer's vote must match (`SB-01` & `SB-02`).
#[derive(Debug, Clone)]
pub struct AggregatingQc {
    strong_digest: Checksum256,
    weak_digest: [u8; 36],
    strong_prepared: OnceLock<PreparedBlsMessage>,
    weak_prepared: OnceLock<PreparedBlsMessage>,
    active_policy: Arc<FinalizerPolicy>,
    active_policy_hash: OnceLock<Checksum256>,
    active_agg: QcSigAggregator,
    pending_policy: Option<Arc<FinalizerPolicy>>,
    pending_policy_hash: OnceLock<Option<Checksum256>>,
    pending_agg: Option<QcSigAggregator>,
    /// Verified received QC stored atomically as a consistent `(active, optional pending)` pair
    /// so dual-policy weak QCs from two peers can never mix incompatible dual-voter bitsets.
    received_qc: Option<Qc>,
    /// Optional cryptographic proof backing `received_qc` when supplied via
    /// [`Self::set_received_qc_with_proof`]. Always cleared on legacy `set_received_qc` updates so
    /// unverified received QCs can never produce a fast-path [`VerifiedQcProof`].
    received_qc_proof: Option<VerifiedQcProof>,
}

impl AggregatingQc {
    /// Creates a new dual-policy [`AggregatingQc`] for a block with `strong_digest`,
    /// `active_policy`, and optional `pending_policy`.
    pub fn new(
        strong_digest: Checksum256,
        active_policy: Arc<FinalizerPolicy>,
        pending_policy: Option<Arc<FinalizerPolicy>>,
    ) -> Result<Self, QuorumError> {
        let active_agg = QcSigAggregator::new(&active_policy)?;
        let pending_agg = match &pending_policy {
            Some(p) => Some(QcSigAggregator::new(p)?),
            None => None,
        };
        Ok(Self {
            strong_digest,
            weak_digest: savanna_weak_digest(&strong_digest),
            strong_prepared: OnceLock::new(),
            weak_prepared: OnceLock::new(),
            active_policy,
            active_policy_hash: OnceLock::new(),
            active_agg,
            pending_policy,
            pending_policy_hash: OnceLock::new(),
            pending_agg,
            received_qc: None,
            received_qc_proof: None,
        })
    }

    fn resolved_policies(&self) -> ResolvedFinalizerPolicies {
        ResolvedFinalizerPolicies {
            finality_digest: self.strong_digest,
            active_policy: Arc::clone(&self.active_policy),
            pending_policy: self.pending_policy.clone(),
        }
    }

    fn active_policy_hash(&self) -> Result<Checksum256, FinalityError> {
        if let Some(&h) = self.active_policy_hash.get() {
            return Ok(h);
        }
        let h = self.active_policy.digest()?;
        let _ = self.active_policy_hash.set(h);
        Ok(h)
    }

    fn pending_policy_hash(&self) -> Result<Option<Checksum256>, FinalityError> {
        if let Some(&h) = self.pending_policy_hash.get() {
            return Ok(h);
        }
        let h = match &self.pending_policy {
            Some(pending) => Some(pending.digest()?),
            None => None,
        };
        let _ = self.pending_policy_hash.set(h);
        Ok(h)
    }

    fn mint_verified_proof(&self, qc: &Qc) -> Result<VerifiedQcProof, FinalityError> {
        VerifiedQcProof::from_policy_hashes(
            qc,
            self.active_policy_hash()?,
            self.pending_policy_hash()?,
            self.strong_digest,
        )
    }

    /// Returns the strong finality digest tracked by this aggregator.
    #[must_use]
    pub const fn strong_digest(&self) -> Checksum256 {
        self.strong_digest
    }

    /// Returns `true` iff both active and (if present) pending policies have reached quorum
    /// (either via aggregated live votes or a previously received verified QC).
    #[must_use]
    pub fn is_quorum_met(&self) -> bool {
        if self.received_qc.is_some() {
            return true;
        }
        let active_met = self.active_agg.is_quorum_met();
        let pending_met = self
            .pending_agg
            .as_ref()
            .is_none_or(QcSigAggregator::is_quorum_met);
        active_met && pending_met
    }

    /// Returns `true` iff a strong QC is currently available across active and optional pending
    /// policies.
    #[must_use]
    pub fn is_strong_met(&self) -> bool {
        if self.received_qc_is_strong() {
            return true;
        }
        let active_strong = self.active_agg.state() == QcAggregatorState::Strong;
        let pending_strong = self
            .pending_agg
            .as_ref()
            .is_none_or(|p| p.state() == QcAggregatorState::Strong);
        active_strong && pending_strong
    }

    /// Returns `true` iff a previously received QC is strong across active and optional pending
    /// policies (`qc.cpp:436-441`).
    #[must_use]
    pub fn received_qc_is_strong(&self) -> bool {
        self.received_qc.as_ref().is_some_and(Qc::is_strong)
    }

    /// Returns `true` iff `key` has already voted in the active or pending aggregator.
    #[must_use]
    pub fn has_voted(&self, key: &BlsPublicKey) -> bool {
        let active_voted = self
            .active_policy
            .finalizers
            .iter()
            .position(|f| f.public_key == *key)
            .is_some_and(|idx| self.active_agg.has_voted(idx));
        let pending_voted = match (&self.pending_policy, &self.pending_agg) {
            (Some(pol), Some(agg)) => pol
                .finalizers
                .iter()
                .position(|f| f.public_key == *key)
                .is_some_and(|idx| agg.has_voted(idx)),
            _ => false,
        };
        active_voted || pending_voted
    }

    /// Records a previously verified [`Qc`] received from another block (`qc.cpp:424-434`),
    /// upgrading atomically only when no received QC is stored or a Strong QC supersedes a Weak QC.
    /// Returns `true` iff the received QC improved on any previously stored received QC.
    pub fn set_received_qc(&mut self, qc: &Qc) -> Result<bool, FinalityError> {
        let policies = self.resolved_policies();
        verify_qc_basic(qc, &policies)?;

        let replace = match &self.received_qc {
            None => true,
            Some(prev) => !prev.is_strong() && qc.is_strong(),
        };
        if replace {
            self.received_qc = Some(qc.clone());
            self.received_qc_proof = None;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Records a received [`Qc`] together with an optional [`VerifiedQcProof`], upgrading
    /// atomically when no received QC is stored or a Strong QC supersedes a Weak QC.
    ///
    /// Always runs [`verify_qc_basic`]; if `proof` is `None` or does not match `(qc, self.policies)`,
    /// falls back **fail-closed** to full BLS12-381 verification via [`verify_qc_returning_proof`]
    /// so stored proofs are guaranteed cryptographically authentic.
    pub fn set_received_qc_with_proof(
        &mut self,
        qc: &Qc,
        proof: Option<&VerifiedQcProof>,
    ) -> Result<bool, FinalityError> {
        let policies = self.resolved_policies();
        verify_qc_basic(qc, &policies)?;
        let verified_proof = match proof {
            Some(p) if p.matches(qc, &policies)? => p.clone(),
            _ => verify_qc_returning_proof(qc, &policies)?,
        };

        let replace = match &self.received_qc {
            None => true,
            Some(prev) => !prev.is_strong() && qc.is_strong(),
        };
        if replace {
            self.received_qc = Some(qc.clone());
            self.received_qc_proof = Some(verified_proof);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Verifies and aggregates one [`VoteMessage`] into active and/or pending policy aggregators
    /// (`qc.cpp:443-500`). Never mutates state on unknown keys, duplicates, or invalid signatures.
    pub fn ingest_vote(&mut self, vote: &VoteMessage) -> Result<VoteIngestOutcome, FinalityError> {
        let active_idx = self
            .active_policy
            .finalizers
            .iter()
            .position(|f| f.public_key == vote.finalizer_key);
        let pending_idx = self.pending_policy.as_ref().and_then(|pol| {
            pol.finalizers
                .iter()
                .position(|f| f.public_key == vote.finalizer_key)
        });

        if active_idx.is_none() && pending_idx.is_none() {
            return Ok(VoteIngestOutcome::UnknownFinalizer);
        }

        let need_active = active_idx.is_some_and(|i| !self.active_agg.has_voted(i));
        let need_pending = match (pending_idx, &self.pending_agg) {
            (Some(i), Some(agg)) => !agg.has_voted(i),
            _ => false,
        };
        if !need_active && !need_pending {
            return Ok(VoteIngestOutcome::Duplicate);
        }

        // Verify BLS12-381 signature BEFORE mutating any aggregator bitset, reusing the
        // lazily prepared G2 message point for this block's strong/weak finality digest and
        // retaining the already-subgroup-checked `G2Affine` vote point for subset QC proofs.
        let prepared_msg = if vote.strong {
            self.strong_prepared
                .get_or_init(|| PreparedBlsMessage::new(self.strong_digest.as_bytes()))
        } else {
            self.weak_prepared
                .get_or_init(|| PreparedBlsMessage::new(&self.weak_digest))
        };
        let verified_g2 = match bls_verify_prepared_message_returning_vote(
            &vote.finalizer_key,
            prepared_msg,
            &vote.sig,
        ) {
            Ok(Some(pt)) => pt,
            Ok(None) | Err(_) => return Ok(VoteIngestOutcome::InvalidSignature),
        };

        let was_quorum = self.is_quorum_met();
        let was_strong = self.is_strong_met();

        if need_active && let Some(i) = active_idx {
            let _ = self
                .active_agg
                .add_verified_vote(i, vote.strong, vote.sig, verified_g2)?;
        }
        if need_pending && let (Some(i), Some(agg)) = (pending_idx, self.pending_agg.as_mut()) {
            let _ = agg.add_verified_vote(i, vote.strong, vote.sig, verified_g2)?;
        }

        Ok(VoteIngestOutcome::Accepted {
            quorum_newly_met: !was_quorum && self.is_quorum_met(),
            strong_newly_met: !was_strong && self.is_strong_met(),
        })
    }

    /// Attempts to verify an incoming remote [`Qc`] via pure in-memory BLS12-381 G2 point
    /// summation over individually verified votes already cached in this [`AggregatingQc`],
    /// lifting remote QC fast-path hits even when the remote producer selected a different
    /// quorum subset of votes than our local aggregator.
    ///
    /// # Soundness & Fail-Closed Guarantees
    /// 1. Executes [`verify_qc_basic`] **first**, returning `Err(...)` on any `SB-01` or `SB-02`
    ///    structural, bitset-length, mutual-exclusivity, weight-quorum, or dual-finalizer
    ///    violation.
    /// 2. For `active_policy_sig` (and `pending_policy_sig` if present), verifies every bit set
    ///    in `strong_votes` exists in our individually-verified strong G2 cache and every bit set
    ///    in `weak_votes` exists in our individually-verified weak G2 cache (never mixing strong
    ///    and weak votes).
    /// 3. Sums those exact cached subgroup-checked `G2Affine` points in `G2Projective` (zero
    ///    pairings, zero 192-byte deserialization) and compares the canonical result
    ///    **bit-for-bit** against the incoming signature.
    /// 4. Mints and returns `Ok(Some(VerifiedQcProof))` bound to all 5 consensus fields
    ///    (`block_num`, `active_policy_hash`, `pending_policy_hash`, `finality_digest`,
    ///    `qc_digest`) **only** when every present policy matches bit-for-bit.
    /// 5. On any missing voter, extra bit, strong/weak mismatch, or 1-bit signature difference,
    ///    returns `Ok(None)` so the caller falls back **fail-closed** to full [`verify_qc`].
    pub fn try_verify_incoming_qc_from_votes(
        &self,
        incoming_qc: &Qc,
    ) -> Result<Option<VerifiedQcProof>, FinalityError> {
        let policies = self.resolved_policies();
        verify_qc_basic(incoming_qc, &policies)?;

        if !self
            .active_agg
            .verify_sig_from_cached_votes(&incoming_qc.active_policy_sig)
        {
            return Ok(None);
        }

        match (&incoming_qc.pending_policy_sig, &self.pending_agg) {
            (Some(pending_sig), Some(pending_agg)) => {
                if !pending_agg.verify_sig_from_cached_votes(pending_sig) {
                    return Ok(None);
                }
            }
            (None, None) => {}
            _ => return Ok(None),
        }

        let proof = self.mint_verified_proof(incoming_qc)?;
        Ok(Some(proof))
    }

    fn extract_local_qc(&self, block_num: u32) -> Result<Option<Qc>, FinalityError> {
        let Some(active_sig) = self.active_agg.extract_qc_sig()? else {
            return Ok(None);
        };
        let (Some(pending_pol), Some(pending_agg)) = (&self.pending_policy, &self.pending_agg)
        else {
            return Ok(Some(Qc {
                block_num,
                active_policy_sig: active_sig,
                pending_policy_sig: None,
            }));
        };
        let Some(pending_sig) = pending_agg.extract_qc_sig()? else {
            return Ok(None);
        };
        let candidate = Qc {
            block_num,
            active_policy_sig: active_sig,
            pending_policy_sig: Some(pending_sig),
        };
        let policies = ResolvedFinalizerPolicies {
            finality_digest: self.strong_digest,
            active_policy: Arc::clone(&self.active_policy),
            pending_policy: Some(Arc::clone(pending_pol)),
        };
        if verify_qc_basic(&candidate, &policies).is_ok() {
            return Ok(Some(candidate));
        }

        // If one side reached Strong (omitting weak bits) while the other is Weak with an
        // overlapping weak dual-finalizer, align both local aggregators using combined strong+weak
        // signatures so dual-finalizer vote bits are identical (`verify_dual_finalizers_votes`).
        if let (Some(a_comb), Some(p_comb)) = (
            self.active_agg.extract_combined_qc_sig()?,
            pending_agg.extract_combined_qc_sig()?,
        ) {
            let aligned = Qc {
                block_num,
                active_policy_sig: a_comb,
                pending_policy_sig: Some(p_comb),
            };
            if verify_qc_basic(&aligned, &policies).is_ok() {
                return Ok(Some(aligned));
            }
        }

        Ok(None)
    }

    /// Selects the strongest valid [`Qc`] currently available for `block_num` (`qc.cpp:408-422`),
    /// guaranteeing dual-policy finalizer consistency across `active_policy_sig` and
    /// `pending_policy_sig`.
    pub fn get_best_qc(&self, block_num: u32) -> Result<Option<Qc>, FinalityError> {
        if let Some(rec) = &self.received_qc
            && rec.is_strong()
        {
            let mut out = rec.clone();
            out.block_num = block_num;
            return Ok(Some(out));
        }

        let local = self.extract_local_qc(block_num)?;
        match (local, &self.received_qc) {
            (Some(loc), _) if loc.is_strong() => Ok(Some(loc)),
            (_, Some(rec)) => {
                // Strong beats weak; tie-break by received (`qc.cpp:384`).
                let mut out = rec.clone();
                out.block_num = block_num;
                Ok(Some(out))
            }
            (Some(loc), None) => Ok(Some(loc)),
            (None, None) => Ok(None),
        }
    }

    /// Selects the strongest valid [`Qc`] for `block_num` together with a cryptographically-bound
    /// [`VerifiedQcProof`].
    ///
    /// - When the selected QC is assembled locally from individually `bls_verify`-validated votes
    ///   (ingested via [`Self::ingest_vote`]), constructs the [`VerifiedQcProof`] directly after
    ///   [`verify_qc_basic`] without running redundant BLS12-381 aggregate pairings.
    /// - When the selected QC comes from `received_qc`, reuses its stored proof only if it was
    ///   installed via [`Self::set_received_qc_with_proof`] and matches `(out, self.policies)`;
    ///   otherwise falls back **fail-closed** to [`verify_qc_returning_proof`].
    pub fn get_best_qc_with_proof(
        &self,
        block_num: u32,
    ) -> Result<Option<(Qc, VerifiedQcProof)>, FinalityError> {
        let policies = self.resolved_policies();
        let proof_for_received = |rec: &Qc| -> Result<(Qc, VerifiedQcProof), FinalityError> {
            let mut out = rec.clone();
            out.block_num = block_num;
            verify_qc_basic(&out, &policies)?;
            if let Some(ref p) = self.received_qc_proof
                && p.matches(&out, &policies)?
            {
                return Ok((out, p.clone()));
            }
            let proof = verify_qc_returning_proof(&out, &policies)?;
            Ok((out, proof))
        };
        let proof_for_local = |loc: Qc| -> Result<(Qc, VerifiedQcProof), FinalityError> {
            verify_qc_basic(&loc, &policies)?;
            let proof = self.mint_verified_proof(&loc)?;
            Ok((loc, proof))
        };

        if let Some(rec) = &self.received_qc
            && rec.is_strong()
        {
            return Ok(Some(proof_for_received(rec)?));
        }

        let local = self.extract_local_qc(block_num)?;
        match (local, &self.received_qc) {
            (Some(loc), _) if loc.is_strong() => Ok(Some(proof_for_local(loc)?)),
            (_, Some(rec)) => Ok(Some(proof_for_received(rec)?)),
            (Some(loc), None) => Ok(Some(proof_for_local(loc)?)),
            (None, None) => Ok(None),
        }
    }
}

// =============================================================================
// Post-Quantum Savanna Quorum Certificates (`PqQc`, BLS->PQ & PQ->PQ Hot-Swap)
// =============================================================================

/// Active (and optional pending) tagged [`PqFinalizerPolicy`] set resolved for a [`PqQc`]'s
/// target block height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPqFinalizerPolicies {
    /// Strong finality digest committed by the target block (`strong_digest`).
    pub finality_digest: Checksum256,
    /// Active finalizer policy at the target block (`BLS12-381`, `ML-DSA-87`, or `LMS/HSS`).
    pub active_policy: Arc<PqFinalizerPolicy>,
    /// Pending finalizer policy during a BLS->PQ or PQ->PQ hot-swap transition, if any.
    pub pending_policy: Option<Arc<PqFinalizerPolicy>>,
}

/// Signed Savanna finalizer vote carrying a tagged BLS12-381, ML-DSA-87, or LMS/HSS signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqVoteMessage {
    /// Canonical ID of the voted block.
    pub block_id: Checksum256,
    /// `true` for a strong vote (`strong_digest`), `false` for a weak vote (`strong_digest || b"WEAK"`).
    pub strong: bool,
    /// `SHA-256(finalizer_public_key_bytes)` identifying the signing finalizer.
    pub key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
    /// Tagged vote signature payload.
    pub signature: PqQcVoteSignature,
}

fn vote_digest_bytes(strong_digest: &Checksum256, strong: bool) -> ([u8; 36], usize) {
    if strong {
        let mut buf = [0u8; 36];
        buf[..32].copy_from_slice(strong_digest.as_bytes());
        (buf, 32)
    } else {
        (savanna_weak_digest(strong_digest), 36)
    }
}

/// Signs a Savanna strong or weak vote digest using a BLS12-381 finalizer secret key.
pub fn pq_sign_vote_bls(
    secret_key: &[u8; 32],
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = bls_sign(secret_key, &buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::Bls(WireBlsSignature::from(sig)))
}

/// Signs a Savanna strong or weak vote digest using a FIPS 204 ML-DSA-87 finalizer secret key.
pub fn pq_sign_vote_mldsa(
    secret_key: &MlDsaSecretKey,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_key
        .sign(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::MlDsa87(Box::new(*sig.as_bytes())))
}

/// Signs a Savanna strong or weak vote digest using a FIPS 204 ML-DSA-65 finalizer secret key.
pub fn pq_sign_vote_mldsa65(
    secret_key: &MlDsa65SecretKey,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_key
        .sign(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::MlDsa65(Box::new(*sig.as_bytes())))
}

/// Signs a Savanna strong or weak vote digest using a draft FIPS 206 FN-DSA-512 finalizer secret key.
pub fn pq_sign_vote_fndsa512(
    secret_key: &FnDsa512SecretKey,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_key
        .sign(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::FnDsa512(Box::new(*sig.as_bytes())))
}

/// Signs a Savanna strong or weak vote digest using a draft FIPS 206 FN-DSA-1024 finalizer secret key.
pub fn pq_sign_vote_fndsa1024(
    secret_key: &FnDsa1024SecretKey,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_key
        .sign(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::FnDsa1024(Box::new(*sig.as_bytes())))
}

/// Signs a Savanna strong or weak vote digest using a stateful RFC 8554 LMS secret state.
///
/// Callers MUST persist the monotonic leaf advance via `PqSafetyStore::persist_pq_before_vote`
/// strictly BEFORE calling this function (`SB-04`).
pub fn pq_sign_vote_lms(
    secret_state: &mut LmsSecretState,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_state
        .sign_next(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::LmsHss(sig.to_bytes()))
}

/// Signs a Savanna strong or weak vote digest using a stateful 2-level RFC 8554 HSS secret state.
pub fn pq_sign_vote_hss(
    secret_state: &mut HssSecretState,
    strong_digest: &Checksum256,
    strong: bool,
) -> Result<PqQcVoteSignature, FinalityError> {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let sig = secret_state
        .sign_next(&buf[..len])
        .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
    Ok(PqQcVoteSignature::LmsHss(sig.to_bytes()))
}

fn verify_single_pq_vote_signature(
    public_key: &WireFinalizerPublicKey,
    strong_digest: &Checksum256,
    strong: bool,
    signature: &PqQcVoteSignature,
) -> bool {
    let (buf, len) = vote_digest_bytes(strong_digest, strong);
    let msg = &buf[..len];
    match (public_key, signature) {
        (WireFinalizerPublicKey::Bls(pk), PqQcVoteSignature::Bls(sig)) => {
            bls_verify(&BlsPublicKey(*pk), msg, &BlsSignature::from(*sig)).unwrap_or(false)
        }
        (WireFinalizerPublicKey::MlDsa87(pk), PqQcVoteSignature::MlDsa87(sig)) => {
            mldsa_verify_bytes(pk.as_slice(), msg, sig.as_slice()).unwrap_or(false)
        }
        (WireFinalizerPublicKey::MlDsa65(pk), PqQcVoteSignature::MlDsa65(sig)) => {
            mldsa65_verify_bytes(pk.as_slice(), msg, sig.as_slice()).unwrap_or(false)
        }
        (WireFinalizerPublicKey::FnDsa512(pk), PqQcVoteSignature::FnDsa512(sig)) => {
            fndsa512_verify_bytes(pk.as_slice(), msg, sig.as_slice()).unwrap_or(false)
        }
        (WireFinalizerPublicKey::FnDsa1024(pk), PqQcVoteSignature::FnDsa1024(sig)) => {
            fndsa1024_verify_bytes(pk.as_slice(), msg, sig.as_slice()).unwrap_or(false)
        }
        (WireFinalizerPublicKey::LmsHss(pk), PqQcVoteSignature::LmsHss(sig)) => {
            lms_verify_bytes(pk.as_slice(), msg, sig.as_slice()).unwrap_or(false)
        }
        _ => false,
    }
}

/// Computes `SHA-256(fc::raw::pack(qc))` for cryptographic binding inside [`VerifiedPqQcProof`].
fn compute_pq_qc_digest(qc: &PqQc) -> Result<Checksum256, FinalityError> {
    Ok(sha256(&qc.to_fc_bytes()?))
}

/// Opaque, unforgeable proof that a [`PqQc`] has already passed complete cryptographic
/// verification against an exact `(block_num, active_policy, pending_policy, finality_digest)`
/// tuple.
///
/// All fields are strictly private (and `Serialize`/`Deserialize`/`Default` are deliberately not
/// implemented) so callers outside `antelope-finality` cannot forge or mutate a proof. A
/// [`VerifiedPqQcProof`] can ONLY be obtained via:
/// 1. [`verify_pq_qc_returning_proof`] / [`verify_pq_qc_resolved_returning_proof`],
/// 2. [`AggregatingPqQc::extract_best_pq_qc_with_proof`] /
///    [`AggregatingPqQc::extract_active_only_pq_qc_with_proof`], or
/// 3. [`AggregatingPqQc::try_verify_incoming_pq_qc_from_votes`] /
///    [`AggregatingPqQc::verify_incoming_pq_qc_using_cache`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedPqQcProof {
    block_num: u32,
    active_policy_hash: Checksum256,
    pending_policy_hash: Option<Checksum256>,
    finality_digest: Checksum256,
    pq_qc_digest: Checksum256,
}

impl VerifiedPqQcProof {
    fn compute_binding(
        qc: &PqQc,
        active_policy: &PqFinalizerPolicy,
        pending_policy: Option<&PqFinalizerPolicy>,
        finality_digest: Checksum256,
    ) -> Result<Self, FinalityError> {
        let active_policy_hash = active_policy.digest()?;
        let pending_policy_hash = match pending_policy {
            Some(pending) => Some(pending.digest()?),
            None => None,
        };
        Self::from_policy_hashes(qc, active_policy_hash, pending_policy_hash, finality_digest)
    }

    fn from_policy_hashes(
        qc: &PqQc,
        active_policy_hash: Checksum256,
        pending_policy_hash: Option<Checksum256>,
        finality_digest: Checksum256,
    ) -> Result<Self, FinalityError> {
        let pq_qc_digest = compute_pq_qc_digest(qc)?;
        Ok(Self {
            block_num: qc.block_num,
            active_policy_hash,
            pending_policy_hash,
            finality_digest,
            pq_qc_digest,
        })
    }

    /// Returns `true` iff ALL 5 bound consensus fields match
    /// `(qc, active_policy, pending_policy, finality_digest)` identically.
    pub fn matches(
        &self,
        qc: &PqQc,
        active_policy: &PqFinalizerPolicy,
        pending_policy: Option<&PqFinalizerPolicy>,
        finality_digest: &Checksum256,
    ) -> Result<bool, FinalityError> {
        if self.block_num != qc.block_num
            || self.finality_digest != *finality_digest
            || self.pending_policy_hash.is_some() != pending_policy.is_some()
        {
            return Ok(false);
        }
        let active_policy_hash = active_policy.digest()?;
        if self.active_policy_hash != active_policy_hash {
            return Ok(false);
        }
        if let (Some(expected_pending), Some(pending_pol)) =
            (self.pending_policy_hash, pending_policy)
            && expected_pending != pending_pol.digest()?
        {
            return Ok(false);
        }
        let pq_qc_digest = compute_pq_qc_digest(qc)?;
        Ok(self.pq_qc_digest == pq_qc_digest)
    }

    /// Convenience matcher against [`ResolvedPqFinalizerPolicies`].
    pub fn matches_resolved(
        &self,
        qc: &PqQc,
        policies: &ResolvedPqFinalizerPolicies,
    ) -> Result<bool, FinalityError> {
        self.matches(
            qc,
            &policies.active_policy,
            policies.pending_policy.as_deref(),
            &policies.finality_digest,
        )
    }

    /// Block number certified by this proof.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// `SHA-256(fc::raw::pack(active_policy))` bound to this proof.
    #[must_use]
    pub const fn active_policy_hash(&self) -> Checksum256 {
        self.active_policy_hash
    }

    /// Optional `SHA-256(fc::raw::pack(pending_policy))` bound to this proof.
    #[must_use]
    pub const fn pending_policy_hash(&self) -> Option<Checksum256> {
        self.pending_policy_hash
    }

    /// Strong finality digest (`strong_digest`) bound to this proof.
    #[must_use]
    pub const fn finality_digest(&self) -> Checksum256 {
        self.finality_digest
    }

    /// `SHA-256(fc::raw::pack(qc))` bound to this proof.
    #[must_use]
    pub const fn pq_qc_digest(&self) -> Checksum256 {
        self.pq_qc_digest
    }
}

/// Validates bitset presence, exact bitset length, mutual exclusivity between strong and weak
/// votes, and signature-mode consistency for one [`PqQcPolicySig`] (`SB-01`).
pub fn verify_pq_qc_sig_format(
    block_num: u32,
    sig: &PqQcPolicySig,
    policy: &PqFinalizerPolicy,
) -> Result<(), FinalityError> {
    let num_finalizers = policy.finalizers.len();

    if sig.strong_votes.is_none() && sig.weak_votes.is_none() {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "neither strong_votes nor weak_votes present for PQ policy generation {}",
                policy.generation
            ),
        });
    }

    if let Some(strong) = &sig.strong_votes
        && strong.len() != num_finalizers
    {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "strong_votes bitset length {} does not match PQ policy finalizer count {num_finalizers}",
                strong.len()
            ),
        });
    }

    if let Some(weak) = &sig.weak_votes
        && weak.len() != num_finalizers
    {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "weak_votes bitset length {} does not match PQ policy finalizer count {num_finalizers}",
                weak.len()
            ),
        });
    }

    let mut voter_count: usize = 0;
    for i in 0..num_finalizers {
        let is_strong = sig
            .strong_votes
            .as_ref()
            .is_some_and(|bs| bs.get(i) == Some(true));
        let is_weak = sig
            .weak_votes
            .as_ref()
            .is_some_and(|bs| bs.get(i) == Some(true));
        if is_strong && is_weak {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: format!("finalizer bit index {i} voted both strong and weak"),
            });
        }
        if is_strong || is_weak {
            voter_count += 1;
        }
    }

    if sig.bls_aggregate_sig.is_some() {
        if !policy.is_pure_bls() {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: "bls_aggregate_sig is only valid for pure BLS12-381 finalizer policies"
                    .into(),
            });
        }
        if !sig.signature_indices.is_empty() {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: "PqQcPolicySig cannot mix bls_aggregate_sig with PQ signature_indices"
                    .into(),
            });
        }
    } else if sig.signature_indices.len() != voter_count {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "PQ policy signature_indices count {} does not match voter count {voter_count}",
                sig.signature_indices.len()
            ),
        });
    }

    Ok(())
}

/// Validates that voted finalizer weights meet `policy.threshold` using checked 64-bit
/// accumulation (`SB-02`).
pub fn verify_pq_qc_sig_weights(
    block_num: u32,
    sig: &PqQcPolicySig,
    policy: &PqFinalizerPolicy,
) -> Result<(), FinalityError> {
    let sum_votes = |bitset: &DynamicBitset| -> Result<u64, FinalityError> {
        let mut sum: u64 = 0;
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if bitset.get(idx) == Some(true) {
                sum = sum
                    .checked_add(fin.weight)
                    .ok_or(QuorumError::WeightOverflow)?;
            }
        }
        Ok(sum)
    };

    let strong_weight = match &sig.strong_votes {
        Some(bs) => sum_votes(bs)?,
        None => 0,
    };
    let weak_weight = match &sig.weak_votes {
        Some(bs) => sum_votes(bs)?,
        None => 0,
    };

    if sig.is_strong() {
        if strong_weight < policy.threshold {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: format!(
                    "PQ strong quorum not met: strong_weight={strong_weight} < threshold={}",
                    policy.threshold
                ),
            });
        }
    } else {
        let combined = strong_weight
            .checked_add(weak_weight)
            .ok_or(QuorumError::WeightOverflow)?;
        if combined < policy.threshold {
            return Err(FinalityError::InvalidQc {
                block_num,
                reason: format!(
                    "PQ weak quorum not met: strong_weight={strong_weight} + weak_weight={weak_weight} < threshold={}",
                    policy.threshold
                ),
            });
        }
    }

    Ok(())
}

fn pq_vote_same_at(
    active_sig: &PqQcPolicySig,
    pending_sig: &PqQcPolicySig,
    active_idx: usize,
    pending_idx: usize,
) -> bool {
    let active_strong = active_sig
        .strong_votes
        .as_ref()
        .is_some_and(|bs| bs.get(active_idx) == Some(true));
    let pending_strong = pending_sig
        .strong_votes
        .as_ref()
        .is_some_and(|bs| bs.get(pending_idx) == Some(true));

    let active_weak = active_sig
        .weak_votes
        .as_ref()
        .is_some_and(|bs| bs.get(active_idx) == Some(true));
    let pending_weak = pending_sig
        .weak_votes
        .as_ref()
        .is_some_and(|bs| bs.get(pending_idx) == Some(true));

    active_strong == pending_strong && active_weak == pending_weak
}

/// Verifies every finalizer present in both active and pending [`PqFinalizerPolicy`] instances
/// cast the exact same vote (strong, weak, or abstain) in both legs (`SB-01`).
pub fn verify_pq_dual_finalizers_votes(
    block_num: u32,
    active_policy: &PqFinalizerPolicy,
    pending_policy: &PqFinalizerPolicy,
    active_sig: &PqQcPolicySig,
    pending_sig: &PqQcPolicySig,
) -> Result<(), FinalityError> {
    for (active_idx, active_fin) in active_policy.finalizers.iter().enumerate() {
        let active_hint = active_fin.key_hint();
        for (pending_idx, pending_fin) in pending_policy.finalizers.iter().enumerate() {
            if active_fin.public_key == pending_fin.public_key
                || active_hint == pending_fin.key_hint()
            {
                if !pq_vote_same_at(active_sig, pending_sig, active_idx, pending_idx) {
                    return Err(FinalityError::DualPolicyMismatch { block_num });
                }
                break;
            }
        }
    }
    Ok(())
}

/// Performs all structural, weight, and dual-finalizer checks on a [`PqQc`] in strict
/// **`SB-01`** order:
/// 1. Wire table invariants (`PqQc::validate_structure`),
/// 2. Active policy validation + format + checked `u64` weights,
/// 3. Pending policy validation + format + checked `u64` weights (STRICTLY BEFORE dual checks),
/// 4. Dual-finalizer vote consistency across policies.
pub fn verify_pq_qc_basic(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
) -> Result<(), FinalityError> {
    qc.validate_structure()
        .map_err(|e| FinalityError::InvalidQc {
            block_num: qc.block_num,
            reason: e.to_string(),
        })?;
    active_policy.validate()?;

    verify_pq_qc_sig_format(qc.block_num, &qc.active_policy_sig, active_policy)?;
    verify_pq_qc_sig_weights(qc.block_num, &qc.active_policy_sig, active_policy)?;

    match (&qc.pending_policy_sig, pending_policy) {
        (Some(pending_sig), Some(pending_pol)) => {
            pending_pol.validate()?;
            // SB-01: MUST validate pending policy format & weights BEFORE dual-voter comparison!
            verify_pq_qc_sig_format(qc.block_num, pending_sig, pending_pol)?;
            verify_pq_qc_sig_weights(qc.block_num, pending_sig, pending_pol)?;
            verify_pq_dual_finalizers_votes(
                qc.block_num,
                active_policy,
                pending_pol,
                &qc.active_policy_sig,
                pending_sig,
            )?;
        }
        (Some(_), None) => {
            return Err(FinalityError::InvalidQc {
                block_num: qc.block_num,
                reason: "PQ QC contains pending policy signature for nonexistent pending policy"
                    .into(),
            });
        }
        (None, Some(_)) => {
            return Err(FinalityError::InvalidQc {
                block_num: qc.block_num,
                reason: "PQ QC missing pending policy signature for active pending policy".into(),
            });
        }
        (None, None) => {}
    }

    Ok(())
}

struct PqSigVerifyJob<'a> {
    key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
    voted_strong: bool,
    public_key: &'a WireFinalizerPublicKey,
    signature: &'a PqQcVoteSignature,
}

fn verify_pq_bls_leg_crypto(
    block_num: u32,
    policy_sig: &PqQcPolicySig,
    policy: &PqFinalizerPolicy,
    bls_agg_sig: WireBlsSignature,
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    let mut strong_keys: Vec<BlsPublicKey> = Vec::new();
    let mut weak_keys: Vec<BlsPublicKey> = Vec::new();
    for (idx, fin) in policy.finalizers.iter().enumerate() {
        let pk = fin
            .as_bls_public_key()
            .ok_or(FinalityError::InvalidQcSignature { block_num })?;
        if policy_sig
            .strong_votes
            .as_ref()
            .is_some_and(|bs| bs.get(idx) == Some(true))
        {
            strong_keys.push(pk);
        } else if policy_sig
            .weak_votes
            .as_ref()
            .is_some_and(|bs| bs.get(idx) == Some(true))
        {
            weak_keys.push(pk);
        }
    }
    let strong_refs: Vec<&BlsPublicKey> = strong_keys.iter().collect();
    let weak_refs: Vec<&BlsPublicKey> = weak_keys.iter().collect();
    let bls_sig = BlsSignature::from(bls_agg_sig);
    let ok = bls_verify_qc_sig_refs(&strong_refs, finality_digest, &weak_refs, &bls_sig)
        .map_err(|_| FinalityError::InvalidQcSignature { block_num })?;
    if !ok {
        return Err(FinalityError::InvalidQcSignature { block_num });
    }
    Ok(())
}

/// Validates and collects all unique PQ signature verification jobs across one policy leg,
/// verifying any pure-BLS aggregate leg immediately and enforcing `DualPolicyMismatch` &
/// missing-voter checks strictly before cryptographic execution.
fn collect_pq_policy_leg_jobs<'a>(
    block_num: u32,
    policy_sig: &'a PqQcPolicySig,
    policy: &'a PqFinalizerPolicy,
    signatures: &'a [PqQcSignatureEntry],
    finality_digest: &Checksum256,
    seen_entries: &mut [Option<bool>],
    jobs: &mut Vec<PqSigVerifyJob<'a>>,
) -> Result<(), FinalityError> {
    if let Some(bls_agg_sig) = policy_sig.bls_aggregate_sig {
        return verify_pq_bls_leg_crypto(
            block_num,
            policy_sig,
            policy,
            bls_agg_sig,
            finality_digest,
        );
    }

    // Build expected voter map (`key_hint -> (voted_strong, &WireFinalizerPublicKey)`).
    let mut expected_voters: BTreeMap<
        [u8; WIRE_PQ_KEY_HINT_LEN],
        (bool, &'a WireFinalizerPublicKey),
    > = BTreeMap::new();
    for (idx, fin) in policy.finalizers.iter().enumerate() {
        let is_strong = policy_sig
            .strong_votes
            .as_ref()
            .is_some_and(|bs| bs.get(idx) == Some(true));
        let is_weak = policy_sig
            .weak_votes
            .as_ref()
            .is_some_and(|bs| bs.get(idx) == Some(true));
        if is_strong {
            expected_voters.insert(fin.key_hint(), (true, &fin.public_key));
        } else if is_weak {
            expected_voters.insert(fin.key_hint(), (false, &fin.public_key));
        }
    }

    for &sig_idx in &policy_sig.signature_indices {
        let pos = usize::from(sig_idx);
        let entry = signatures
            .get(pos)
            .ok_or_else(|| FinalityError::InvalidQc {
                block_num,
                reason: format!("signature index {sig_idx} out of bounds"),
            })?;
        let (voted_strong, pk) =
            expected_voters
                .remove(&entry.key_hint)
                .ok_or_else(|| FinalityError::InvalidQc {
                    block_num,
                    reason: format!(
                        "signature table entry {sig_idx} does not correspond to a voted finalizer"
                    ),
                })?;

        if let Some(prev_strong) = seen_entries[pos] {
            if prev_strong != voted_strong {
                return Err(FinalityError::DualPolicyMismatch { block_num });
            }
            // Shared dual-policy voter already queued once!
            continue;
        }

        seen_entries[pos] = Some(voted_strong);
        jobs.push(PqSigVerifyJob {
            key_hint: entry.key_hint,
            voted_strong,
            public_key: pk,
            signature: &entry.signature,
        });
    }

    if !expected_voters.is_empty() {
        return Err(FinalityError::InvalidQc {
            block_num,
            reason: format!(
                "{} voted finalizer(s) missing signatures in PqQc",
                expected_voters.len()
            ),
        });
    }

    Ok(())
}

fn execute_pq_verify_jobs_sequential(
    block_num: u32,
    jobs: &[PqSigVerifyJob<'_>],
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    for job in jobs {
        if !verify_single_pq_vote_signature(
            job.public_key,
            finality_digest,
            job.voted_strong,
            job.signature,
        ) {
            return Err(FinalityError::InvalidQcSignature { block_num });
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn estimated_pq_verify_job_us(sig: &PqQcVoteSignature) -> usize {
    match sig {
        PqQcVoteSignature::FnDsa512(_) => 15,
        PqQcVoteSignature::FnDsa1024(_) => 28,
        // W8 LMS signatures are compact (<= ~2.4 KiB) but iterate up to 255 SHA-256 chain steps;
        // W4 signatures are larger (~2.9-3.3 KiB) with 15-step chains (~25 us).
        PqQcVoteSignature::LmsHss(raw) => {
            if raw.len() <= 2_400 {
                170
            } else {
                25
            }
        }
        PqQcVoteSignature::MlDsa65(_) => 180,
        PqQcVoteSignature::MlDsa87(_) => 300,
        PqQcVoteSignature::Bls(_) => 1_000,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn execute_pq_verify_jobs_parallel(
    block_num: u32,
    jobs: &[PqSigVerifyJob<'_>],
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    if jobs.len() < 4 {
        return execute_pq_verify_jobs_sequential(block_num, jobs, finality_digest);
    }
    let estimated_us: usize = jobs
        .iter()
        .map(|j| estimated_pq_verify_job_us(j.signature))
        .sum();
    // Skip OS thread spawn when the entire batch verifies faster sequentially (< ~1.2 ms)
    // than thread-pool startup latency (e.g. 15-of-21 FN-DSA-512, FN-DSA-1024, or LMS W4).
    if estimated_us < 1_200 {
        return execute_pq_verify_jobs_sequential(block_num, jobs, finality_digest);
    }
    let target_workers = (estimated_us / 600).clamp(2, 6);
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(jobs.len())
        .min(target_workers);
    if threads <= 1 {
        return execute_pq_verify_jobs_sequential(block_num, jobs, finality_digest);
    }
    let chunk_size = jobs.len().div_ceil(threads);
    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut chunks = jobs.chunks(chunk_size);
        let first_chunk = chunks.next().unwrap_or(&[]);
        for chunk in chunks {
            let failed_ref = &failed;
            scope.spawn(move || {
                for job in chunk {
                    if failed_ref.load(Ordering::Relaxed) {
                        return;
                    }
                    if !verify_single_pq_vote_signature(
                        job.public_key,
                        finality_digest,
                        job.voted_strong,
                        job.signature,
                    ) {
                        failed_ref.store(true, Ordering::Release);
                        return;
                    }
                }
            });
        }
        // Participate on caller thread as worker 0 to avoid extra spawn overhead.
        for job in first_chunk {
            if failed.load(Ordering::Relaxed) {
                break;
            }
            if !verify_single_pq_vote_signature(
                job.public_key,
                finality_digest,
                job.voted_strong,
                job.signature,
            ) {
                failed.store(true, Ordering::Release);
                break;
            }
        }
    });
    if failed.load(Ordering::Acquire) {
        return Err(FinalityError::InvalidQcSignature { block_num });
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn execute_pq_verify_jobs_parallel(
    block_num: u32,
    jobs: &[PqSigVerifyJob<'_>],
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    execute_pq_verify_jobs_sequential(block_num, jobs, finality_digest)
}

fn verify_pq_qc_inner(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
    parallel: bool,
) -> Result<(), FinalityError> {
    verify_pq_qc_basic(qc, active_policy, pending_policy)?;

    let mut seen_entries: Vec<Option<bool>> = vec![None; qc.signatures.len()];
    let mut jobs: Vec<PqSigVerifyJob<'_>> = Vec::with_capacity(qc.signatures.len());

    collect_pq_policy_leg_jobs(
        qc.block_num,
        &qc.active_policy_sig,
        active_policy,
        &qc.signatures,
        finality_digest,
        &mut seen_entries,
        &mut jobs,
    )?;

    if let (Some(pending_sig), Some(pending_pol)) = (&qc.pending_policy_sig, pending_policy) {
        collect_pq_policy_leg_jobs(
            qc.block_num,
            pending_sig,
            pending_pol,
            &qc.signatures,
            finality_digest,
            &mut seen_entries,
            &mut jobs,
        )?;
    }

    if parallel {
        execute_pq_verify_jobs_parallel(qc.block_num, &jobs, finality_digest)
    } else {
        execute_pq_verify_jobs_sequential(qc.block_num, &jobs, finality_digest)
    }
}

/// Runs complete Savanna post-quantum / dual-policy [`PqQc`] verification sequentially on the
/// current thread (useful for deterministic single-core benchmarking and `wasm32` parity).
pub fn verify_pq_qc_sequential(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    verify_pq_qc_inner(qc, active_policy, pending_policy, finality_digest, false)
}

/// Runs complete Savanna post-quantum / dual-policy [`PqQc`] verification using bounded
/// `std::thread::scope` parallelism across CPU cores on native builds (sequential on `wasm32`,
/// zero nested Rayon, zero `unsafe`).
pub fn verify_pq_qc_parallel(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    verify_pq_qc_inner(qc, active_policy, pending_policy, finality_digest, true)
}

/// Runs complete Savanna post-quantum / dual-policy [`PqQc`] verification:
/// - `SB-01` pending-policy format & weight validation strictly BEFORE dual-voter comparison,
/// - `SB-02` checked 64-bit weight sums,
/// - Shared dual-policy voter deduplication (`PqQcSignatureEntry`),
/// - Full cryptographic verification of every BLS12-381 aggregate leg, ML-DSA-87, ML-DSA-65,
///   FN-DSA-512, FN-DSA-1024, and stateful LMS/HSS vote (parallelized via `std::thread::scope`
///   on native builds).
pub fn verify_pq_qc(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
) -> Result<(), FinalityError> {
    verify_pq_qc_parallel(qc, active_policy, pending_policy, finality_digest)
}

/// Runs complete [`verify_pq_qc`] and returns an opaque [`VerifiedPqQcProof`] cryptographically
/// bound to all 5 consensus inputs.
pub fn verify_pq_qc_returning_proof(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
) -> Result<VerifiedPqQcProof, FinalityError> {
    verify_pq_qc(qc, active_policy, pending_policy, finality_digest)?;
    VerifiedPqQcProof::compute_binding(qc, active_policy, pending_policy, *finality_digest)
}

/// Verifies a Savanna [`PqQc`] against `(active_policy, pending_policy, finality_digest)`,
/// skipping redundant PQ/BLS signature verification **only** when `proof` is `Some(p)` and ALL 5
/// bound consensus fields match identically.
///
/// Always executes [`verify_pq_qc_basic`] synchronously (`SB-01` format, `SB-02` weights, and
/// dual-finalizer consistency). On `None` or **any** binding mismatch, falls back **fail-closed**
/// to full [`verify_pq_qc`].
pub fn verify_pq_qc_with_proof(
    qc: &PqQc,
    active_policy: &PqFinalizerPolicy,
    pending_policy: Option<&PqFinalizerPolicy>,
    finality_digest: &Checksum256,
    proof: Option<&VerifiedPqQcProof>,
) -> Result<(), FinalityError> {
    verify_pq_qc_basic(qc, active_policy, pending_policy)?;
    if let Some(p) = proof
        && p.matches(qc, active_policy, pending_policy, finality_digest)?
    {
        return Ok(());
    }
    verify_pq_qc(qc, active_policy, pending_policy, finality_digest)
}

/// Convenience wrapper verifying a [`PqQc`] against [`ResolvedPqFinalizerPolicies`].
pub fn verify_pq_qc_resolved(
    qc: &PqQc,
    policies: &ResolvedPqFinalizerPolicies,
) -> Result<(), FinalityError> {
    verify_pq_qc(
        qc,
        &policies.active_policy,
        policies.pending_policy.as_deref(),
        &policies.finality_digest,
    )
}

/// Convenience wrapper verifying a [`PqQc`] against [`ResolvedPqFinalizerPolicies`] and returning
/// an opaque [`VerifiedPqQcProof`].
pub fn verify_pq_qc_resolved_returning_proof(
    qc: &PqQc,
    policies: &ResolvedPqFinalizerPolicies,
) -> Result<VerifiedPqQcProof, FinalityError> {
    verify_pq_qc_returning_proof(
        qc,
        &policies.active_policy,
        policies.pending_policy.as_deref(),
        &policies.finality_digest,
    )
}

/// Convenience wrapper verifying a [`PqQc`] against [`ResolvedPqFinalizerPolicies`] with an
/// optional [`VerifiedPqQcProof`] fast path (fail-closed on any mismatch).
pub fn verify_pq_qc_resolved_with_proof(
    qc: &PqQc,
    policies: &ResolvedPqFinalizerPolicies,
    proof: Option<&VerifiedPqQcProof>,
) -> Result<(), FinalityError> {
    verify_pq_qc_with_proof(
        qc,
        &policies.active_policy,
        policies.pending_policy.as_deref(),
        &policies.finality_digest,
        proof,
    )
}

/// Per-policy vote aggregator for [`PqFinalizerPolicy`] supporting BLS12-381, ML-DSA-87, and
/// LMS/HSS finalizers under the exact **`SB-02`** checked `u64` weight & strict `weak_sum > W - T`
/// state machine.
#[derive(Debug, Clone)]
pub struct PqQcPolicyAggregator {
    policy: Arc<PqFinalizerPolicy>,
    quorum: u64,
    max_weak_sum_before_weak_final: u64,
    state: QcAggregatorState,
    strong_sum: u64,
    weak_sum: u64,
    strong_bits: DynamicBitset,
    weak_bits: DynamicBitset,
    strong_sigs: BTreeMap<usize, PqQcVoteSignature>,
    weak_sigs: BTreeMap<usize, PqQcVoteSignature>,
}

impl PqQcPolicyAggregator {
    /// Initializes a per-policy PQ vote aggregator after validating `policy`.
    pub fn new(policy: Arc<PqFinalizerPolicy>) -> Result<Self, QuorumError> {
        let thresholds = policy.validate()?;
        let num_finalizers = policy.finalizers.len();
        Ok(Self {
            policy,
            quorum: thresholds.threshold,
            max_weak_sum_before_weak_final: thresholds.max_weak_sum_before_weak_final,
            state: QcAggregatorState::Unrestricted,
            strong_sum: 0,
            weak_sum: 0,
            strong_bits: DynamicBitset::new(num_finalizers),
            weak_bits: DynamicBitset::new(num_finalizers),
            strong_sigs: BTreeMap::new(),
            weak_sigs: BTreeMap::new(),
        })
    }

    /// Returns the current [`QcAggregatorState`].
    #[must_use]
    pub const fn state(&self) -> QcAggregatorState {
        self.state
    }

    /// Returns `true` iff strong or weak quorum has been reached.
    #[must_use]
    pub const fn is_quorum_met(&self) -> bool {
        matches!(
            self.state,
            QcAggregatorState::WeakAchieved
                | QcAggregatorState::WeakFinal
                | QcAggregatorState::Strong
        )
    }

    /// Returns accumulated strong vote weight.
    #[must_use]
    pub const fn strong_sum(&self) -> u64 {
        self.strong_sum
    }

    /// Returns accumulated weak vote weight.
    #[must_use]
    pub const fn weak_sum(&self) -> u64 {
        self.weak_sum
    }

    /// Returns `true` iff finalizer `index` has already voted.
    #[must_use]
    pub fn has_voted(&self, index: usize) -> bool {
        self.strong_bits.get(index) == Some(true) || self.weak_bits.get(index) == Some(true)
    }

    /// Returns `true` iff this aggregator has already cryptographically verified the exact vote
    /// `(key_hint, voted_strong, signature)` during live vote gossip.
    #[must_use]
    fn has_cached_verified_vote(
        &self,
        key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
        voted_strong: bool,
        signature: &PqQcVoteSignature,
    ) -> bool {
        let Some(idx) = self
            .policy
            .finalizers
            .iter()
            .position(|f| f.key_hint() == *key_hint)
        else {
            return false;
        };
        let cached = if voted_strong {
            self.strong_sigs.get(&idx)
        } else {
            self.weak_sigs.get(&idx)
        };
        cached.is_some_and(|s| s == signature)
    }

    /// Aggregates a verified vote for finalizer `index` using `SB-02` checked 64-bit arithmetic
    /// and strict `weak_sum > W - T` transition rules.
    pub fn add_vote(
        &mut self,
        index: usize,
        strong: bool,
        sig: PqQcVoteSignature,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        let weight = self
            .policy
            .finalizers
            .get(index)
            .ok_or(FinalityError::InvalidTransition {
                reason: "finalizer index out of bounds in PqQcPolicyAggregator",
            })?
            .weight;

        if self.has_voted(index) {
            return Ok(VoteAggregateOutcome::Duplicate);
        }

        if strong {
            self.strong_bits.set(index, true);
            self.strong_sigs.insert(index, sig);
            self.strong_sum = self
                .strong_sum
                .checked_add(weight)
                .ok_or(QuorumError::WeightOverflow)?;

            let combined = self
                .strong_sum
                .checked_add(self.weak_sum)
                .ok_or(QuorumError::WeightOverflow)?;

            match self.state {
                QcAggregatorState::Unrestricted => {
                    if self.strong_sum >= self.quorum {
                        self.state = QcAggregatorState::Strong;
                    } else if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakAchieved;
                    }
                }
                QcAggregatorState::Restricted => {
                    if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakFinal;
                    }
                }
                QcAggregatorState::WeakAchieved => {
                    if self.strong_sum >= self.quorum {
                        self.state = QcAggregatorState::Strong;
                    }
                }
                QcAggregatorState::WeakFinal | QcAggregatorState::Strong => {}
            }
        } else {
            self.weak_bits.set(index, true);
            self.weak_sigs.insert(index, sig);
            self.weak_sum = self
                .weak_sum
                .checked_add(weight)
                .ok_or(QuorumError::WeightOverflow)?;

            let combined = self
                .strong_sum
                .checked_add(self.weak_sum)
                .ok_or(QuorumError::WeightOverflow)?;

            match self.state {
                QcAggregatorState::Unrestricted | QcAggregatorState::Restricted => {
                    if combined >= self.quorum {
                        self.state = QcAggregatorState::WeakAchieved;
                    }
                    if self.weak_sum > self.max_weak_sum_before_weak_final {
                        if self.state == QcAggregatorState::WeakAchieved {
                            self.state = QcAggregatorState::WeakFinal;
                        } else if self.state == QcAggregatorState::Unrestricted {
                            self.state = QcAggregatorState::Restricted;
                        }
                    }
                }
                QcAggregatorState::WeakAchieved => {
                    // SB-02: strict `>` (NOT `>=`) so `weak_sum == W - T` still allows Strong!
                    if self.weak_sum > self.max_weak_sum_before_weak_final {
                        self.state = QcAggregatorState::WeakFinal;
                    }
                }
                QcAggregatorState::WeakFinal | QcAggregatorState::Strong => {}
            }
        }

        Ok(VoteAggregateOutcome::Accepted)
    }

    fn extract_leg(
        &self,
        include_weak_even_if_strong: bool,
        sig_table: &mut Vec<PqQcSignatureEntry>,
        hint_to_idx: &mut BTreeMap<[u8; WIRE_PQ_KEY_HINT_LEN], u16>,
    ) -> Result<Option<PqQcPolicySig>, FinalityError> {
        if !self.is_quorum_met() {
            return Ok(None);
        }
        let include_weak = self.state != QcAggregatorState::Strong
            || (include_weak_even_if_strong && !self.weak_sigs.is_empty());

        let strong_votes = if self.strong_sigs.is_empty() {
            None
        } else {
            Some(self.strong_bits.clone())
        };
        let weak_votes = if include_weak {
            Some(self.weak_bits.clone())
        } else {
            None
        };

        if self.policy.is_pure_bls() {
            let mut bls_sigs = Vec::with_capacity(
                self.strong_sigs.len()
                    + if include_weak {
                        self.weak_sigs.len()
                    } else {
                        0
                    },
            );
            for sig in self.strong_sigs.values() {
                let PqQcVoteSignature::Bls(raw) = sig else {
                    return Err(FinalityError::InvalidQcSignature { block_num: 0 });
                };
                bls_sigs.push(BlsSignature::from(*raw));
            }
            if include_weak {
                for sig in self.weak_sigs.values() {
                    let PqQcVoteSignature::Bls(raw) = sig else {
                        return Err(FinalityError::InvalidQcSignature { block_num: 0 });
                    };
                    bls_sigs.push(BlsSignature::from(*raw));
                }
            }
            let agg = bls_aggregate_signatures(&bls_sigs)
                .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
            return Ok(Some(PqQcPolicySig {
                strong_votes,
                weak_votes,
                bls_aggregate_sig: Some(WireBlsSignature::from(agg)),
                signature_indices: Vec::new(),
            }));
        }

        let mut indices = Vec::with_capacity(
            self.strong_sigs.len()
                + if include_weak {
                    self.weak_sigs.len()
                } else {
                    0
                },
        );
        let mut insert_voter =
            |fin_idx: usize, vote_sig: &PqQcVoteSignature| -> Result<(), FinalityError> {
                let hint = self.policy.finalizers[fin_idx].key_hint();
                let table_idx = if let Some(&existing) = hint_to_idx.get(&hint) {
                    existing
                } else {
                    let new_idx =
                        u16::try_from(sig_table.len()).map_err(|_| FinalityError::InvalidQc {
                            block_num: 0,
                            reason: "PqQc signature table exceeded u16::MAX".into(),
                        })?;
                    sig_table.push(PqQcSignatureEntry {
                        key_hint: hint,
                        signature: vote_sig.clone(),
                    });
                    hint_to_idx.insert(hint, new_idx);
                    new_idx
                };
                indices.push(table_idx);
                Ok(())
            };

        for (&fin_idx, sig) in &self.strong_sigs {
            insert_voter(fin_idx, sig)?;
        }
        if include_weak {
            for (&fin_idx, sig) in &self.weak_sigs {
                insert_voter(fin_idx, sig)?;
            }
        }

        Ok(Some(PqQcPolicySig {
            strong_votes,
            weak_votes,
            bls_aggregate_sig: None,
            signature_indices: indices,
        }))
    }
}

/// Dual-policy Savanna post-quantum / hybrid vote aggregator supporting:
/// - **BLS12-381 -> PQ (`ML-DSA-87`/`ML-DSA-65`/`FN-DSA-512`/`FN-DSA-1024`/`LMS`) hot-swap**
///   (active leg uses 192-byte BLS aggregate signature, pending leg uses `PqQc::signatures` table),
/// - **PQ -> PQ rotation** with automatic cross-policy voter signature deduplication,
/// - **Gossip-vote verification cache** (`try_verify_incoming_pq_qc_from_votes`,
///   `verify_incoming_pq_qc_using_cache`) eliminating redundant PQ verification on hot-path blocks,
/// - **Aborted-cutover fallback** (extracting active-only QC if pending PQ never reaches quorum).
#[derive(Debug, Clone)]
pub struct AggregatingPqQc {
    strong_digest: Checksum256,
    active_policy: Arc<PqFinalizerPolicy>,
    active_agg: PqQcPolicyAggregator,
    pending_policy: Option<Arc<PqFinalizerPolicy>>,
    pending_agg: Option<PqQcPolicyAggregator>,
    active_policy_hash: OnceLock<Checksum256>,
    pending_policy_hash: OnceLock<Option<Checksum256>>,
    received_qc: Option<PqQc>,
    received_qc_proof: Option<VerifiedPqQcProof>,
}

impl AggregatingPqQc {
    /// Initializes a dual-policy [`AggregatingPqQc`] for `strong_digest`, `active_policy`, and
    /// optional `pending_policy`.
    pub fn new(
        strong_digest: Checksum256,
        active_policy: Arc<PqFinalizerPolicy>,
        pending_policy: Option<Arc<PqFinalizerPolicy>>,
    ) -> Result<Self, QuorumError> {
        let active_agg = PqQcPolicyAggregator::new(Arc::clone(&active_policy))?;
        let pending_agg = match &pending_policy {
            Some(p) => Some(PqQcPolicyAggregator::new(Arc::clone(p))?),
            None => None,
        };
        Ok(Self {
            strong_digest,
            active_policy,
            active_agg,
            pending_policy,
            pending_agg,
            active_policy_hash: OnceLock::new(),
            pending_policy_hash: OnceLock::new(),
            received_qc: None,
            received_qc_proof: None,
        })
    }

    fn active_policy_hash(&self) -> Result<Checksum256, FinalityError> {
        if let Some(&h) = self.active_policy_hash.get() {
            return Ok(h);
        }
        let h = self.active_policy.digest()?;
        let _ = self.active_policy_hash.set(h);
        Ok(h)
    }

    fn pending_policy_hash(&self) -> Result<Option<Checksum256>, FinalityError> {
        if let Some(&h) = self.pending_policy_hash.get() {
            return Ok(h);
        }
        let h = match &self.pending_policy {
            Some(pending) => Some(pending.digest()?),
            None => None,
        };
        let _ = self.pending_policy_hash.set(h);
        Ok(h)
    }

    /// Returns the strong finality digest tracked by this aggregator.
    #[must_use]
    pub const fn strong_digest(&self) -> Checksum256 {
        self.strong_digest
    }

    /// Returns `true` iff the finalizer identified by `key_hint` has already voted in the active
    /// or pending policy aggregator.
    #[must_use]
    pub fn has_voted_hint(&self, key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN]) -> bool {
        let active_voted = self
            .active_policy
            .finalizers
            .iter()
            .position(|f| f.key_hint() == *key_hint)
            .is_some_and(|idx| self.active_agg.has_voted(idx));
        let pending_voted = match (&self.pending_policy, &self.pending_agg) {
            (Some(pol), Some(agg)) => pol
                .finalizers
                .iter()
                .position(|f| f.key_hint() == *key_hint)
                .is_some_and(|idx| agg.has_voted(idx)),
            _ => false,
        };
        active_voted || pending_voted
    }

    fn has_cached_verified_vote(
        &self,
        key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
        voted_strong: bool,
        signature: &PqQcVoteSignature,
    ) -> bool {
        self.active_agg
            .has_cached_verified_vote(key_hint, voted_strong, signature)
            || self
                .pending_agg
                .as_ref()
                .is_some_and(|p| p.has_cached_verified_vote(key_hint, voted_strong, signature))
    }

    /// Returns `true` iff the active policy alone has reached quorum (even if a pending PQ policy
    /// has not yet reached quorum — critical for aborted-cutover safety).
    #[must_use]
    pub const fn is_active_quorum_met(&self) -> bool {
        self.active_agg.is_quorum_met()
    }

    /// Returns `true` iff both active and (if present) pending policies have reached quorum.
    #[must_use]
    pub fn is_quorum_met(&self) -> bool {
        if self.received_qc.is_some() {
            return true;
        }
        let active_met = self.active_agg.is_quorum_met();
        let pending_met = self
            .pending_agg
            .as_ref()
            .is_none_or(PqQcPolicyAggregator::is_quorum_met);
        active_met && pending_met
    }

    /// Returns `true` iff both active and (if present) pending policies have reached Strong quorum.
    #[must_use]
    pub fn is_strong_met(&self) -> bool {
        if self.received_qc.as_ref().is_some_and(PqQc::is_strong) {
            return true;
        }
        let active_strong = self.active_agg.state() == QcAggregatorState::Strong;
        let pending_strong = self
            .pending_agg
            .as_ref()
            .is_none_or(|p| p.state() == QcAggregatorState::Strong);
        active_strong && pending_strong
    }

    /// Attempts to verify an incoming remote [`PqQc`] with **zero** PQ signature re-verifications
    /// by checking whether EVERY voter signature entry `(key_hint, voted_strong, signature)` in
    /// `incoming_qc` was already individually verified during live vote gossip.
    ///
    /// - Always executes [`verify_pq_qc_basic`] first (`SB-01` & `SB-02`).
    /// - Verifies any pure-BLS aggregate leg cryptographically.
    /// - Returns `Ok(Some(VerifiedPqQcProof))` ONLY when 100% of PQ signature entries hit the
    ///   gossip-verified cache bit-for-bit.
    /// - Returns `Ok(None)` if even one signature entry was not seen via gossip (so the caller
    ///   can call [`Self::verify_incoming_pq_qc_using_cache`] or fall back to [`verify_pq_qc`]).
    pub fn try_verify_incoming_pq_qc_from_votes(
        &self,
        incoming_qc: &PqQc,
    ) -> Result<Option<VerifiedPqQcProof>, FinalityError> {
        let effective_pending = if incoming_qc.pending_policy_sig.is_some() {
            self.pending_policy.as_deref()
        } else {
            None
        };
        verify_pq_qc_basic(incoming_qc, &self.active_policy, effective_pending)?;

        let mut seen_entries: Vec<Option<bool>> = vec![None; incoming_qc.signatures.len()];
        let mut jobs: Vec<PqSigVerifyJob<'_>> = Vec::with_capacity(incoming_qc.signatures.len());
        collect_pq_policy_leg_jobs(
            incoming_qc.block_num,
            &incoming_qc.active_policy_sig,
            &self.active_policy,
            &incoming_qc.signatures,
            &self.strong_digest,
            &mut seen_entries,
            &mut jobs,
        )?;
        if let (Some(pending_sig), Some(pending_pol)) =
            (&incoming_qc.pending_policy_sig, effective_pending)
        {
            collect_pq_policy_leg_jobs(
                incoming_qc.block_num,
                pending_sig,
                pending_pol,
                &incoming_qc.signatures,
                &self.strong_digest,
                &mut seen_entries,
                &mut jobs,
            )?;
        }

        if jobs.iter().all(|job| {
            self.has_cached_verified_vote(&job.key_hint, job.voted_strong, job.signature)
        }) {
            let pending_hash = if effective_pending.is_some() {
                self.pending_policy_hash()?
            } else {
                None
            };
            let proof = VerifiedPqQcProof::from_policy_hashes(
                incoming_qc,
                self.active_policy_hash()?,
                pending_hash,
                self.strong_digest,
            )?;
            Ok(Some(proof))
        } else {
            Ok(None)
        }
    }

    /// Verifies an incoming remote [`PqQc`] skipping every voter signature entry already verified
    /// during live vote gossip and cryptographically verifying ONLY the uncached delta (in
    /// parallel via `std::thread::scope` when `>= 4` uncached signatures remain).
    ///
    /// Returns `(VerifiedPqQcProof, cache_hits, uncached_verified)` for direct telemetry/auditing.
    pub fn verify_incoming_pq_qc_using_cache(
        &self,
        incoming_qc: &PqQc,
    ) -> Result<(VerifiedPqQcProof, usize, usize), FinalityError> {
        let effective_pending = if incoming_qc.pending_policy_sig.is_some() {
            self.pending_policy.as_deref()
        } else {
            None
        };
        verify_pq_qc_basic(incoming_qc, &self.active_policy, effective_pending)?;

        let mut seen_entries: Vec<Option<bool>> = vec![None; incoming_qc.signatures.len()];
        let mut jobs: Vec<PqSigVerifyJob<'_>> = Vec::with_capacity(incoming_qc.signatures.len());
        collect_pq_policy_leg_jobs(
            incoming_qc.block_num,
            &incoming_qc.active_policy_sig,
            &self.active_policy,
            &incoming_qc.signatures,
            &self.strong_digest,
            &mut seen_entries,
            &mut jobs,
        )?;
        if let (Some(pending_sig), Some(pending_pol)) =
            (&incoming_qc.pending_policy_sig, effective_pending)
        {
            collect_pq_policy_leg_jobs(
                incoming_qc.block_num,
                pending_sig,
                pending_pol,
                &incoming_qc.signatures,
                &self.strong_digest,
                &mut seen_entries,
                &mut jobs,
            )?;
        }

        let total = jobs.len();
        let uncached: Vec<PqSigVerifyJob<'_>> = jobs
            .into_iter()
            .filter(|job| {
                !self.has_cached_verified_vote(&job.key_hint, job.voted_strong, job.signature)
            })
            .collect();
        let uncached_count = uncached.len();
        let cache_hits = total - uncached_count;

        execute_pq_verify_jobs_parallel(incoming_qc.block_num, &uncached, &self.strong_digest)?;

        let pending_hash = if effective_pending.is_some() {
            self.pending_policy_hash()?
        } else {
            None
        };
        let proof = VerifiedPqQcProof::from_policy_hashes(
            incoming_qc,
            self.active_policy_hash()?,
            pending_hash,
            self.strong_digest,
        )?;
        Ok((proof, cache_hits, uncached_count))
    }

    /// Records a received [`PqQc`] together with an optional [`VerifiedPqQcProof`], upgrading
    /// atomically when no received QC is stored or a Strong QC supersedes a Weak QC.
    ///
    /// Always runs [`verify_pq_qc_basic`]; if `proof` is `None` or does not match, uses
    /// [`Self::verify_incoming_pq_qc_using_cache`] so stored proofs are always authentic.
    pub fn set_received_pq_qc_with_proof(
        &mut self,
        qc: &PqQc,
        proof: Option<&VerifiedPqQcProof>,
    ) -> Result<bool, FinalityError> {
        let effective_pending = if qc.pending_policy_sig.is_some() {
            self.pending_policy.as_deref()
        } else {
            None
        };
        verify_pq_qc_basic(qc, &self.active_policy, effective_pending)?;
        let verified_proof = match proof {
            Some(p)
                if p.matches(
                    qc,
                    &self.active_policy,
                    effective_pending,
                    &self.strong_digest,
                )? =>
            {
                p.clone()
            }
            _ => self.verify_incoming_pq_qc_using_cache(qc)?.0,
        };

        let replace = match &self.received_qc {
            None => true,
            Some(prev) => !prev.is_strong() && qc.is_strong(),
        };
        if replace {
            self.received_qc = Some(qc.clone());
            self.received_qc_proof = Some(verified_proof);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Verifies and aggregates one [`PqVoteMessage`] into active and/or pending aggregators.
    ///
    /// Performs unknown-finalizer and duplicate checks BEFORE cryptographic verification, and
    /// verifies the signature strictly BEFORE mutating any bitset.
    pub fn ingest_vote(
        &mut self,
        vote: &PqVoteMessage,
    ) -> Result<VoteIngestOutcome, FinalityError> {
        let active_idx = self
            .active_policy
            .finalizers
            .iter()
            .position(|f| f.key_hint() == vote.key_hint);
        let pending_idx = self.pending_policy.as_ref().and_then(|pol| {
            pol.finalizers
                .iter()
                .position(|f| f.key_hint() == vote.key_hint)
        });

        if active_idx.is_none() && pending_idx.is_none() {
            return Ok(VoteIngestOutcome::UnknownFinalizer);
        }

        let need_active = active_idx.is_some_and(|i| !self.active_agg.has_voted(i));
        let need_pending = match (pending_idx, &self.pending_agg) {
            (Some(i), Some(agg)) => !agg.has_voted(i),
            _ => false,
        };
        if !need_active && !need_pending {
            return Ok(VoteIngestOutcome::Duplicate);
        }

        let pk = if let Some(i) = active_idx {
            &self.active_policy.finalizers[i].public_key
        } else {
            let p_idx = pending_idx.expect("checked above");
            &self
                .pending_policy
                .as_ref()
                .expect("pending present")
                .finalizers[p_idx]
                .public_key
        };

        if !verify_single_pq_vote_signature(pk, &self.strong_digest, vote.strong, &vote.signature) {
            return Ok(VoteIngestOutcome::InvalidSignature);
        }

        let was_quorum = self.is_quorum_met();
        let was_strong = self.is_strong_met();

        if need_active && let Some(i) = active_idx {
            let _ = self
                .active_agg
                .add_vote(i, vote.strong, vote.signature.clone())?;
        }
        if need_pending && let (Some(i), Some(agg)) = (pending_idx, self.pending_agg.as_mut()) {
            let _ = agg.add_vote(i, vote.strong, vote.signature.clone())?;
        }

        Ok(VoteIngestOutcome::Accepted {
            quorum_newly_met: !was_quorum && self.is_quorum_met(),
            strong_newly_met: !was_strong && self.is_strong_met(),
        })
    }

    /// Extracts the strongest valid [`PqQc`] covering active (and optional pending) policies with
    /// deduplicated shared voter signatures, preferring strong over weak (including any verified
    /// received [`PqQc`]).
    pub fn extract_best_pq_qc(&self, block_num: u32) -> Result<Option<PqQc>, FinalityError> {
        if let Some(rec) = &self.received_qc
            && rec.is_strong()
        {
            let mut out = rec.clone();
            out.block_num = block_num;
            return Ok(Some(out));
        }

        let try_build = |include_weak_even_if_strong: bool| -> Result<Option<PqQc>, FinalityError> {
            let mut sig_table = Vec::new();
            let mut hint_to_idx = BTreeMap::new();
            let Some(active_sig) = self.active_agg.extract_leg(
                include_weak_even_if_strong,
                &mut sig_table,
                &mut hint_to_idx,
            )?
            else {
                return Ok(None);
            };
            let pending_sig = match &self.pending_agg {
                None => None,
                Some(p_agg) => {
                    let Some(ps) = p_agg.extract_leg(
                        include_weak_even_if_strong,
                        &mut sig_table,
                        &mut hint_to_idx,
                    )?
                    else {
                        return Ok(None);
                    };
                    Some(ps)
                }
            };
            let qc = PqQc {
                block_num,
                active_policy_sig: active_sig,
                pending_policy_sig: pending_sig,
                signatures: sig_table,
            };
            if verify_pq_qc_basic(&qc, &self.active_policy, self.pending_policy.as_deref()).is_ok()
            {
                Ok(Some(qc))
            } else {
                Ok(None)
            }
        };

        let local = if let Some(qc) = try_build(false)? {
            Some(qc)
        } else {
            try_build(true)?
        };
        match (local, &self.received_qc) {
            (Some(loc), _) if loc.is_strong() => Ok(Some(loc)),
            (_, Some(rec)) => {
                let mut out = rec.clone();
                out.block_num = block_num;
                Ok(Some(out))
            }
            (Some(loc), None) => Ok(Some(loc)),
            (None, None) => Ok(None),
        }
    }

    /// Extracts the strongest valid [`PqQc`] for `block_num` together with an opaque
    /// [`VerifiedPqQcProof`] — minting the proof directly without redundant PQ/BLS signature
    /// verification when assembled from locally verified votes!
    pub fn extract_best_pq_qc_with_proof(
        &self,
        block_num: u32,
    ) -> Result<Option<(PqQc, VerifiedPqQcProof)>, FinalityError> {
        let Some(qc) = self.extract_best_pq_qc(block_num)? else {
            return Ok(None);
        };
        let effective_pending = if qc.pending_policy_sig.is_some() {
            self.pending_policy.as_deref()
        } else {
            None
        };
        verify_pq_qc_basic(&qc, &self.active_policy, effective_pending)?;
        if let Some(ref p) = self.received_qc_proof
            && p.matches(
                &qc,
                &self.active_policy,
                effective_pending,
                &self.strong_digest,
            )?
        {
            return Ok(Some((qc, p.clone())));
        }
        if let Some(proof) = self.try_verify_incoming_pq_qc_from_votes(&qc)? {
            return Ok(Some((qc, proof)));
        }
        let proof = verify_pq_qc_returning_proof(
            &qc,
            &self.active_policy,
            effective_pending,
            &self.strong_digest,
        )?;
        Ok(Some((qc, proof)))
    }

    /// Extracts an active-policy-only [`PqQc`] (ignoring any stalled pending policy). Used during
    /// aborted-cutover recovery so active BLS (or PQ) finality continues uninterrupted when a
    /// pending PQ policy lacks quorum.
    pub fn extract_active_only_pq_qc(&self, block_num: u32) -> Result<Option<PqQc>, FinalityError> {
        let mut sig_table = Vec::new();
        let mut hint_to_idx = BTreeMap::new();
        let Some(active_sig) =
            self.active_agg
                .extract_leg(false, &mut sig_table, &mut hint_to_idx)?
        else {
            return Ok(None);
        };
        let qc = PqQc {
            block_num,
            active_policy_sig: active_sig,
            pending_policy_sig: None,
            signatures: sig_table,
        };
        verify_pq_qc_basic(&qc, &self.active_policy, None)?;
        Ok(Some(qc))
    }

    /// Extracts an active-policy-only [`PqQc`] together with a [`VerifiedPqQcProof`] bound to
    /// `(active_policy, pending_policy = None)`.
    pub fn extract_active_only_pq_qc_with_proof(
        &self,
        block_num: u32,
    ) -> Result<Option<(PqQc, VerifiedPqQcProof)>, FinalityError> {
        let Some(qc) = self.extract_active_only_pq_qc(block_num)? else {
            return Ok(None);
        };
        let proof = VerifiedPqQcProof::from_policy_hashes(
            &qc,
            self.active_policy_hash()?,
            None,
            self.strong_digest,
        )?;
        Ok(Some((qc, proof)))
    }

    /// Extracts a classical BLS12-381 [`Qc`] from the active leg alone when `active_policy` is
    /// pure BLS12-381 (aborted-cutover rollback path).
    pub fn extract_active_only_bls_qc(&self, block_num: u32) -> Result<Option<Qc>, FinalityError> {
        if !self.active_policy.is_pure_bls() {
            return Ok(None);
        }
        let Some(pq_qc) = self.extract_active_only_pq_qc(block_num)? else {
            return Ok(None);
        };
        let Some(bls_sig) = pq_qc.active_policy_sig.bls_aggregate_sig else {
            return Ok(None);
        };
        Ok(Some(Qc {
            block_num,
            active_policy_sig: QcSig {
                strong_votes: pq_qc.active_policy_sig.strong_votes,
                weak_votes: pq_qc.active_policy_sig.weak_votes,
                sig: bls_sig,
            },
            pending_policy_sig: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use antelope_crypto::{
        bls_public_key_from_secret, bls_secret_key_from_seed, bls_sign, savanna_weak_digest,
    };

    use super::*;
    use crate::quorum::FinalizerAuthority;

    fn test_finalizer(seed_byte: u8, weight: u64) -> ([u8; 32], FinalizerAuthority) {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = seed_byte.wrapping_mul(7).wrapping_add(1);
        let sk = bls_secret_key_from_seed(&seed).expect("secret key");
        let pk = bls_public_key_from_secret(&sk).expect("public key");
        (
            sk,
            FinalizerAuthority {
                description: format!("fin-{seed_byte}"),
                weight,
                public_key: pk,
            },
        )
    }

    fn sign_strong(sk: &[u8; 32], digest: &Checksum256) -> BlsSignature {
        bls_sign(sk, digest.as_bytes()).expect("bls sign strong")
    }

    fn sign_weak(sk: &[u8; 32], digest: &Checksum256) -> BlsSignature {
        let weak = savanna_weak_digest(digest);
        bls_sign(sk, &weak).expect("bls sign weak")
    }

    #[test]
    fn real_bls_strong_and_mixed_weak_qc_verify_and_reject_tamper() {
        let digest = Checksum256([0x42u8; 32]);
        let (sk0, f0) = test_finalizer(1, 1);
        let (sk1, f1) = test_finalizer(2, 1);
        let (sk2, f2) = test_finalizer(3, 1);
        let policy = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0, f1, f2],
        });
        let policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&policy),
            pending_policy: None,
        };

        // 1. Pure strong QC (finalizers 0 and 1).
        let mut agg = QcSigAggregator::new(&policy).expect("agg");
        assert_eq!(
            agg.add_vote(0, true, sign_strong(&sk0, &digest))
                .expect("v0"),
            VoteAggregateOutcome::Accepted
        );
        assert_eq!(
            agg.add_vote(1, true, sign_strong(&sk1, &digest))
                .expect("v1"),
            VoteAggregateOutcome::Accepted
        );
        assert_eq!(agg.state(), QcAggregatorState::Strong);
        let strong_sig = agg.extract_qc_sig().expect("extract").expect("some");
        let strong_qc = Qc {
            block_num: 100,
            active_policy_sig: strong_sig,
            pending_policy_sig: None,
        };
        verify_qc(&strong_qc, &policies).expect("strong BLS QC must verify");

        // Tampering with finality digest rejects signature.
        let mut bad_policies = policies.clone();
        bad_policies.finality_digest = Checksum256([0x99u8; 32]);
        assert_eq!(
            verify_qc(&strong_qc, &bad_policies),
            Err(FinalityError::InvalidQcSignature { block_num: 100 })
        );

        // 2. Mixed strong + weak QC (finalizer 0 strong, finalizer 2 weak).
        let mut mixed_agg = QcSigAggregator::new(&policy).expect("mixed agg");
        mixed_agg
            .add_vote(0, true, sign_strong(&sk0, &digest))
            .expect("v0");
        mixed_agg
            .add_vote(2, false, sign_weak(&sk2, &digest))
            .expect("v2");
        assert_eq!(mixed_agg.state(), QcAggregatorState::WeakAchieved);
        let mixed_sig = mixed_agg.extract_qc_sig().expect("extract").expect("some");
        let mixed_qc = Qc {
            block_num: 100,
            active_policy_sig: mixed_sig,
            pending_policy_sig: None,
        };
        assert!(mixed_qc.is_weak());
        verify_qc(&mixed_qc, &policies).expect("mixed strong+weak BLS QC must verify");
    }

    #[test]
    fn sb01_rejects_undersized_and_oversized_pending_bitset_before_dual_check() {
        let digest = Checksum256([0x12u8; 32]);
        let (sk0, f0) = test_finalizer(10, 1);
        let (sk1, f1) = test_finalizer(11, 1);
        let (sk2, f2) = test_finalizer(12, 1);
        let (_sk3, f3) = test_finalizer(13, 1);

        let active = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
        });
        // Pending policy places shared finalizer `f2` at index 3 (beyond an undersized 1-bit pending bitset!).
        let pending = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: 3,
            finalizers: vec![f3, f0, f1, f2],
        });
        let policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&active),
            pending_policy: Some(Arc::clone(&pending)),
        };

        let mut active_bits = DynamicBitset::new(3);
        active_bits.set(0, true);
        active_bits.set(1, true);
        let active_sig = QcSig {
            strong_votes: Some(active_bits),
            weak_votes: None,
            sig: WireBlsSignature::from(
                bls_aggregate_signatures(&[sign_strong(&sk0, &digest), sign_strong(&sk1, &digest)])
                    .expect("agg"),
            ),
        };

        // Crafted undersized pending bitset (len 1 vs policy len 4) — crashed Spring qc.cpp:75!
        let mut undersized = DynamicBitset::new(1);
        undersized.set(0, true);
        let bad_qc_under = Qc {
            block_num: 555,
            active_policy_sig: active_sig.clone(),
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(undersized),
                weak_votes: None,
                sig: WireBlsSignature::from(sign_strong(&sk2, &digest)),
            }),
        };
        assert!(matches!(
            verify_qc(&bad_qc_under, &policies),
            Err(FinalityError::InvalidQc { block_num: 555, .. })
        ));

        // Crafted oversized pending bitset (len 9 vs policy len 4).
        let mut oversized = DynamicBitset::new(9);
        oversized.set(0, true);
        let bad_qc_over = Qc {
            block_num: 556,
            active_policy_sig: active_sig,
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(oversized),
                weak_votes: None,
                sig: WireBlsSignature::from(sign_strong(&sk2, &digest)),
            }),
        };
        assert!(matches!(
            verify_qc(&bad_qc_over, &policies),
            Err(FinalityError::InvalidQc { block_num: 556, .. })
        ));
    }

    #[test]
    fn dual_policy_transition_verifies_consistent_and_rejects_mismatch() {
        let digest = Checksum256([0x33u8; 32]);
        let (sk0, f0) = test_finalizer(20, 1);
        let (sk1, f1) = test_finalizer(21, 1);
        let (sk2, f2) = test_finalizer(22, 1);
        let (sk3, f3) = test_finalizer(23, 1);

        let active = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
        });
        let pending = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: 2,
            finalizers: vec![f1, f2, f3],
        });
        let policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: active,
            pending_policy: Some(pending),
        };

        // Consistent dual votes: f0 strong (active only), f1 strong (both), f2 abstain (both), f3 strong (pending only).
        let mut a_bits = DynamicBitset::new(3);
        a_bits.set(0, true);
        a_bits.set(1, true);
        let mut p_bits = DynamicBitset::new(3);
        p_bits.set(0, true); // f1
        p_bits.set(2, true); // f3
        let good_qc = Qc {
            block_num: 777,
            active_policy_sig: QcSig {
                strong_votes: Some(a_bits.clone()),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        sign_strong(&sk0, &digest),
                        sign_strong(&sk1, &digest),
                    ])
                    .expect("a agg"),
                ),
            },
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(p_bits),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        sign_strong(&sk1, &digest),
                        sign_strong(&sk3, &digest),
                    ])
                    .expect("p agg"),
                ),
            }),
        };
        verify_qc(&good_qc, &policies).expect("consistent dual-policy QC must verify");

        // Mismatch: f1 votes strong in active, but abstains in pending (f2 + f3 vote instead).
        let mut mismatch_p = DynamicBitset::new(3);
        mismatch_p.set(1, true); // f2
        mismatch_p.set(2, true); // f3
        let bad_qc = Qc {
            block_num: 778,
            active_policy_sig: QcSig {
                strong_votes: Some(a_bits),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        sign_strong(&sk0, &digest),
                        sign_strong(&sk1, &digest),
                    ])
                    .expect("a agg"),
                ),
            },
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(mismatch_p),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        sign_strong(&sk2, &digest),
                        sign_strong(&sk3, &digest),
                    ])
                    .expect("p agg"),
                ),
            }),
        };
        assert_eq!(
            verify_qc(&bad_qc, &policies),
            Err(FinalityError::DualPolicyMismatch { block_num: 778 })
        );
    }

    #[test]
    fn sb02_40bit_weights_and_exact_weak_boundary_still_reaches_strong() {
        // 3 finalizers with 40-bit weights each: W = 3 * 2^40, T = 2 * 2^40 -> W - T = 1 * 2^40.
        let unit: u64 = 1u64 << 40;
        let digest = Checksum256([0x88u8; 32]);
        let (sk0, f0) = test_finalizer(30, unit);
        let (sk1, f1) = test_finalizer(31, unit);
        let (sk2, f2) = test_finalizer(32, unit);

        let policy = FinalizerPolicy {
            generation: 1,
            threshold: unit * 2,
            finalizers: vec![f0, f1, f2],
        };
        assert_eq!(policy.total_weight().expect("64-bit sum"), unit * 3);
        assert_eq!(
            policy.max_weak_sum_before_weak_final().expect("max weak"),
            unit
        );

        let mut agg = QcSigAggregator::new(&policy).expect("agg");
        // 1. f0 votes strong (strong = unit) -> Unrestricted
        agg.add_vote(0, true, sign_strong(&sk0, &digest))
            .expect("f0 strong");
        assert_eq!(agg.state(), QcAggregatorState::Unrestricted);

        // 2. f1 votes weak (weak = unit == W - T, strong + weak = 2*unit >= T) -> WeakAchieved!
        // Under Spring's `>=` bug in WeakAchieved (or if weak arrives in WeakAchieved),
        // hitting `weak_sum == W - T` MUST NOT lock into WeakFinal!
        agg.add_vote(1, false, sign_weak(&sk1, &digest))
            .expect("f1 weak");
        assert_eq!(agg.state(), QcAggregatorState::WeakAchieved);

        // 3. Remaining unvoted finalizer f2 votes strong (strong = 2*unit >= T) -> upgrades to Strong!
        agg.add_vote(2, true, sign_strong(&sk2, &digest))
            .expect("f2 strong");
        assert_eq!(agg.state(), QcAggregatorState::Strong);

        // Also test the exact WeakAchieved-state `weak_sum == W - T` path with 4 finalizers:
        // W = 4*unit, T = 3*unit -> W - T = unit.
        // Split f3 weight into two half-unit finalizers so we enter WeakAchieved at weak = unit/2,
        // then receive another weak = unit/2 while ALREADY in WeakAchieved to hit weak == W - T!
        let (sk4, f4) = test_finalizer(34, unit);
        let (sk5, f5) = test_finalizer(35, unit);
        let (sk6, f6) = test_finalizer(36, unit);
        let (sk7, f7) = test_finalizer(37, unit / 2);
        let (sk8, f8) = test_finalizer(38, unit / 2);
        let policy2 = FinalizerPolicy {
            generation: 2,
            threshold: unit * 3,
            finalizers: vec![f4, f5, f6, f7, f8],
        };
        assert_eq!(
            policy2.max_weak_sum_before_weak_final().expect("max weak"),
            unit
        );
        let mut agg2 = QcSigAggregator::new(&policy2).expect("agg2");
        agg2.add_vote(0, true, sign_strong(&sk4, &digest))
            .expect("v0");
        agg2.add_vote(1, true, sign_strong(&sk5, &digest))
            .expect("v1");
        // strong = 2*unit, weak = 0.5*unit -> still < 3*unit -> Unrestricted.
        agg2.add_vote(3, false, sign_weak(&sk7, &digest))
            .expect("v3");
        // Wait: need WeakAchieved BEFORE second weak vote! Give f6 strong? No, if f6 votes strong we're Strong!
        // Instead use 5 finalizers with weights [unit, unit, unit, unit/2, unit/2] and T = 2.5*unit, W = 4*unit, W - T = 1.5*unit!
        let _ = (sk6, sk8);
        let (sa, fa) = test_finalizer(40, unit);
        let (sb, fb) = test_finalizer(41, unit);
        let (sc, fc) = test_finalizer(42, unit / 2);
        let (sd, fd) = test_finalizer(43, unit / 2);
        let (se, fe) = test_finalizer(44, unit);
        let policy3 = FinalizerPolicy {
            generation: 3,
            threshold: unit * 2 + unit / 2, // 2.5 * unit; W = 4 * unit; W - T = 1.5 * unit
            finalizers: vec![fa, fb, fc, fd, fe],
        };
        let mut agg3 = QcSigAggregator::new(&policy3).expect("agg3");
        // Strong = 2*unit (fa, fb), weak = 0.5*unit (fc) -> combined = 2.5*unit >= T -> WeakAchieved!
        agg3.add_vote(0, true, sign_strong(&sa, &digest))
            .expect("sa");
        agg3.add_vote(1, true, sign_strong(&sb, &digest))
            .expect("sb");
        agg3.add_vote(2, false, sign_weak(&sc, &digest))
            .expect("sc");
        assert_eq!(agg3.state(), QcAggregatorState::WeakAchieved);
        // Now WHILE IN WeakAchieved, fe votes weak (+unit) -> weak_sum = 1.5*unit == W - T EXACTLY!
        // Spring qc.cpp:314 (`>=`) wrongly locked into WeakFinal here; SB-02 (`>`) stays WeakAchieved!
        agg3.add_vote(4, false, sign_weak(&se, &digest))
            .expect("se");
        assert_eq!(agg3.state(), QcAggregatorState::WeakAchieved);
        // Now fd votes strong (+0.5*unit) -> strong_sum = 2.5*unit >= T -> upgrades to Strong!
        agg3.add_vote(3, true, sign_strong(&sd, &digest))
            .expect("sd");
        assert_eq!(agg3.state(), QcAggregatorState::Strong);
    }

    #[test]
    fn aggregating_qc_dual_policy_verifies_signatures_rejects_forgeries_and_aligns_dual_voters() {
        let digest = Checksum256([0x7au8; 32]);
        let block_id = Checksum256([0x12u8; 32]);
        let (sk0, f0) = test_finalizer(50, 1);
        let (sk1, f1) = test_finalizer(51, 1);
        let (sk2, f2) = test_finalizer(52, 1);
        let (sk3, f3) = test_finalizer(53, 1);
        let (sk_unknown, _) = test_finalizer(99, 1);

        // Active = [f0, f1, f2] (T=2); Pending = [f1, f2, f3] (T=2). Dual finalizers: f1, f2.
        let active = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
        });
        let pending = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: 2,
            finalizers: vec![f1.clone(), f2.clone(), f3.clone()],
        });

        let mut agg = AggregatingQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending)))
            .expect("dual aggregating qc");

        // Unknown finalizer rejected without mutating state.
        let unknown_vote = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: bls_public_key_from_secret(&sk_unknown).unwrap(),
            sig: sign_strong(&sk_unknown, &digest),
        };
        assert_eq!(
            agg.ingest_vote(&unknown_vote).unwrap(),
            VoteIngestOutcome::UnknownFinalizer
        );

        // Forged signature (signed over wrong digest) rejected BEFORE mutating bitsets.
        let forged_vote = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: f0.public_key,
            sig: sign_strong(&sk0, &Checksum256([0x99u8; 32])),
        };
        assert_eq!(
            agg.ingest_vote(&forged_vote).unwrap(),
            VoteIngestOutcome::InvalidSignature
        );
        assert!(!agg.has_voted(&f0.public_key));

        // f0 (active only) strong, f1 (dual) strong -> active reaches Strong (2/3), pending has 1/3.
        let v0 = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: f0.public_key,
            sig: sign_strong(&sk0, &digest),
        };
        let v1 = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: f1.public_key,
            sig: sign_strong(&sk1, &digest),
        };
        assert_eq!(
            agg.ingest_vote(&v0).unwrap(),
            VoteIngestOutcome::Accepted {
                quorum_newly_met: false,
                strong_newly_met: false,
            }
        );
        assert_eq!(agg.ingest_vote(&v0).unwrap(), VoteIngestOutcome::Duplicate);
        assert_eq!(
            agg.ingest_vote(&v1).unwrap(),
            VoteIngestOutcome::Accepted {
                quorum_newly_met: false,
                strong_newly_met: false,
            }
        );
        assert!(agg.get_best_qc(42).unwrap().is_none());

        // f2 (dual) votes WEAK -> active is Strong, pending hits WeakAchieved!
        // `get_best_qc` MUST reconcile dual voter f2 so `verify_qc` passes cleanly!
        let v2_weak = VoteMessage {
            block_id,
            strong: false,
            finalizer_key: f2.public_key,
            sig: sign_weak(&sk2, &digest),
        };
        assert_eq!(
            agg.ingest_vote(&v2_weak).unwrap(),
            VoteIngestOutcome::Accepted {
                quorum_newly_met: true,
                strong_newly_met: false,
            }
        );
        let weak_qc = agg.get_best_qc(42).unwrap().expect("aligned dual weak QC");
        assert!(!weak_qc.is_strong());
        let policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&active),
            pending_policy: Some(Arc::clone(&pending)),
        };
        verify_qc(&weak_qc, &policies).expect("aligned dual weak QC must pass verify_qc");

        // f3 (pending only) votes STRONG -> BOTH policies now have strong weight >= 2!
        let v3_strong = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: f3.public_key,
            sig: sign_strong(&sk3, &digest),
        };
        assert_eq!(
            agg.ingest_vote(&v3_strong).unwrap(),
            VoteIngestOutcome::Accepted {
                quorum_newly_met: false,
                strong_newly_met: true,
            }
        );
        let strong_qc = agg.get_best_qc(42).unwrap().expect("dual strong QC");
        assert!(strong_qc.is_strong());
        verify_qc(&strong_qc, &policies).expect("dual strong QC must pass verify_qc");
    }

    #[test]
    fn zero_weight_strong_voter_and_atomic_dual_policy_received_qc() {
        let digest = Checksum256([0x88u8; 32]);
        let (sk0, f0) = test_finalizer(40, 0); // 0-weight finalizer!
        let (sk1, f1) = test_finalizer(41, 1);
        let (sk2, f2) = test_finalizer(42, 1);
        let (sk3, f3) = test_finalizer(43, 1);

        // Part 1: 0-weight finalizer votes STRONG alongside weak quorum -> MUST preserve
        // `strong_votes = Some(...)` so BLS aggregate verification succeeds!
        let zero_w_pol = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0, f1.clone(), f2.clone()],
        });
        let mut agg_zw = QcSigAggregator::new(&zero_w_pol).unwrap();
        agg_zw
            .add_vote(0, true, sign_strong(&sk0, &digest))
            .unwrap();
        agg_zw.add_vote(1, false, sign_weak(&sk1, &digest)).unwrap();
        agg_zw.add_vote(2, false, sign_weak(&sk2, &digest)).unwrap();
        let qc_zw = Qc {
            block_num: 77,
            active_policy_sig: agg_zw.extract_qc_sig().unwrap().unwrap(),
            pending_policy_sig: None,
        };
        assert!(
            qc_zw.active_policy_sig.strong_votes.is_some(),
            "0-weight strong voter MUST keep strong_votes bitset to match aggregate BLS sig"
        );
        verify_qc(
            &qc_zw,
            &ResolvedFinalizerPolicies {
                finality_digest: digest,
                active_policy: Arc::clone(&zero_w_pol),
                pending_policy: None,
            },
        )
        .expect("QC with 0-weight strong voter + weak quorum must verify cleanly");

        // Part 2: Two incompatible weak dual-policy QCs received via `set_received_qc` MUST NOT
        // mix active from qc1 with pending from qc2 or corrupt `received_qc_is_strong` / `get_best_qc`.
        let (_, fa0) = test_finalizer(50, 1);
        let (ska0, _) = test_finalizer(50, 1);
        let active = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![fa0, f1.clone(), f2.clone()],
        });
        let pending = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: 2,
            finalizers: vec![f1.clone(), f2.clone(), f3.clone()],
        });
        let dual_policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&active),
            pending_policy: Some(Arc::clone(&pending)),
        };

        // qc1: active=Strong {fa0, f1} + f2 weak, pending=Weak {f1 strong, f2 weak} -> aligned weak QC!
        let mut a1 =
            AggregatingQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending))).unwrap();
        let bid = Checksum256([0x12u8; 32]);
        for (pk, strong, sig) in [
            (
                active.finalizers[0].public_key,
                true,
                sign_strong(&ska0, &digest),
            ),
            (f1.public_key, true, sign_strong(&sk1, &digest)),
            (f2.public_key, false, sign_weak(&sk2, &digest)),
        ] {
            a1.ingest_vote(&VoteMessage {
                block_id: bid,
                strong,
                finalizer_key: pk,
                sig,
            })
            .unwrap();
        }
        let qc1 = a1.get_best_qc(99).unwrap().unwrap();
        assert!(!qc1.is_strong());
        verify_qc(&qc1, &dual_policies).unwrap();

        // qc2: active=Weak {fa0 weak, f2 strong}, pending=Strong {f2 strong, f3 strong} + f1 absent -> valid weak QC!
        let mut a2 =
            AggregatingQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending))).unwrap();
        for (pk, strong, sig) in [
            (
                active.finalizers[0].public_key,
                false,
                sign_weak(&ska0, &digest),
            ),
            (f2.public_key, true, sign_strong(&sk2, &digest)),
            (f3.public_key, true, sign_strong(&sk3, &digest)),
        ] {
            a2.ingest_vote(&VoteMessage {
                block_id: bid,
                strong,
                finalizer_key: pk,
                sig,
            })
            .unwrap();
        }
        let qc2 = a2.get_best_qc(99).unwrap().unwrap();
        assert!(!qc2.is_strong());
        verify_qc(&qc2, &dual_policies).unwrap();

        let mut target =
            AggregatingQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending))).unwrap();
        assert!(target.set_received_qc(&qc1).unwrap());
        assert!(!target.set_received_qc(&qc2).unwrap());
        assert!(
            !target.received_qc_is_strong(),
            "two weak dual-policy QCs must NEVER combine into a fake strong received QC"
        );
        let best = target
            .get_best_qc(99)
            .unwrap()
            .expect("valid received QC preserved");
        verify_qc(&best, &dual_policies).expect("preserved received QC must still verify");
    }

    #[test]
    fn verified_qc_proof_deterministically_skips_pairing_only_on_exact_5_field_match_and_always_runs_basic()
     {
        let digest = Checksum256([0x5au8; 32]);
        let (sk0, f0) = test_finalizer(70, 1);
        let (_sk1, f1) = test_finalizer(71, 1);
        let (_sk2, f2) = test_finalizer(72, 1);
        let (_sk3, f3) = test_finalizer(73, 1);

        let active = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
        });
        let pending = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: 2,
            finalizers: vec![f1, f2, f3],
        });
        let policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&active),
            pending_policy: Some(Arc::clone(&pending)),
        };

        // Construct a structurally valid QC whose signature is intentionally INVALID for the
        // voted keys (single-signer sig over wrong digest), solely inside crate unit tests, so
        // `verify_qc_sig_crypto` is guaranteed to return `Err(InvalidQcSignature)` whenever run.
        let wrong_sig = WireBlsSignature::from(sign_strong(&sk0, &Checksum256([0xffu8; 32])));
        let mut a_bits = DynamicBitset::new(3);
        a_bits.set(0, true);
        a_bits.set(1, true);
        let mut p_bits = DynamicBitset::new(3);
        p_bits.set(0, true);
        p_bits.set(2, true);
        let probe_qc = Qc {
            block_num: 300,
            active_policy_sig: QcSig {
                strong_votes: Some(a_bits.clone()),
                weak_votes: None,
                sig: wrong_sig,
            },
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(p_bits),
                weak_votes: None,
                sig: wrong_sig,
            }),
        };

        // Without proof, full verification rejects the bogus signature.
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, None),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        // With an exact 5-field matching proof (private internal constructor), pairing is
        // deterministically proven to be skipped.
        let exact_proof = VerifiedQcProof::compute_binding(&probe_qc, &policies).unwrap();
        verify_qc_with_proof(&probe_qc, &policies, Some(&exact_proof))
            .expect("exact 5-field match must skip verify_qc_sig_crypto");

        // Perturbing ANY ONE of the 5 bound fields forces fail-closed fallback to crypto -> Err!
        let mut bad_bn = exact_proof.clone();
        bad_bn.block_num = 301;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&bad_bn)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        let mut bad_active = exact_proof.clone();
        bad_active.active_policy_hash.0[0] ^= 0x01;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&bad_active)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        let mut bad_pending = exact_proof.clone();
        bad_pending.pending_policy_hash.as_mut().unwrap().0[31] ^= 0x80;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&bad_pending)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        let mut missing_pending = exact_proof.clone();
        missing_pending.pending_policy_hash = None;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&missing_pending)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        let mut bad_digest = exact_proof.clone();
        bad_digest.finality_digest.0[15] ^= 0x40;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&bad_digest)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        let mut bad_qc_digest = exact_proof;
        bad_qc_digest.qc_digest.0[7] ^= 0x02;
        assert_eq!(
            verify_qc_with_proof(&probe_qc, &policies, Some(&bad_qc_digest)),
            Err(FinalityError::InvalidQcSignature { block_num: 300 })
        );

        // Even with a 100%-matching proof bound to an SB-01 undersized pending bitset,
        // `verify_qc_basic` MUST still run unconditionally and reject it!
        let mut undersized = DynamicBitset::new(1);
        undersized.set(0, true);
        let bad_basic_qc = Qc {
            block_num: 302,
            active_policy_sig: QcSig {
                strong_votes: Some(a_bits),
                weak_votes: None,
                sig: wrong_sig,
            },
            pending_policy_sig: Some(QcSig {
                strong_votes: Some(undersized),
                weak_votes: None,
                sig: wrong_sig,
            }),
        };
        let bad_basic_proof = VerifiedQcProof::compute_binding(&bad_basic_qc, &policies).unwrap();
        assert!(matches!(
            verify_qc_with_proof(&bad_basic_qc, &policies, Some(&bad_basic_proof)),
            Err(FinalityError::InvalidQc { block_num: 302, .. })
        ));
    }
}
