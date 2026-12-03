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

use std::sync::Arc;

use antelope_crypto::{BlsSignature, bls_aggregate_signatures, bls_verify_qc_sig};
use antelope_primitives::{Checksum256, DynamicBitset, Qc, QcSig, WireBlsSignature};

use crate::engine::FinalityError;
use crate::quorum::{FinalizerPolicy, QuorumError};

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
    let mut strong_keys = Vec::new();
    if let Some(strong_bits) = &sig.strong_votes {
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if strong_bits.get(idx) == Some(true) {
                strong_keys.push(fin.public_key);
            }
        }
    }

    let mut weak_keys = Vec::new();
    if let Some(weak_bits) = &sig.weak_votes {
        for (idx, fin) in policy.finalizers.iter().enumerate() {
            if weak_bits.get(idx) == Some(true) {
                weak_keys.push(fin.public_key);
            }
        }
    }

    let bls_sig = BlsSignature::from(sig.sig);
    let ok = bls_verify_qc_sig(&strong_keys, strong_digest, &weak_keys, &bls_sig)
        .map_err(|_| FinalityError::InvalidQcSignature { block_num })?;
    if !ok {
        return Err(FinalityError::InvalidQcSignature { block_num });
    }
    Ok(())
}

/// Runs complete Savanna QC verification: `SB-01` structural/weight/dual checks followed
/// by pure-Rust BLS12-381 aggregate pairing verification on active (and pending) policies.
pub fn verify_qc(qc: &Qc, policies: &ResolvedFinalizerPolicies) -> Result<(), FinalityError> {
    verify_qc_basic(qc, policies)?;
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

    /// Aggregates a validated finalizer vote at `index`.
    pub fn add_vote(
        &mut self,
        index: usize,
        strong: bool,
        sig: BlsSignature,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        self.add_vote_inner(index, strong, Some(sig))
    }

    /// Aggregates a vote through the exact `SB-02` weight/state machine without buffering a
    /// 192-byte BLS signature (used in high-throughput DST when `verify_real_bls_crypto == false`).
    pub(crate) fn add_vote_without_sig(
        &mut self,
        index: usize,
        strong: bool,
    ) -> Result<VoteAggregateOutcome, FinalityError> {
        self.add_vote_inner(index, strong, None)
    }

    fn add_vote_inner(
        &mut self,
        index: usize,
        strong: bool,
        sig: Option<BlsSignature>,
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

    /// Extracts an aggregated [`QcSig`] once quorum is met, returning `None` if quorum is not yet met.
    pub fn extract_qc_sig(&self) -> Result<Option<QcSig>, FinalityError> {
        if !self.is_quorum_met() {
            return Ok(None);
        }

        if self.state == QcAggregatorState::Strong {
            let agg = bls_aggregate_signatures(&self.strong_sigs)
                .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
            return Ok(Some(QcSig {
                strong_votes: Some(self.strong_bits.clone()),
                weak_votes: None,
                sig: WireBlsSignature::from(agg),
            }));
        }

        let mut all_sigs = Vec::with_capacity(self.strong_sigs.len() + self.weak_sigs.len());
        all_sigs.extend_from_slice(&self.strong_sigs);
        all_sigs.extend_from_slice(&self.weak_sigs);
        let agg = bls_aggregate_signatures(&all_sigs)
            .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;

        let strong_votes = if self.strong_sum == 0 {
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
        let strong_votes = if self.strong_sum == 0 {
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
}
