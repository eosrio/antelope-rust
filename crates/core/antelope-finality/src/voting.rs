//! Concrete Savanna finalizer voting engine (`SavannaFinalityEngine<S: SafetyStore>`).
//!
//! Mirrors Spring (`e6a99f68b`) `libraries/chain/finalizer.cpp:8-192` and `finalizer.hpp:35-198`
//! while enforcing:
//! - **`SB-04` (Crash-Safe Persistence Ordering):** `safety_store.persist_before_vote(...)` MUST
//!   succeed strictly *before* signing or returning a BLS12-381 [`VoteMessage`] (if persistence
//!   fails, in-memory safety state is NOT advanced and NO vote is emitted).
//! - **`SB-05` (Strong-QC Branch Lockout):** exposes [`FinalityCore::locks_out_branch_of`] and
//!   [`FinalityCore::locks_out_branch_of_head`] directly on the finality engine.

use std::sync::Arc;

use antelope_crypto::{
    BlsPublicKey, BlsSignature, CryptoError, bls_public_key_from_secret, bls_secret_key_from_seed,
    bls_sign, savanna_weak_digest,
};
use antelope_primitives::{BlockSlot, Checksum256, Qc, QcSig};
use serde::{Deserialize, Serialize};

use crate::core::FinalityCore;
use crate::engine::{FinalityAdvance, FinalityEngine, FinalityError, QcClaim, VoteDecision};
use crate::quorum::FinalizerPolicy;
use crate::safety::{BlockRef, FinalizerSafetyInfo, SafetyStore};

/// Validated 32-byte little-endian BLS12-381 secret key for Savanna finalizer vote signing.
#[derive(Clone, PartialEq, Eq)]
pub struct BlsSecretKey {
    raw: [u8; 32],
    public_key: BlsPublicKey,
}

impl BlsSecretKey {
    /// Constructs a [`BlsSecretKey`] from a raw 32-byte little-endian scalar, verifying
    /// `0 < sk < r` and pre-deriving its 96-byte Spring G1 [`BlsPublicKey`].
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let public_key = bls_public_key_from_secret(&bytes)?;
        Ok(Self {
            raw: bytes,
            public_key,
        })
    }

    /// Derives a [`BlsSecretKey`] from a seed (`>= 32` bytes) using IETF HKDF-SHA256 KeyGen
    /// matching `AntelopeIO/bls12-381::secret_key`.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let raw = bls_secret_key_from_seed(seed)?;
        Self::from_bytes(raw)
    }

    /// Returns the raw 32-byte little-endian secret scalar.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.raw
    }

    /// Returns the corresponding 96-byte uncompressed LE affine G1 [`BlsPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> BlsPublicKey {
        self.public_key
    }
}

impl core::fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlsSecretKey")
            .field("public_key", &self.public_key)
            .field("raw", &"<redacted>")
            .finish()
    }
}

/// Signs a Savanna finalizer vote over `finality_digest` using Spring's exact `_NUL_` DST:
/// - `strong == true`: signs the 32-byte `finality_digest` (`finalizer.cpp:142`).
/// - `strong == false`: signs the 36-byte `finality_digest || b"WEAK"` (`finalizer.cpp:140`).
///
/// The resulting [`BlsSignature`] aggregates directly into [`crate::QcSigAggregator`] and
/// verifies cleanly under [`crate::verify_qc`].
pub fn bls_sign_vote(
    secret_key: &BlsSecretKey,
    finality_digest: &Checksum256,
    strong: bool,
) -> Result<BlsSignature, CryptoError> {
    if strong {
        bls_sign(secret_key.as_bytes(), finality_digest.as_bytes())
    } else {
        let weak_msg = savanna_weak_digest(finality_digest);
        bls_sign(secret_key.as_bytes(), &weak_msg)
    }
}

/// Pluggable Savanna BLS12-381 vote signer seam used by [`SavannaFinalityEngine`] so single-key
/// local [`BlsSecretKey`] and Track P5 Phase 2 Horcrux-style `t-of-n` Threshold BLS12-381 DVT
/// signers execute the exact same `SB-04` finality state machine.
pub trait FinalizerVoteSigner: Send + Sync {
    /// Returns the on-chain 96-byte Spring G1 [`BlsPublicKey`] (`PUB_BLS_...`) this signer signs for.
    fn public_key(&self) -> BlsPublicKey;

    /// Signs a Savanna finalizer vote over `finality_digest` (strong or weak), receiving the
    /// candidate `proposed_fsi` watermark already persisted locally so distributed cosigners can
    /// independently enforce `SB-04` monotonicity on their shares before emitting partial shares.
    fn sign_vote(
        &self,
        block_id: Checksum256,
        finality_digest: &Checksum256,
        strong: bool,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsSignature, FinalityError>;
}

/// Signed Savanna finalizer vote gossip message (`eosio::chain::vote_message`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteMessage {
    /// Block ID being voted on.
    pub block_id: Checksum256,
    /// `true` for a strong vote; `false` for a weak vote.
    pub strong: bool,
    /// Finalizer BLS12-381 G1 public key.
    pub finalizer_key: BlsPublicKey,
    /// BLS12-381 G2 vote signature over `strong_digest` (if strong) or `strong_digest || "WEAK"`.
    pub sig: BlsSignature,
}

/// Full outcome of evaluating Savanna voting rules (`finalizer::vote_result`, `finalizer.hpp:55-60`)
/// together with the candidate next [`FinalizerSafetyInfo`] to persist before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteEvaluation {
    /// Final vote decision (`Strong`, `Weak`, or `NoVote`).
    pub decision: VoteDecision,
    /// `true` iff `last_vote` is unset or `candidate.timestamp > last_vote.timestamp`.
    pub monotony_check: bool,
    /// `true` iff `lock` is set and `latest_qc_block_timestamp > lock.timestamp`.
    pub liveness_check: bool,
    /// `true` iff `liveness_check` failed, `lock` is set, and `candidate` extends `lock`.
    pub safety_check: bool,
    /// Proposed updated safety state (unchanged from input when `decision == VoteDecision::NoVote`).
    pub updated_fsi: FinalizerSafetyInfo,
}

/// Pure, side-effect-free port of Spring `finalizer::decide_vote(bsp)` (`finalizer.cpp:8-114`).
///
/// Evaluates monotony, liveness, safety, strong vs. weak classification, `other_branch_latest_time`
/// tracking, and two-chain lock advancement without mutating `current_fsi`.
#[must_use]
pub fn decide_vote_for_core(
    current_fsi: &FinalizerSafetyInfo,
    candidate: &BlockRef,
    candidate_core: &FinalityCore,
) -> VoteEvaluation {
    let mut updated_fsi = current_fsi.clone();

    let monotony_check = match &current_fsi.last_vote {
        None => true,
        Some(lv) if lv.is_empty() => true,
        Some(lv) => candidate.timestamp > lv.timestamp,
    };
    if !monotony_check {
        return VoteEvaluation {
            decision: VoteDecision::NoVote,
            monotony_check: false,
            liveness_check: false,
            safety_check: false,
            updated_fsi,
        };
    }

    let latest_qc_ts = candidate_core.latest_qc_block_timestamp();
    let (liveness_check, safety_check) = match &current_fsi.lock {
        Some(lock) if !lock.is_empty() => {
            let liveness = latest_qc_ts > lock.timestamp;
            if liveness {
                (true, false)
            } else {
                let safety = candidate_core.extends(&lock.block_id);
                (false, safety)
            }
        }
        _ => (false, false),
    };

    if !(liveness_check || safety_check) {
        return VoteEvaluation {
            decision: VoteDecision::NoVote,
            monotony_check: true,
            liveness_check,
            safety_check,
            updated_fsi,
        };
    }

    let last_vote_ts = current_fsi
        .last_vote
        .as_ref()
        .filter(|lv| !lv.is_empty())
        .map_or(BlockSlot::ZERO, |lv| lv.timestamp);

    let decision = if last_vote_ts <= latest_qc_ts {
        VoteDecision::Strong
    } else if current_fsi
        .last_vote
        .as_ref()
        .is_some_and(|lv| !lv.is_empty() && candidate_core.extends(&lv.block_id))
    {
        if current_fsi.other_branch_latest_time <= latest_qc_ts {
            VoteDecision::Strong
        } else {
            VoteDecision::Weak
        }
    } else {
        updated_fsi.other_branch_latest_time = last_vote_ts;
        VoteDecision::Weak
    };

    if decision == VoteDecision::Strong {
        updated_fsi.other_branch_latest_time = BlockSlot::ZERO;
        let current_lock_ts = updated_fsi
            .lock
            .as_ref()
            .filter(|l| !l.is_empty())
            .map_or(BlockSlot::ZERO, |l| l.timestamp);
        if latest_qc_ts > current_lock_ts
            && let Ok(qc_ref) =
                candidate_core.get_block_reference(candidate_core.latest_qc_claim().block_num)
        {
            updated_fsi.lock = Some(qc_ref.clone());
        }
    }

    updated_fsi.last_vote = Some(candidate.clone());

    VoteEvaluation {
        decision,
        monotony_check: true,
        liveness_check,
        safety_check,
        updated_fsi,
    }
}

fn has_voted_strong_in_qc(policy: &FinalizerPolicy, qc_sig: &QcSig, key: &BlsPublicKey) -> bool {
    if !qc_sig.is_strong() {
        return false;
    }
    let Some(strong_bits) = &qc_sig.strong_votes else {
        return false;
    };
    policy
        .finalizers
        .iter()
        .position(|f| f.public_key == *key)
        .is_some_and(|idx| strong_bits.get(idx) == Some(true))
}

/// Concrete Savanna finality voting engine implementing the frozen [`FinalityEngine`] trait
/// with strict `SB-04` persist-before-vote durability and real pure-Rust BLS12-381 vote signing.
pub struct SavannaFinalityEngine<S: SafetyStore> {
    core: FinalityCore,
    active_policy: FinalizerPolicy,
    pending_policy: Option<FinalizerPolicy>,
    local_public_key: Option<BlsPublicKey>,
    local_secret_key: Option<BlsSecretKey>,
    custom_signer: Option<Arc<dyn FinalizerVoteSigner>>,
    fsi: FinalizerSafetyInfo,
    safety_store: S,
    has_voted: bool,
}

impl<S: SafetyStore> SavannaFinalityEngine<S> {
    /// Initializes a [`SavannaFinalityEngine`] from a head [`FinalityCore`], active/pending
    /// policies, durable [`SafetyStore`], optional local finalizer [`BlsSecretKey`], and initial
    /// lock block reference (typically the current LIB when bootstrapping fresh without an existing
    /// `safety.dat` record).
    ///
    /// If `safety_store.load(&pk)` finds a previously persisted [`FinalizerSafetyInfo`], it is
    /// restored directly so restarts strictly preserve prior votes and locks.
    pub fn new(
        core: FinalityCore,
        active_policy: FinalizerPolicy,
        pending_policy: Option<FinalizerPolicy>,
        safety_store: S,
        local_secret_key: Option<BlsSecretKey>,
        initial_lock: BlockRef,
    ) -> Result<Self, FinalityError> {
        let local_public_key = local_secret_key.as_ref().map(BlsSecretKey::public_key);
        Self::init_inner(
            core,
            active_policy,
            pending_policy,
            safety_store,
            local_public_key,
            local_secret_key,
            None,
            initial_lock,
            true,
        )
    }

    /// Initializes a [`SavannaFinalityEngine`] backed by a pluggable [`FinalizerVoteSigner`]
    /// (such as Track P5 Phase 2 `t-of-n` Threshold BLS12-381 DVT over `[ha_mesh]`).
    pub fn new_with_signer(
        core: FinalityCore,
        active_policy: FinalizerPolicy,
        pending_policy: Option<FinalizerPolicy>,
        safety_store: S,
        signer: Arc<dyn FinalizerVoteSigner>,
        initial_lock: BlockRef,
    ) -> Result<Self, FinalityError> {
        let local_public_key = Some(signer.public_key());
        Self::init_inner(
            core,
            active_policy,
            pending_policy,
            safety_store,
            local_public_key,
            None,
            Some(signer),
            initial_lock,
            true,
        )
    }

    /// Simulation-only constructor allowing fast-mode DST campaigns to run the exact
    /// `SavannaFinalityEngine` voting + `SafetyStore` persistence pipeline without BLS12-381
    /// key derivation or redundant per-node policy re-validation overhead.
    pub(crate) fn new_with_public_key(
        core: FinalityCore,
        active_policy: FinalizerPolicy,
        pending_policy: Option<FinalizerPolicy>,
        safety_store: S,
        local_public_key: Option<BlsPublicKey>,
        local_secret_key: Option<BlsSecretKey>,
        initial_lock: BlockRef,
    ) -> Result<Self, FinalityError> {
        Self::init_inner(
            core,
            active_policy,
            pending_policy,
            safety_store,
            local_public_key,
            local_secret_key,
            None,
            initial_lock,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn init_inner(
        core: FinalityCore,
        active_policy: FinalizerPolicy,
        pending_policy: Option<FinalizerPolicy>,
        safety_store: S,
        local_public_key: Option<BlsPublicKey>,
        local_secret_key: Option<BlsSecretKey>,
        custom_signer: Option<Arc<dyn FinalizerVoteSigner>>,
        initial_lock: BlockRef,
        validate_policies: bool,
    ) -> Result<Self, FinalityError> {
        if validate_policies {
            active_policy.validate()?;
            if let Some(pending) = &pending_policy {
                pending.validate()?;
            }
        }

        // Spring `finalizer.hpp:100` & `finalizer.cpp:167`: `has_voted` MUST start `false` in
        // memory on every process startup (even when loading an existing `safety.dat` record) so
        // `maybe_update_fsi_from_qc` can fast-forward a stale/restored `safety.dat` from verified
        // incoming strong QCs before casting the first local vote in this session.
        let fsi = match local_public_key {
            Some(pk) => match safety_store.load(&pk)? {
                Some(persisted) => persisted,
                None => FinalizerSafetyInfo {
                    last_vote: None,
                    lock: Some(initial_lock),
                    other_branch_latest_time: BlockSlot::ZERO,
                },
            },
            None => FinalizerSafetyInfo {
                last_vote: None,
                lock: Some(initial_lock),
                other_branch_latest_time: BlockSlot::ZERO,
            },
        };
        let has_voted = false;

        Ok(Self {
            core,
            active_policy,
            pending_policy,
            local_public_key,
            local_secret_key,
            custom_signer,
            fsi,
            safety_store,
            has_voted,
        })
    }

    /// Returns the head [`FinalityCore`].
    #[must_use]
    pub const fn core(&self) -> &FinalityCore {
        &self.core
    }

    /// Replaces the tracked head [`FinalityCore`] (e.g. when switching forks).
    pub fn set_core(&mut self, core: FinalityCore) {
        self.core = core;
    }

    /// Returns the local finalizer's current [`FinalizerSafetyInfo`].
    #[must_use]
    pub const fn safety_info(&self) -> &FinalizerSafetyInfo {
        &self.fsi
    }

    /// Monotonically reloads this engine's in-memory [`FinalizerSafetyInfo`] from its backing
    /// [`SafetyStore`] (used by `[ha_mesh]` when a standby receives replicated `safety.dat`
    /// watermarks or is promoted to active). Never regresses watermarks and resets `has_voted`
    /// to `false` on advancement so incoming strong QCs can also fast-forward safely.
    pub fn reload_safety_from_store(&mut self) -> Result<bool, FinalityError> {
        let Some(pk) = self.local_public_key else {
            return Ok(false);
        };
        let Some(persisted) = self.safety_store.load(&pk)? else {
            return Ok(false);
        };
        let advanced = crate::safety::merge_safety_info_monotonic(&mut self.fsi, &persisted);
        if advanced {
            self.has_voted = false;
        }
        Ok(advanced)
    }

    /// Returns the local finalizer's BLS12-381 public key, if configured as an active finalizer.
    #[must_use]
    pub const fn local_public_key(&self) -> Option<BlsPublicKey> {
        self.local_public_key
    }

    /// Returns a shared reference to the underlying [`SafetyStore`].
    #[must_use]
    pub const fn safety_store(&self) -> &S {
        &self.safety_store
    }

    /// Returns a mutable reference to the underlying [`SafetyStore`].
    pub fn safety_store_mut(&mut self) -> &mut S {
        &mut self.safety_store
    }

    /// Updates the active and optional pending finalizer policies after validating thresholds.
    pub fn set_policies(
        &mut self,
        active_policy: FinalizerPolicy,
        pending_policy: Option<FinalizerPolicy>,
    ) -> Result<(), FinalityError> {
        active_policy.validate()?;
        if let Some(pending) = &pending_policy {
            pending.validate()?;
        }
        self.active_policy = active_policy;
        self.pending_policy = pending_policy;
        Ok(())
    }

    /// Clean-room **`SB-05`** strong-QC branch-lockout check against `other_head`.
    #[must_use]
    pub fn locks_out_branch_of(&self, other_head: &FinalityCore) -> bool {
        self.core.locks_out_branch_of(other_head)
    }

    /// Clean-room **`SB-05`** strong-QC branch-lockout check when `other_head`'s ID is known.
    #[must_use]
    pub fn locks_out_branch_of_head(
        &self,
        other_head_id: &Checksum256,
        other_head: &FinalityCore,
    ) -> bool {
        self.core
            .locks_out_branch_of_head(other_head_id, other_head)
    }

    /// Evaluates Savanna voting rules for `candidate` against `candidate_core`, durably persists
    /// the updated [`FinalizerSafetyInfo`] via [`SafetyStore::persist_before_vote`] (`SB-04`),
    /// and — ONLY if persistence succeeds — signs and returns a BLS12-381 [`VoteMessage`].
    ///
    /// Returns `Ok(None)` if this engine has no local key, the key is absent from both
    /// `active_policy` and `pending_policy`, or Savanna voting rules produce [`VoteDecision::NoVote`].
    pub fn maybe_vote(
        &mut self,
        candidate: &BlockRef,
        candidate_core: &FinalityCore,
        active_policy: &FinalizerPolicy,
        pending_policy: Option<&FinalizerPolicy>,
    ) -> Result<Option<VoteMessage>, FinalityError> {
        self.maybe_vote_inner(
            candidate,
            candidate_core,
            active_policy,
            pending_policy,
            true,
        )
    }

    /// Simulation-only voting entry point running the exact same Savanna rules and `SB-04`
    /// persistence ordering, skipping BLS12-381 G2 signing when `sign_crypto == false`.
    pub(crate) fn maybe_vote_with_mode(
        &mut self,
        candidate: &BlockRef,
        candidate_core: &FinalityCore,
        active_policy: &FinalizerPolicy,
        pending_policy: Option<&FinalizerPolicy>,
        sign_crypto: bool,
    ) -> Result<Option<VoteMessage>, FinalityError> {
        self.maybe_vote_inner(
            candidate,
            candidate_core,
            active_policy,
            pending_policy,
            sign_crypto,
        )
    }

    fn maybe_vote_inner(
        &mut self,
        candidate: &BlockRef,
        candidate_core: &FinalityCore,
        active_policy: &FinalizerPolicy,
        pending_policy: Option<&FinalizerPolicy>,
        sign_crypto: bool,
    ) -> Result<Option<VoteMessage>, FinalityError> {
        let Some(pk) = self.local_public_key else {
            return Ok(None);
        };
        if sign_crypto && self.local_secret_key.is_none() && self.custom_signer.is_none() {
            return Ok(None);
        }

        let in_active = active_policy.finalizers.iter().any(|f| f.public_key == pk);
        let in_pending =
            pending_policy.is_some_and(|p| p.finalizers.iter().any(|f| f.public_key == pk));
        if !in_active && !in_pending {
            return Ok(None);
        }

        let eval = decide_vote_for_core(&self.fsi, candidate, candidate_core);
        if eval.decision == VoteDecision::NoVote {
            return Ok(None);
        }

        // SB-04 mandatory ordering: durably persist updated FSI strictly BEFORE signing or emitting
        // the vote. If persistence fails, in-memory `self.fsi` remains untouched and NO vote escapes!
        self.safety_store
            .persist_before_vote(&pk, &eval.updated_fsi)?;
        self.fsi = eval.updated_fsi;
        self.has_voted = true;

        let strong = eval.decision == VoteDecision::Strong;
        let sig = if sign_crypto {
            if let Some(signer) = self.custom_signer.as_ref() {
                signer.sign_vote(
                    candidate.block_id,
                    &candidate.finality_digest,
                    strong,
                    &self.fsi,
                )?
            } else {
                let sk =
                    self.local_secret_key
                        .as_ref()
                        .ok_or(FinalityError::InvalidQcSignature {
                            block_num: candidate.block_num,
                        })?;
                bls_sign_vote(sk, &candidate.finality_digest, strong).map_err(|_| {
                    FinalityError::InvalidQcSignature {
                        block_num: candidate.block_num,
                    }
                })?
            }
        } else {
            BlsSignature::from_slice(&[0u8; 192]).expect("192-byte zero BLS signature")
        };

        Ok(Some(VoteMessage {
            block_id: candidate.block_id,
            strong,
            finalizer_key: pk,
            sig,
        }))
    }

    /// Mirrors Spring `my_finalizers_t::maybe_update_fsi` (`finalizer.cpp:118-127, 162-191`):
    /// before this node has cast its first local vote after startup, if an incoming verified strong
    /// QC proves this finalizer key already voted strong on `block_ref`, fast-forwards and persists
    /// `fsi.{lock, last_vote, other_branch_latest_time}` so a restarted node never double-votes.
    pub fn maybe_update_fsi_from_qc(
        &mut self,
        block_ref: &BlockRef,
        block_core: &FinalityCore,
        received_qc: &Qc,
        active_policy: &FinalizerPolicy,
        pending_policy: Option<&FinalizerPolicy>,
    ) -> Result<bool, FinalityError> {
        if self.has_voted {
            return Ok(false);
        }
        let Some(pk) = self.local_public_key else {
            return Ok(false);
        };

        if !received_qc.is_strong() {
            return Ok(false);
        }
        let voted_active =
            has_voted_strong_in_qc(active_policy, &received_qc.active_policy_sig, &pk);
        let voted_pending = match (pending_policy, &received_qc.pending_policy_sig) {
            (Some(pol), Some(sig)) => has_voted_strong_in_qc(pol, sig, &pk),
            _ => false,
        };
        if !voted_active && !voted_pending {
            return Ok(false);
        }

        let qc_claim_bn = block_core.latest_qc_claim().block_num;
        let Ok(qc_ref) = block_core.get_block_reference(qc_claim_bn) else {
            return Ok(false);
        };
        let cur_lock_ts = self
            .fsi
            .lock
            .as_ref()
            .filter(|l| !l.is_empty())
            .map_or(BlockSlot::ZERO, |l| l.timestamp);
        let cur_last_vote_ts = self
            .fsi
            .last_vote
            .as_ref()
            .filter(|v| !v.is_empty())
            .map_or(BlockSlot::ZERO, |v| v.timestamp);

        if qc_ref.timestamp > cur_lock_ts && block_ref.timestamp > cur_last_vote_ts {
            let next_fsi = FinalizerSafetyInfo {
                last_vote: Some(block_ref.clone()),
                lock: Some(qc_ref.clone()),
                other_branch_latest_time: BlockSlot::ZERO,
            };
            self.safety_store.persist_before_vote(&pk, &next_fsi)?;
            self.fsi = next_fsi;
            return Ok(true);
        }

        Ok(false)
    }
}

impl<S: SafetyStore> FinalityEngine for SavannaFinalityEngine<S> {
    fn last_final_block_num(&self) -> u32 {
        self.core.last_final_block_num()
    }

    fn latest_qc_claim(&self) -> QcClaim {
        self.core.latest_qc_claim()
    }

    fn active_policy(&self) -> &FinalizerPolicy {
        &self.active_policy
    }

    fn pending_policy(&self) -> Option<&FinalizerPolicy> {
        self.pending_policy.as_ref()
    }

    fn evaluate_vote(
        &mut self,
        candidate: &BlockRef,
        latest_qc_block_timestamp: BlockSlot,
        extends_lock: bool,
        extends_last_vote: bool,
    ) -> Result<VoteDecision, FinalityError> {
        let monotony_check = match &self.fsi.last_vote {
            None => true,
            Some(lv) if lv.is_empty() => true,
            Some(lv) => candidate.timestamp > lv.timestamp,
        };
        if !monotony_check {
            return Ok(VoteDecision::NoVote);
        }

        let (liveness_check, safety_check) = match &self.fsi.lock {
            Some(lock) if !lock.is_empty() => {
                let liveness = latest_qc_block_timestamp > lock.timestamp;
                if liveness {
                    (true, false)
                } else {
                    (false, extends_lock)
                }
            }
            _ => (false, false),
        };
        if !(liveness_check || safety_check) {
            return Ok(VoteDecision::NoVote);
        }

        let mut next_fsi = self.fsi.clone();
        let last_vote_ts = self
            .fsi
            .last_vote
            .as_ref()
            .filter(|lv| !lv.is_empty())
            .map_or(BlockSlot::ZERO, |lv| lv.timestamp);

        let decision = if last_vote_ts <= latest_qc_block_timestamp {
            VoteDecision::Strong
        } else if extends_last_vote {
            if self.fsi.other_branch_latest_time <= latest_qc_block_timestamp {
                VoteDecision::Strong
            } else {
                VoteDecision::Weak
            }
        } else {
            next_fsi.other_branch_latest_time = last_vote_ts;
            VoteDecision::Weak
        };

        if decision == VoteDecision::Strong {
            next_fsi.other_branch_latest_time = BlockSlot::ZERO;
            let cur_lock_ts = next_fsi
                .lock
                .as_ref()
                .filter(|l| !l.is_empty())
                .map_or(BlockSlot::ZERO, |l| l.timestamp);
            if latest_qc_block_timestamp > cur_lock_ts {
                let new_lock = self
                    .core
                    .get_block_reference(self.core.latest_qc_claim().block_num)
                    .ok()
                    .filter(|r| r.timestamp == latest_qc_block_timestamp)
                    .cloned()
                    .unwrap_or_else(|| BlockRef {
                        block_id: Checksum256::ZERO,
                        block_num: self.core.latest_qc_claim().block_num,
                        timestamp: latest_qc_block_timestamp,
                        finality_digest: Checksum256::ZERO,
                        active_policy_generation: self.active_policy.generation,
                        pending_policy_generation: self
                            .pending_policy
                            .as_ref()
                            .map_or(0, |p| p.generation),
                    });
                next_fsi.lock = Some(new_lock);
            }
        }
        next_fsi.last_vote = Some(candidate.clone());

        if let Some(pk) = self.local_public_key {
            self.safety_store.persist_before_vote(&pk, &next_fsi)?;
            self.has_voted = true;
        }
        self.fsi = next_fsi;

        Ok(decision)
    }

    fn advance_finality(
        &mut self,
        block_ref: BlockRef,
        claim: QcClaim,
    ) -> Result<FinalityAdvance, FinalityError> {
        let next_core = self.core.next(block_ref, claim)?;
        let out = FinalityAdvance {
            last_final_block_num: next_core.last_final_block_num(),
            latest_qc_claim: next_core.latest_qc_claim(),
        };
        self.core = next_core;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use antelope_primitives::Qc;

    use super::*;
    use crate::qc::{QcSigAggregator, ResolvedFinalizerPolicies, verify_qc};
    use crate::quorum::FinalizerAuthority;
    use crate::safety::{InMemorySafetyStore, SafetyStoreError};

    fn make_block_id(num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn make_ref(num: u32, slot: u32, salt: u8) -> BlockRef {
        BlockRef::new(
            make_block_id(num, salt),
            BlockSlot(slot),
            Checksum256::from_bytes([salt.wrapping_add(num as u8); 32]),
            1,
            0,
        )
    }

    fn make_policy(n: usize, threshold: u64) -> (Vec<BlsSecretKey>, FinalizerPolicy) {
        let mut keys = Vec::with_capacity(n);
        let mut finalizers = Vec::with_capacity(n);
        for i in 0..n {
            let mut seed = [0u8; 32];
            seed[0] = (i as u8).wrapping_add(1);
            seed[31] = (i as u8).wrapping_mul(13).wrapping_add(7);
            let sk = BlsSecretKey::from_seed(&seed).expect("sk");
            finalizers.push(FinalizerAuthority {
                description: format!("fin-{i}"),
                weight: 1,
                public_key: sk.public_key(),
            });
            keys.push(sk);
        }
        (
            keys,
            FinalizerPolicy {
                generation: 1,
                threshold,
                finalizers,
            },
        )
    }

    struct FailingSafetyStore;

    impl SafetyStore for FailingSafetyStore {
        fn load(
            &self,
            _public_key: &BlsPublicKey,
        ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
            Ok(None)
        }

        fn persist_before_vote(
            &mut self,
            _public_key: &BlsPublicKey,
            _info: &FinalizerSafetyInfo,
        ) -> Result<(), SafetyStoreError> {
            Err(SafetyStoreError::Io("injected fsync failure".into()))
        }
    }

    #[test]
    fn sb04_persist_failure_never_emits_vote_or_mutates_fsi() {
        let (keys, policy) = make_policy(3, 2);
        let gen_ref = make_ref(10, 100, 1);
        let gen_core = FinalityCore::create_for_genesis_block(gen_ref.block_id, gen_ref.timestamp);
        let b11_ref = make_ref(11, 101, 2);
        let b11_core = gen_core
            .next(
                gen_ref.clone(),
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .unwrap();

        let mut engine = SavannaFinalityEngine::new(
            gen_core,
            policy.clone(),
            None,
            FailingSafetyStore,
            Some(keys[0].clone()),
            gen_ref.clone(),
        )
        .unwrap();

        let before = engine.safety_info().clone();
        let err = engine
            .maybe_vote(&b11_ref, &b11_core, &policy, None)
            .expect_err("persist failure must block vote");
        assert!(matches!(
            err,
            FinalityError::Safety(SafetyStoreError::Io(_))
        ));
        assert_eq!(engine.safety_info(), &before);
    }

    #[test]
    fn signed_strong_and_weak_votes_aggregate_and_verify_with_verify_qc() {
        let (keys, policy) = make_policy(4, 3);
        let gen_ref = make_ref(10, 100, 1);
        let gen_core = FinalityCore::create_for_genesis_block(gen_ref.block_id, gen_ref.timestamp);
        let b11_ref = make_ref(11, 101, 2);
        let b11_core = gen_core
            .next(
                gen_ref.clone(),
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .unwrap();

        // Fork A: b12a extending b11 (with QC on b10) vs Fork B: b12b extending b11 (different id, later slot).
        let b12a_ref = make_ref(12, 102, 3);
        let b12a_core = b11_core
            .next(
                b11_ref.clone(),
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .unwrap();
        let b12b_ref = make_ref(12, 103, 99);
        let b12b_core = b11_core
            .next(
                b11_ref.clone(),
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .unwrap();

        let mut engines: Vec<_> = keys
            .iter()
            .map(|sk| {
                SavannaFinalityEngine::new(
                    gen_core.clone(),
                    policy.clone(),
                    None,
                    InMemorySafetyStore::new(),
                    Some(sk.clone()),
                    gen_ref.clone(),
                )
                .unwrap()
            })
            .collect();

        // All 4 vote strong on b11 -> strong QC verifies cleanly under `verify_qc`!
        let mut agg11 = QcSigAggregator::new(&policy).unwrap();
        for (idx, eng) in engines.iter_mut().enumerate() {
            let msg = eng
                .maybe_vote(&b11_ref, &b11_core, &policy, None)
                .unwrap()
                .expect("strong vote on b11");
            assert!(msg.strong);
            agg11.add_vote(idx, msg.strong, msg.sig).unwrap();
        }
        let qc11 = Qc {
            block_num: 11,
            active_policy_sig: agg11.extract_qc_sig().unwrap().unwrap(),
            pending_policy_sig: None,
        };
        assert!(qc11.is_strong());
        verify_qc(
            &qc11,
            &ResolvedFinalizerPolicies {
                finality_digest: b11_ref.finality_digest,
                active_policy: Arc::new(policy.clone()),
                pending_policy: None,
            },
        )
        .expect("strong QC built from SavannaFinalityEngine votes must verify");

        // Finalizers 0..2 vote strong on b12a (extends b11), then switch to competing fork b12b ->
        // MUST emit WEAK votes on b12b (`other_branch_latest_time` set to 102), while finalizer 3
        // (who didn't vote on b12a) votes STRONG on b12b -> mixed weak QC verifies cleanly!
        for eng in &mut engines[0..2] {
            let m = eng
                .maybe_vote(&b12a_ref, &b12a_core, &policy, None)
                .unwrap()
                .expect("strong vote on b12a");
            assert!(m.strong);
        }
        let mut agg12b = QcSigAggregator::new(&policy).unwrap();
        for (idx, eng) in engines.iter_mut().enumerate() {
            let m = eng
                .maybe_vote(&b12b_ref, &b12b_core, &policy, None)
                .unwrap()
                .expect("vote on b12b");
            if idx < 2 {
                assert!(
                    !m.strong,
                    "switching branches without newer QC must be WEAK"
                );
                assert_eq!(eng.safety_info().other_branch_latest_time, BlockSlot(102));
            } else {
                assert!(m.strong, "uncommitted finalizer on b11 branch votes STRONG");
            }
            agg12b.add_vote(idx, m.strong, m.sig).unwrap();
        }
        let qc12b = Qc {
            block_num: 12,
            active_policy_sig: agg12b.extract_qc_sig().unwrap().unwrap(),
            pending_policy_sig: None,
        };
        assert!(!qc12b.is_strong());
        verify_qc(
            &qc12b,
            &ResolvedFinalizerPolicies {
                finality_digest: b12b_ref.finality_digest,
                active_policy: Arc::new(policy),
                pending_policy: None,
            },
        )
        .expect("mixed weak QC built from SavannaFinalityEngine votes must verify");
    }

    #[test]
    fn sb04_restart_fast_forwards_stale_safety_dat_from_strong_qc() {
        #[derive(Clone, Default)]
        struct SharedMemStore(std::sync::Arc<std::sync::Mutex<InMemorySafetyStore>>);

        impl SafetyStore for SharedMemStore {
            fn load(
                &self,
                public_key: &BlsPublicKey,
            ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
                self.0.lock().unwrap().load(public_key)
            }

            fn persist_before_vote(
                &mut self,
                public_key: &BlsPublicKey,
                info: &FinalizerSafetyInfo,
            ) -> Result<(), SafetyStoreError> {
                self.0.lock().unwrap().persist_before_vote(public_key, info)
            }
        }

        let (keys, policy) = make_policy(3, 2);
        let sk0 = keys[0].clone();
        let sk1 = keys[1].clone();

        let b10_ref = make_ref(10, 100, 0x10);
        let b11_ref = make_ref(11, 101, 0x11);
        let b12_ref = make_ref(12, 102, 0x12);
        let b13_ref = make_ref(13, 103, 0x13);
        let b10_core = FinalityCore::create_for_genesis_block(b10_ref.block_id, b10_ref.timestamp);
        let b11_core = b10_core
            .next(
                b10_ref.clone(),
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .unwrap();
        let b12_core = b11_core
            .next(
                b11_ref.clone(),
                QcClaim {
                    block_num: 11,
                    is_strong: true,
                },
            )
            .unwrap();
        let b13_core = b12_core
            .next(
                b12_ref.clone(),
                QcClaim {
                    block_num: 12,
                    is_strong: true,
                },
            )
            .unwrap();

        // Session 1: persist an earlier vote at block 11 (simulating stale/backed-up safety.dat).
        let store = SharedMemStore::default();
        {
            let mut eng = SavannaFinalityEngine::new(
                b11_core.clone(),
                policy.clone(),
                None,
                store.clone(),
                Some(sk0.clone()),
                b10_ref.clone(),
            )
            .unwrap();
            let v11 = eng
                .maybe_vote(&b11_ref, &b11_core, &policy, None)
                .unwrap()
                .expect("session 1 vote on b11");
            assert!(v11.strong);
        }

        // Build a verified strong QC on block 13 proving sk0 + sk1 voted strong on b13 (locking b12).
        let mut agg13 = QcSigAggregator::new(&policy).unwrap();
        let sig0 = bls_sign_vote(&sk0, &b13_ref.finality_digest, true).unwrap();
        let sig1 = bls_sign_vote(&sk1, &b13_ref.finality_digest, true).unwrap();
        agg13.add_vote(0, true, sig0).unwrap();
        agg13.add_vote(1, true, sig1).unwrap();
        let strong_qc_13 = Qc {
            block_num: 13,
            active_policy_sig: agg13.extract_qc_sig().unwrap().unwrap(),
            pending_policy_sig: None,
        };
        assert!(strong_qc_13.is_strong());

        // Session 2 (restart over stale safety.dat whose last_vote was b11):
        // `has_voted` MUST start false so `maybe_update_fsi_from_qc` fast-forwards FSI to b13!
        let mut restarted =
            SavannaFinalityEngine::new(b12_core, policy.clone(), None, store, Some(sk0), b10_ref)
                .unwrap();
        let updated = restarted
            .maybe_update_fsi_from_qc(&b13_ref, &b13_core, &strong_qc_13, &policy, None)
            .expect("maybe_update_fsi_from_qc");
        assert!(
            updated,
            "restarted finalizer with stale safety.dat MUST fast-forward FSI from verified strong QC"
        );
        assert_eq!(
            restarted.safety_info().last_vote.as_ref().unwrap().block_id,
            b13_ref.block_id
        );
        assert_eq!(
            restarted.safety_info().lock.as_ref().unwrap().block_id,
            b12_ref.block_id
        );

        // Now attempting to vote on a competing block at slot 103 MUST emit NO vote!
        let b13_fork_ref = make_ref(13, 103, 0x99);
        let vote_on_fork = restarted
            .maybe_vote(&b13_fork_ref, &b13_core, &policy, None)
            .unwrap();
        assert!(
            vote_on_fork.is_none(),
            "fast-forwarded finalizer must NEVER equivocate at slot 103"
        );
    }
}
