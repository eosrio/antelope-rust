//! Track P5 Phase 2: Horcrux-style `t-of-n` Threshold BLS12-381 Distributed Validator (DVT)
//! coordinator and independent per-cosigner `SB-04` safety guard over `[ha_mesh]`.
//!
//! What it guarantees (`HA-04`, PRR-068):
//! - No single node holds a full Savanna finalizer secret key (`PVT_BLS_...`): the key is split
//!   at rest, so a stolen disk or a single compromised host cannot sign alone.
//! - A cosigner signs a share only for a request from the producer it recognises as leader of
//!   its current epoch, and never for a vote timestamp beyond its own wall clock plus
//!   `max_future_vote_ms`, so an out-of-range record can never brick its `safety.dat`.
//! - A *validating* cosigner (a standby producer, Stage B) behaves like a Spring finalizer
//!   (`finalizer::decide_vote`): it cosigns only a block its own chain writer validated
//!   ([`super::HaValidatedBlockIndex`]; the request's raw block trailer lets a lagging standby
//!   apply it first), only if the requested digest is that block's strong digest, the block is
//!   recent and its QC-claim block is known, and only if its OWN vote decision on its OWN
//!   `safety.dat` record (`decide_vote_for_core`) matches the requested strong/weak vote. It
//!   persists the record it derived (`SB-04`), never the leader's `proposed_fsi`. So a
//!   compromised leader can neither lie about a block's slot nor obtain a second vote at a slot
//!   from it.
//! - A stateless witness cannot validate: it persists the leader's in-bounds `proposed_fsi` with
//!   `SB-04` monotonicity (strict slot monotonicity, atomic `fsync`), which only stops a second
//!   share for an already-voted slot from that witness.
//!
//! What it does NOT guarantee:
//! - A compromised leader can route conflicting blocks to disjoint cosigner sets. Each set
//!   validates its own block, so both reach the threshold unless any two signing sets share an
//!   honest validating cosigner: `2t > n + 1 + (n - V)` with `V` validating share holders.
//!   `2` producers + `1` witness or `3` producers at `t = 2` are crash-fault tolerant with the
//!   key split at rest, NOT compromise tolerant; 4 validating producers at `t = 3` are both.
//!   [`super::ThresholdTolerance`] (`threshold_compromise_tolerant` in `/v1/ha/status`) reports
//!   the guarantee of the configured layout.
//!
//! Zero `unsafe` code throughout.

use std::sync::Arc;
use std::time::Duration;

use antelope_crypto::{
    BlsKeyShare, BlsPartialSignature, BlsPublicKey, BlsSignature, bls_combine_and_verify,
    bls_partial_sign, bls_verify_partial_signature, savanna_weak_digest,
};
use antelope_finality::{
    FinalityError, FinalizerSafetyInfo, FinalizerVoteSigner, SafetyStoreError,
    SavannaBlockHeaderState, VoteDecision, decide_vote_for_core,
};
use antelope_primitives::{BlockHeader, Checksum256};

use super::fsi_store::{FsiWallBounds, HaSafetyStore, check_fsi_bounds};
use super::protocol::MAX_COSIGN_BLOCK_TRAILER_BYTES;
use super::{
    COSIGN_MAX_BLOCK_AGE_MS, CosignRejectReason, HaBlockIngestSlot, HaChainTiming, HaClock,
    HaRejectCounters, HaSigningGate, HaSigningKind, HaValidatedBlockIndex,
};

/// Former fixed default (ms) of `threshold_sign_timeout_ms`. The default is now derived from
/// the cosign wait (`HaMeshConfig::effective_threshold_sign_timeout_ms`); this value remains a
/// reasonable explicit setting for a mesh without validating cosigners.
pub const DEFAULT_THRESHOLD_SIGN_TIMEOUT_MS: u64 = 120;

/// Vote refusal of a closed `[ha_mesh]` signing gate on the threshold BLS path.
pub(crate) const THRESHOLD_GATE_REFUSED_MSG: &str =
    "threshold BLS signing gate is fenced/standby; refusing vote";
/// A combined threshold signature dropped because the lease expired (or moved to another
/// epoch) while the cosigning round trip was in flight.
pub(crate) const THRESHOLD_LEASE_LOST_AFTER_COSIGN_MSG: &str =
    "threshold BLS signing lease expired or changed epoch during cosigning; dropping signature";
/// Cosign refusal because the `[ha_mesh]` threshold signing coordinator has stopped.
pub(crate) const THRESHOLD_COORDINATOR_STOPPED_MSG: &str =
    "ha_mesh threshold signing coordinator stopped";
/// Prefix of every other threshold cosigning failure (rejected, timed out, disconnected).
pub(crate) const THRESHOLD_COSIGN_PREFIX: &str = "threshold BLS cosigning";

/// Synchronous RPC dispatched from [`ThresholdBlsVoteSigner`] (on the chain writer OS thread)
/// into [`super::HaMeshService`] to collect verified remote partial BLS12-381 signatures.
#[derive(Debug)]
pub struct ThresholdSignCommand {
    pub epoch: u64,
    pub group_public_key: BlsPublicKey,
    pub block_id: Checksum256,
    pub finality_digest: Checksum256,
    pub strong: bool,
    pub proposed_fsi: FinalizerSafetyInfo,
    /// Raw signed block voted on, sent as the request's raw trailer (PRR-068 Stage B).
    pub raw_block: Option<Vec<u8>>,
    pub local_partial: BlsPartialSignature,
    pub reply_tx: std::sync::mpsc::SyncSender<Result<Vec<BlsPartialSignature>, String>>,
}

/// Active-leader [`FinalizerVoteSigner`] executing 1-RTT `t-of-n` Threshold BLS12-381 signing
/// over the authenticated encrypted `[ha_mesh]` transport.
#[derive(Clone)]
pub struct ThresholdBlsVoteSigner {
    share: Arc<BlsKeyShare>,
    gate: HaSigningGate,
    cmd_tx: tokio::sync::mpsc::UnboundedSender<ThresholdSignCommand>,
    timeout: Duration,
    block_source: HaBlockIngestSlot,
}

impl std::fmt::Debug for ThresholdBlsVoteSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThresholdBlsVoteSigner")
            .field("share_index", &self.share.share_index)
            .field("threshold", &self.share.threshold)
            .field("total_shares", &self.share.total_shares)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ThresholdBlsVoteSigner {
    /// Creates a new distributed [`FinalizerVoteSigner`] bound to `share`, `gate`, and `cmd_tx`.
    #[must_use]
    pub fn new(
        share: Arc<BlsKeyShare>,
        gate: HaSigningGate,
        cmd_tx: tokio::sync::mpsc::UnboundedSender<ThresholdSignCommand>,
        timeout: Duration,
    ) -> Self {
        Self {
            share,
            gate,
            cmd_tx,
            timeout,
            block_source: HaBlockIngestSlot::default(),
        }
    }

    /// Reads the raw block voted on from `source` (once installed) and sends it with every
    /// cosign request, so a validating cosigner that has not applied it yet can (PRR-068).
    #[must_use]
    pub fn with_block_source(mut self, source: HaBlockIngestSlot) -> Self {
        self.block_source = source;
        self
    }

    /// Returns the loaded Feldman-verified [`BlsKeyShare`].
    #[must_use]
    pub const fn share(&self) -> &Arc<BlsKeyShare> {
        &self.share
    }
}

impl FinalizerVoteSigner for ThresholdBlsVoteSigner {
    fn public_key(&self) -> BlsPublicKey {
        self.share.group_public_key
    }

    fn sign_vote(
        &self,
        block_id: Checksum256,
        finality_digest: &Checksum256,
        strong: bool,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsSignature, FinalityError> {
        // 1. Hardware-clock active lease gate (fail-closed if standby or fenced).
        if !self.gate.is_signing_allowed_now() {
            return Err(FinalityError::Safety(SafetyStoreError::Io(
                THRESHOLD_GATE_REFUSED_MSG.to_owned(),
            )));
        }

        // 2. Compute local partial share over exact Spring `_NUL_` vote digest.
        let vote_msg = vote_message_bytes(finality_digest, strong);
        let local_partial = bls_partial_sign(&self.share, &vote_msg).map_err(|_| {
            FinalityError::InvalidQcSignature {
                block_num: BlockHeader::num_from_id(&block_id),
            }
        })?;

        // 3. Collect `threshold - 1` verified remote cosigner partial shares over `[ha_mesh]`.
        //    The raw block rides along so a validating cosigner can validate it first.
        let raw_block = self
            .block_source
            .get()
            .and_then(|source| source.raw_block(&block_id))
            .filter(|raw| raw.len() <= MAX_COSIGN_BLOCK_TRAILER_BYTES);
        let request_epoch = self.gate.current_epoch();
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        self.cmd_tx
            .send(ThresholdSignCommand {
                epoch: request_epoch,
                group_public_key: self.share.group_public_key,
                block_id,
                finality_digest: *finality_digest,
                strong,
                proposed_fsi: proposed_fsi.clone(),
                raw_block,
                local_partial,
                reply_tx,
            })
            .map_err(|_| {
                FinalityError::Safety(SafetyStoreError::Io(
                    THRESHOLD_COORDINATOR_STOPPED_MSG.to_owned(),
                ))
            })?;

        let partials = match reply_rx.recv_timeout(self.timeout) {
            Ok(Ok(p)) => p,
            Ok(Err(reason)) => {
                return Err(FinalityError::Safety(SafetyStoreError::Io(format!(
                    "{THRESHOLD_COSIGN_PREFIX} rejected: {reason}"
                ))));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(FinalityError::Safety(SafetyStoreError::Io(format!(
                    "{THRESHOLD_COSIGN_PREFIX} timed out after {}ms (insufficient cosigners)",
                    self.timeout.as_millis()
                ))));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(FinalityError::Safety(SafetyStoreError::Io(format!(
                    "{THRESHOLD_COSIGN_PREFIX} channel disconnected"
                ))));
            }
        };

        // 4. Lagrange-combine & fail-closed verify against `group_public_key`!
        let combined = bls_combine_and_verify(
            &self.share.group_public_key,
            &vote_msg,
            &partials,
            self.share.threshold,
        )
        .map_err(|_| FinalityError::InvalidQcSignature {
            block_num: BlockHeader::num_from_id(&block_id),
        })?;

        // 5. Re-check the lease after the cosigning wait: the combined signature only leaves
        //    this node if the lease that requested it is still open (PRR-067).
        if !self.gate.is_signing_allowed_now() || self.gate.current_epoch() != request_epoch {
            self.gate.record_refusal(HaSigningKind::Threshold);
            tracing::info!(
                target: "ha_mesh",
                block_num = BlockHeader::num_from_id(&block_id),
                request_epoch,
                current_epoch = self.gate.current_epoch(),
                "dropped a combined threshold vote signature: the signing lease ended during cosigning"
            );
            return Err(FinalityError::Safety(SafetyStoreError::Io(
                THRESHOLD_LEASE_LOST_AFTER_COSIGN_MSG.to_owned(),
            )));
        }
        Ok(combined)
    }
}

/// Wall-clock bound a cosigner applies to every proposed vote (PRR-068).
#[derive(Clone)]
pub struct CosignBounds {
    /// Chain timing mapping vote slots to Unix milliseconds.
    pub timing: HaChainTiming,
    /// Largest accepted distance of a proposed slot ahead of the local wall clock.
    pub max_future_vote_ms: u64,
    /// Wall clock returning Unix epoch milliseconds.
    pub wall_clock: Arc<dyn HaClock>,
}

impl std::fmt::Debug for CosignBounds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosignBounds")
            .field("timing", &self.timing)
            .field("max_future_vote_ms", &self.max_future_vote_ms)
            .finish_non_exhaustive()
    }
}

/// A refused cosign request: the metric reason plus the detail sent back to the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CosignRejection {
    /// Stable reason label.
    pub reason: CosignRejectReason,
    /// Human-readable detail (sent in `ThresholdSignResponse.error`).
    pub detail: String,
}

impl CosignRejection {
    /// Creates a rejection.
    #[must_use]
    pub fn new(reason: CosignRejectReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for CosignRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.detail, self.reason.as_str())
    }
}

/// Independent per-node cosigner enforcing local `SB-04` `safety.dat` monotonicity strictly
/// BEFORE signing any partial BLS12-381 share (`HA-04`).
///
/// With a [`HaValidatedBlockIndex`] (standby producers) it is a validating cosigner that
/// decides the vote on its own state like a Spring finalizer; without one (the stateless
/// `antelope-node witness`) it persists the leader's bounded `proposed_fsi` (see the module
/// docs for what each guarantees).
#[derive(Clone)]
pub struct ThresholdCosigner {
    share: Arc<BlsKeyShare>,
    safety_store: HaSafetyStore,
    bounds: CosignBounds,
    rejects: Arc<HaRejectCounters>,
    validated_blocks: Option<HaValidatedBlockIndex>,
}

/// One remote cosign request as the cosigner evaluates it.
#[derive(Debug, Clone, Copy)]
pub struct CosignRequest<'a> {
    /// Epoch the leader signed the request in.
    pub req_epoch: u64,
    /// This node's current epoch when the request is evaluated.
    pub current_epoch: u64,
    /// Threshold group key the request is for.
    pub group_public_key: &'a BlsPublicKey,
    /// Block voted on.
    pub block_id: Checksum256,
    /// Requested vote digest (the block's strong digest).
    pub finality_digest: Checksum256,
    /// Requested strong (`true`) or weak vote.
    pub strong: bool,
    /// The leader's proposed safety record (persisted by a non-validating cosigner only).
    pub proposed_fsi: &'a FinalizerSafetyInfo,
    /// Header state of `block_id` from this node's [`HaValidatedBlockIndex`], if validated.
    pub validated: Option<&'a SavannaBlockHeaderState>,
}

impl ThresholdCosigner {
    /// Creates a new cosigner guarding `share` behind independent `safety_store`, bounding
    /// proposed votes with `bounds` and counting refusals in `rejects`.
    #[must_use]
    pub const fn new(
        share: Arc<BlsKeyShare>,
        safety_store: HaSafetyStore,
        bounds: CosignBounds,
        rejects: Arc<HaRejectCounters>,
    ) -> Self {
        Self {
            share,
            safety_store,
            bounds,
            rejects,
            validated_blocks: None,
        }
    }

    /// Makes this a validating cosigner (PRR-068 Stage B) backed by the node's own validated
    /// blocks.
    #[must_use]
    pub fn with_validated_block_index(mut self, index: HaValidatedBlockIndex) -> Self {
        self.validated_blocks = Some(index);
        self
    }

    /// The validated block index of a validating cosigner (`None` on a witness).
    #[must_use]
    pub const fn validated_block_index(&self) -> Option<&HaValidatedBlockIndex> {
        self.validated_blocks.as_ref()
    }

    /// Loaded Feldman-verified key share.
    #[must_use]
    pub const fn share(&self) -> &Arc<BlsKeyShare> {
        &self.share
    }

    /// Validates a remote partial signature received from `share_index` against our pinned
    /// `public_key_shares` table BEFORE admitting it into the Lagrange combiner.
    pub fn verify_remote_partial(
        &self,
        finality_digest: &Checksum256,
        strong: bool,
        partial: &BlsPartialSignature,
    ) -> Result<(), String> {
        if partial.share_index == self.share.share_index {
            return Err("duplicate local share_index received from remote peer".to_owned());
        }
        let peer_pk = self
            .share
            .public_key_share(partial.share_index)
            .map_err(|e| format!("unknown share_index {}: {e}", partial.share_index))?;
        let vote_msg = vote_message_bytes(finality_digest, strong);
        bls_verify_partial_signature(&peer_pk, &vote_msg, partial).map_err(|e| {
            format!(
                "invalid partial signature from share {}: {e}",
                partial.share_index
            )
        })
    }

    /// Refusal counters shared with the `[ha_mesh]` service.
    #[must_use]
    pub const fn reject_counters(&self) -> &Arc<HaRejectCounters> {
        &self.rejects
    }

    /// Evaluates an incoming `ThresholdSignRequest` from the leader. The `[ha_mesh]` service
    /// has already checked that the sender is the producer this node recognises as leader of
    /// `current_epoch` and that this node is not itself leading or campaigning.
    /// 1. Rejects any epoch other than `current_epoch` (a stale one, and also a higher one: a
    ///    leader of a newer epoch announces itself with a heartbeat first).
    /// 2. Rejects group public key mismatch.
    /// 3. Verifies `proposed_fsi.last_vote` is bound to exact `(block_id, finality_digest)`.
    /// 4. Bounds the proposed timestamps by the local wall clock and requires
    ///    `lock <= last_vote` and `other_branch_latest_time <= last_vote` (PRR-068).
    /// 5. A validating cosigner then requires the block in its own validated index, its strong
    ///    digest, a recent block with a known QC-claim block, and its own vote decision on its
    ///    own record to equal the requested vote; it persists that derived record. A witness
    ///    persists `proposed_fsi`. Both use strict `SB-04` monotonicity and an atomic `fsync`.
    /// 6. Signs and returns this cosigner's partial BLS12-381 signature share.
    ///
    /// Every refusal is counted (`antelope_ha_cosign_rejected_total{reason}`); nothing is
    /// persisted unless all checks pass.
    pub fn evaluate_and_cosign(
        &self,
        req: &CosignRequest<'_>,
    ) -> Result<BlsPartialSignature, CosignRejection> {
        let res = self.evaluate_inner(req);
        if let Err(rej) = &res {
            self.rejects.record_cosign(rej.reason);
        }
        res
    }

    fn evaluate_inner(
        &self,
        req: &CosignRequest<'_>,
    ) -> Result<BlsPartialSignature, CosignRejection> {
        let CosignRequest {
            req_epoch,
            current_epoch,
            group_public_key,
            block_id,
            finality_digest,
            strong,
            proposed_fsi,
            validated: _,
        } = *req;
        if req_epoch != current_epoch {
            return Err(CosignRejection::new(
                CosignRejectReason::Epoch,
                format!("leader epoch {req_epoch} != local epoch {current_epoch}"),
            ));
        }
        if group_public_key != &self.share.group_public_key {
            return Err(CosignRejection::new(
                CosignRejectReason::Binding,
                "group_public_key does not match local threshold BLS share",
            ));
        }
        let Some(ref last_vote) = proposed_fsi.last_vote else {
            return Err(CosignRejection::new(
                CosignRejectReason::Binding,
                "proposed_fsi missing last_vote block reference",
            ));
        };
        if last_vote.block_id != block_id || last_vote.finality_digest != finality_digest {
            return Err(CosignRejection::new(
                CosignRejectReason::Binding,
                "proposed_fsi.last_vote does not match requested (block_id, finality_digest)",
            ));
        }

        // PRR-068: the leader chooses every timestamp in `proposed_fsi`. Bound them by the
        // local wall clock BEFORE the persist, so an out-of-range slot can neither buy a second
        // vote at a real slot nor permanently brick this cosigner's `safety.dat`.
        let wall_now_ms = self.bounds.wall_clock.now_ms();
        let bounds = FsiWallBounds {
            timing: Some(self.bounds.timing),
            wall_now_ms,
            max_future_ms: self.bounds.max_future_vote_ms,
        };
        if let Err(violation) = check_fsi_bounds(proposed_fsi, &bounds) {
            tracing::warn!(
                target: "ha_mesh",
                block_num = BlockHeader::num_from_id(&block_id),
                skew_ahead_ms = violation.skew_ahead_ms(),
                %violation,
                "refused threshold cosign request: proposed vote is out of bounds"
            );
            return Err(CosignRejection::new(
                violation.cosign_reason(),
                format!("cosigner refused out-of-bounds proposed_fsi: {violation}"),
            ));
        }

        if self.validated_blocks.is_some() {
            self.persist_validated_vote(req, &bounds)?;
        } else {
            // HA-04 / SB-04 CRITICAL BARRIER: strictly persist monotonic watermark locally
            // BEFORE touching `secret_share`! Any slot <= prior voted slot or conflicting lock
            // fails closed.
            self.safety_store
                .persist_cosigner_vote_strict(&self.share.group_public_key, proposed_fsi)
                .map_err(|e| {
                    CosignRejection::new(
                        CosignRejectReason::Monotonicity,
                        format!("cosigner SB-04 safety guard rejected vote: {e}"),
                    )
                })?;
        }

        let vote_msg = vote_message_bytes(&finality_digest, strong);
        bls_partial_sign(&self.share, &vote_msg).map_err(|e| {
            CosignRejection::new(
                CosignRejectReason::Binding,
                format!("partial BLS sign failed: {e}"),
            )
        })
    }

    /// Stage B: decides the vote on this node's own validated header state and own safety
    /// record (Spring `finalizer::decide_vote`), and persists the derived record (`SB-04`).
    fn persist_validated_vote(
        &self,
        req: &CosignRequest<'_>,
        bounds: &FsiWallBounds,
    ) -> Result<(), CosignRejection> {
        let block_num = BlockHeader::num_from_id(&req.block_id);
        let Some(hs) = req.validated.filter(|hs| hs.block_id() == req.block_id) else {
            return Err(CosignRejection::new(
                CosignRejectReason::UnknownBlock,
                format!(
                    "block #{block_num} {} is not validated by this cosigner",
                    req.block_id
                ),
            ));
        };
        if hs.strong_digest() != req.finality_digest {
            return Err(CosignRejection::new(
                CosignRejectReason::DigestMismatch,
                format!(
                    "requested digest {} is not the strong digest {} of block #{block_num}",
                    req.finality_digest,
                    hs.strong_digest()
                ),
            ));
        }
        let candidate = hs.make_block_ref();
        if req
            .proposed_fsi
            .last_vote
            .as_ref()
            .is_none_or(|lv| lv.timestamp != candidate.timestamp)
        {
            return Err(CosignRejection::new(
                CosignRejectReason::Binding,
                format!(
                    "proposed last_vote slot differs from block #{block_num} slot {}",
                    candidate.timestamp.as_u32()
                ),
            ));
        }
        let slot_ms = self.bounds.timing.slot_unix_ms(candidate.timestamp);
        let age_ms = bounds.wall_now_ms.saturating_sub(slot_ms);
        if age_ms > COSIGN_MAX_BLOCK_AGE_MS {
            return Err(CosignRejection::new(
                CosignRejectReason::NotRecent,
                format!("block #{block_num} is {age_ms} ms old (max {COSIGN_MAX_BLOCK_AGE_MS} ms)"),
            ));
        }
        // Spring `consider_voting` votes only when `latest_qc_claim().block_num > 0` and the
        // QC-claim block is validated (`fork_db_validated_block_exists(previous, claim_id)`).
        // `hs` came from this node's own index, i.e. its chain writer applied it, which it only
        // does on top of a parent it applied: the whole ancestry of `hs`, the QC-claim block
        // included, is validated. No index lookup of the claim block is needed (one would fail
        // after the claim block is evicted by the index cap during a finality stall, or after a
        // restart, and stop the cosigner from voting until finality moves).
        let claim = hs.latest_qc_claim();
        if claim.block_num == 0 {
            return Err(CosignRejection::new(
                CosignRejectReason::UnknownBlock,
                format!("block #{block_num} carries no QC claim"),
            ));
        }

        let requested = if req.strong {
            VoteDecision::Strong
        } else {
            VoteDecision::Weak
        };
        // The record under the group key is this node's own: a threshold `[ha_mesh]` store is
        // built without a replication dispatcher (`HaSafetyStore::managed_threshold`), so the
        // leader's per-vote record never reaches a cosigner before its cosign request (it is
        // only merged at an election grant or a handoff, which is what keeps a promoted leader
        // from voting against a share it already cosigned).
        let persisted = self.safety_store.persist_cosigner_vote_derived(
            &self.share.group_public_key,
            |current| {
                let local = match current {
                    Some(fsi) => fsi,
                    // No record yet: start from the block's last irreversible block, like a
                    // finalizer pool starting at its head (`FinalizerVoterPool`).
                    None => FinalizerSafetyInfo {
                        last_vote: None,
                        lock: Some(
                            hs.core()
                                .get_block_reference(hs.last_final_block_num())
                                .map_err(|e| {
                                    CosignRejection::new(
                                        CosignRejectReason::UnknownBlock,
                                        format!("cannot resolve the initial lock: {e}"),
                                    )
                                })?
                                .clone(),
                        ),
                        other_branch_latest_time: antelope_primitives::BlockSlot::ZERO,
                    },
                };
                let eval = decide_vote_for_core(&local, &candidate, hs.core());
                if !eval.monotony_check {
                    return Err(CosignRejection::new(
                        CosignRejectReason::Monotonicity,
                        format!(
                            "already voted at or after slot {} of block #{block_num}",
                            candidate.timestamp.as_u32()
                        ),
                    ));
                }
                if eval.decision != requested {
                    return Err(CosignRejection::new(
                        CosignRejectReason::DecisionMismatch,
                        format!(
                            "own vote decision on block #{block_num} is {:?}, the leader requested {requested:?}",
                            eval.decision
                        ),
                    ));
                }
                if let Err(violation) = check_fsi_bounds(&eval.updated_fsi, bounds) {
                    return Err(CosignRejection::new(
                        violation.cosign_reason(),
                        format!("derived safety record is out of bounds: {violation}"),
                    ));
                }
                Ok(eval.updated_fsi)
            },
            |err| {
                CosignRejection::new(
                    CosignRejectReason::Monotonicity,
                    format!("cosigner SB-04 safety guard rejected vote: {err}"),
                )
            },
        )?;
        tracing::debug!(
            target: "ha_mesh",
            block_num,
            strong = req.strong,
            lock_slot = persisted.lock.as_ref().map(|l| l.timestamp.as_u32()),
            "validating cosigner persisted its own vote decision"
        );
        Ok(())
    }
}

/// Exact Savanna vote message bytes (`finality_digest` for strong, `finality_digest || "WEAK"` for weak).
#[must_use]
pub fn vote_message_bytes(finality_digest: &Checksum256, strong: bool) -> Vec<u8> {
    if strong {
        finality_digest.as_bytes().to_vec()
    } else {
        savanna_weak_digest(finality_digest).to_vec()
    }
}

#[cfg(test)]
mod tests {
    use antelope_crypto::{bls_secret_key_from_seed, bls_verify, split_bls_secret_key};
    use antelope_finality::BlockRef;
    use antelope_primitives::BlockSlot;

    use super::*;
    use crate::ha_mesh::ManualClock;
    use antelope_finality::SafetyStore;

    /// What the fake coordinator does to the lease while the cosigning round trip is in flight.
    #[derive(Clone, Copy)]
    enum DuringRpc {
        Nothing,
        ExpireLease,
        NewEpoch,
    }

    fn sign_with_rpc(during: DuringRpc) -> (Result<BlsSignature, FinalityError>, HaSigningGate) {
        let master_sk = bls_secret_key_from_seed(&[0x5Au8; 32]).unwrap();
        let shares = split_bls_secret_key(&master_sk, 2, 3).unwrap();
        let clock = ManualClock::new(10_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        gate.grant_lease(7, 10_200);
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<ThresholdSignCommand>();
        let signer = ThresholdBlsVoteSigner::new(
            Arc::new(shares[0].clone()),
            gate.clone(),
            cmd_tx,
            Duration::from_secs(60),
        );
        let remote_share = shares[1].clone();
        let coordinator_gate = gate.clone();
        let coordinator = std::thread::spawn(move || {
            let cmd = cmd_rx.blocking_recv().expect("sign command");
            assert_eq!(cmd.epoch, 7);
            let msg = vote_message_bytes(&cmd.finality_digest, cmd.strong);
            let remote = bls_partial_sign(&remote_share, &msg).unwrap();
            match during {
                DuringRpc::Nothing => {}
                DuringRpc::ExpireLease => {
                    clock.advance(200);
                }
                DuringRpc::NewEpoch => coordinator_gate.grant_lease(8, 10_500),
            }
            cmd.reply_tx
                .send(Ok(vec![cmd.local_partial, remote]))
                .unwrap();
        });
        let digest = Checksum256::from_bytes([0x21u8; 32]);
        let block_id = Checksum256::from_bytes([0x11u8; 32]);
        let br = BlockRef::new(block_id, BlockSlot::new(42), digest, 1, 0);
        let fsi = FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let res = signer.sign_vote(block_id, &digest, true, &fsi);
        coordinator.join().unwrap();
        let group_pk = shares[0].group_public_key;
        if let Ok(sig) = &res {
            assert!(bls_verify(&group_pk, digest.as_bytes(), sig).unwrap());
        }
        (res, gate)
    }

    const ANTELOPE_500MS: HaChainTiming = HaChainTiming {
        block_timestamp_epoch_ms: 946_684_800_000,
        block_interval_ms: 500,
    };
    const ALCOR_200MS: HaChainTiming = HaChainTiming {
        block_timestamp_epoch_ms: 1_735_689_600_000,
        block_interval_ms: 200,
    };

    struct CosignFixture {
        _dir: tempfile::TempDir,
        cosigner: ThresholdCosigner,
        store: HaSafetyStore,
        wall: ManualClock,
        group_pk: BlsPublicKey,
    }

    /// A 2-of-3 cosigner whose wall clock sits at the start of `now_slot` under `timing`.
    fn cosign_fixture(timing: HaChainTiming, now_slot: u32) -> CosignFixture {
        let dir = tempfile::tempdir().unwrap();
        let store = HaSafetyStore::standalone(
            antelope_finality::FileSafetyStore::open_without_dir_sync_for_dev(
                dir.path().join("safety.dat"),
            )
            .unwrap(),
        );
        let share = antelope_crypto::generate_threshold_bls_dealer(2, 3)
            .unwrap()
            .remove(1);
        let group_pk = share.group_public_key;
        let wall = ManualClock::new(timing.slot_unix_ms(BlockSlot::new(now_slot)));
        let cosigner = ThresholdCosigner::new(
            Arc::new(share),
            store.clone(),
            CosignBounds {
                timing,
                max_future_vote_ms: crate::ha_mesh::DEFAULT_MAX_FUTURE_VOTE_MS,
                wall_clock: Arc::new(wall.clone()),
            },
            Arc::default(),
        );
        CosignFixture {
            _dir: dir,
            cosigner,
            store,
            wall,
            group_pk,
        }
    }

    fn block_ref(slot: u32, salt: u8) -> BlockRef {
        let mut bid = [salt; 32];
        bid[0..4].copy_from_slice(&slot.to_be_bytes());
        BlockRef::new(
            Checksum256::from_bytes(bid),
            BlockSlot::new(slot),
            Checksum256::from_bytes([salt.wrapping_add(1); 32]),
            1,
            0,
        )
    }

    fn proposal(slot: u32, salt: u8) -> FinalizerSafetyInfo {
        let br = block_ref(slot, salt);
        FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        }
    }

    fn cosign(
        fx: &CosignFixture,
        req_epoch: u64,
        local_epoch: u64,
        fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsPartialSignature, CosignRejection> {
        let lv = fsi.last_vote.clone().unwrap();
        fx.cosigner.evaluate_and_cosign(&CosignRequest {
            req_epoch,
            current_epoch: local_epoch,
            group_public_key: &fx.group_pk,
            block_id: lv.block_id,
            finality_digest: lv.finality_digest,
            strong: true,
            proposed_fsi: fsi,
            validated: None,
        })
    }

    #[test]
    fn cosigner_rejects_future_epoch_without_persisting() {
        let fx = cosign_fixture(ANTELOPE_500MS, 1_000_000);
        let fsi = proposal(1_000_000, 0x11);
        // A higher epoch used to be accepted and persisted.
        let err = cosign(&fx, 5, 4, &fsi).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::Epoch);
        let err = cosign(&fx, 3, 4, &fsi).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::Epoch);
        assert!(fx.store.snapshot_bytes().is_empty(), "nothing persisted");
        assert_eq!(
            fx.cosigner
                .reject_counters()
                .cosign(CosignRejectReason::Epoch),
            2
        );
        cosign(&fx, 4, 4, &fsi).expect("current epoch is cosigned");
    }

    #[test]
    fn cosigner_rejects_last_vote_beyond_wall_clock() {
        let fx = cosign_fixture(ANTELOPE_500MS, 1_000_000);
        // One record at `u32::MAX - 1` used to be persisted and then refused every later vote.
        let bricking = proposal(u32::MAX - 1, 0x22);
        let err = cosign(&fx, 1, 1, &bricking).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::FutureSlot);
        assert!(
            fx.store.snapshot_bytes().is_empty(),
            "safety.dat must be unchanged"
        );
        assert_eq!(fx.store.load(&fx.group_pk).unwrap(), None);
        assert_eq!(
            fx.cosigner
                .reject_counters()
                .cosign(CosignRejectReason::FutureSlot),
            1
        );
        // The cosigner keeps signing honest votes.
        cosign(&fx, 1, 1, &proposal(1_000_001, 0x33)).expect("in-bounds vote");
    }

    #[test]
    fn cosigner_bound_respects_200ms_chain_timing() {
        let now_slot = 5_000_000;
        let fx = cosign_fixture(ALCOR_200MS, now_slot);
        cosign(&fx, 1, 1, &proposal(now_slot, 0x41)).expect("vote at the current slot");
        // 20 slots of 200 ms = 4 s ahead: inside the 5 s bound.
        cosign(&fx, 1, 1, &proposal(now_slot + 20, 0x42)).expect("4 s ahead is in bounds");
        // 30 slots = 6 s ahead: beyond it (a fixed 500 ms assumption would misplace it by 9 s).
        let err = cosign(&fx, 1, 1, &proposal(now_slot + 30, 0x43)).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::FutureSlot);
        assert!(err.detail.contains("6000 ms ahead"), "{}", err.detail);
        // Once real time catches up, the same slot is accepted.
        fx.wall.advance(6_000);
        cosign(&fx, 1, 1, &proposal(now_slot + 30, 0x43)).expect("in bounds after 6 s");
    }

    #[test]
    fn cosigner_rejects_lock_or_other_branch_newer_than_last_vote() {
        let fx = cosign_fixture(ANTELOPE_500MS, 1_000_000);
        let mut newer_lock = proposal(1_000_000, 0x51);
        newer_lock.lock = Some(block_ref(1_000_001, 0x52));
        let err = cosign(&fx, 1, 1, &newer_lock).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::LockOrder);

        let mut newer_other = proposal(1_000_000, 0x53);
        newer_other.other_branch_latest_time = BlockSlot::new(1_000_002);
        let err = cosign(&fx, 1, 1, &newer_other).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::LockOrder);
        assert!(fx.store.snapshot_bytes().is_empty());
        assert_eq!(
            fx.cosigner
                .reject_counters()
                .cosign(CosignRejectReason::LockOrder),
            2
        );

        // An older lock and other-branch time (a weak vote) is accepted.
        let mut weak = proposal(1_000_010, 0x54);
        weak.lock = Some(block_ref(1_000_000, 0x55));
        weak.other_branch_latest_time = BlockSlot::new(1_000_005);
        cosign(&fx, 1, 1, &weak).expect("ordered record");
    }

    #[test]
    fn threshold_signer_drops_combined_signature_if_gate_closed_after_rpc() {
        let (ok, gate) = sign_with_rpc(DuringRpc::Nothing);
        assert!(ok.is_ok(), "an open lease releases the combined signature");
        assert_eq!(gate.refusal_count(HaSigningKind::Threshold), 0);

        for during in [DuringRpc::ExpireLease, DuringRpc::NewEpoch] {
            let (res, gate) = sign_with_rpc(during);
            match res {
                Err(FinalityError::Safety(SafetyStoreError::Io(msg))) => {
                    assert_eq!(msg, THRESHOLD_LEASE_LOST_AFTER_COSIGN_MSG);
                }
                other => panic!("expected the dropped signature, got {other:?}"),
            }
            assert_eq!(gate.refusal_count(HaSigningKind::Threshold), 1);
        }
    }

    /// Stage B fixture: a validating cosigner whose index holds genesis `G` (slot 100), `A`
    /// (101, child of G), `A2` (102, child of A) and the conflicting `C` (102, child of G),
    /// with its wall clock at slot 103.
    struct ValidatingFixture {
        fx: CosignFixture,
        index: HaValidatedBlockIndex,
        g: Arc<SavannaBlockHeaderState>,
        a: Arc<SavannaBlockHeaderState>,
        a2: Arc<SavannaBlockHeaderState>,
        c: Arc<SavannaBlockHeaderState>,
    }

    fn validating_fixture() -> ValidatingFixture {
        use crate::producer::tests::{build_genesis_state, sign_empty_child};
        let timing = antelope_primitives::TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, a_valid, _) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        let (a2, _, _) = sign_empty_child(&a, BlockSlot(102), &sk, None, &a_valid, &timing);
        let (c, _, _) = sign_empty_child(&g, BlockSlot(102), &sk, None, &g_valid, &timing);
        let mut fx = cosign_fixture(ANTELOPE_500MS, 103);
        let index = HaValidatedBlockIndex::new();
        fx.cosigner = fx.cosigner.with_validated_block_index(index.clone());
        let [g, a, a2, c] = [g, a, a2, c].map(Arc::new);
        for hs in [&g, &a, &a2, &c] {
            index.insert(Arc::clone(hs));
        }
        ValidatingFixture {
            fx,
            index,
            g,
            a,
            a2,
            c,
        }
    }

    /// What a (possibly lying) leader proposes for `hs`: its block reference with the slot
    /// replaced by `claimed_slot`.
    fn claimed(hs: &SavannaBlockHeaderState, claimed_slot: u32) -> FinalizerSafetyInfo {
        let mut br = hs.make_block_ref();
        br.timestamp = BlockSlot::new(claimed_slot);
        FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        }
    }

    fn validated_cosign(
        vf: &ValidatingFixture,
        hs: &SavannaBlockHeaderState,
        strong: bool,
        proposed: &FinalizerSafetyInfo,
    ) -> Result<BlsPartialSignature, CosignRejection> {
        let validated = vf.index.get(&hs.block_id());
        vf.fx.cosigner.evaluate_and_cosign(&CosignRequest {
            req_epoch: 1,
            current_epoch: 1,
            group_public_key: &vf.fx.group_pk,
            block_id: hs.block_id(),
            finality_digest: proposed.last_vote.as_ref().unwrap().finality_digest,
            strong,
            proposed_fsi: proposed,
            validated: validated.as_deref(),
        })
    }

    /// PRR-068 Stage B: a validating cosigner signs only its own vote decision on a block it
    /// validated and persists the record it derived, never the leader's `proposed_fsi`.
    #[test]
    fn validating_cosigner_persists_locally_derived_fsi() {
        let vf = validating_fixture();
        let a_slot = vf.a.timestamp().as_u32();

        // A leader declaring a later slot for A than A's real slot is refused (accepted and
        // persisted before Stage B, which only bounded the slot by the wall clock).
        let err = validated_cosign(&vf, &vf.a, true, &claimed(&vf.a, a_slot + 1)).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::Binding, "{err}");
        assert!(vf.fx.store.snapshot_bytes().is_empty(), "nothing persisted");

        // The honest request is cosigned; the leader's bogus lock is not what gets persisted.
        let mut proposed = claimed(&vf.a, a_slot);
        proposed.lock = Some(vf.a.make_block_ref());
        validated_cosign(&vf, &vf.a, true, &proposed).expect("own decision is strong");
        let stored = vf.fx.store.load(&vf.fx.group_pk).unwrap().expect("record");
        assert_ne!(
            stored, proposed,
            "the leader's proposed_fsi is never persisted"
        );
        assert_eq!(stored.last_vote, Some(vf.a.make_block_ref()));
        let expected = decide_vote_for_core(
            &FinalizerSafetyInfo {
                last_vote: None,
                lock: Some(
                    vf.a.core()
                        .get_block_reference(vf.a.last_final_block_num())
                        .unwrap()
                        .clone(),
                ),
                other_branch_latest_time: BlockSlot::ZERO,
            },
            &vf.a.make_block_ref(),
            vf.a.core(),
        );
        assert_eq!(expected.decision, VoteDecision::Strong);
        assert_eq!(stored, expected.updated_fsi, "the locally derived record");
        assert_eq!(
            stored.lock.as_ref().map(|l| l.block_id),
            Some(vf.g.block_id())
        );

        // C (slot 102) conflicts with A: the cosigner's own decision is weak, so a strong
        // request is refused and the record is unchanged.
        let err = validated_cosign(&vf, &vf.c, true, &claimed(&vf.c, 102)).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::DecisionMismatch, "{err}");
        assert_eq!(
            vf.fx.store.load(&vf.fx.group_pk).unwrap(),
            Some(stored.clone())
        );
        assert_eq!(
            vf.fx
                .cosigner
                .reject_counters()
                .cosign(CosignRejectReason::DecisionMismatch),
            1
        );
    }

    /// PRR-068 Stage B: a compromised leader cannot get a second vote at a slot from the same
    /// validating cosigner by lying about the slot (signed before Stage B).
    #[test]
    fn validating_cosigner_refuses_a_conflicting_block_at_a_voted_slot() {
        let vf = validating_fixture();
        validated_cosign(&vf, &vf.a, true, &claimed(&vf.a, 101)).expect("A");
        validated_cosign(&vf, &vf.a2, true, &claimed(&vf.a2, 102)).expect("A2");
        let after_a2 = vf.fx.store.snapshot_bytes();
        // C really sits at slot 102, already voted: as itself, and with a fake later slot.
        let err = validated_cosign(&vf, &vf.c, false, &claimed(&vf.c, 102)).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::Monotonicity, "{err}");
        let err = validated_cosign(&vf, &vf.c, false, &claimed(&vf.c, 103)).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::Binding, "{err}");
        assert_eq!(
            vf.fx.store.snapshot_bytes(),
            after_a2,
            "safety.dat unchanged"
        );
    }

    /// PRR-068 Stage B (Spring `consider_voting`): a validated block is cosigned even when its
    /// QC-claim block is not in the index (evicted by the cap during a finality stall, or
    /// applied before a restart): validating `B` implies its ancestry was validated.
    #[test]
    fn validating_cosigner_signs_when_the_claim_block_is_not_indexed() {
        use crate::producer::tests::{build_genesis_state, sign_empty_child};
        use antelope_primitives::{DynamicBitset, Qc, QcSig, WireBlsSignature};
        let timing = antelope_primitives::TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, a_valid, _) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        // B claims a strong QC on A (the QC signature itself is not checked by the builder).
        let qc_on_a = Qc {
            block_num: a.block_num(),
            active_policy_sig: QcSig {
                strong_votes: Some(DynamicBitset::new(3)),
                weak_votes: None,
                sig: WireBlsSignature([0u8; WireBlsSignature::LEN]),
            },
            pending_policy_sig: None,
        };
        let (b, _, _) = sign_empty_child(&a, BlockSlot(102), &sk, Some(qc_on_a), &a_valid, &timing);
        let b = Arc::new(b);
        assert_eq!(b.latest_qc_claim().block_num, a.block_num());

        let mut fx = cosign_fixture(ANTELOPE_500MS, 103);
        let index = HaValidatedBlockIndex::new();
        fx.cosigner = fx.cosigner.with_validated_block_index(index.clone());
        index.insert(Arc::clone(&b));
        assert!(!index.contains(&a.block_id()), "claim block not indexed");
        assert!(a.block_num() > index.lib_floor(), "claim block above LIB");

        let proposed = {
            let br = b.make_block_ref();
            FinalizerSafetyInfo {
                last_vote: Some(br.clone()),
                lock: Some(br),
                other_branch_latest_time: BlockSlot::ZERO,
            }
        };
        let validated = index.get(&b.block_id());
        fx.cosigner
            .evaluate_and_cosign(&CosignRequest {
                req_epoch: 1,
                current_epoch: 1,
                group_public_key: &fx.group_pk,
                block_id: b.block_id(),
                finality_digest: b.strong_digest(),
                strong: true,
                proposed_fsi: &proposed,
                validated: validated.as_deref(),
            })
            .expect("cosigned without an index entry for the QC-claim block");
        assert_eq!(
            fx.store
                .load(&fx.group_pk)
                .unwrap()
                .and_then(|f| f.last_vote),
            Some(b.make_block_ref())
        );
    }

    /// PRR-068 Stage B: unknown blocks, wrong digests and stale blocks are refused before any
    /// persist.
    #[test]
    fn validating_cosigner_refuses_unknown_mismatched_and_stale_blocks() {
        let vf = validating_fixture();
        // Not validated (no header state handed in).
        let proposed = claimed(&vf.a, 101);
        let err = vf
            .fx
            .cosigner
            .evaluate_and_cosign(&CosignRequest {
                req_epoch: 1,
                current_epoch: 1,
                group_public_key: &vf.fx.group_pk,
                block_id: vf.a.block_id(),
                finality_digest: vf.a.strong_digest(),
                strong: true,
                proposed_fsi: &proposed,
                validated: None,
            })
            .unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::UnknownBlock);
        // A digest other than the block's strong digest.
        let mut wrong = proposed.clone();
        if let Some(lv) = wrong.last_vote.as_mut() {
            lv.finality_digest = Checksum256::from_bytes([0x5E; 32]);
        }
        let err = validated_cosign(&vf, &vf.a, true, &wrong).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::DigestMismatch);
        // Older than 15 s by the cosigner's wall clock.
        vf.fx.wall.advance(COSIGN_MAX_BLOCK_AGE_MS + 1_000);
        let err = validated_cosign(&vf, &vf.a, true, &proposed).unwrap_err();
        assert_eq!(err.reason, CosignRejectReason::NotRecent);
        assert!(vf.fx.store.snapshot_bytes().is_empty(), "nothing persisted");
    }
}
