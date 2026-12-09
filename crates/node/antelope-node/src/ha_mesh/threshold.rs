//! Track P5 Phase 2: Horcrux-style `t-of-n` Threshold BLS12-381 Distributed Validator (DVT)
//! coordinator and independent per-cosigner `SB-04` safety guard over `[ha_mesh]`.
//!
//! What it guarantees (`HA-04`, PRR-068):
//! - No single node holds a full Savanna finalizer secret key (`PVT_BLS_...`): the key is split
//!   at rest, so a stolen disk or a single compromised host cannot sign alone.
//! - A cosigner (Standby producer or the stateless `antelope-node witness`) signs a share only
//!   for a request from the producer it recognises as leader of its current epoch, and only
//!   after bounding the proposed vote timestamps by its own wall clock and persisting the
//!   proposed safety record with `SB-04` monotonicity (strict slot monotonicity, atomic `fsync`).
//!   Hence a compromised leader cannot get a second share from the SAME cosigner for an
//!   already-voted slot, cannot claim a slot far in the future, and cannot brick a cosigner's
//!   `safety.dat` with an out-of-range timestamp.
//!
//! What it does NOT guarantee:
//! - A cosigner never sees the block. It cannot check that the proposed slot is the block's real
//!   slot (only that it is not beyond `wall clock + max_future_vote_ms`), nor that the vote
//!   follows Savanna's voting rules.
//! - A compromised leader can route conflicting requests to disjoint cosigner sets: with
//!   `2` producers + `1` witness or `3` producers at `t = 2`, `{leader, S1}` and `{leader, S2}`
//!   both reach the threshold. These layouts are crash-fault tolerant with the key split at rest,
//!   NOT compromise tolerant. [`super::ThresholdTolerance`] (`threshold_compromise_tolerant` in
//!   `/v1/ha/status`) reports the guarantee of the configured layout.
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
};
use antelope_primitives::{BlockHeader, Checksum256};

use super::fsi_store::{FsiWallBounds, HaSafetyStore, check_fsi_bounds};
use super::{
    CosignRejectReason, HaChainTiming, HaClock, HaRejectCounters, HaSigningGate, HaSigningKind,
};

/// Default timeout in milliseconds for collecting `t - 1` remote cosigner partial shares.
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
    pub const fn new(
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
        }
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
/// Runs identically on Standby producers AND on the stateless `antelope-node witness`. It
/// does not validate the block (see the module docs for what that leaves open).
#[derive(Clone)]
pub struct ThresholdCosigner {
    share: Arc<BlsKeyShare>,
    safety_store: HaSafetyStore,
    bounds: CosignBounds,
    rejects: Arc<HaRejectCounters>,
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
        }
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
    /// 5. Enforces independent local `SB-04` strict monotonicity & atomic `fsync` on `safety.dat`.
    /// 6. Signs and returns this cosigner's partial BLS12-381 signature share.
    ///
    /// Every refusal is counted (`antelope_ha_cosign_rejected_total{reason}`); nothing is
    /// persisted unless all checks pass.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_cosign(
        &self,
        req_epoch: u64,
        current_epoch: u64,
        group_public_key: &BlsPublicKey,
        block_id: Checksum256,
        finality_digest: Checksum256,
        strong: bool,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsPartialSignature, CosignRejection> {
        let res = self.evaluate_inner(
            req_epoch,
            current_epoch,
            group_public_key,
            block_id,
            finality_digest,
            strong,
            proposed_fsi,
        );
        if let Err(rej) = &res {
            self.rejects.record_cosign(rej.reason);
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_inner(
        &self,
        req_epoch: u64,
        current_epoch: u64,
        group_public_key: &BlsPublicKey,
        block_id: Checksum256,
        finality_digest: Checksum256,
        strong: bool,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsPartialSignature, CosignRejection> {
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
        let bounds = FsiWallBounds {
            timing: Some(self.bounds.timing),
            wall_now_ms: self.bounds.wall_clock.now_ms(),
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

        // HA-04 / SB-04 CRITICAL BARRIER: strictly persist monotonic watermark locally BEFORE
        // touching `secret_share`! Any slot <= prior voted slot or conflicting lock fails closed.
        self.safety_store
            .persist_cosigner_vote_strict(&self.share.group_public_key, proposed_fsi)
            .map_err(|e| {
                CosignRejection::new(
                    CosignRejectReason::Monotonicity,
                    format!("cosigner SB-04 safety guard rejected vote: {e}"),
                )
            })?;

        let vote_msg = vote_message_bytes(&finality_digest, strong);
        bls_partial_sign(&self.share, &vote_msg).map_err(|e| {
            CosignRejection::new(
                CosignRejectReason::Binding,
                format!("partial BLS sign failed: {e}"),
            )
        })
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
        fx.cosigner.evaluate_and_cosign(
            req_epoch,
            local_epoch,
            &fx.group_pk,
            lv.block_id,
            lv.finality_digest,
            true,
            fsi,
        )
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
}
