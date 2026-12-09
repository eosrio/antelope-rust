//! Track P5 Phase 2: Horcrux-style `t-of-n` Threshold BLS12-381 Distributed Validator (DVT)
//! coordinator and independent per-cosigner `SB-04` safety guard over `[ha_mesh]`.
//!
//! Security guarantee (`HA-04`):
//! - No single node holds a full Savanna finalizer secret key (`PVT_BLS_...`).
//! - Every cosigner (both Standby producers AND the ~8 MiB stateless `antelope-node witness`)
//!   enforces its OWN independent local `FileSafetyStore` (`SB-04` strict monotonicity + atomic
//!   `fsync`) BEFORE computing its partial BLS12-381 signature share.
//! - Even if an Active producer is compromised and deletes its own `safety.dat`, it holds only
//!   `1 < t` share and all remote cosigners cryptographically refuse to co-sign a conflicting
//!   slot or regressing lock.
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

use super::fsi_store::HaSafetyStore;
use super::{HaSigningGate, HaSigningKind};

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

/// Independent per-node cosigner enforcing local `SB-04` `safety.dat` monotonicity strictly
/// BEFORE signing any partial BLS12-381 share (`HA-04`).
///
/// Runs identically on Standby producers AND on the ~8 MiB stateless `antelope-node witness`.
#[derive(Clone)]
pub struct ThresholdCosigner {
    share: Arc<BlsKeyShare>,
    safety_store: HaSafetyStore,
}

impl ThresholdCosigner {
    /// Creates a new cosigner guarding `share` behind independent `safety_store`.
    #[must_use]
    pub const fn new(share: Arc<BlsKeyShare>, safety_store: HaSafetyStore) -> Self {
        Self {
            share,
            safety_store,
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

    /// Evaluates an incoming `ThresholdSignRequest` from a remote leader:
    /// 1. Rejects stale epochs (`req_epoch < current_epoch`).
    /// 2. Rejects group public key mismatch.
    /// 3. Verifies `proposed_fsi.last_vote` is bound to exact `(block_id, finality_digest)`.
    /// 4. Enforces independent local `SB-04` strict monotonicity & atomic `fsync` on `safety.dat`.
    /// 5. Signs and returns this cosigner's partial BLS12-381 signature share.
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
    ) -> Result<BlsPartialSignature, String> {
        if req_epoch < current_epoch {
            return Err(format!(
                "stale leader epoch {req_epoch} < local epoch {current_epoch}"
            ));
        }
        if group_public_key != &self.share.group_public_key {
            return Err("group_public_key does not match local threshold BLS share".to_owned());
        }
        let Some(ref last_vote) = proposed_fsi.last_vote else {
            return Err("proposed_fsi missing last_vote block reference".to_owned());
        };
        if last_vote.block_id != block_id || last_vote.finality_digest != finality_digest {
            return Err(
                "proposed_fsi.last_vote does not match requested (block_id, finality_digest)"
                    .to_owned(),
            );
        }

        // HA-04 / SB-04 CRITICAL BARRIER: strictly persist monotonic watermark locally BEFORE
        // touching `secret_share`! Any slot <= prior voted slot or conflicting lock fails closed.
        self.safety_store
            .persist_cosigner_vote_strict(&self.share.group_public_key, proposed_fsi)
            .map_err(|e| format!("cosigner SB-04 safety guard rejected vote: {e}"))?;

        let vote_msg = vote_message_bytes(&finality_digest, strong);
        bls_partial_sign(&self.share, &vote_msg)
            .map_err(|e| format!("partial BLS sign failed: {e}"))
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
