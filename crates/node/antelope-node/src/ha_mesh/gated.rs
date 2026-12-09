//! Signers that re-check the `[ha_mesh]` signing lease immediately before each signature
//! (PRR-067).
//!
//! The writer checks [`HaSigningGate`] once when block production or a finalizer vote starts,
//! but production can run for the whole production budget and a vote waits for local `fsync`
//! and quorum replication. These wrappers check the gate again right before the signature is
//! created, so a lease that expired in the meantime refuses to sign:
//! - [`HaGatedBlockSigner`] wraps the producer's [`BlockSigner`] and refuses with
//!   [`CryptoError::SigningRefused`]. The chain controller signs before it commits the block,
//!   so a refusal aborts production with no state change.
//! - [`HaGatedLocalBlsSigner`] signs Savanna finalizer votes with a local BLS key and refuses
//!   once the lease has expired (after the safety record was persisted and replicated).
//!
//! Residual risk: a process pause between the check and the signature itself is only covered
//! by the lease safety margin.

use std::sync::atomic::{AtomicBool, Ordering};

use antelope_crypto::{BlockSigner, BlsPublicKey, BlsSignature, CryptoError};
use antelope_finality::{
    BlsSecretKey, FinalityError, FinalizerSafetyInfo, FinalizerVoteSigner, SafetyStoreError,
    bls_sign_vote,
};
use antelope_primitives::{BlockHeader, BlockSigningAuthority, Checksum256, WireSignature};

use super::{HaSigningGate, HaSigningKind};

/// Reason carried by [`CryptoError::SigningRefused`] when a block signature is refused.
pub const HA_BLOCK_SIGNING_REFUSED_MSG: &str =
    "ha_mesh signing lease expired before the block signature";
/// Vote refusal of [`HaGatedLocalBlsSigner`] when the lease expired before the signature.
pub(crate) const LOCAL_BLS_LEASE_EXPIRED_MSG: &str =
    "ha_mesh signing lease expired before the finalizer vote signature; refusing vote";

/// [`BlockSigner`] that refuses to sign once the `[ha_mesh]` signing lease is no longer valid.
pub struct HaGatedBlockSigner<'a> {
    inner: &'a dyn BlockSigner,
    gate: &'a HaSigningGate,
    refused: AtomicBool,
}

impl std::fmt::Debug for HaGatedBlockSigner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaGatedBlockSigner")
            .field("refused", &self.refused.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl<'a> HaGatedBlockSigner<'a> {
    /// Wraps `inner`, checking `gate` immediately before every block signature.
    #[must_use]
    pub const fn new(inner: &'a dyn BlockSigner, gate: &'a HaSigningGate) -> Self {
        Self {
            inner,
            gate,
            refused: AtomicBool::new(false),
        }
    }

    /// Whether this signer refused a signature because the lease had expired.
    #[must_use]
    pub fn refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }
}

impl BlockSigner for HaGatedBlockSigner<'_> {
    fn can_satisfy(&self, authority: &BlockSigningAuthority) -> bool {
        self.inner.can_satisfy(authority)
    }

    fn sign_block_id(
        &self,
        block_id: &Checksum256,
        authority: &BlockSigningAuthority,
    ) -> Result<Vec<WireSignature>, CryptoError> {
        if !self.gate.is_signing_allowed_now() {
            self.refused.store(true, Ordering::Release);
            self.gate.record_refusal(HaSigningKind::Block);
            return Err(CryptoError::SigningRefused(
                HA_BLOCK_SIGNING_REFUSED_MSG.to_owned(),
            ));
        }
        self.inner.sign_block_id(block_id, authority)
    }
}

/// Local single-key Savanna finalizer vote signer that re-checks the `[ha_mesh]` lease right
/// before the BLS signature.
#[derive(Clone)]
pub struct HaGatedLocalBlsSigner {
    secret_key: BlsSecretKey,
    gate: HaSigningGate,
}

impl std::fmt::Debug for HaGatedLocalBlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaGatedLocalBlsSigner")
            .field("public_key", &self.secret_key.public_key())
            .finish_non_exhaustive()
    }
}

impl HaGatedLocalBlsSigner {
    /// Signs with `secret_key` only while `gate` allows signing.
    #[must_use]
    pub const fn new(secret_key: BlsSecretKey, gate: HaSigningGate) -> Self {
        Self { secret_key, gate }
    }
}

impl FinalizerVoteSigner for HaGatedLocalBlsSigner {
    fn public_key(&self) -> BlsPublicKey {
        self.secret_key.public_key()
    }

    fn sign_vote(
        &self,
        block_id: Checksum256,
        finality_digest: &Checksum256,
        strong: bool,
        _proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<BlsSignature, FinalityError> {
        if !self.gate.is_signing_allowed_now() {
            self.gate.record_refusal(HaSigningKind::Vote);
            return Err(FinalityError::Safety(SafetyStoreError::Io(
                LOCAL_BLS_LEASE_EXPIRED_MSG.to_owned(),
            )));
        }
        bls_sign_vote(&self.secret_key, finality_digest, strong).map_err(|_| {
            FinalityError::InvalidQcSignature {
                block_num: BlockHeader::num_from_id(&block_id),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use antelope_crypto::{LocalKeyStore, PrivateKey, bls_verify};
    use antelope_finality::BlockRef;
    use antelope_primitives::{BlockSigningAuthorityV0, BlockSlot, KeyWeight, WirePublicKey};

    use super::*;
    use crate::ha_mesh::ManualClock;

    fn authority(pk: WirePublicKey) -> BlockSigningAuthority {
        BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight { key: pk, weight: 1 }],
        })
    }

    #[test]
    fn gated_block_signer_refuses_after_lease_expiry() {
        let clock = ManualClock::new(50_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let sk = PrivateKey::from_k1_bytes([0x31u8; 32]).unwrap();
        let auth = authority(sk.public_key());
        let mut keys = LocalKeyStore::new();
        keys.insert_block_key(sk);
        let block_id = Checksum256::from_bytes([7u8; 32]);

        gate.grant_lease(4, 50_100);
        let signer = HaGatedBlockSigner::new(&keys, &gate);
        assert!(signer.can_satisfy(&auth));
        assert_eq!(signer.sign_block_id(&block_id, &auth).unwrap().len(), 1);
        assert!(!signer.refused());

        // The lease expires while the block is being assembled: the signature is refused with
        // the dedicated core error, even though production started under a valid lease.
        clock.advance(100);
        match signer.sign_block_id(&block_id, &auth) {
            Err(CryptoError::SigningRefused(reason)) => {
                assert_eq!(reason, HA_BLOCK_SIGNING_REFUSED_MSG);
            }
            other => panic!("expected SigningRefused, got {other:?}"),
        }
        assert!(signer.refused());
        assert_eq!(gate.refusal_count(HaSigningKind::Block), 1);
        // A revoked gate refuses as well, and refusal never depends on the wall clock.
        gate.grant_lease(5, u64::MAX);
        gate.revoke();
        assert!(signer.sign_block_id(&block_id, &auth).is_err());
        assert_eq!(gate.refusal_count(HaSigningKind::Block), 2);
    }

    #[test]
    fn gated_local_bls_signer_refuses_after_lease_expiry() {
        let clock = ManualClock::new(80_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let sk = BlsSecretKey::from_seed(&[0x42u8; 32]).unwrap();
        let pk = sk.public_key();
        let signer = HaGatedLocalBlsSigner::new(sk, gate.clone());
        assert_eq!(signer.public_key(), pk);
        let digest = Checksum256::from_bytes([9u8; 32]);
        let block_id = Checksum256::from_bytes([3u8; 32]);
        let br = BlockRef::new(block_id, BlockSlot::new(10), digest, 1, 0);
        let fsi = FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        };

        gate.grant_lease(2, 80_050);
        let sig = signer.sign_vote(block_id, &digest, true, &fsi).unwrap();
        assert!(bls_verify(&pk, digest.as_bytes(), &sig).unwrap());

        clock.advance(50);
        match signer.sign_vote(block_id, &digest, true, &fsi) {
            Err(FinalityError::Safety(SafetyStoreError::Io(msg))) => {
                assert_eq!(msg, LOCAL_BLS_LEASE_EXPIRED_MSG);
            }
            other => panic!("expected the lease refusal, got {other:?}"),
        }
        assert_eq!(gate.refusal_count(HaSigningKind::Vote), 1);
    }
}
