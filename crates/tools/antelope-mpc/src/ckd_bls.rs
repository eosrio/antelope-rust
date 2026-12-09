//! Domain 2: 1-round `t-of-n` threshold BLS12-381 publicly verifiable Confidential Key
//! Derivation (`CKD`) matching NEAR `confidential_key_derivation/protocol_pv.rs` and Antelope
//! Spring's `BLS_PRIMITIVES2` pairing equation.
//!
//! Protocol overview (zero precomputation, 1 online round):
//! 1. Committee holds `t-of-n` shares `msk_i` of master secret `msk` with G2 group public key
//!    `PK = msk · G2 ∈ G2` and public key shares `PK_i = msk_i · G2`.
//! 2. Caller (e.g., a TEE application) samples random ephemeral secret `a ∈ Z_r^*`, derives
//!    `A_g1 = a · G1` and `A_g2 = a · G2` (publicly consistent via `e(A_g1, G2) == e(G1, A_g2)`),
//!    and requests CKD for `app_id = derive_app_id(chain_id, caller, path)`.
//! 3. Let `H_app = H(PK || app_id) ∈ G1`. Each active signer `i ∈ S` samples random `r_i ∈ Z_r^*`
//!    and returns partial ElGamal ciphertext:
//!    - `Y_i = r_i · G1`
//!    - `C_i = r_i · A_g1 + (λ_i · msk_i) · H_app`
//!
//!    Publicly verifiable per signer via:
//!    `e(C_i, -G2) · e(Y_i, A_g2) · e(H_app, λ_i · PK_i) == 1_GT`.
//! 4. Coordinator aggregates `Y = Σ Y_i = r · G1`, `C = Σ C_i = r · A_g1 + msk · H_app`.
//!    Anyone (including an Antelope contract calling `BLS_PRIMITIVES2::bls_pairing`) verifies:
//!    `e(C, -G2) · e(Y, A_g2) · e(H_app, PK) == 1_GT`.
//! 5. Only the caller holding `a` unblinds the confidential derived key:
//!    `s = C - a · Y = msk · H_app ∈ G1`, verifiable via `e(s, -G2) · e(H_app, PK) == 1_GT`.

use std::collections::BTreeMap;
use std::fmt;

use antelope_crypto::{bls_public_key_to_spring_le, bls_signature_to_spring_le};
use bls12_381::{
    G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, Scalar, multi_miller_loop,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::curve::{Bls12381G2, MpcCurve, lagrange_at_zero, validate_signer_set};
use crate::dkg::KeyShare;
use crate::error::{MpcError, MpcResult};
use crate::kdf::ckd_hash_to_g1;

/// Evaluates `Π_k e(P_k, Q_k) == 1_GT` matching Antelope `BLS_PRIMITIVES2::bls_pairing`.
#[must_use]
pub fn bls_pairing_check(pairs: &[(G1Affine, G2Affine)]) -> bool {
    let prepared: Vec<(G1Affine, G2Prepared)> = pairs
        .iter()
        .map(|(p, q)| (*p, G2Prepared::from(*q)))
        .collect();
    let refs: Vec<(&G1Affine, &G2Prepared)> = prepared.iter().map(|(p, q)| (p, q)).collect();
    multi_miller_loop(&refs).final_exponentiation() == Gt::identity()
}

/// Encodes a BLS12-381 `G1` point in Spring's 96-byte uncompressed little-endian affine format
/// used by `BLS_PRIMITIVES2` host intrinsics (`bls_g1_*`, `bls_pairing`).
#[must_use]
pub fn g1_to_spring_le(p: &G1Projective) -> [u8; 96] {
    bls_public_key_to_spring_le(&G1Affine::from(p))
}

/// Encodes a BLS12-381 `G2` point in Spring's 192-byte uncompressed little-endian affine format
/// used by `BLS_PRIMITIVES2` host intrinsics (`bls_g2_*`, `bls_pairing`).
#[must_use]
pub fn g2_to_spring_le(p: &G2Projective) -> [u8; 192] {
    bls_signature_to_spring_le(&G2Affine::from(p))
}

/// Caller's ephemeral public blinding key `(A_g1 = a · G1, A_g2 = a · G2)` for publicly
/// verifiable CKD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CkdPublicBlindingKey {
    /// `A_g1 = a · G1` (48-byte compressed IETF / 96-byte Spring LE).
    pub a_g1: G1Projective,
    /// `A_g2 = a · G2` (96-byte compressed IETF / 192-byte Spring LE) enabling pairing verification.
    pub a_g2: G2Projective,
}

impl CkdPublicBlindingKey {
    /// Verifies `A_g1 != O`, `A_g2 != O`, and `e(A_g1, -G2) · e(G1, A_g2) == 1_GT` (proving both
    /// points share the same discrete log `a`).
    pub fn verify(&self) -> MpcResult<()> {
        let g1_aff = G1Affine::from(self.a_g1);
        let g2_aff = G2Affine::from(self.a_g2);
        if bool::from(g1_aff.is_identity()) || bool::from(g2_aff.is_identity()) {
            return Err(MpcError::Verification(
                "CKD caller blinding key cannot be identity".into(),
            ));
        }
        let ok = bls_pairing_check(&[
            (g1_aff, -G2Affine::generator()),
            (G1Affine::generator(), g2_aff),
        ]);
        if !ok {
            return Err(MpcError::Verification(
                "CKD caller blinding key failed pairing consistency e(A_g1, G2) == e(G1, A_g2)"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The `payload_hash` a Domain 2 `mpc.signer::sign` request must carry so the finalized
    /// on-chain request commits to exactly this blinding key:
    /// `SHA-256(CKD_REQUEST_BINDING_DST || compressed(A_g1) || compressed(A_g2))`.
    ///
    /// The caller authorizes the `sign` action, so only the requester can choose which blinding
    /// key the committee encrypts its derived key to; anyone replaying the public action proof
    /// with their own key is rejected by [`Self::verify_request_binding`].
    #[must_use]
    pub fn request_payload_hash(&self) -> [u8; 32] {
        let mut h = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut h, CKD_REQUEST_BINDING_DST);
        sha2::Digest::update(&mut h, G1Affine::from(self.a_g1).to_compressed());
        sha2::Digest::update(&mut h, G2Affine::from(self.a_g2).to_compressed());
        sha2::Digest::finalize(h).into()
    }

    /// Fails unless `payload_hash` (from a verified on-chain request) commits to this key.
    pub fn verify_request_binding(&self, payload_hash: &[u8; 32]) -> MpcResult<()> {
        if self.request_payload_hash() != *payload_hash {
            return Err(MpcError::Verification(
                "CKD blinding key is not bound to the on-chain request: payload_hash must be \
                 SHA-256(\"antelope-mpc/ckd-request-binding/v1\" || A_g1 || A_g2) of the supplied \
                 (compressed) blinding key"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Domain separator for [`CkdPublicBlindingKey::request_payload_hash`].
pub const CKD_REQUEST_BINDING_DST: &[u8] = b"antelope-mpc/ckd-request-binding/v1";

/// Caller's ephemeral secret + public blinding keypair (secret zeroed on `Drop`).
pub struct CkdEphemeralKeypair {
    secret: Scalar,
    /// Public blinding key shared with the MPC committee and on-chain verifier.
    pub public: CkdPublicBlindingKey,
}

impl Drop for CkdEphemeralKeypair {
    fn drop(&mut self) {
        Bls12381G2::zeroize_scalar(&mut self.secret);
    }
}

impl fmt::Debug for CkdEphemeralKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CkdEphemeralKeypair")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl CkdEphemeralKeypair {
    /// Samples a fresh ephemeral blinding keypair `(a, a·G1, a·G2)`.
    pub fn generate() -> MpcResult<Self> {
        let secret = Bls12381G2::random_nonzero_scalar()?;
        let public = CkdPublicBlindingKey {
            a_g1: G1Projective::generator() * secret,
            a_g2: G2Projective::generator() * secret,
        };
        Ok(Self { secret, public })
    }

    /// Unblinds a verified [`CkdEncryptedOutput`] via `s = C - a · Y`, verifies
    /// `e(s, G2) == e(H(PK || app_id), PK)`, and returns the confidential derived G1 element +
    /// 32-byte SHA3-256 symmetric key material.
    pub fn decrypt_and_verify(
        &self,
        root_pk: &G2Projective,
        app_id: &[u8; 32],
        output: &CkdEncryptedOutput,
    ) -> MpcResult<CkdDerivedKey> {
        output.verify_publicly(root_pk, app_id, &self.public)?;
        let s = output.big_c - output.big_y * self.secret;
        let h_app = ckd_hash_to_g1(root_pk, app_id);
        let ok = bls_pairing_check(&[
            (G1Affine::from(s), -G2Affine::generator()),
            (G1Affine::from(h_app), G2Affine::from(*root_pk)),
        ]);
        if !ok {
            return Err(MpcError::Verification(
                "unblinded CKD key failed BLS pairing verification".into(),
            ));
        }
        let compressed = G1Affine::from(s).to_compressed();
        let symmetric_key: [u8; 32] = Sha3_256::digest(compressed).into();
        Ok(CkdDerivedKey {
            point: s,
            compressed_g1: compressed,
            symmetric_key,
        })
    }
}

/// Unblinded confidential key recovered exclusively by the requesting TEE caller.
#[derive(Clone, PartialEq, Eq)]
pub struct CkdDerivedKey {
    /// Deterministic threshold BLS signature `s = msk · H(PK || app_id) ∈ G1`.
    pub point: G1Projective,
    /// 48-byte IETF compressed G1 encoding of `s`.
    pub compressed_g1: [u8; 48],
    /// 32-byte `SHA3-256(compressed_g1)` ready for symmetric/AEAD key derivation.
    pub symmetric_key: [u8; 32],
}

impl Drop for CkdDerivedKey {
    fn drop(&mut self) {
        self.point = G1Projective::identity();
        self.compressed_g1.zeroize();
        self.symmetric_key.zeroize();
    }
}

impl fmt::Debug for CkdDerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CkdDerivedKey")
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Single-round partial blinded CKD share emitted by MPC participant `i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CkdPartialResponse {
    /// Signer participant ID.
    pub participant_id: u16,
    /// `Y_i = r_i · G1`.
    pub big_y_i: G1Projective,
    /// `C_i = r_i · A_g1 + (λ_i · msk_i) · H(PK || app_id)`.
    pub big_c_i: G1Projective,
}

/// Combined publicly verifiable blinded CKD ciphertext `(Y, C)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CkdEncryptedOutput {
    /// `Y = Σ Y_i = r · G1`.
    pub big_y: G1Projective,
    /// `C = Σ C_i = r · A_g1 + msk · H(PK || app_id)`.
    pub big_c: G1Projective,
}

/// JSON/wire-friendly representation of [`CkdEncryptedOutput`] carrying both IETF compressed and
/// Antelope `BLS_PRIMITIVES2` uncompressed little-endian encodings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CkdWireOutput {
    /// 48-byte IETF compressed `Y` (hex).
    pub big_y_compressed_hex: String,
    /// 48-byte IETF compressed `C` (hex).
    pub big_c_compressed_hex: String,
    /// 96-byte Spring `BLS_PRIMITIVES2` LE affine `Y` (hex).
    pub big_y_spring_le_hex: String,
    /// 96-byte Spring `BLS_PRIMITIVES2` LE affine `C` (hex).
    pub big_c_spring_le_hex: String,
}

impl CkdEncryptedOutput {
    /// Publicly verifies `(Y, C)` using the exact 3-pair `BLS_PRIMITIVES2` pairing equation:
    /// `e(C, -G2) · e(Y, A_g2) · e(H(PK || app_id), PK) == 1_GT`.
    pub fn verify_publicly(
        &self,
        root_pk: &G2Projective,
        app_id: &[u8; 32],
        caller_key: &CkdPublicBlindingKey,
    ) -> MpcResult<()> {
        caller_key.verify()?;
        let h_app = ckd_hash_to_g1(root_pk, app_id);
        let ok = bls_pairing_check(&[
            (G1Affine::from(self.big_c), -G2Affine::generator()),
            (G1Affine::from(self.big_y), G2Affine::from(caller_key.a_g2)),
            (G1Affine::from(h_app), G2Affine::from(*root_pk)),
        ]);
        if !ok {
            return Err(MpcError::Verification(
                "publicly verifiable CKD pairing check failed".into(),
            ));
        }
        Ok(())
    }

    /// Exports both IETF compressed and Antelope `BLS_PRIMITIVES2` Spring LE wire encodings.
    #[must_use]
    pub fn to_wire(&self) -> CkdWireOutput {
        CkdWireOutput {
            big_y_compressed_hex: hex::encode(G1Affine::from(self.big_y).to_compressed()),
            big_c_compressed_hex: hex::encode(G1Affine::from(self.big_c).to_compressed()),
            big_y_spring_le_hex: hex::encode(g1_to_spring_le(&self.big_y)),
            big_c_spring_le_hex: hex::encode(g1_to_spring_le(&self.big_c)),
        }
    }
}

/// 1-round CKD partial evaluation by participant `key_share.participant_id`.
pub fn ckd_partial_eval(
    key_share: &KeyShare<Bls12381G2>,
    signers: &[u16],
    app_id: &[u8; 32],
    caller_key: &CkdPublicBlindingKey,
) -> MpcResult<CkdPartialResponse> {
    validate_signer_set(signers, key_share.threshold, &key_share.participants)?;
    if !signers.contains(&key_share.participant_id) {
        return Err(MpcError::InvalidParameters(format!(
            "participant {} not in signer set {signers:?}",
            key_share.participant_id
        )));
    }
    caller_key.verify()?;

    let h_app = ckd_hash_to_g1(&key_share.group_public_key, app_id);
    let lambda_i = lagrange_at_zero::<Bls12381G2>(key_share.participant_id, signers)?;
    let mut r_i = Bls12381G2::random_nonzero_scalar()?;
    let big_y_i = G1Projective::generator() * r_i;
    let big_c_i = caller_key.a_g1 * r_i + h_app * (lambda_i * key_share.secret_share());
    Bls12381G2::zeroize_scalar(&mut r_i);

    Ok(CkdPartialResponse {
        participant_id: key_share.participant_id,
        big_y_i,
        big_c_i,
    })
}

/// Publicly verifies every participant's partial CKD share via pairing, aggregates `(Y, C)`,
/// and fail-closed verifies the combined output.
#[allow(clippy::too_many_arguments)]
pub fn ckd_combine_and_verify(
    root_pk: &G2Projective,
    public_key_shares: &BTreeMap<u16, G2Projective>,
    threshold: u16,
    participants: &[u16],
    signers: &[u16],
    app_id: &[u8; 32],
    caller_key: &CkdPublicBlindingKey,
    partials: &[CkdPartialResponse],
) -> MpcResult<CkdEncryptedOutput> {
    validate_signer_set(signers, threshold, participants)?;
    caller_key.verify()?;
    if partials.len() != signers.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} CKD partial responses, got {}",
            signers.len(),
            partials.len()
        )));
    }

    let h_app = ckd_hash_to_g1(root_pk, app_id);
    let h_app_aff = G1Affine::from(h_app);
    let neg_g2 = -G2Affine::generator();
    let a_g2_aff = G2Affine::from(caller_key.a_g2);

    let mut seen = BTreeMap::new();
    let mut big_y = G1Projective::identity();
    let mut big_c = G1Projective::identity();

    for p in partials {
        let id = p.participant_id;
        if !signers.contains(&id) {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "CKD partial from non-selected signer".into(),
            });
        }
        if seen.insert(id, ()).is_some() {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "duplicate CKD partial response".into(),
            });
        }
        let pk_i = public_key_shares.get(&id).ok_or_else(|| {
            MpcError::InvalidParameters(format!("missing BLS public key share for {id}"))
        })?;
        let lambda_i = lagrange_at_zero::<Bls12381G2>(id, signers)?;
        let weighted_pk_i = G2Affine::from(*pk_i * lambda_i);
        let ok = bls_pairing_check(&[
            (G1Affine::from(p.big_c_i), neg_g2),
            (G1Affine::from(p.big_y_i), a_g2_aff),
            (h_app_aff, weighted_pk_i),
        ]);
        if !ok {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "CKD partial failed pairing verification".into(),
            });
        }
        big_y += p.big_y_i;
        big_c += p.big_c_i;
    }

    let out = CkdEncryptedOutput { big_y, big_c };
    out.verify_publicly(root_pk, app_id, caller_key)?;
    Ok(out)
}

/// Convenience helper running the full 1-round threshold CKD protocol for `signers`.
pub fn run_threshold_ckd(
    key_shares: &BTreeMap<u16, KeyShare<Bls12381G2>>,
    signers: &[u16],
    app_id: &[u8; 32],
    caller_key: &CkdPublicBlindingKey,
) -> MpcResult<CkdEncryptedOutput> {
    if signers.is_empty() {
        return Err(MpcError::InvalidParameters("empty signer set".into()));
    }
    let first = key_shares
        .get(&signers[0])
        .ok_or_else(|| MpcError::InvalidParameters("missing BLS key share".into()))?;
    let mut partials = Vec::with_capacity(signers.len());
    for &id in signers {
        let ks = key_shares
            .get(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing BLS key share {id}")))?;
        partials.push(ckd_partial_eval(ks, signers, app_id, caller_key)?);
    }
    ckd_combine_and_verify(
        &first.group_public_key,
        &first.public_key_shares,
        first.threshold,
        &first.participants,
        signers,
        app_id,
        caller_key,
        &partials,
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::{Checksum256, Name};

    use super::*;
    use crate::dkg::{proactive_refresh, run_pedersen_dkg};
    use crate::kdf::derive_app_id;

    #[test]
    fn ckd_derives_identical_deterministic_key_across_subsets_and_refresh_and_rejects_cheating() {
        let participants = [1u16, 2, 3];
        let shares = run_pedersen_dkg::<Bls12381G2>(2, &participants, 0).unwrap();
        let map: BTreeMap<u16, _> = shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();
        let root_pk = shares[0].group_public_key;

        let app_id = derive_app_id(
            &Checksum256([0x77; 32]),
            Name::from_str("teeapp").unwrap(),
            "enclave/v1",
        );

        let eph1 = CkdEphemeralKeypair::generate().unwrap();
        let enc1 = run_threshold_ckd(&map, &[1, 2], &app_id, &eph1.public).unwrap();
        let key1 = eph1.decrypt_and_verify(&root_pk, &app_id, &enc1).unwrap();

        // Different signer subset + different ephemeral keypair recovers the EXACT same derived key.
        let eph2 = CkdEphemeralKeypair::generate().unwrap();
        let enc2 = run_threshold_ckd(&map, &[2, 3], &app_id, &eph2.public).unwrap();
        let key2 = eph2.decrypt_and_verify(&root_pk, &app_id, &enc2).unwrap();
        assert_eq!(key1.symmetric_key, key2.symmetric_key);
        assert_eq!(key1.compressed_g1, key2.compressed_g1);
        // Ciphertexts themselves are freshly randomized.
        assert_ne!(enc1.big_y, enc2.big_y);
        assert_ne!(enc1.big_c, enc2.big_c);

        // Wrong caller ephemeral key fails to unblind!
        assert!(eph1.decrypt_and_verify(&root_pk, &app_id, &enc2).is_err());

        // After proactive refresh, same derived key is recovered.
        let refreshed = proactive_refresh(&shares, 2).unwrap();
        let ref_map: BTreeMap<u16, _> = refreshed
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        let eph3 = CkdEphemeralKeypair::generate().unwrap();
        let enc3 = run_threshold_ckd(&ref_map, &[1, 3], &app_id, &eph3.public).unwrap();
        let key3 = eph3.decrypt_and_verify(&root_pk, &app_id, &enc3).unwrap();
        assert_eq!(key1.symmetric_key, key3.symmetric_key);

        // Tampered partial share is blamed on participant 2.
        let p1 = ckd_partial_eval(&map[&1], &[1, 2], &app_id, &eph1.public).unwrap();
        let mut p2 = ckd_partial_eval(&map[&2], &[1, 2], &app_id, &eph1.public).unwrap();
        p2.big_c_i += G1Projective::generator();
        let err = ckd_combine_and_verify(
            &root_pk,
            &shares[0].public_key_shares,
            2,
            &participants,
            &[1, 2],
            &app_id,
            &eph1.public,
            &[p1, p2],
        )
        .unwrap_err();
        assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));
    }

    #[test]
    fn prr017_request_binding_commits_to_the_exact_blinding_key() {
        let victim = CkdEphemeralKeypair::generate().unwrap();
        let attacker = CkdEphemeralKeypair::generate().unwrap();
        let bound = victim.public.request_payload_hash();
        assert_eq!(bound, victim.public.request_payload_hash(), "deterministic");
        assert!(victim.public.verify_request_binding(&bound).is_ok());
        // A front-runner replaying the victim's finalized request with its own key is refused.
        assert!(attacker.public.verify_request_binding(&bound).is_err());
        // Mixing halves of two keys does not match either binding.
        let mixed = CkdPublicBlindingKey {
            a_g1: victim.public.a_g1,
            a_g2: attacker.public.a_g2,
        };
        assert!(mixed.verify_request_binding(&bound).is_err());
        // An arbitrary payload_hash (no commitment to any key) never binds.
        assert!(victim.public.verify_request_binding(&[0xbb; 32]).is_err());
    }
}
