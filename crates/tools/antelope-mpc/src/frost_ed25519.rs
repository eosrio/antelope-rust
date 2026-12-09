//! Domain 1: RFC 9591 `FROST(Ed25519, SHA-512)` 2-round `t-of-n` threshold Ed25519 signing
//! with additive key derivation.
//!
//! Produces standard 64-byte RFC 8032 Ed25519 signatures verified directly by both
//! `ed25519-dalek` (`verify_strict`) and `antelope_crypto::verify_ed25519`.
//!
//! Follows RFC 9591 Section 6.1 ciphersuite `FROST-ED25519-SHA512-v1`:
//! - `H1(m) = SHA-512("FROST-ED25519-SHA512-v1" || "rho"   || m) mod L`
//! - `H2(m) = SHA-512(m) mod L` (unprefixed RFC 8032 challenge)
//! - `H3(m) = SHA-512("FROST-ED25519-SHA512-v1" || "nonce" || m) mod L`
//! - `H4(m) = SHA-512("FROST-ED25519-SHA512-v1" || "msg"   || m)`
//! - `H5(m) = SHA-512("FROST-ED25519-SHA512-v1" || "com"   || m)`

use std::collections::BTreeMap;
use std::fmt;

use antelope_crypto::verify_ed25519;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::curve::{Ed25519, MpcCurve, lagrange_at_zero, validate_signer_set};
use crate::dkg::KeyShare;
use crate::error::{MpcError, MpcResult};
use crate::kdf::{derive_ed25519_child_pk, ed25519_tweak_scalar};

/// RFC 9591 §6.1 ciphersuite context string for `FROST(Ed25519, SHA-512)`.
pub const FROST_CONTEXT: &[u8] = b"FROST-ED25519-SHA512-v1";

fn hash_to_scalar_prefixed(tag: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    h.update(FROST_CONTEXT);
    h.update(tag);
    for p in parts {
        h.update(p);
    }
    let out: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&out)
}

fn h1(parts: &[&[u8]]) -> Scalar {
    hash_to_scalar_prefixed(b"rho", parts)
}

fn h2(r_bytes: &[u8; 32], pk_bytes: &[u8; 32], message: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r_bytes);
    h.update(pk_bytes);
    h.update(message);
    let out: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&out)
}

fn h3(random_bytes: &[u8; 32], secret_bytes: &[u8; 32]) -> Scalar {
    hash_to_scalar_prefixed(b"nonce", &[random_bytes, secret_bytes])
}

fn h4(message: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(FROST_CONTEXT);
    h.update(b"msg");
    h.update(message);
    h.finalize().into()
}

fn h5(encoded_commitment_list: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(FROST_CONTEXT);
    h.update(b"com");
    h.update(encoded_commitment_list);
    h.finalize().into()
}

fn id_scalar_bytes(id: u16) -> [u8; 32] {
    Scalar::from(u64::from(id)).to_bytes()
}

/// Round 1 public nonce commitments broadcast by a FROST signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrostRound1Commitment {
    /// Signer participant ID (`1..=n`).
    pub participant_id: u16,
    /// Hiding commitment `D_i = d_i * B`.
    pub hiding: EdwardsPoint,
    /// Binding commitment `E_i = e_i * B`.
    pub binding: EdwardsPoint,
}

/// Single-use secret nonce state kept by a FROST signer between Round 1 and Round 2.
///
/// Consumed **by value** in [`frost_round2_sign_share`] and zeroed on `Drop` so a nonce pair
/// `(d_i, e_i)` can never be reused across two signing sessions.
pub struct FrostNonceState {
    participant_id: u16,
    hiding_nonce: Scalar,
    binding_nonce: Scalar,
    commitment: FrostRound1Commitment,
}

impl Drop for FrostNonceState {
    fn drop(&mut self) {
        self.hiding_nonce.zeroize();
        self.binding_nonce.zeroize();
    }
}

impl fmt::Debug for FrostNonceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrostNonceState")
            .field("participant_id", &self.participant_id)
            .field("nonces", &"<redacted>")
            .finish()
    }
}

/// Round 2 signature share `z_i` produced by a FROST signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrostSignatureShare {
    /// Signer participant ID (`1..=n`).
    pub participant_id: u16,
    /// Signature share `z_i = d_i + e_i · ρ_i + λ_i · (s_i + ε) · c`.
    pub z_share: Scalar,
}

/// Standard 64-byte RFC 8032 Ed25519 signature (`R(32) || z(32)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostEd25519Signature {
    /// Raw 64-byte RFC 8032 signature (`R || z`).
    pub bytes: Vec<u8>,
}

impl FrostEd25519Signature {
    /// Returns the fixed 64-byte signature array.
    pub fn to_array(&self) -> MpcResult<[u8; 64]> {
        self.bytes
            .as_slice()
            .try_into()
            .map_err(|_| MpcError::Encoding("Ed25519 signature must be 64 bytes".into()))
    }

    /// Verifies against `derived_pk_bytes` using BOTH `ed25519-dalek` (`verify_strict`) and
    /// `antelope_crypto::verify_ed25519`.
    pub fn verify_against(&self, derived_pk_bytes: &[u8; 32], message: &[u8]) -> MpcResult<()> {
        let sig_arr = self.to_array()?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(derived_pk_bytes)
            .map_err(|e| MpcError::Verification(format!("ed25519-dalek invalid pubkey: {e}")))?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig).map_err(|e| {
            MpcError::Verification(format!("ed25519-dalek verify_strict failed: {e}"))
        })?;

        let ok = verify_ed25519(derived_pk_bytes, message, &sig_arr)
            .map_err(|e| MpcError::Verification(format!("antelope_crypto verify_ed25519: {e}")))?;
        if !ok {
            return Err(MpcError::Verification(
                "antelope_crypto::verify_ed25519 returned false".into(),
            ));
        }
        Ok(())
    }
}

fn validate_and_sort_commitments(
    commitments: &[FrostRound1Commitment],
    threshold: u16,
    participants: &[u16],
) -> MpcResult<(Vec<FrostRound1Commitment>, Vec<u16>)> {
    let mut sorted = commitments.to_vec();
    sorted.sort_by_key(|c| c.participant_id);
    let ids: Vec<u16> = sorted.iter().map(|c| c.participant_id).collect();
    validate_signer_set(&ids, threshold, participants)?;
    for c in &sorted {
        if c.hiding == EdwardsPoint::identity()
            || c.binding == EdwardsPoint::identity()
            || !c.hiding.is_torsion_free()
            || !c.binding.is_torsion_free()
        {
            return Err(MpcError::Misbehavior {
                participant: c.participant_id,
                reason: "invalid or small-order FROST nonce commitment".into(),
            });
        }
    }
    Ok((sorted, ids))
}

fn encode_commitment_list(sorted: &[FrostRound1Commitment]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sorted.len() * 96);
    for c in sorted {
        out.extend_from_slice(&id_scalar_bytes(c.participant_id));
        out.extend_from_slice(c.hiding.compress().as_bytes());
        out.extend_from_slice(c.binding.compress().as_bytes());
    }
    out
}

fn compute_binding_factors_and_group_commitment(
    derived_pk: &EdwardsPoint,
    message: &[u8],
    sorted_commitments: &[FrostRound1Commitment],
) -> (BTreeMap<u16, Scalar>, EdwardsPoint, Scalar) {
    let pk_bytes = derived_pk.compress().to_bytes();
    let msg_hash = h4(message);
    let com_hash = h5(&encode_commitment_list(sorted_commitments));

    let mut rhos = BTreeMap::new();
    let mut group_r = EdwardsPoint::identity();
    for c in sorted_commitments {
        let id_bytes = id_scalar_bytes(c.participant_id);
        let rho = h1(&[&pk_bytes, &msg_hash, &com_hash, &id_bytes]);
        group_r += c.hiding + c.binding * rho;
        rhos.insert(c.participant_id, rho);
    }
    let challenge = h2(group_r.compress().as_bytes(), &pk_bytes, message);
    (rhos, group_r, challenge)
}

/// FROST Round 1: generates a fresh single-use `(hiding, binding)` nonce pair via RFC 9591 `H3`.
pub fn frost_round1_commit(
    key_share: &KeyShare<Ed25519>,
) -> MpcResult<(FrostNonceState, FrostRound1Commitment)> {
    let mut sk_bytes = key_share.secret_share().to_bytes();
    let mut rnd_d = [0u8; 32];
    let mut rnd_e = [0u8; 32];
    getrandom::fill(&mut rnd_d).map_err(|e| MpcError::Rng(e.to_string()))?;
    getrandom::fill(&mut rnd_e).map_err(|e| MpcError::Rng(e.to_string()))?;

    let d_i = h3(&rnd_d, &sk_bytes);
    let e_i = h3(&rnd_e, &sk_bytes);
    sk_bytes.zeroize();
    rnd_d.zeroize();
    rnd_e.zeroize();
    if d_i == Scalar::ZERO || e_i == Scalar::ZERO {
        return Err(MpcError::Protocol(
            "degenerate zero FROST nonce; retry".into(),
        ));
    }
    let commitment = FrostRound1Commitment {
        participant_id: key_share.participant_id,
        hiding: Ed25519::mul_base(&d_i),
        binding: Ed25519::mul_base(&e_i),
    };
    let state = FrostNonceState {
        participant_id: key_share.participant_id,
        hiding_nonce: d_i,
        binding_nonce: e_i,
        commitment: commitment.clone(),
    };
    Ok((state, commitment))
}

/// FROST Round 2: produces signer's share `z_i` for `(message, tweak)` consuming `nonce_state`.
pub fn frost_round2_sign_share(
    key_share: &KeyShare<Ed25519>,
    nonce_state: FrostNonceState,
    commitments: &[FrostRound1Commitment],
    message: &[u8],
    tweak: &[u8; 32],
) -> MpcResult<FrostSignatureShare> {
    if nonce_state.participant_id != key_share.participant_id {
        return Err(MpcError::InvalidParameters(
            "FROST nonce state belongs to a different participant".into(),
        ));
    }
    let (sorted, ids) =
        validate_and_sort_commitments(commitments, key_share.threshold, &key_share.participants)?;
    let own_com = sorted
        .iter()
        .find(|c| c.participant_id == key_share.participant_id)
        .ok_or_else(|| MpcError::InvalidParameters("signer missing from commitment list".into()))?;
    if own_com != &nonce_state.commitment {
        return Err(MpcError::Protocol(
            "signer's commitment in list does not match local nonce state".into(),
        ));
    }

    let eps = ed25519_tweak_scalar(tweak);
    let derived_pk = derive_ed25519_child_pk(&key_share.group_public_key, tweak);
    let (rhos, _group_r, challenge) =
        compute_binding_factors_and_group_commitment(&derived_pk, message, &sorted);
    let rho_i = rhos[&key_share.participant_id];
    let lambda_i = lagrange_at_zero::<Ed25519>(key_share.participant_id, &ids)?;

    let z_i = nonce_state.hiding_nonce
        + nonce_state.binding_nonce * rho_i
        + lambda_i * (key_share.secret_share() + eps) * challenge;
    Ok(FrostSignatureShare {
        participant_id: key_share.participant_id,
        z_share: z_i,
    })
}

/// Verifies every individual FROST signature share against `Y'_i = Y_i + ε·B` (RFC 9591 §5.3),
/// aggregates `(R, Σ z_i)`, and fail-closed verifies against `ed25519-dalek` + `antelope-crypto`.
#[allow(clippy::too_many_arguments)]
pub fn frost_aggregate_and_verify(
    root_pk: &EdwardsPoint,
    public_key_shares: &BTreeMap<u16, EdwardsPoint>,
    threshold: u16,
    participants: &[u16],
    commitments: &[FrostRound1Commitment],
    shares: &[FrostSignatureShare],
    message: &[u8],
    tweak: &[u8; 32],
) -> MpcResult<FrostEd25519Signature> {
    let (sorted, ids) = validate_and_sort_commitments(commitments, threshold, participants)?;
    if shares.len() != sorted.len() {
        return Err(MpcError::Protocol(format!(
            "expected {} FROST signature shares, got {}",
            sorted.len(),
            shares.len()
        )));
    }

    let eps = ed25519_tweak_scalar(tweak);
    let eps_point = Ed25519::mul_base(&eps);
    let derived_pk = derive_ed25519_child_pk(root_pk, tweak);
    let (rhos, group_r, challenge) =
        compute_binding_factors_and_group_commitment(&derived_pk, message, &sorted);

    let com_map: BTreeMap<u16, &FrostRound1Commitment> =
        sorted.iter().map(|c| (c.participant_id, c)).collect();

    let mut seen = BTreeMap::new();
    let mut z_total = Scalar::ZERO;
    for sh in shares {
        let id = sh.participant_id;
        let com = com_map.get(&id).ok_or(MpcError::Misbehavior {
            participant: id,
            reason: "signature share from non-committed participant".into(),
        })?;
        if seen.insert(id, ()).is_some() {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "duplicate FROST signature share".into(),
            });
        }
        let pk_i = public_key_shares.get(&id).ok_or_else(|| {
            MpcError::InvalidParameters(format!("missing public key share for {id}"))
        })?;
        let rho_i = rhos[&id];
        let lambda_i = lagrange_at_zero::<Ed25519>(id, &ids)?;
        let r_i = com.hiding + com.binding * rho_i;
        let tweaked_pk_i = *pk_i + eps_point;
        // RFC 9591 per-share verification: z_i * B == R_i + (c * λ_i) * Y'_i.
        if Ed25519::mul_base(&sh.z_share) != r_i + tweaked_pk_i * (challenge * lambda_i) {
            return Err(MpcError::Misbehavior {
                participant: id,
                reason: "invalid FROST signature share".into(),
            });
        }
        z_total += sh.z_share;
    }

    let mut sig_bytes = Vec::with_capacity(64);
    sig_bytes.extend_from_slice(group_r.compress().as_bytes());
    sig_bytes.extend_from_slice(&z_total.to_bytes());
    let sig = FrostEd25519Signature { bytes: sig_bytes };

    let derived_pk_bytes = derived_pk.compress().to_bytes();
    sig.verify_against(&derived_pk_bytes, message)?;
    Ok(sig)
}

/// Convenience helper running the full 2-round RFC 9591 FROST Ed25519 signing ceremony.
pub fn sign_frost_ed25519(
    key_shares: &BTreeMap<u16, KeyShare<Ed25519>>,
    signers: &[u16],
    message: &[u8],
    tweak: &[u8; 32],
) -> MpcResult<FrostEd25519Signature> {
    if signers.is_empty() {
        return Err(MpcError::InvalidParameters("empty signer set".into()));
    }
    let first = key_shares
        .get(&signers[0])
        .ok_or_else(|| MpcError::InvalidParameters("missing key share".into()))?;

    let mut states = Vec::with_capacity(signers.len());
    let mut commitments = Vec::with_capacity(signers.len());
    for &id in signers {
        let ks = key_shares
            .get(&id)
            .ok_or_else(|| MpcError::InvalidParameters(format!("missing key share {id}")))?;
        let (st, com) = frost_round1_commit(ks)?;
        states.push((id, st));
        commitments.push(com);
    }

    let mut sig_shares = Vec::with_capacity(signers.len());
    for (id, st) in states {
        let ks = &key_shares[&id];
        sig_shares.push(frost_round2_sign_share(
            ks,
            st,
            &commitments,
            message,
            tweak,
        )?);
    }

    frost_aggregate_and_verify(
        &first.group_public_key,
        &first.public_key_shares,
        first.threshold,
        &first.participants,
        &commitments,
        &sig_shares,
        message,
        tweak,
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::{Checksum256, Name};

    use super::*;
    use crate::dkg::{proactive_refresh, run_pedersen_dkg};
    use crate::kdf::derive_tweak;

    #[test]
    fn frost_ed25519_signs_and_verifies_across_all_2of3_subsets_and_detects_cheating() {
        let participants = [1u16, 2, 3];
        let shares = run_pedersen_dkg::<Ed25519>(2, &participants, 0).unwrap();
        let map: BTreeMap<u16, _> = shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();

        let tweak = derive_tweak(
            &Checksum256([0x11; 32]),
            Name::from_str("bob").unwrap(),
            "sol/0",
        );
        let msg = b"solana transfer signed by antelope mpc";

        for subset in [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]] {
            let sig = sign_frost_ed25519(&map, subset, msg, &tweak).unwrap();
            let derived_pk = derive_ed25519_child_pk(&shares[0].group_public_key, &tweak)
                .compress()
                .to_bytes();
            sig.verify_against(&derived_pk, msg).unwrap();
        }

        // Cheating participant in Round 2 is blamed explicitly by participant ID.
        let (st1, c1) = frost_round1_commit(&map[&1]).unwrap();
        let (st2, c2) = frost_round1_commit(&map[&2]).unwrap();
        let coms = vec![c1, c2];
        let s1 = frost_round2_sign_share(&map[&1], st1, &coms, msg, &tweak).unwrap();
        let mut s2 = frost_round2_sign_share(&map[&2], st2, &coms, msg, &tweak).unwrap();
        s2.z_share += Scalar::ONE;
        let err = frost_aggregate_and_verify(
            &shares[0].group_public_key,
            &shares[0].public_key_shares,
            2,
            &participants,
            &coms,
            &[s1, s2],
            msg,
            &tweak,
        )
        .unwrap_err();
        assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));

        // Proactive refresh preserves derived public key.
        let refreshed = proactive_refresh(&shares, 2).unwrap();
        let ref_map: BTreeMap<u16, _> = refreshed
            .into_iter()
            .map(|s| (s.participant_id, s))
            .collect();
        let sig = sign_frost_ed25519(&ref_map, &[1, 3], msg, &tweak).unwrap();
        let derived_pk = derive_ed25519_child_pk(&shares[0].group_public_key, &tweak)
            .compress()
            .to_bytes();
        sig.verify_against(&derived_pk, msg).unwrap();
    }
}
