//! Spring-exact BLS12-381 cryptography (`AntelopeIO/bls12-381` + `fc::crypto::blslib`).
//!
//! Verified verbatim against Spring `e6a99f68b` and `AntelopeIO/bls12-381/src/{signatures,g,fp}.cpp`:
//! - **Signing DST:** `"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"` (NOTE: `_NUL_`, not `_POP_`).
//! - **Proof-of-Possession DST:** `"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"` over the
//!   **96-byte uncompressed LE affine** public key bytes.
//! - **G1 public key encoding (96 bytes):** `x_le (48B) || y_le (48B)` (non-Montgomery affine).
//! - **G2 signature encoding (192 bytes):** `x.c0_le (48B) || x.c1_le (48B) || y.c0_le (48B) || y.c1_le (48B)`.
//! - **String format (`PUB_BLS_` / `SIG_BLS_` / `PVT_BLS_`):**
//!   `prefix || base64url(raw_bytes || ripemd160(raw_bytes)[0..4])`.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use antelope_primitives::Checksum256;
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{
    G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, Scalar, multi_miller_loop,
};
use ripemd::{Digest as RipemdDigest, Ripemd160};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::base64url;
use crate::keys::{BLS_PUBLIC_KEY_LEN, BLS_SIGNATURE_LEN, BlsPublicKey, BlsSignature, CryptoError};
use crate::merkle::savanna_weak_digest;

/// Exact Spring BLS signing Domain Separation Tag (`AntelopeIO/bls12-381/src/signatures.cpp:11`).
pub const SPRING_BLS_SIG_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// Exact Spring BLS Proof-of-Possession Domain Separation Tag (`AntelopeIO/bls12-381/src/signatures.cpp:12`).
pub const SPRING_BLS_POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// String prefix for Spring BLS public keys.
pub const BLS_PUBLIC_KEY_PREFIX: &str = "PUB_BLS_";

/// String prefix for Spring BLS signatures.
pub const BLS_SIGNATURE_PREFIX: &str = "SIG_BLS_";

/// String prefix for Spring BLS private keys.
pub const BLS_PRIVATE_KEY_PREFIX: &str = "PVT_BLS_";

const BLS_SECRET_KEY_LEN: usize = 32;

/// Cached negated BLS12-381 G1 generator (`-G1Affine::generator()`), reused across all pairing
/// verifications without recomputing point negation per vote or QC.
static NEG_G1_GENERATOR: LazyLock<G1Affine> = LazyLock::new(|| -G1Affine::generator());

/// Pre-hashed and Miller-loop-prepared BLS12-381 G2 message point under [`SPRING_BLS_SIG_DST`].
///
/// Enables vote aggregators verifying multiple finalizer votes over the same finality digest
/// to run `hash_to_g2` and `G2Prepared::from` once per digest rather than per vote, with
/// bit-for-bit identical semantics to [`bls_verify`].
#[derive(Debug, Clone)]
pub struct PreparedBlsMessage {
    prepared: Option<G2Prepared>,
}

impl PreparedBlsMessage {
    /// Hashes `message` onto G2 using [`SPRING_BLS_SIG_DST`] and prepares Miller-loop lines.
    #[must_use]
    pub fn new(message: &[u8]) -> Self {
        let hashed = hash_to_g2(message, SPRING_BLS_SIG_DST);
        let prepared = if bool::from(hashed.is_identity()) {
            None
        } else {
            Some(G2Prepared::from(hashed))
        };
        Self { prepared }
    }
}

/// Reverses a 48-byte field element between Spring little-endian and Zcash/IETF big-endian.
fn reverse_48(src: &[u8], dst: &mut [u8]) {
    for i in 0..48 {
        dst[i] = src[47 - i];
    }
}

/// Decodes a 96-byte Spring uncompressed LE affine G1 public key matching
/// `AntelopeIO/bls12-381::g1::fromAffineBytesLE(in, {.check_valid = true, .to_mont = true})`:
/// - accepts all-zero point at infinity (`G1Affine::identity()`),
/// - rejects non-canonical field elements (`>= p`),
/// - rejects off-curve points (`y^2 != x^3 + 4`), and
/// - does **NOT** check prime-order subgroup membership at wire unpack (subgroup
///   membership is checked during signature/PoP verification, returning `Ok(false)`).
pub fn bls_public_key_from_spring_le(
    bytes: &[u8; BLS_PUBLIC_KEY_LEN],
) -> Result<G1Affine, CryptoError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G1Affine::identity());
    }
    // BLS12-381 field modulus `p` is 381 bits, so the top 3 bits of byte 47 (LE MSB) must be 0;
    // enforcing this prevents non-canonical inputs from accidentally triggering Zcash flag bits.
    if (bytes[47] & 0xe0) != 0 || (bytes[95] & 0xe0) != 0 {
        return Err(CryptoError::InvalidPublicKey {
            reason: "BLS G1 coordinate exceeds field modulus",
        });
    }

    let mut be = [0u8; 96];
    reverse_48(&bytes[0..48], &mut be[0..48]);
    reverse_48(&bytes[48..96], &mut be[48..96]);

    // `from_uncompressed_unchecked` verifies canonical `< p` without subgroup check;
    // explicitly enforce `is_on_curve()` (`y^2 = x^3 + 4`) to match `g1::fromAffineBytesLE`.
    let point = Option::<G1Affine>::from(G1Affine::from_uncompressed_unchecked(&be)).ok_or(
        CryptoError::InvalidPublicKey {
            reason: "BLS G1 point has non-canonical coordinate",
        },
    )?;
    if !bool::from(point.is_on_curve()) {
        return Err(CryptoError::InvalidPublicKey {
            reason: "BLS G1 point is not on curve",
        });
    }
    Ok(point)
}

/// Encodes a [`G1Affine`] point into Spring's 96-byte uncompressed LE affine format.
#[must_use]
pub fn bls_public_key_to_spring_le(point: &G1Affine) -> [u8; BLS_PUBLIC_KEY_LEN] {
    if bool::from(point.is_identity()) {
        return [0u8; BLS_PUBLIC_KEY_LEN];
    }
    let be = point.to_uncompressed();
    let mut le = [0u8; BLS_PUBLIC_KEY_LEN];
    reverse_48(&be[0..48], &mut le[0..48]);
    reverse_48(&be[48..96], &mut le[48..96]);
    le
}

/// Decodes a 192-byte Spring uncompressed LE affine G2 signature
/// (`x.c0_le || x.c1_le || y.c0_le || y.c1_le`) matching
/// `AntelopeIO/bls12-381::g2::fromAffineBytesLE(in, {.check_valid = true, .to_mont = true})`:
/// - accepts all-zero point at infinity (`G2Affine::identity()`),
/// - rejects non-canonical field elements (`>= p`),
/// - rejects off-curve points (`y^2 != x^3 + 4(1 + u)`), and
/// - does **NOT** check prime-order subgroup membership at wire unpack (checked at verify).
pub fn bls_signature_from_spring_le(
    bytes: &[u8; BLS_SIGNATURE_LEN],
) -> Result<G2Affine, CryptoError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G2Affine::identity());
    }
    if (bytes[47] & 0xe0) != 0
        || (bytes[95] & 0xe0) != 0
        || (bytes[143] & 0xe0) != 0
        || (bytes[191] & 0xe0) != 0
    {
        return Err(CryptoError::InvalidSignature {
            reason: "BLS G2 coordinate exceeds field modulus",
        });
    }

    // Spring LE layout: [x.c0_le (0..48), x.c1_le (48..96), y.c0_le (96..144), y.c1_le (144..192)]
    // Zcash BE layout:  [x.c1_be (0..48), x.c0_be (48..96), y.c1_be (96..144), y.c0_be (144..192)]
    let mut be = [0u8; 192];
    reverse_48(&bytes[48..96], &mut be[0..48]);
    reverse_48(&bytes[0..48], &mut be[48..96]);
    reverse_48(&bytes[144..192], &mut be[96..144]);
    reverse_48(&bytes[96..144], &mut be[144..192]);

    let point = Option::<G2Affine>::from(G2Affine::from_uncompressed_unchecked(&be)).ok_or(
        CryptoError::InvalidSignature {
            reason: "BLS G2 point has non-canonical coordinate",
        },
    )?;
    if !bool::from(point.is_on_curve()) {
        return Err(CryptoError::InvalidSignature {
            reason: "BLS G2 point is not on curve",
        });
    }
    Ok(point)
}

/// Encodes a [`G2Affine`] point into Spring's 192-byte uncompressed LE affine format.
#[must_use]
pub fn bls_signature_to_spring_le(point: &G2Affine) -> [u8; BLS_SIGNATURE_LEN] {
    if bool::from(point.is_identity()) {
        return [0u8; BLS_SIGNATURE_LEN];
    }
    let be = point.to_uncompressed();
    let mut le = [0u8; BLS_SIGNATURE_LEN];
    reverse_48(&be[48..96], &mut le[0..48]);
    reverse_48(&be[0..48], &mut le[48..96]);
    reverse_48(&be[144..192], &mut le[96..144]);
    reverse_48(&be[96..144], &mut le[144..192]);
    le
}

/// Validates that `key` is a valid Spring wire BLS12-381 G1 point (canonical `< p` and on-curve,
/// accepting all-zero infinity without subgroup check — matching `bls_public_key::from_affine_bytes_le`).
pub fn bls_validate_public_key(key: &BlsPublicKey) -> Result<(), CryptoError> {
    bls_public_key_from_spring_le(key.as_bytes()).map(|_| ())
}

/// Validates that `sig` is a valid Spring wire BLS12-381 G2 point (canonical `< p` and on-curve,
/// accepting all-zero infinity without subgroup check — matching `bls_signature::to_jacobian_montgomery_le`).
pub fn bls_validate_signature(sig: &BlsSignature) -> Result<(), CryptoError> {
    bls_signature_from_spring_le(sig.as_bytes()).map(|_| ())
}

/// Hashes `message` to a prime-order `G2` point using `ExpandMsgXmd<Sha256>` with `dst`.
fn hash_to_g2(message: &[u8], dst: &[u8]) -> G2Affine {
    let proj = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve([message], dst);
    G2Affine::from(proj)
}

/// Evaluates `prod_i e(p_i, q_i) == 1` matching `AntelopeIO/bls12-381::pairing::{add_pair,calculate}`:
/// skips any pair where either point is at infinity, returning `true` when no non-zero pairs remain.
///
/// Uses a zero-allocation stack fast path for `<= 3` pairs (covering 100% of single votes,
/// Proofs of Possession, and Savanna strong/mixed QCs).
fn pairing_check(pairs: &[(G1Affine, G2Affine)]) -> bool {
    if pairs.len() <= 3 {
        let mut prepared: [Option<(G1Affine, G2Prepared)>; 3] = [None, None, None];
        let mut count = 0usize;
        for &(p, q) in pairs {
            if !bool::from(p.is_identity()) && !bool::from(q.is_identity()) {
                prepared[count] = Some((p, G2Prepared::from(q)));
                count += 1;
            }
        }
        return match count {
            0 => true,
            1 => {
                let Some((ref p0, ref q0)) = prepared[0] else {
                    unreachable!()
                };
                multi_miller_loop(&[(p0, q0)]).final_exponentiation() == Gt::identity()
            }
            2 => {
                let (Some((p0, q0)), Some((p1, q1))) = (&prepared[0], &prepared[1]) else {
                    unreachable!()
                };
                multi_miller_loop(&[(p0, q0), (p1, q1)]).final_exponentiation() == Gt::identity()
            }
            3 => {
                let (Some((p0, q0)), Some((p1, q1)), Some((p2, q2))) =
                    (&prepared[0], &prepared[1], &prepared[2])
                else {
                    unreachable!()
                };
                multi_miller_loop(&[(p0, q0), (p1, q1), (p2, q2)]).final_exponentiation()
                    == Gt::identity()
            }
            _ => unreachable!(),
        };
    }

    let filtered: Vec<(G1Affine, G2Prepared)> = pairs
        .iter()
        .filter(|(p, q)| !bool::from(p.is_identity()) && !bool::from(q.is_identity()))
        .map(|(p, q)| (*p, G2Prepared::from(*q)))
        .collect();
    if filtered.is_empty() {
        return true;
    }
    let refs: Vec<(&G1Affine, &G2Prepared)> = filtered.iter().map(|(p, q)| (p, q)).collect();
    multi_miller_loop(&refs).final_exponentiation() == Gt::identity()
}

/// Decodes and aggregates Spring LE affine BLS public keys directly in `G1Projective` -> `G1Affine`
/// without serializing intermediate points back through 96-byte wire format.
fn aggregate_g1_points(keys: &[BlsPublicKey]) -> Result<G1Affine, CryptoError> {
    match keys {
        [] => Ok(G1Affine::identity()),
        [single] => bls_public_key_from_spring_le(single.as_bytes()),
        [first, rest @ ..] => {
            let mut acc = G1Projective::from(bls_public_key_from_spring_le(first.as_bytes())?);
            for key in rest {
                let p = bls_public_key_from_spring_le(key.as_bytes())?;
                acc += p;
            }
            Ok(G1Affine::from(acc))
        }
    }
}

/// Decodes and aggregates references to Spring LE affine BLS public keys directly in memory.
fn aggregate_g1_point_refs(keys: &[&BlsPublicKey]) -> Result<G1Affine, CryptoError> {
    match keys {
        [] => Ok(G1Affine::identity()),
        [single] => bls_public_key_from_spring_le(single.as_bytes()),
        [first, rest @ ..] => {
            let mut acc = G1Projective::from(bls_public_key_from_spring_le(first.as_bytes())?);
            for key in rest {
                let p = bls_public_key_from_spring_le(key.as_bytes())?;
                acc += p;
            }
            Ok(G1Affine::from(acc))
        }
    }
}

/// Aggregates pre-parsed `G1Affine` public keys directly in memory.
fn aggregate_preparsed_g1(keys: &[G1Affine]) -> Option<G1Affine> {
    match keys {
        [] => None,
        [single] => Some(*single),
        [first, rest @ ..] => {
            let mut acc = G1Projective::from(*first);
            for &p in rest {
                acc += p;
            }
            Some(G1Affine::from(acc))
        }
    }
}

/// Core Savanna QC pairing check over already-aggregated in-memory `G1Affine` keys and `G2Affine`
/// signature, preserving Spring's exact subgroup membership (`is_torsion_free()`) and identity-pair
/// skipping semantics with zero heap allocations.
fn verify_qc_aggregated_points(
    strong_agg: Option<G1Affine>,
    strong_digest: &Checksum256,
    weak_agg: Option<G1Affine>,
    sig_pt: G2Affine,
) -> bool {
    if strong_agg.is_none() && weak_agg.is_none() {
        return false;
    }
    if !bool::from(sig_pt.is_torsion_free()) {
        return false;
    }
    if let Some(pk) = strong_agg
        && !bool::from(pk.is_torsion_free())
    {
        return false;
    }
    if let Some(pk) = weak_agg
        && !bool::from(pk.is_torsion_free())
    {
        return false;
    }

    let mut terms = [(G1Affine::identity(), G2Affine::identity()); 3];
    terms[0] = (*NEG_G1_GENERATOR, sig_pt);
    let mut len = 1usize;

    if let Some(pk) = strong_agg
        && !bool::from(pk.is_identity())
    {
        terms[len] = (pk, hash_to_g2(strong_digest.as_bytes(), SPRING_BLS_SIG_DST));
        len += 1;
    }
    if let Some(pk) = weak_agg
        && !bool::from(pk.is_identity())
    {
        let weak_digest = savanna_weak_digest(strong_digest);
        terms[len] = (pk, hash_to_g2(&weak_digest, SPRING_BLS_SIG_DST));
        len += 1;
    }

    pairing_check(&terms[..len])
}

/// Aggregates a slice of BLS12-381 public keys (`G1` point addition), matching
/// `AntelopeIO/bls12-381::aggregate_public_keys` (accepts empty slices and infinity results).
pub fn bls_aggregate_public_keys(keys: &[BlsPublicKey]) -> Result<BlsPublicKey, CryptoError> {
    let affine = aggregate_g1_points(keys)?;
    Ok(BlsPublicKey(bls_public_key_to_spring_le(&affine)))
}

/// Aggregates a slice of BLS12-381 signatures (`G2` point addition).
pub fn bls_aggregate_signatures(sigs: &[BlsSignature]) -> Result<BlsSignature, CryptoError> {
    match sigs {
        [] => Ok(BlsSignature([0u8; BLS_SIGNATURE_LEN])),
        [single] => {
            let p = bls_signature_from_spring_le(single.as_bytes())?;
            Ok(BlsSignature(bls_signature_to_spring_le(&p)))
        }
        [first, rest @ ..] => {
            let mut acc = G2Projective::from(bls_signature_from_spring_le(first.as_bytes())?);
            for sig in rest {
                let p = bls_signature_from_spring_le(sig.as_bytes())?;
                acc += p;
            }
            Ok(BlsSignature(bls_signature_to_spring_le(&G2Affine::from(
                acc,
            ))))
        }
    }
}

/// Verifies a single BLS12-381 signature using Spring's `SPRING_BLS_SIG_DST` (`_NUL_`),
/// matching `AntelopeIO/bls12-381::verify` (`signatures.cpp:544-563`):
/// returns `Ok(false)` if either point fails prime-order subgroup check, and skips zero pairs
/// in the pairing product (`pairing::add_pair`).
pub fn bls_verify(
    key: &BlsPublicKey,
    message: &[u8],
    sig: &BlsSignature,
) -> Result<bool, CryptoError> {
    let pk = bls_public_key_from_spring_le(key.as_bytes())?;
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    if !bool::from(pk.is_torsion_free()) || !bool::from(sig_pt.is_torsion_free()) {
        return Ok(false);
    }
    let neg_g1 = *NEG_G1_GENERATOR;
    if bool::from(pk.is_identity()) {
        return Ok(pairing_check(&[(neg_g1, sig_pt)]));
    }
    let hashed = hash_to_g2(message, SPRING_BLS_SIG_DST);
    Ok(pairing_check(&[(neg_g1, sig_pt), (pk, hashed)]))
}

/// Verifies a single BLS12-381 signature against a [`PreparedBlsMessage`] pre-hashed under
/// [`SPRING_BLS_SIG_DST`], preserving bit-for-bit parity with [`bls_verify`].
pub fn bls_verify_prepared_message(
    key: &BlsPublicKey,
    prepared_msg: &PreparedBlsMessage,
    sig: &BlsSignature,
) -> Result<bool, CryptoError> {
    let pk = bls_public_key_from_spring_le(key.as_bytes())?;
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    if !bool::from(pk.is_torsion_free()) || !bool::from(sig_pt.is_torsion_free()) {
        return Ok(false);
    }
    let neg_g1 = &*NEG_G1_GENERATOR;
    let sig_is_id = bool::from(sig_pt.is_identity());
    let pk_pair_present = !bool::from(pk.is_identity()) && prepared_msg.prepared.is_some();
    match (sig_is_id, pk_pair_present) {
        (true, false) => Ok(true),
        (true, true) => {
            let Some(ref q1) = prepared_msg.prepared else {
                unreachable!()
            };
            Ok(multi_miller_loop(&[(&pk, q1)]).final_exponentiation() == Gt::identity())
        }
        (false, false) => {
            let q0 = G2Prepared::from(sig_pt);
            Ok(multi_miller_loop(&[(neg_g1, &q0)]).final_exponentiation() == Gt::identity())
        }
        (false, true) => {
            let q0 = G2Prepared::from(sig_pt);
            let Some(ref q1) = prepared_msg.prepared else {
                unreachable!()
            };
            Ok(
                multi_miller_loop(&[(neg_g1, &q0), (&pk, q1)]).final_exponentiation()
                    == Gt::identity(),
            )
        }
    }
}

/// Verifies an aggregated BLS12-381 signature from multiple finalizers over a single `message`
/// (`pop_fast_aggregate_verify` / same-message QC verification).
pub fn bls_verify_aggregate(
    keys: &[BlsPublicKey],
    message: &[u8],
    sig: &BlsSignature,
) -> Result<bool, CryptoError> {
    if keys.is_empty() {
        return Ok(false);
    }
    let agg_pk = aggregate_g1_points(keys)?;
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    if !bool::from(agg_pk.is_torsion_free()) || !bool::from(sig_pt.is_torsion_free()) {
        return Ok(false);
    }
    let neg_g1 = *NEG_G1_GENERATOR;
    if bool::from(agg_pk.is_identity()) {
        return Ok(pairing_check(&[(neg_g1, sig_pt)]));
    }
    let hashed = hash_to_g2(message, SPRING_BLS_SIG_DST);
    Ok(pairing_check(&[(neg_g1, sig_pt), (agg_pk, hashed)]))
}

/// Verifies an aggregated BLS12-381 signature over multiple `(public_key, message)` pairs
/// matching `AntelopeIO/bls12-381::aggregate_verify` (`signatures.cpp:585-626`).
pub fn bls_verify_aggregate_messages(
    pairs: &[(&BlsPublicKey, &[u8])],
    sig: &BlsSignature,
    check_distinct_messages: bool,
) -> Result<bool, CryptoError> {
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    if !bool::from(sig_pt.is_torsion_free()) {
        return Ok(false);
    }

    if check_distinct_messages {
        match pairs {
            [] | [_] => {}
            [a, b] => {
                if a.1 == b.1 {
                    return Ok(false);
                }
            }
            _ => {
                let mut unique = BTreeSet::new();
                for &(_, msg) in pairs {
                    if !unique.insert(msg) {
                        return Ok(false);
                    }
                }
            }
        }
    }

    let neg_g1 = *NEG_G1_GENERATOR;
    if pairs.len() <= 2 {
        let mut terms = [(G1Affine::identity(), G2Affine::identity()); 3];
        terms[0] = (neg_g1, sig_pt);
        let mut len = 1usize;
        for &(pk, msg) in pairs {
            let pk_pt = bls_public_key_from_spring_le(pk.as_bytes())?;
            if !bool::from(pk_pt.is_torsion_free()) {
                return Ok(false);
            }
            if !bool::from(pk_pt.is_identity()) {
                terms[len] = (pk_pt, hash_to_g2(msg, SPRING_BLS_SIG_DST));
                len += 1;
            }
        }
        return Ok(pairing_check(&terms[..len]));
    }

    let mut pairing_terms = Vec::with_capacity(pairs.len() + 1);
    pairing_terms.push((neg_g1, sig_pt));
    for &(pk, msg) in pairs {
        let pk_pt = bls_public_key_from_spring_le(pk.as_bytes())?;
        if !bool::from(pk_pt.is_torsion_free()) {
            return Ok(false);
        }
        if !bool::from(pk_pt.is_identity()) {
            pairing_terms.push((pk_pt, hash_to_g2(msg, SPRING_BLS_SIG_DST)));
        }
    }

    Ok(pairing_check(&pairing_terms))
}

/// Verifies a Savanna quorum certificate signature (`qc.cpp:168-209`) with optional strong
/// voters (signing `strong_digest`) and optional weak voters (signing `strong_digest || "WEAK"`).
pub fn bls_verify_qc_sig(
    strong_keys: &[BlsPublicKey],
    strong_digest: &Checksum256,
    weak_keys: &[BlsPublicKey],
    sig: &BlsSignature,
) -> Result<bool, CryptoError> {
    if strong_keys.is_empty() && weak_keys.is_empty() {
        return Ok(false);
    }
    let strong_agg = if strong_keys.is_empty() {
        None
    } else {
        Some(aggregate_g1_points(strong_keys)?)
    };
    let weak_agg = if weak_keys.is_empty() {
        None
    } else {
        Some(aggregate_g1_points(weak_keys)?)
    };
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    Ok(verify_qc_aggregated_points(
        strong_agg,
        strong_digest,
        weak_agg,
        sig_pt,
    ))
}

/// Zero-copy-key variant of [`bls_verify_qc_sig`] accepting slices of public-key references,
/// avoiding copying 96-byte keys into temporary vectors when reading from a `FinalizerPolicy`.
pub fn bls_verify_qc_sig_refs(
    strong_keys: &[&BlsPublicKey],
    strong_digest: &Checksum256,
    weak_keys: &[&BlsPublicKey],
    sig: &BlsSignature,
) -> Result<bool, CryptoError> {
    if strong_keys.is_empty() && weak_keys.is_empty() {
        return Ok(false);
    }
    let strong_agg = if strong_keys.is_empty() {
        None
    } else {
        Some(aggregate_g1_point_refs(strong_keys)?)
    };
    let weak_agg = if weak_keys.is_empty() {
        None
    } else {
        Some(aggregate_g1_point_refs(weak_keys)?)
    };
    let sig_pt = bls_signature_from_spring_le(sig.as_bytes())?;
    Ok(verify_qc_aggregated_points(
        strong_agg,
        strong_digest,
        weak_agg,
        sig_pt,
    ))
}

/// Pre-parsed variant of [`bls_verify_qc_sig`] operating directly on in-memory `G1Affine` public
/// keys and a `G2Affine` signature with zero wire decoding, zero re-serialization, and zero heap
/// allocations while enforcing full prime-order subgroup (`is_torsion_free()`) checks.
#[must_use]
pub fn bls_verify_qc_sig_preparsed(
    strong_keys: &[G1Affine],
    strong_digest: &Checksum256,
    weak_keys: &[G1Affine],
    sig: G2Affine,
) -> bool {
    if strong_keys.is_empty() && weak_keys.is_empty() {
        return false;
    }
    let strong_agg = aggregate_preparsed_g1(strong_keys);
    let weak_agg = aggregate_preparsed_g1(weak_keys);
    verify_qc_aggregated_points(strong_agg, strong_digest, weak_agg, sig)
}

/// Verifies a Spring BLS12-381 Proof of Possession (`AntelopeIO/bls12-381::pop_verify`),
/// hashing the **96-byte uncompressed LE affine** public key with `SPRING_BLS_POP_DST`.
pub fn bls_verify_pop(key: &BlsPublicKey, proof: &BlsSignature) -> Result<bool, CryptoError> {
    let pk = bls_public_key_from_spring_le(key.as_bytes())?;
    let proof_pt = bls_signature_from_spring_le(proof.as_bytes())?;
    if !bool::from(pk.is_torsion_free()) || !bool::from(proof_pt.is_torsion_free()) {
        return Ok(false);
    }
    let neg_g1 = *NEG_G1_GENERATOR;
    if bool::from(pk.is_identity()) {
        return Ok(pairing_check(&[(neg_g1, proof_pt)]));
    }
    let hashed_pk = hash_to_g2(key.as_bytes(), SPRING_BLS_POP_DST);
    Ok(pairing_check(&[(neg_g1, proof_pt), (pk, hashed_pk)]))
}

// --- Secret key derivation, signing, PoP proving, and Spring PUB_BLS_/SIG_BLS_/PVT_BLS_ codecs ---

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn hkdf_sha256_48(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 48] {
    let prk = hmac_sha256(salt, ikm);
    let mut t1_in = Vec::with_capacity(info.len() + 1);
    t1_in.extend_from_slice(info);
    t1_in.push(1);
    let t1 = hmac_sha256(&prk, &t1_in);

    let mut t2_in = Vec::with_capacity(32 + info.len() + 1);
    t2_in.extend_from_slice(&t1);
    t2_in.extend_from_slice(info);
    t2_in.push(2);
    let t2 = hmac_sha256(&prk, &t2_in);

    let mut okm = [0u8; 48];
    okm[..32].copy_from_slice(&t1);
    okm[32..48].copy_from_slice(&t2[..16]);
    okm
}

/// Derives a 32-byte little-endian BLS12-381 secret scalar from `seed` (min 32 bytes),
/// matching `AntelopeIO/bls12-381::secret_key` (IETF HKDF-SHA256 KeyGen, `signatures.cpp:171-242`).
pub fn bls_secret_key_from_seed(seed: &[u8]) -> Result<[u8; BLS_SECRET_KEY_LEN], CryptoError> {
    if seed.len() < 32 {
        return Err(CryptoError::InvalidLength {
            kind: "BLS seed",
            expected: 32,
            actual: seed.len(),
        });
    }

    let mut ikm = Vec::with_capacity(seed.len() + 1);
    ikm.extend_from_slice(seed);
    ikm.push(0);

    let mut salt = b"BLS-SIG-KEYGEN-SALT-".to_vec();
    let key_info = [0u8, 48u8];

    loop {
        let okm = hkdf_sha256_48(&salt, &ikm, &key_info);
        // OS2IP(okm) mod r: convert 48-byte big-endian OKM to 64-byte little-endian for `Scalar::from_bytes_wide`.
        let mut wide = [0u8; 64];
        for i in 0..48 {
            wide[i] = okm[47 - i];
        }
        let scalar = Scalar::from_bytes_wide(&wide);
        if scalar != Scalar::zero() {
            return Ok(scalar.to_bytes());
        }
        let next_salt = Sha256::digest(&salt);
        salt = next_salt.to_vec();
    }
}

fn scalar_from_spring_le(sk_le: &[u8; BLS_SECRET_KEY_LEN]) -> Result<Scalar, CryptoError> {
    let scalar =
        Option::<Scalar>::from(Scalar::from_bytes(sk_le)).ok_or(CryptoError::InvalidPublicKey {
            reason: "BLS secret scalar exceeds curve order",
        })?;
    if scalar == Scalar::zero() {
        return Err(CryptoError::InvalidPublicKey {
            reason: "BLS secret scalar is zero",
        });
    }
    Ok(scalar)
}

/// Derives the 96-byte Spring LE affine BLS12-381 G1 public key from a 32-byte LE secret scalar.
pub fn bls_public_key_from_secret(
    sk_le: &[u8; BLS_SECRET_KEY_LEN],
) -> Result<BlsPublicKey, CryptoError> {
    let scalar = scalar_from_spring_le(sk_le)?;
    let pk = G1Affine::from(G1Projective::generator() * scalar);
    Ok(BlsPublicKey(bls_public_key_to_spring_le(&pk)))
}

/// Signs `message` with a 32-byte LE secret scalar using Spring's `SPRING_BLS_SIG_DST` (`_NUL_`).
pub fn bls_sign(
    sk_le: &[u8; BLS_SECRET_KEY_LEN],
    message: &[u8],
) -> Result<BlsSignature, CryptoError> {
    let scalar = scalar_from_spring_le(sk_le)?;
    let hashed = G2Projective::from(hash_to_g2(message, SPRING_BLS_SIG_DST));
    let sig = G2Affine::from(hashed * scalar);
    Ok(BlsSignature(bls_signature_to_spring_le(&sig)))
}

/// Produces a Spring BLS12-381 Proof of Possession (`AntelopeIO/bls12-381::pop_prove`).
pub fn bls_pop_prove(sk_le: &[u8; BLS_SECRET_KEY_LEN]) -> Result<BlsSignature, CryptoError> {
    let scalar = scalar_from_spring_le(sk_le)?;
    let pk = bls_public_key_from_secret(sk_le)?;
    let hashed_pk = G2Projective::from(hash_to_g2(pk.as_bytes(), SPRING_BLS_POP_DST));
    let proof = G2Affine::from(hashed_pk * scalar);
    Ok(BlsSignature(bls_signature_to_spring_le(&proof)))
}

fn ripemd160_check4(data: &[u8]) -> [u8; 4] {
    let digest = Ripemd160::digest(data);
    [digest[0], digest[1], digest[2], digest[3]]
}

fn encode_bls_string(prefix: &str, data: &[u8]) -> String {
    let mut payload = Vec::with_capacity(data.len() + 4);
    payload.extend_from_slice(data);
    payload.extend_from_slice(&ripemd160_check4(data));
    format!("{prefix}{}", base64url::encode(&payload))
}

fn decode_bls_string<const N: usize>(
    s: &str,
    prefix: &str,
    kind: &'static str,
) -> Result<[u8; N], CryptoError> {
    let rest = s
        .strip_prefix(prefix)
        .ok_or(CryptoError::InvalidPublicKey {
            reason: "missing or invalid BLS string prefix",
        })?;
    let bin = base64url::decode(rest)?;
    if bin.len() != N + 4 {
        return Err(CryptoError::InvalidLength {
            kind,
            expected: N + 4,
            actual: bin.len(),
        });
    }
    let (data, check) = bin.split_at(N);
    if check != ripemd160_check4(data) {
        return Err(CryptoError::InvalidSignature {
            reason: "BLS string RIPEMD-160 checksum mismatch",
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(data);
    Ok(out)
}

/// Parses a Spring `PUB_BLS_...` string and validates on-curve + prime-order subgroup membership.
pub fn bls_public_key_from_str(s: &str) -> Result<BlsPublicKey, CryptoError> {
    let raw = decode_bls_string::<BLS_PUBLIC_KEY_LEN>(s, BLS_PUBLIC_KEY_PREFIX, "PUB_BLS_")?;
    bls_public_key_from_spring_le(&raw)?;
    Ok(BlsPublicKey(raw))
}

/// Formats a [`BlsPublicKey`] as a Spring `PUB_BLS_...` string.
#[must_use]
pub fn bls_public_key_to_str(key: &BlsPublicKey) -> String {
    encode_bls_string(BLS_PUBLIC_KEY_PREFIX, key.as_bytes())
}

/// Parses a Spring `SIG_BLS_...` string and validates on-curve + prime-order subgroup membership.
pub fn bls_signature_from_str(s: &str) -> Result<BlsSignature, CryptoError> {
    let raw = decode_bls_string::<BLS_SIGNATURE_LEN>(s, BLS_SIGNATURE_PREFIX, "SIG_BLS_")?;
    bls_signature_from_spring_le(&raw)?;
    Ok(BlsSignature(raw))
}

/// Formats a [`BlsSignature`] as a Spring `SIG_BLS_...` string.
#[must_use]
pub fn bls_signature_to_str(sig: &BlsSignature) -> String {
    encode_bls_string(BLS_SIGNATURE_PREFIX, sig.as_bytes())
}

/// Parses a Spring `PVT_BLS_...` string into a 32-byte little-endian secret scalar.
pub fn bls_secret_key_from_str(s: &str) -> Result<[u8; BLS_SECRET_KEY_LEN], CryptoError> {
    let raw = decode_bls_string::<BLS_SECRET_KEY_LEN>(s, BLS_PRIVATE_KEY_PREFIX, "PVT_BLS_")?;
    scalar_from_spring_le(&raw)?;
    Ok(raw)
}

/// Formats a 32-byte little-endian BLS secret scalar as a Spring `PVT_BLS_...` string.
#[must_use]
pub fn bls_secret_key_to_str(sk_le: &[u8; BLS_SECRET_KEY_LEN]) -> String {
    encode_bls_string(BLS_PRIVATE_KEY_PREFIX, sk_le)
}
