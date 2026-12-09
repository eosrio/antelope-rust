//! Curve abstraction shared by DKG, refresh and the three threshold signing domains.
//!
//! [`MpcCurve`] wraps the concrete pure-Rust workspace curve crates (`k256`,
//! `curve25519-dalek`, `bls12_381`) behind a minimal prime-order group interface so Shamir
//! sharing, Feldman commitments, Pedersen DKG, proactive refresh and Lagrange interpolation are
//! implemented exactly once and audited once.

use core::fmt::Debug;
use core::ops::{Add, Mul, Neg, Sub};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::error::MpcError;

/// Curves supported by the companion MPC engine (mirrors NEAR `Curve` enum + Antelope ids).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurveKind {
    /// secp256k1 (Domain 0: threshold ECDSA).
    Secp256k1,
    /// edwards25519 (Domain 1: FROST Ed25519).
    Ed25519,
    /// BLS12-381 with G2 public keys (Domain 2: confidential key derivation).
    Bls12381,
}

impl CurveKind {
    /// Stable lowercase label used in domain separation tags and JSON.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Secp256k1 => "secp256k1",
            Self::Ed25519 => "ed25519",
            Self::Bls12381 => "bls12381",
        }
    }
}

/// Minimal prime-order group interface used by every MPC protocol in this crate.
pub trait MpcCurve: Copy + Clone + Debug + Send + Sync + 'static {
    /// Scalar field element (`Z_q`).
    type Scalar: Copy
        + Clone
        + PartialEq
        + Eq
        + Send
        + Sync
        + Add<Output = Self::Scalar>
        + Sub<Output = Self::Scalar>
        + Mul<Output = Self::Scalar>
        + Neg<Output = Self::Scalar>;
    /// Group element.
    type Point: Copy
        + Clone
        + PartialEq
        + Eq
        + Debug
        + Send
        + Sync
        + Add<Output = Self::Point>
        + Sub<Output = Self::Point>
        + Mul<Self::Scalar, Output = Self::Point>;

    /// Curve identifier.
    const KIND: CurveKind;

    /// Scalar from a small integer.
    fn scalar_from_u64(v: u64) -> Self::Scalar;
    /// Multiplicative inverse (`None` for zero).
    fn scalar_invert(s: &Self::Scalar) -> Option<Self::Scalar>;
    /// Reduces 64 uniformly random / hashed bytes into a scalar (bias `< 2^-128`).
    fn scalar_from_wide(bytes: &[u8; 64]) -> Self::Scalar;
    /// Canonical scalar encoding.
    fn scalar_to_bytes(s: &Self::Scalar) -> Vec<u8>;
    /// Strict canonical scalar decoding.
    fn scalar_from_bytes(bytes: &[u8]) -> Result<Self::Scalar, MpcError>;
    /// Group generator.
    fn generator() -> Self::Point;
    /// Group identity.
    fn identity() -> Self::Point;
    /// Canonical compressed point encoding.
    fn point_to_bytes(p: &Self::Point) -> Vec<u8>;
    /// Strict point decoding (on-curve, prime-order subgroup).
    fn point_from_bytes(bytes: &[u8]) -> Result<Self::Point, MpcError>;
    /// Returns `true` iff `p` lies in the prime-order subgroup (free of small-order torsion).
    fn is_valid_subgroup_point(p: &Self::Point) -> bool;
    /// Volatile zeroization of a secret scalar (resistant to LLVM dead-store elimination).
    fn zeroize_scalar(s: &mut Self::Scalar);

    /// `s * G`.
    fn mul_base(s: &Self::Scalar) -> Self::Point {
        Self::generator() * *s
    }

    /// Zero scalar.
    fn scalar_zero() -> Self::Scalar {
        Self::scalar_from_u64(0)
    }

    /// One scalar.
    fn scalar_one() -> Self::Scalar {
        Self::scalar_from_u64(1)
    }

    /// Fresh uniformly random scalar from the OS CSPRNG.
    fn random_scalar() -> Result<Self::Scalar, MpcError> {
        let mut wide = [0u8; 64];
        getrandom::fill(&mut wide).map_err(|e| MpcError::Rng(e.to_string()))?;
        let s = Self::scalar_from_wide(&wide);
        wide.zeroize();
        Ok(s)
    }

    /// Fresh uniformly random non-zero scalar.
    fn random_nonzero_scalar() -> Result<Self::Scalar, MpcError> {
        loop {
            let s = Self::random_scalar()?;
            if s != Self::scalar_zero() {
                return Ok(s);
            }
        }
    }

    /// Domain-separated hash-to-scalar: `SHA-512(len(dst) || dst || parts...) mod q`.
    fn hash_to_scalar(dst: &[u8], parts: &[&[u8]]) -> Self::Scalar {
        let mut h = Sha512::new();
        h.update((dst.len() as u64).to_be_bytes());
        h.update(dst);
        for p in parts {
            h.update((p.len() as u64).to_be_bytes());
            h.update(p);
        }
        let out: [u8; 64] = h.finalize().into();
        Self::scalar_from_wide(&out)
    }

    /// Hex encoding of a point.
    fn point_to_hex(p: &Self::Point) -> String {
        hex::encode(Self::point_to_bytes(p))
    }

    /// Strict hex decoding of a point.
    fn point_from_hex(s: &str) -> Result<Self::Point, MpcError> {
        let bytes = hex::decode(s).map_err(|e| MpcError::Encoding(format!("point hex: {e}")))?;
        Self::point_from_bytes(&bytes)
    }

    /// Hex encoding of a scalar.
    fn scalar_to_hex(s: &Self::Scalar) -> String {
        hex::encode(Self::scalar_to_bytes(s))
    }

    /// Strict hex decoding of a scalar.
    fn scalar_from_hex(s: &str) -> Result<Self::Scalar, MpcError> {
        let bytes = hex::decode(s).map_err(|e| MpcError::Encoding(format!("scalar hex: {e}")))?;
        Self::scalar_from_bytes(&bytes)
    }
}

/// secp256k1 (`k256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Secp256k1;

/// edwards25519 (`curve25519-dalek`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519;

/// BLS12-381 scalar field with G2 public keys (`bls12_381`), as used by NEAR CKD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bls12381G2;

mod secp_impl {
    use k256::elliptic_curve::group::GroupEncoding;
    use k256::elliptic_curve::ops::Reduce;
    use k256::elliptic_curve::{Field, PrimeField};
    use k256::{CompressedPoint, FieldBytes, ProjectivePoint, Scalar, WideBytes};

    use super::{CurveKind, MpcCurve, Secp256k1};
    use crate::error::MpcError;

    impl MpcCurve for Secp256k1 {
        type Scalar = Scalar;
        type Point = ProjectivePoint;
        const KIND: CurveKind = CurveKind::Secp256k1;

        fn scalar_from_u64(v: u64) -> Scalar {
            Scalar::from(v)
        }

        fn scalar_invert(s: &Scalar) -> Option<Scalar> {
            Option::from(Field::invert(s))
        }

        fn scalar_from_wide(bytes: &[u8; 64]) -> Scalar {
            let wide = WideBytes::try_from(&bytes[..]).expect("64-byte wide array");
            <Scalar as Reduce<WideBytes>>::reduce(&wide)
        }

        fn scalar_to_bytes(s: &Scalar) -> Vec<u8> {
            s.to_bytes().to_vec()
        }

        fn scalar_from_bytes(bytes: &[u8]) -> Result<Scalar, MpcError> {
            let fb = FieldBytes::try_from(bytes)
                .map_err(|_| MpcError::Encoding("secp256k1 scalar must be 32 bytes".into()))?;
            Option::from(Scalar::from_repr(fb))
                .ok_or_else(|| MpcError::Encoding("non-canonical secp256k1 scalar".into()))
        }

        fn generator() -> ProjectivePoint {
            ProjectivePoint::GENERATOR
        }

        fn identity() -> ProjectivePoint {
            ProjectivePoint::IDENTITY
        }

        fn point_to_bytes(p: &ProjectivePoint) -> Vec<u8> {
            p.to_bytes().to_vec()
        }

        fn point_from_bytes(bytes: &[u8]) -> Result<ProjectivePoint, MpcError> {
            let repr = CompressedPoint::try_from(bytes)
                .map_err(|_| MpcError::Encoding("secp256k1 point must be 33 bytes".into()))?;
            Option::from(ProjectivePoint::from_bytes(&repr))
                .ok_or_else(|| MpcError::Encoding("invalid secp256k1 point".into()))
        }

        fn is_valid_subgroup_point(_p: &ProjectivePoint) -> bool {
            // secp256k1 has cofactor 1: every curve point (including identity) is in the subgroup.
            true
        }

        fn zeroize_scalar(s: &mut Scalar) {
            zeroize::Zeroize::zeroize(s);
        }
    }
}

mod ed_impl {
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;

    use super::{CurveKind, Ed25519, MpcCurve};
    use crate::error::MpcError;

    impl MpcCurve for Ed25519 {
        type Scalar = Scalar;
        type Point = EdwardsPoint;
        const KIND: CurveKind = CurveKind::Ed25519;

        fn scalar_from_u64(v: u64) -> Scalar {
            Scalar::from(v)
        }

        fn scalar_invert(s: &Scalar) -> Option<Scalar> {
            if *s == Scalar::ZERO {
                None
            } else {
                Some(s.invert())
            }
        }

        fn scalar_from_wide(bytes: &[u8; 64]) -> Scalar {
            Scalar::from_bytes_mod_order_wide(bytes)
        }

        fn scalar_to_bytes(s: &Scalar) -> Vec<u8> {
            s.to_bytes().to_vec()
        }

        fn scalar_from_bytes(bytes: &[u8]) -> Result<Scalar, MpcError> {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| MpcError::Encoding("ed25519 scalar must be 32 bytes".into()))?;
            Option::from(Scalar::from_canonical_bytes(arr))
                .ok_or_else(|| MpcError::Encoding("non-canonical ed25519 scalar".into()))
        }

        fn generator() -> EdwardsPoint {
            ED25519_BASEPOINT_POINT
        }

        fn identity() -> EdwardsPoint {
            EdwardsPoint::identity()
        }

        fn mul_base(s: &Scalar) -> EdwardsPoint {
            EdwardsPoint::mul_base(s)
        }

        fn point_to_bytes(p: &EdwardsPoint) -> Vec<u8> {
            p.compress().to_bytes().to_vec()
        }

        fn point_from_bytes(bytes: &[u8]) -> Result<EdwardsPoint, MpcError> {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| MpcError::Encoding("ed25519 point must be 32 bytes".into()))?;
            let p = CompressedEdwardsY(arr)
                .decompress()
                .ok_or_else(|| MpcError::Encoding("invalid ed25519 point".into()))?;
            if !p.is_torsion_free() {
                return Err(MpcError::Encoding(
                    "ed25519 point has a small-order component".into(),
                ));
            }
            Ok(p)
        }

        fn is_valid_subgroup_point(p: &EdwardsPoint) -> bool {
            p.is_torsion_free()
        }

        fn zeroize_scalar(s: &mut Scalar) {
            zeroize::Zeroize::zeroize(s);
        }
    }
}

mod bls_impl {
    use bls12_381::{G2Affine, G2Projective, Scalar};

    use super::{Bls12381G2, CurveKind, MpcCurve};
    use crate::error::MpcError;

    impl MpcCurve for Bls12381G2 {
        type Scalar = Scalar;
        type Point = G2Projective;
        const KIND: CurveKind = CurveKind::Bls12381;

        fn scalar_from_u64(v: u64) -> Scalar {
            Scalar::from(v)
        }

        fn scalar_invert(s: &Scalar) -> Option<Scalar> {
            Option::from(s.invert())
        }

        fn scalar_from_wide(bytes: &[u8; 64]) -> Scalar {
            Scalar::from_bytes_wide(bytes)
        }

        fn scalar_to_bytes(s: &Scalar) -> Vec<u8> {
            s.to_bytes().to_vec()
        }

        fn scalar_from_bytes(bytes: &[u8]) -> Result<Scalar, MpcError> {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| MpcError::Encoding("bls12-381 scalar must be 32 bytes".into()))?;
            Option::from(Scalar::from_bytes(&arr))
                .ok_or_else(|| MpcError::Encoding("non-canonical bls12-381 scalar".into()))
        }

        fn generator() -> G2Projective {
            G2Projective::generator()
        }

        fn identity() -> G2Projective {
            G2Projective::identity()
        }

        fn point_to_bytes(p: &G2Projective) -> Vec<u8> {
            G2Affine::from(p).to_compressed().to_vec()
        }

        fn point_from_bytes(bytes: &[u8]) -> Result<G2Projective, MpcError> {
            let arr: [u8; 96] = bytes
                .try_into()
                .map_err(|_| MpcError::Encoding("bls12-381 G2 point must be 96 bytes".into()))?;
            let aff: Option<G2Affine> = Option::from(G2Affine::from_compressed(&arr));
            aff.map(G2Projective::from)
                .ok_or_else(|| MpcError::Encoding("invalid bls12-381 G2 point".into()))
        }

        fn is_valid_subgroup_point(p: &G2Projective) -> bool {
            let aff = G2Affine::from(*p);
            bool::from(aff.is_on_curve()) && bool::from(aff.is_torsion_free())
        }

        fn zeroize_scalar(s: &mut Scalar) {
            *s = Scalar::zero();
            std::hint::black_box(&*s);
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Lagrange coefficient `λ_i(0) = Π_{j ∈ S, j ≠ i} j / (j − i)` over the signer set `S`.
pub fn lagrange_at_zero<C: MpcCurve>(i: u16, set: &[u16]) -> Result<C::Scalar, MpcError> {
    if i == 0 || !set.contains(&i) {
        return Err(MpcError::InvalidParameters(format!(
            "participant {i} is not a member of signer set {set:?}"
        )));
    }
    let xi = C::scalar_from_u64(u64::from(i));
    let mut num = C::scalar_one();
    let mut den = C::scalar_one();
    for &j in set {
        if j == i {
            continue;
        }
        if j == 0 {
            return Err(MpcError::InvalidParameters(
                "participant identifier 0 is reserved".into(),
            ));
        }
        let xj = C::scalar_from_u64(u64::from(j));
        num = num * xj;
        den = den * (xj - xi);
    }
    let inv = C::scalar_invert(&den).ok_or_else(|| {
        MpcError::InvalidParameters(format!("duplicate identifiers in signer set {set:?}"))
    })?;
    Ok(num * inv)
}

/// Validates a signer set: non-empty, unique, non-zero, sorted ascending, size `>= threshold`,
/// and every member within `participants`.
pub fn validate_signer_set(
    set: &[u16],
    threshold: u16,
    participants: &[u16],
) -> Result<(), MpcError> {
    if set.len() < usize::from(threshold) {
        return Err(MpcError::InvalidParameters(format!(
            "signer set of {} is below threshold {threshold}",
            set.len()
        )));
    }
    for w in set.windows(2) {
        if w[0] >= w[1] {
            return Err(MpcError::InvalidParameters(format!(
                "signer set {set:?} must be strictly ascending and unique"
            )));
        }
    }
    for id in set {
        if *id == 0 || !participants.contains(id) {
            return Err(MpcError::InvalidParameters(format!(
                "signer {id} is not a committee participant"
            )));
        }
    }
    Ok(())
}

/// Sums a slice of points.
pub fn sum_points<C: MpcCurve>(points: impl IntoIterator<Item = C::Point>) -> C::Point {
    points.into_iter().fold(C::identity(), |acc, p| acc + p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<C: MpcCurve>() {
        let s = C::random_nonzero_scalar().unwrap();
        let p = C::mul_base(&s);
        assert_eq!(C::point_from_bytes(&C::point_to_bytes(&p)).unwrap(), p);
        assert!(C::scalar_from_bytes(&C::scalar_to_bytes(&s)).unwrap() == s);
        let inv = C::scalar_invert(&s).unwrap();
        assert!(s * inv == C::scalar_one());
        // Lagrange over {1,2,3}: Σ λ_i == 1.
        let set = [1u16, 2, 3];
        let sum = set
            .iter()
            .map(|&i| lagrange_at_zero::<C>(i, &set).unwrap())
            .fold(C::scalar_zero(), |a, b| a + b);
        assert!(sum == C::scalar_one());
    }

    #[test]
    fn curve_roundtrips_and_lagrange_partition_of_unity() {
        roundtrip::<Secp256k1>();
        roundtrip::<Ed25519>();
        roundtrip::<Bls12381G2>();
    }
}
