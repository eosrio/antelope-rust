//! ModernCryptoV2 point arithmetic for fixed-width WASM buffers.
//!
//! Edwards scalars are little-endian, secp256k1 scalars are big-endian. Both
//! are reduced modulo the group order. These are point operations, so an
//! Edwards identity is valid even though signature verification rejects it.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar as EdScalar,
    traits::MultiscalarMul,
};
use k256::{
    ProjectivePoint, PublicKey, Scalar,
    elliptic_curve::{
        bigint::U256,
        ops::{LinearCombination, Reduce},
        sec1::ToSec1Point,
    },
};

/// Maximum number of terms in either weighted sum.
pub const MAX_CURVE_TERMS: usize = 128;

/// Check both buffers before allocating points or starting curve work.
fn weights(scalars: &[u8], points_len: usize, point_size: usize) -> Option<&[[u8; 32]]> {
    let (terms, tail) = scalars.as_chunks::<32>();
    (tail.is_empty()
        && (1..=MAX_CURVE_TERMS).contains(&terms.len())
        && points_len == terms.len() * point_size)
        .then_some(terms)
}

fn ed_point(bytes: &[u8]) -> Option<EdwardsPoint> {
    // RFC 8032 decoding checks the canonical encoding, including the sign
    // bit when x = 0, and accepts the identity.
    CompressedEdwardsY(bytes.try_into().ok()?).decompress_rfc8032()
}

/// Add two canonical compressed Edwards points.
pub fn ed25519_point_add(a: &[u8], b: &[u8]) -> Option<[u8; 32]> {
    Some((ed_point(a)? + ed_point(b)?).compress().to_bytes())
}

/// Multiply the Ed25519 base point by a 32-byte little-endian scalar.
pub fn ed25519_scalar_mult_base(scalar: &[u8]) -> Option<[u8; 32]> {
    let s = EdScalar::from_bytes_mod_order(scalar.try_into().ok()?);
    Some(EdwardsPoint::mul_base(&s).compress().to_bytes())
}

/// Compute the sum of 1 to 128 weighted compressed Edwards points.
pub fn ed25519_weighted_sum(scalars: &[u8], points: &[u8]) -> Option<[u8; 32]> {
    let weights = weights(scalars, points.len(), 32)?;
    let points = points
        .as_chunks::<32>()
        .0
        .iter()
        .map(|p| ed_point(p))
        .collect::<Option<Vec<_>>>()?;
    let scalars = weights.iter().copied().map(EdScalar::from_bytes_mod_order);
    Some(
        EdwardsPoint::multiscalar_mul(scalars, points)
            .compress()
            .to_bytes(),
    )
}

fn k1_point(bytes: &[u8]) -> Option<ProjectivePoint> {
    if bytes.len() != 33 || !matches!(bytes[0], 2 | 3) {
        return None;
    }
    Some(PublicKey::from_sec1_bytes(bytes).ok()?.to_projective())
}

fn k1_output(point: ProjectivePoint) -> Option<[u8; 33]> {
    // Infinity encodes as a single zero byte and cannot fit this result.
    point.to_sec1_point(true).as_bytes().try_into().ok()
}

/// Add two compressed SEC1 secp256k1 points, rejecting infinity.
pub fn secp256k1_point_add(a: &[u8], b: &[u8]) -> Option<[u8; 33]> {
    k1_output(k1_point(a)? + k1_point(b)?)
}

/// Compute the sum of 1 to 128 weighted compressed SEC1 points, rejecting infinity.
pub fn secp256k1_weighted_sum(scalars: &[u8], points: &[u8]) -> Option<[u8; 33]> {
    let weights = weights(scalars, points.len(), 33)?;
    let terms = weights
        .iter()
        .zip(points.as_chunks::<33>().0.iter())
        .map(|(s, p)| Some((k1_point(p)?, Scalar::reduce(&U256::from_be_slice(s)))))
        .collect::<Option<Vec<_>>>()?;
    k1_output(ProjectivePoint::lincomb(terms.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0; N];
        hex::decode_to_slice(s, &mut out).unwrap();
        out
    }

    const B: [u8; 32] = {
        let mut b = [0x66; 32];
        b[0] = 0x58;
        b
    };

    fn generator() -> [u8; 33] {
        bytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    }

    fn le(n: u8) -> [u8; 32] {
        let mut out = [0; 32];
        out[0] = n;
        out
    }

    fn be(n: u8) -> [u8; 32] {
        let mut out = [0; 32];
        out[31] = n;
        out
    }

    #[test]
    fn ed_child_key_matches_root_plus_tweak() {
        // RFC 8032 test 1 public key. Expected points computed separately
        // with affine Edwards addition over the field modulo 2^255 - 19.
        let root = bytes::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let twice = bytes::<32>("c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022");
        let child = bytes::<32>("035fb21259ff92e0d0b51da70d2c407ef8c3a9c5ef7b27c74bebcb504290dfdd");
        assert_eq!(ed25519_scalar_mult_base(&le(2)), Some(twice));
        assert_eq!(ed25519_point_add(&B, &B), Some(twice));
        assert_eq!(ed25519_point_add(&root, &twice), Some(child));
        assert_eq!(
            ed25519_weighted_sum(&[le(1), le(2)].concat(), &[root, B].concat()),
            Some(child)
        );
    }

    #[test]
    fn ed_identity_reduction_and_invalid_points() {
        let order = bytes::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let identity = le(1);
        assert_eq!(ed25519_scalar_mult_base(&order), Some(identity));
        assert_eq!(ed25519_weighted_sum(&order, &B), Some(identity));
        assert_eq!(ed25519_scalar_mult_base(&le(0)), Some(identity));
        assert_eq!(ed25519_point_add(&identity, &B), Some(B));
        let mut negative = B;
        negative[31] ^= 0x80;
        assert_eq!(ed25519_point_add(&B, &negative), Some(identity));

        let mut signed_zero = identity;
        signed_zero[31] |= 0x80;
        let p = bytes::<32>("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        for invalid in [signed_zero, p, le(2)] {
            assert_eq!(ed25519_point_add(&B, &invalid), None);
            assert_eq!(ed25519_weighted_sum(&le(0), &invalid), None);
        }
        assert_eq!(ed25519_scalar_mult_base(&[1; 31]), None);
        assert_eq!(ed25519_point_add(&B[..31], &B), None);
    }

    #[test]
    fn k1_taproot_tweak() {
        // https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
        // scriptPubKey[0] has an even-Y internal key and an x-only output.
        let root =
            bytes::<33>("02d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d");
        let tweak = bytes::<32>("b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70");
        let g = generator();
        let tweaked =
            secp256k1_weighted_sum(&[be(1), tweak].concat(), &[root, g].concat()).unwrap();
        assert_eq!(
            hex::encode(&tweaked[1..]),
            "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"
        );
        let delta = secp256k1_weighted_sum(&tweak, &g).unwrap();
        assert_eq!(secp256k1_point_add(&root, &delta), Some(tweaked));
    }

    #[test]
    fn k1_reduction_infinity_and_invalid_points() {
        let g = generator();
        let mut neg = g;
        neg[0] = 3;
        assert_eq!(secp256k1_point_add(&g, &neg), None);
        assert_eq!(secp256k1_weighted_sum(&be(0), &g), None);
        let mut n = bytes::<32>("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        assert_eq!(secp256k1_weighted_sum(&n, &g), None);
        n[31] += 1;
        assert_eq!(secp256k1_weighted_sum(&n, &g), Some(g));
        let mut invalid_prefix = g;
        invalid_prefix[0] = 4;
        let mut off_curve = [0; 33];
        off_curve[0] = 2;
        for invalid in [invalid_prefix, off_curve] {
            assert_eq!(secp256k1_point_add(&g, &invalid), None);
            assert_eq!(
                secp256k1_weighted_sum(&[be(1), be(0)].concat(), &[g, invalid].concat()),
                None
            );
        }
        assert_eq!(secp256k1_point_add(&g, &[0]), None);
        assert_eq!(secp256k1_point_add(&g, &[4; 65]), None);
    }

    #[test]
    fn weighted_sums_enforce_exact_lengths_and_caps() {
        let g = generator();
        for (n, m) in [(0, 0), (1, 2), (2, 1), (129, 129)] {
            assert_eq!(ed25519_weighted_sum(&le(1).repeat(n), &B.repeat(m)), None);
            assert_eq!(secp256k1_weighted_sum(&be(1).repeat(n), &g.repeat(m)), None);
        }
        assert_eq!(ed25519_weighted_sum(&[0; 33], &B), None);
        assert_eq!(secp256k1_weighted_sum(&[0; 33], &g), None);
        assert_eq!(ed25519_weighted_sum(&le(1), &[0; 33]), None);
        assert_eq!(secp256k1_weighted_sum(&be(1), &[0; 34]), None);
        assert_eq!(
            ed25519_weighted_sum(&le(1).repeat(128), &B.repeat(128)),
            ed25519_scalar_mult_base(&le(128))
        );
        assert_eq!(
            secp256k1_weighted_sum(&be(1).repeat(128), &g.repeat(128)),
            secp256k1_weighted_sum(&be(128), &g)
        );
    }
}
