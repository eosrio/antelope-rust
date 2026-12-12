//! Spring uncompressed BLS12-381 affine point decoding for both FC and crypto.
//!
//! Spring uses little-endian field elements and an all-zero identity. The
//! uncompressed IETF decoder expects big-endian coordinates with flags.
//! Reject flag bits before conversion so they cannot be masked or interpreted
//! as infinity. The library checks field canonicality. We explicitly check the
//! curve equation but leave subgroup membership to signature/PoP verification,
//! as required by Spring's wire format.

use bls12_381::{G1Affine, G2Affine};

/// Decode a Spring G1 public key without imposing a subgroup check.
pub fn decode_g1_le(bytes: &[u8; 96]) -> Result<G1Affine, &'static str> {
    if *bytes == [0; 96] {
        return Ok(G1Affine::identity());
    }
    if bytes[47] & 0xe0 != 0 || bytes[95] & 0xe0 != 0 {
        return Err("BLS G1 coordinate exceeds field modulus");
    }
    let mut be = *bytes;
    be[..48].reverse();
    be[48..].reverse();
    let point = Option::<G1Affine>::from(G1Affine::from_uncompressed_unchecked(&be))
        .ok_or("BLS G1 point has non-canonical coordinate")?;
    if !bool::from(point.is_on_curve()) {
        return Err("BLS G1 point is not on curve");
    }
    Ok(point)
}

/// Decode a Spring G2 signature without imposing a subgroup check.
pub fn decode_g2_le(bytes: &[u8; 192]) -> Result<G2Affine, &'static str> {
    if *bytes == [0; 192] {
        return Ok(G2Affine::identity());
    }
    if bytes
        .as_chunks::<48>()
        .0
        .iter()
        .any(|fp| fp[47] & 0xe0 != 0)
    {
        return Err("BLS G2 coordinate exceeds field modulus");
    }
    // Reversing each Fp2 coordinate also swaps c0_le || c1_le to c1_be || c0_be.
    let mut be = *bytes;
    be[..96].reverse();
    be[96..].reverse();
    let point = Option::<G2Affine>::from(G2Affine::from_uncompressed_unchecked(&be))
        .ok_or("BLS G2 point has non-canonical coordinate")?;
    if !bool::from(point.is_on_curve()) {
        return Err("BLS G2 point is not on curve");
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P_HEX: &str = concat!(
        "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf",
        "6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
    );

    #[test]
    fn spring_infinity_is_only_the_all_zero_encoding() {
        assert_eq!(decode_g1_le(&[0; 96]), Ok(G1Affine::identity()));
        assert_eq!(decode_g2_le(&[0; 192]), Ok(G2Affine::identity()));
        for bit in [0x20, 0x40, 0x80] {
            for coord in 0..4 {
                let mut bytes = [0; 192];
                bytes[48 * coord + 47] = bit;
                assert_eq!(
                    decode_g2_le(&bytes),
                    Err("BLS G2 coordinate exceeds field modulus")
                );
                if coord < 2 {
                    assert_eq!(
                        decode_g1_le(bytes[..96].try_into().unwrap()),
                        Err("BLS G1 coordinate exceeds field modulus")
                    );
                }
            }
        }
    }

    #[test]
    fn prime_is_rejected_in_every_coordinate_before_curve_testing() {
        let mut p = hex::decode(P_HEX).unwrap();
        p.reverse();
        for coord in 0..4 {
            let mut bytes = [0; 192];
            bytes[coord * 48..(coord + 1) * 48].copy_from_slice(&p);
            assert_eq!(
                decode_g2_le(&bytes),
                Err("BLS G2 point has non-canonical coordinate")
            );
            if coord < 2 {
                assert_eq!(
                    decode_g1_le(bytes[..96].try_into().unwrap()),
                    Err("BLS G1 point has non-canonical coordinate")
                );
            }
        }
    }
}
