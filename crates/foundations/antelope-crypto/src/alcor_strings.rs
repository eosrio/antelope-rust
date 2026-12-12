//! String forms of Alcor's `EM` (MetaMask, secp256k1) and `ED` (Phantom, Ed25519) keys and
//! signatures, as alcor-chain's Spring prints and parses them
//! (`libfc/src/crypto/{public_key,signature}.cpp`, `elliptic_em.hpp`, `elliptic_ed.hpp`).
//! Wallets and dApps send and expect these forms.
//!
//! Every function here handles the part after the `PUB_EM_` / `SIG_EM_` / `PUB_ED_` / `SIG_ED_`
//! prefix:
//!
//! | Kind | Printed | Parsed |
//! |---|---|---|
//! | `PUB_EM_` | hex of the uncompressed point `04 \|\| x \|\| y`, no `0x` | optional `0x`; compressed (33 bytes), raw `x \|\| y` (64) or uncompressed (65) |
//! | `SIG_EM_` | `0x` + hex of `r \|\| s \|\| v` | optional `0x` |
//! | `PUB_ED_`, `SIG_ED_` | base58 of the raw bytes, no checksum | the same |
//!
//! The chain stores `EM` keys without checking the curve, so an account can hold one with no
//! uncompressed form; Spring then prints its stored compressed bytes, and so does
//! [`em_public_key_body`].

use k256::ecdsa::VerifyingKey;

use crate::ecdsa::EM_SIGNATURE_LEN;
use crate::keys::CryptoError;
use crate::signer::{base58_decode, base58_encode};

/// Compressed `EM` public key length in the wire format.
const EM_PUBLIC_KEY_LEN: usize = 33;

/// Prints an `EM` public key the way Spring does after `PUB_EM_`.
#[must_use]
pub fn em_public_key_body(key: &[u8; EM_PUBLIC_KEY_LEN]) -> String {
    match VerifyingKey::from_sec1_bytes(key) {
        Ok(vk) => hex::encode(vk.to_sec1_point(false).as_bytes()),
        Err(_) => hex::encode(key),
    }
}

/// Parses the part after `PUB_EM_` into the compressed wire key.
pub fn parse_em_public_key_body(body: &str) -> Result<[u8; EM_PUBLIC_KEY_LEN], CryptoError> {
    let bytes = decode_hex(body).ok_or(CryptoError::InvalidPublicKey {
        reason: "EM public key is not hex",
    })?;
    let sec1 = match bytes.len() {
        EM_PUBLIC_KEY_LEN | 65 => bytes,
        64 => [&[0x04][..], &bytes].concat(),
        actual => {
            return Err(CryptoError::InvalidLength {
                kind: "EM public key (expected 33, 64 or 65 bytes)",
                expected: EM_PUBLIC_KEY_LEN,
                actual,
            });
        }
    };
    let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| CryptoError::InvalidPublicKey {
        reason: "EM public key point is not on secp256k1",
    })?;
    let mut out = [0u8; EM_PUBLIC_KEY_LEN];
    out.copy_from_slice(vk.to_sec1_point(true).as_bytes());
    Ok(out)
}

/// Prints an `EM` signature the way Spring does after `SIG_EM_`.
#[must_use]
pub fn em_signature_body(sig: &[u8; EM_SIGNATURE_LEN]) -> String {
    format!("0x{}", hex::encode(sig))
}

/// Parses the part after `SIG_EM_`.
pub fn parse_em_signature_body(body: &str) -> Result<[u8; EM_SIGNATURE_LEN], CryptoError> {
    let bytes = decode_hex(body).ok_or(CryptoError::InvalidSignature {
        reason: "EM signature is not hex",
    })?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidLength {
            kind: "EM signature",
            expected: EM_SIGNATURE_LEN,
            actual: bytes.len(),
        })
}

/// Prints an `ED` public key (32 bytes) or signature (96 bytes) the way Spring does after
/// `PUB_ED_` / `SIG_ED_`.
#[must_use]
pub fn ed_body(bytes: &[u8]) -> String {
    base58_encode(bytes)
}

/// Reject impossible encoded lengths before either the native or ABI Base58
/// decoder does quadratic work. Leading zero bytes each use one `1` digit.
pub fn check_ed_body_len<const N: usize>(
    body: &str,
    kind: &'static str,
) -> Result<(), CryptoError> {
    // log(256) / log(58) < 1.366; 44 digits for a key, 132 for a signature.
    let max = (N * 1366).div_ceil(1000);
    if body.len() > max {
        return Err(CryptoError::InvalidLength {
            kind,
            expected: max,
            actual: body.len(),
        });
    }
    Ok(())
}

/// Parses the part after `PUB_ED_` (`N = 32`) or `SIG_ED_` (`N = 96`).
pub fn parse_ed_body<const N: usize>(
    body: &str,
    kind: &'static str,
) -> Result<[u8; N], CryptoError> {
    check_ed_body_len::<N>(body, kind)?;
    let bytes = base58_decode(body)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidLength {
            kind,
            expected: N,
            actual: bytes.len(),
        })
}

/// Hex with an optional `0x`, as `fc::crypto::ethereum::trim` accepts it.
fn decode_hex(body: &str) -> Option<Vec<u8>> {
    let digits = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    hex::decode(digits).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Account `loademaaaaag` and transaction 230638b6… (block #5940980) on Alcor Testnet, as
    // its Spring API prints them.
    const EM_KEY_COMPRESSED: &str =
        "02fc1c4b9cb3cb694770ab124ad378d61ece3c56d0e1945fb4d226950bedbc3d57";
    const EM_KEY_SPRING: &str = "04fc1c4b9cb3cb694770ab124ad378d61ece3c56d0e1945fb4d226950bedbc3d57c2aa5c3f14a6a2b8d1b8d9ab80b3fc6f11f65785281d3a3868568c2c5105f084";
    const EM_SIG_SPRING: &str = "0x3cb23834b9f47af74183ae66ae545a789dc941c861fb753a603fe7eddda40b8117165f81c4dab5e232b98e84c31eac1a0aa4773641b23f0ee2e520f47fcdcddf1b";
    // Account `loadedaaaaad` and transaction 6ea82486… (block #5940969).
    const ED_KEY_HEX: &str = "093b617623949355f5399796e308add75c032c71fb448560d140801c471fbec3";
    const ED_KEY_SPRING: &str = "d3BnJPPEyCfyBakQ2tUYbZuxEAaut2mt2VBD3AHCtMx";
    const ED_SIG_SPRING: &str = "4BT7ephnCpzjYNoibXkhuY23YGa7KVCXBPjKm9V2r44y3eWwjDLxyAnX21RPWqyj37zg6U2LHFwRrq3BDpPfcWBEXkMgRgvwTDhAZQ7ZntNJinMRg2YQ4sBvdii6rnrPohg";
    const ED_SIG_HEX: &str = "093b617623949355f5399796e308add75c032c71fb448560d140801c471fbec3c7a35026b1b1c5ab8898b0216e160b3a309392a0c96c95ac09a8eeebb46a4bba51f4c0e24b273dc86d509600abe33ac68e00c3993a77200500a9808c1234e40f";

    fn em_key() -> [u8; EM_PUBLIC_KEY_LEN] {
        hex::decode(EM_KEY_COMPRESSED).unwrap().try_into().unwrap()
    }

    #[test]
    fn em_public_key_matches_spring() {
        assert_eq!(em_public_key_body(&em_key()), EM_KEY_SPRING);
        for body in [
            EM_KEY_SPRING.to_owned(),
            format!("0x{EM_KEY_SPRING}"),
            EM_KEY_SPRING[2..].to_owned(),
            EM_KEY_COMPRESSED.to_owned(),
            format!("0x{EM_KEY_COMPRESSED}"),
        ] {
            assert_eq!(parse_em_public_key_body(&body).unwrap(), em_key(), "{body}");
        }
    }

    #[test]
    fn em_public_key_off_the_curve_prints_its_stored_bytes() {
        let mut key = [0u8; EM_PUBLIC_KEY_LEN];
        key[0] = 0x02;
        key[1..].fill(0xff);
        assert_eq!(em_public_key_body(&key), hex::encode(key));
        assert!(parse_em_public_key_body(&hex::encode(key)).is_err());
    }

    #[test]
    fn em_signature_matches_spring() {
        let sig = parse_em_signature_body(EM_SIG_SPRING).unwrap();
        assert_eq!(em_signature_body(&sig), EM_SIG_SPRING);
        assert_eq!(parse_em_signature_body(&EM_SIG_SPRING[2..]).unwrap(), sig);
        assert!(parse_em_signature_body("0x00").is_err());
    }

    #[test]
    fn ed_base58_bounds_allow_full_width_and_zero_prefixed_values() {
        for key in [[0; 32], [0xff; 32]] {
            assert_eq!(parse_ed_body(&ed_body(&key), "key").unwrap(), key);
        }
        let sig = [0xff; 96];
        assert_eq!(parse_ed_body(&ed_body(&sig), "signature").unwrap(), sig);
        // The first character isn't Base58: a character error here would mean
        // we entered the decoder before checking the encoded length.
        assert!(matches!(
            parse_ed_body::<32>(&"0".repeat(45), "key"),
            Err(CryptoError::InvalidLength { actual: 45, .. })
        ));
        assert!(matches!(
            parse_ed_body::<96>(&"0".repeat(133), "signature"),
            Err(CryptoError::InvalidLength { actual: 133, .. })
        ));
    }

    #[test]
    fn ed_key_and_signature_match_spring() {
        let key: [u8; 32] = parse_ed_body(ED_KEY_SPRING, "ED public key").unwrap();
        assert_eq!(hex::encode(key), ED_KEY_HEX);
        assert_eq!(ed_body(&key), ED_KEY_SPRING);

        let sig: [u8; 96] = parse_ed_body(ED_SIG_SPRING, "ED signature").unwrap();
        assert_eq!(hex::encode(sig), ED_SIG_HEX);
        assert_eq!(ed_body(&sig), ED_SIG_SPRING);

        assert!(parse_ed_body::<96>(ED_KEY_SPRING, "ED signature").is_err());
    }
}
