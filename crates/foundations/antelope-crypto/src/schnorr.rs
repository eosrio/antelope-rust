//! Pure-Rust cross-chain cryptographic verification primitives for Modern Execution
//! Profile `(0, 1)`:
//! - Bitcoin Taproot BIP-340 Schnorr verification over secp256k1 ([`verify_schnorr_bip340`]),
//!   backed by pure-Rust `k256::schnorr` (`wasm32-unknown-unknown` compatible).
//! - NIST P-256 (secp256r1) raw ECDSA verification ([`verify_p256_ecdsa`]), supporting both
//!   33-byte compressed and 65-byte uncompressed SEC1 public keys. Like RIP-7212 / EIP-7951,
//!   it accepts both `s` and `n - s`: passkeys and other WebAuthn authenticators do not
//!   normalize `s`.

use k256::schnorr::{Signature as Bip340Signature, VerifyingKey as Bip340VerifyingKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier as P256PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};

use crate::keys::CryptoError;

/// BIP-340 x-only secp256k1 public key byte length.
pub const BIP340_PUBLIC_KEY_LEN: usize = 32;

/// BIP-340 Schnorr signature byte length (`r(32) || s(32)`).
pub const BIP340_SIGNATURE_LEN: usize = 64;

/// Compressed SEC1 NIST P-256 public key byte length (`0x02`/`0x03 || x(32)`).
pub const P256_COMPRESSED_PUBLIC_KEY_LEN: usize = 33;

/// Uncompressed SEC1 NIST P-256 public key byte length (`0x04 || x(32) || y(32)`).
pub const P256_UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 65;

/// Pre-hashed digest byte length for NIST P-256 ECDSA verification (`32` bytes).
pub const P256_DIGEST_LEN: usize = 32;

/// Raw fixed-width NIST P-256 ECDSA signature byte length (`r(32) || s(32)`).
pub const P256_SIGNATURE_LEN: usize = 64;

/// Verifies a Bitcoin Taproot BIP-340 Schnorr signature over `msg` against a 32-byte x-only
/// secp256k1 public key and 64-byte `(r || s)` signature.
///
/// # Semantics
/// - Implements BIP-340 `Verify(pk, m, sig)` directly via `k256::schnorr::VerifyingKey::verify_raw`:
///   `msg` is fed **directly** into `tagged_hash("BIP0340/challenge", r || pk || msg)` without an
///   extra SHA-256 pre-hashing layer. For Bitcoin Taproot, callers pass the 32-byte sighash as
///   `msg`; arbitrary-length messages (BIP-340 extended vectors 15–18) are also supported directly.
/// - Returns `Err(CryptoError::InvalidLength)` if `pubkey_xonly_32.len() != 32` or
///   `sig_64.len() != 64`.
/// - Returns `Err(CryptoError::InvalidPublicKey)` if `pubkey_xonly_32` is `>= p` or does not lift
///   to an even-`y` point on secp256k1.
/// - Returns `Err(CryptoError::InvalidSignature)` if `r == 0`, `r >= p`, `s == 0`, or `s >= n`.
/// - Returns `Ok(true)` iff `R = s*G - e*P` is not infinity, has even `y`, and `x(R) == r`;
///   otherwise returns `Ok(false)`.
pub fn verify_schnorr_bip340(
    pubkey_xonly_32: &[u8],
    msg: &[u8],
    sig_64: &[u8],
) -> Result<bool, CryptoError> {
    if pubkey_xonly_32.len() != BIP340_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "BIP-340 x-only public key",
            expected: BIP340_PUBLIC_KEY_LEN,
            actual: pubkey_xonly_32.len(),
        });
    }
    if sig_64.len() != BIP340_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "BIP-340 Schnorr signature",
            expected: BIP340_SIGNATURE_LEN,
            actual: sig_64.len(),
        });
    }

    let vk = Bip340VerifyingKey::from_slice(pubkey_xonly_32).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid BIP-340 x-only secp256k1 public key",
        }
    })?;
    let sig = Bip340Signature::from_slice(sig_64).map_err(|_| CryptoError::InvalidSignature {
        reason: "invalid BIP-340 Schnorr signature scalars",
    })?;

    Ok(vk.verify_raw(msg, &sig).is_ok())
}

/// Verifies a raw 64-byte `(r || s)` NIST P-256 (secp256r1) ECDSA signature over a 32-byte
/// pre-hashed `digest_32` against a 33-byte compressed (`0x02`/`0x03 || x`) or 65-byte
/// uncompressed (`0x04 || x || y`) SEC1 public key.
///
/// # Fail-Closed Cross-Chain Verification Semantics
/// - **Public key encoding:** Strictly accepts ONLY 33-byte compressed SEC1 (`0x02`/`0x03`) or
///   65-byte uncompressed SEC1 (`0x04`) non-identity points on NIST P-256 (`cofactor = 1`, so
///   every on-curve non-identity point lies in the prime-order subgroup). Rejects the identity
///   encoding (`0x00`), hybrid encodings (`0x06`/`0x07`), off-curve coordinates, and out-of-field
///   coordinates fail-closed (`Err(CryptoError::InvalidPublicKey)` or
///   `Err(CryptoError::InvalidLength)`).
/// - **Digest:** Strictly requires an exact 32-byte pre-hashed digest (`digest_32.len() == 32`).
///   No internal hashing is applied to `digest_32`.
/// - **Signature scalars:** Strictly parses 64-byte big-endian `r || s` requiring `0 < r < n`
///   and `0 < s < n` (where `n` is the NIST P-256 subgroup order). Out-of-range and zero scalars
///   are rejected fail-closed with `Err(CryptoError::InvalidSignature)`.
/// - **High `s` is accepted**, as in RIP-7212 / EIP-7951: WebAuthn authenticators (passkeys,
///   Secure Enclave, Android Keystore, security keys) sign with either `s` or `n - s`, so
///   requiring low `s` would reject about half of their signatures. The price is ordinary ECDSA
///   malleability: `(r, n - s)` is valid whenever `(r, s)` is, so a caller must not use the
///   signature bytes as a unique identifier (a nonce, a replay key).
/// - **Verification:** Returns `Ok(true)` iff the ECDSA verification equation holds against
///   `digest_32`, otherwise `Ok(false)`.
pub fn verify_p256_ecdsa(
    pubkey_sec1: &[u8],
    digest_32: &[u8],
    sig_64: &[u8],
) -> Result<bool, CryptoError> {
    match pubkey_sec1.len() {
        P256_COMPRESSED_PUBLIC_KEY_LEN => {
            if pubkey_sec1[0] != 0x02 && pubkey_sec1[0] != 0x03 {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "compressed P-256 SEC1 public key must start with 0x02 or 0x03",
                });
            }
        }
        P256_UNCOMPRESSED_PUBLIC_KEY_LEN => {
            if pubkey_sec1[0] != 0x04 {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "uncompressed P-256 SEC1 public key must start with 0x04",
                });
            }
        }
        actual => {
            return Err(CryptoError::InvalidLength {
                kind: "P-256 SEC1 public key",
                expected: P256_COMPRESSED_PUBLIC_KEY_LEN,
                actual,
            });
        }
    }

    if digest_32.len() != P256_DIGEST_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "P-256 digest",
            expected: P256_DIGEST_LEN,
            actual: digest_32.len(),
        });
    }
    if sig_64.len() != P256_SIGNATURE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "P-256 ECDSA signature",
            expected: P256_SIGNATURE_LEN,
            actual: sig_64.len(),
        });
    }

    let vk = P256VerifyingKey::from_sec1_bytes(pubkey_sec1).map_err(|_| {
        CryptoError::InvalidPublicKey {
            reason: "invalid NIST P-256 SEC1 public key point",
        }
    })?;
    let sig = P256Signature::from_slice(sig_64).map_err(|_| CryptoError::InvalidSignature {
        reason: "invalid P-256 ECDSA (r, s) scalars",
    })?;

    // `p256::NistP256::NORMALIZE_S` is `false`, so `verify_prehash` accepts high `s` as is.
    Ok(vk.verify_prehash(digest_32, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use k256::schnorr::SigningKey as Bip340SigningKey;
    use p256::ecdsa::SigningKey as P256SigningKey;

    use super::*;
    use crate::ecdsa::{is_low_s_r1, verify_ed25519};
    use crate::keys::sha256;

    fn decode_hex(s: &str) -> Vec<u8> {
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(compact).expect("valid hex test vector")
    }

    #[test]
    fn bip340_official_vectors_0_through_4_and_extended_15_through_18_verify() {
        // Official Bitcoin BIP-340 test vectors 0..=4:
        // https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
        let valid_vectors: &[(u8, &str, &str, &str)] = &[
            (
                0,
                "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215\
                 25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
            ),
            (
                1,
                "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
                "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341\
                 8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
            ),
            (
                2,
                "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
                "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
                "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B\
                 AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
            ),
            (
                3,
                "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC\
                 97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
            ),
            (
                4,
                "D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9",
                "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
                "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63\
                 76AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4",
            ),
        ];

        for &(idx, pk_hex, msg_hex, sig_hex) in valid_vectors {
            let pk = decode_hex(pk_hex);
            let msg = decode_hex(msg_hex);
            let sig = decode_hex(sig_hex);
            assert_eq!(
                verify_schnorr_bip340(&pk, &msg, &sig),
                Ok(true),
                "BIP-340 vector {idx} must verify"
            );

            // Wrong message (flip 1 bit) must return Ok(false).
            let mut wrong_msg = msg.clone();
            wrong_msg[0] ^= 0x01;
            assert_eq!(
                verify_schnorr_bip340(&pk, &wrong_msg, &sig),
                Ok(false),
                "BIP-340 vector {idx} wrong message must fail"
            );
        }

        // Official BIP-340 variable-length message vectors 15..=18 (0B, 1B, 17B, 100B).
        let ext_sk_bytes =
            decode_hex("0340034003400340034003400340034003400340034003400340034003400340");
        let ext_sk = Bip340SigningKey::from_bytes(&ext_sk_bytes.as_slice().try_into().unwrap())
            .expect("valid ext sk");
        let ext_pk = ext_sk.verifying_key().to_bytes();
        assert_eq!(
            ext_pk.as_slice(),
            decode_hex("778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117")
                .as_slice()
        );

        let ext_vectors: &[(u8, Vec<u8>, &str)] = &[
            (
                15,
                vec![],
                "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF\
                 6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63",
            ),
            (
                16,
                vec![0x11],
                "08A20A0AFEF64124649232E0693C583AB1B9934AE63B4C3511F3AE1134C6A303\
                 EA3173BFEA6683BD101FA5AA5DBC1996FE7CACFC5A577D33EC14564CEC2BACBF",
            ),
            (
                17,
                decode_hex("0102030405060708090A0B0C0D0E0F1011"),
                "5130F39A4059B43BC7CAC09A19ECE52B5D8699D1A71E3C52DA9AFDB6B50AC370\
                 C4A482B77BF960F8681540E25B6771ECE1E5A37FD80E5A51897C5566A97EA5A5",
            ),
            (
                18,
                vec![0x99; 100],
                "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8\
                 585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367",
            ),
        ];

        for (idx, msg, sig_hex) in ext_vectors {
            let sig = decode_hex(sig_hex);
            assert_eq!(
                verify_schnorr_bip340(ext_pk.as_slice(), msg, &sig),
                Ok(true),
                "BIP-340 extended vector {idx} must verify"
            );
        }
    }

    #[test]
    fn bip340_official_invalid_vectors_5_through_14_and_length_bounds_reject() {
        let msg = decode_hex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        let pk_v1 = decode_hex("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");

        // Vector 5: public key x-coordinate not on secp256k1 curve -> InvalidPublicKey.
        let pk_not_on_curve =
            decode_hex("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34");
        let sig_v5 = decode_hex(
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769\
             69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        );
        assert!(matches!(
            verify_schnorr_bip340(&pk_not_on_curve, &msg, &sig_v5),
            Err(CryptoError::InvalidPublicKey { .. })
        ));

        // Vector 6: has_even_y(R) is false -> Ok(false).
        let sig_v6 = decode_hex(
            "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A1460297556\
             3CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
        );
        assert_eq!(verify_schnorr_bip340(&pk_v1, &msg, &sig_v6), Ok(false));

        // Vector 7: negated message -> Ok(false).
        let sig_v7 = decode_hex(
            "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F\
             28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        );
        assert_eq!(verify_schnorr_bip340(&pk_v1, &msg, &sig_v7), Ok(false));

        // Vector 8: negated s value -> Ok(false).
        let sig_v8 = decode_hex(
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769\
             961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6",
        );
        assert_eq!(verify_schnorr_bip340(&pk_v1, &msg, &sig_v8), Ok(false));

        // Vector 9: r == 0 (sG - eP is infinite) -> InvalidSignature.
        let sig_v9 = decode_hex(
            "0000000000000000000000000000000000000000000000000000000000000000\
             123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
        );
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1, &msg, &sig_v9),
            Err(CryptoError::InvalidSignature { .. })
        ));

        // Vector 10: sG - eP is infinite (r == 1) -> Ok(false).
        let sig_v10 = decode_hex(
            "0000000000000000000000000000000000000000000000000000000000000001\
             7615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197",
        );
        assert_eq!(verify_schnorr_bip340(&pk_v1, &msg, &sig_v10), Ok(false));

        // Vector 11: r not an X coordinate on the curve -> Ok(false).
        let sig_v11 = decode_hex(
            "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D\
             69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        );
        assert_eq!(verify_schnorr_bip340(&pk_v1, &msg, &sig_v11), Ok(false));

        // Vector 12: r == p (field modulus) -> InvalidSignature.
        let sig_v12 = decode_hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F\
             69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        );
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1, &msg, &sig_v12),
            Err(CryptoError::InvalidSignature { .. })
        ));

        // Vector 13: s == n (curve order) -> InvalidSignature.
        let sig_v13 = decode_hex(
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769\
             FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        );
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1, &msg, &sig_v13),
            Err(CryptoError::InvalidSignature { .. })
        ));

        // Vector 14: public key x > p -> InvalidPublicKey.
        let pk_gt_p =
            decode_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30");
        assert!(matches!(
            verify_schnorr_bip340(&pk_gt_p, &msg, &sig_v5),
            Err(CryptoError::InvalidPublicKey { .. })
        ));

        // s == 0 -> InvalidSignature.
        let mut sig_zero_s = sig_v5.clone();
        sig_zero_s[32..64].fill(0);
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1, &msg, &sig_zero_s),
            Err(CryptoError::InvalidSignature { .. })
        ));

        // Wrong pubkey / signature lengths -> InvalidLength.
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1[..31], &msg, &sig_v6),
            Err(CryptoError::InvalidLength {
                expected: 32,
                actual: 31,
                ..
            })
        ));
        assert!(matches!(
            verify_schnorr_bip340(&pk_v1, &msg, &sig_v6[..63]),
            Err(CryptoError::InvalidLength {
                expected: 64,
                actual: 63,
                ..
            })
        ));
    }

    #[test]
    fn p256_ecdsa_rfc6979_compressed_uncompressed_tampered_and_both_s_vectors() {
        // Official RFC 6979 Appendix A.2.5 (NIST P-256 + SHA-256) keypair.
        let sk_bytes =
            decode_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = P256SigningKey::from_bytes(&sk_bytes.as_slice().try_into().unwrap())
            .expect("valid RFC 6979 P-256 secret key");
        let vk = *sk.verifying_key();
        let pk_compressed = vk.to_sec1_point(true);
        let pk_uncompressed = vk.to_sec1_point(false);
        assert_eq!(
            pk_compressed.as_bytes().len(),
            P256_COMPRESSED_PUBLIC_KEY_LEN
        );
        assert_eq!(
            pk_uncompressed.as_bytes().len(),
            P256_UNCOMPRESSED_PUBLIC_KEY_LEN
        );

        // 1. RFC 6979 "test" vector has low-S -> verifies under BOTH 33B compressed & 65B uncompressed SEC1.
        let digest_test = sha256(b"test");
        let sig_test = decode_hex(
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367\
             019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
        );
        let s_test: [u8; 32] = sig_test[32..64].try_into().unwrap();
        assert!(is_low_s_r1(&s_test));
        assert_eq!(
            verify_p256_ecdsa(pk_compressed.as_bytes(), digest_test.as_bytes(), &sig_test),
            Ok(true)
        );
        assert_eq!(
            verify_p256_ecdsa(
                pk_uncompressed.as_bytes(),
                digest_test.as_bytes(),
                &sig_test
            ),
            Ok(true)
        );

        // Tampered digest, tampered signature, wrong public key -> Ok(false).
        let mut wrong_digest = *digest_test.as_bytes();
        wrong_digest[31] ^= 0x01;
        assert_eq!(
            verify_p256_ecdsa(pk_compressed.as_bytes(), &wrong_digest, &sig_test),
            Ok(false)
        );
        let mut tampered_sig = sig_test.clone();
        tampered_sig[0] ^= 0x01;
        assert_eq!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_test.as_bytes(),
                &tampered_sig
            ),
            Ok(false)
        );

        // 2. RFC 6979 "sample" vector has high-S (`s = f7cb... > n/2`): it verifies, as in
        //    RIP-7212 / EIP-7951, and so does its low-S twin `(r, n - s)`, against both keys.
        let digest_sample = sha256(b"sample");
        let sig_sample_high_s = decode_hex(
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
             f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        );
        let s_high: [u8; 32] = sig_sample_high_s[32..64].try_into().unwrap();
        assert!(!is_low_s_r1(&s_high));
        assert_eq!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_sample.as_bytes(),
                &sig_sample_high_s
            ),
            Ok(true)
        );
        assert_eq!(
            verify_p256_ecdsa(
                pk_uncompressed.as_bytes(),
                digest_sample.as_bytes(),
                &sig_sample_high_s
            ),
            Ok(true)
        );
        let mut tampered_high_s = sig_sample_high_s.clone();
        tampered_high_s[63] ^= 0x01;
        assert_eq!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_sample.as_bytes(),
                &tampered_high_s
            ),
            Ok(false)
        );

        let sig_sample_low_s = P256Signature::from_slice(&sig_sample_high_s)
            .expect("parse high-s")
            .normalize_s()
            .to_bytes();
        assert_eq!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_sample.as_bytes(),
                sig_sample_low_s.as_slice()
            ),
            Ok(true)
        );
        assert_eq!(
            verify_p256_ecdsa(
                pk_uncompressed.as_bytes(),
                digest_sample.as_bytes(),
                sig_sample_low_s.as_slice()
            ),
            Ok(true)
        );

        // 3. Invalid SEC1 points (identity, hybrid prefix, off-curve) and zero/out-of-range scalars.
        assert!(matches!(
            verify_p256_ecdsa(&[0x00], digest_test.as_bytes(), &sig_test),
            Err(CryptoError::InvalidLength { .. })
        ));
        let mut bad_prefix_33 = pk_compressed.as_bytes().to_vec();
        bad_prefix_33[0] = 0x04;
        assert!(matches!(
            verify_p256_ecdsa(&bad_prefix_33, digest_test.as_bytes(), &sig_test),
            Err(CryptoError::InvalidPublicKey { .. })
        ));
        let mut bad_prefix_65 = pk_uncompressed.as_bytes().to_vec();
        bad_prefix_65[0] = 0x06; // hybrid prefix rejected
        assert!(matches!(
            verify_p256_ecdsa(&bad_prefix_65, digest_test.as_bytes(), &sig_test),
            Err(CryptoError::InvalidPublicKey { .. })
        ));
        let mut off_curve_65 = pk_uncompressed.as_bytes().to_vec();
        off_curve_65[64] ^= 0x01;
        assert!(matches!(
            verify_p256_ecdsa(&off_curve_65, digest_test.as_bytes(), &sig_test),
            Err(CryptoError::InvalidPublicKey { .. })
        ));

        let mut zero_r = sig_test.clone();
        zero_r[0..32].fill(0);
        assert!(matches!(
            verify_p256_ecdsa(pk_compressed.as_bytes(), digest_test.as_bytes(), &zero_r),
            Err(CryptoError::InvalidSignature { .. })
        ));
        let mut zero_s = sig_test.clone();
        zero_s[32..64].fill(0);
        assert!(matches!(
            verify_p256_ecdsa(pk_compressed.as_bytes(), digest_test.as_bytes(), &zero_s),
            Err(CryptoError::InvalidSignature { .. })
        ));

        // s = n is out of range and fails closed; s = n - 1 parses but does not verify.
        let mut s_is_n = sig_test.clone();
        s_is_n[32..64].copy_from_slice(&decode_hex(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        ));
        assert!(matches!(
            verify_p256_ecdsa(pk_compressed.as_bytes(), digest_test.as_bytes(), &s_is_n),
            Err(CryptoError::InvalidSignature { .. })
        ));
        let mut s_is_n_minus_1 = sig_test.clone();
        s_is_n_minus_1[32..64].copy_from_slice(&decode_hex(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        ));
        assert_eq!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_test.as_bytes(),
                &s_is_n_minus_1
            ),
            Ok(false)
        );

        // Wrong digest / sig / pubkey lengths -> InvalidLength.
        assert!(matches!(
            verify_p256_ecdsa(&[0x02; 32], digest_test.as_bytes(), &sig_test),
            Err(CryptoError::InvalidLength { .. })
        ));
        assert!(matches!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                &digest_test.as_bytes()[..31],
                &sig_test
            ),
            Err(CryptoError::InvalidLength { .. })
        ));
        assert!(matches!(
            verify_p256_ecdsa(
                pk_compressed.as_bytes(),
                digest_test.as_bytes(),
                &sig_test[..63]
            ),
            Err(CryptoError::InvalidLength { .. })
        ));
    }

    #[test]
    fn ed25519_rfc8032_vectors_and_small_order_rejection_parity() {
        // Official RFC 8032 Section 7.1 Test Vectors 1, 2, 3.
        let vectors: &[(&str, &str, &str)] = &[
            // TEST 1 (empty message)
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            // TEST 2 (1-byte message 0x72)
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            // TEST 3 (2-byte message 0xaf82)
            (
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];

        for (i, &(pk_hex, msg_hex, sig_hex)) in vectors.iter().enumerate() {
            let pk = decode_hex(pk_hex);
            let msg = decode_hex(msg_hex);
            let sig = decode_hex(sig_hex);
            assert_eq!(
                verify_ed25519(&pk, &msg, &sig),
                Ok(true),
                "RFC 8032 vector {} must verify",
                i + 1
            );

            // Tampered signature -> Ok(false).
            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 0x80;
            assert_eq!(verify_ed25519(&pk, &msg, &bad_sig), Ok(false));

            // Wrong message -> Ok(false).
            let mut bad_msg = msg.clone();
            bad_msg.push(0x00);
            assert_eq!(verify_ed25519(&pk, &bad_msg, &sig), Ok(false));
        }

        // Small-order identity public key (0x01 || 0^31) must be rejected by verify_strict.
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 0x01;
        let zero_sig = [0u8; 64];
        assert_eq!(verify_ed25519(&identity_pk, b"msg", &zero_sig), Ok(false));

        // Length validation.
        assert!(matches!(
            verify_ed25519(&[0u8; 31], b"msg", &zero_sig),
            Err(CryptoError::InvalidLength {
                expected: 32,
                actual: 31,
                ..
            })
        ));
        assert!(matches!(
            verify_ed25519(&identity_pk, b"msg", &[0u8; 63]),
            Err(CryptoError::InvalidLength {
                expected: 64,
                actual: 63,
                ..
            })
        ));
    }
}
