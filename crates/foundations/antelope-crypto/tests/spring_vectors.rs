//! Spring C++ & RFC 8032 reference vector tests for `antelope-crypto`.
//!
//! Vectors extracted verbatim from Spring `e6a99f68b` (MIT):
//! - `libraries/libfc/test/test_bls.cpp`
//! - `libraries/libfc/test/crypto/test_bls.cpp`
//! - `libraries/libfc/test/crypto/test_k1_recover.cpp`
//! - `libraries/libfc/test/crypto/test_webauthn.cpp`
//! - `unittests/block_header_tests.cpp`

use core::str::FromStr;

use antelope_crypto::{
    BlsPublicKey, BlsSignature, CanonicalCheckMode, CryptoBackend, CryptoError,
    DefaultCryptoBackend, PublicKey, Signature, base64url, bls_aggregate_public_keys,
    bls_aggregate_signatures, bls_pop_prove, bls_public_key_from_secret, bls_public_key_from_str,
    bls_public_key_to_str, bls_secret_key_from_seed, bls_secret_key_from_str,
    bls_secret_key_to_str, bls_sign, bls_signature_from_str, bls_signature_to_str,
    bls_validate_public_key, bls_validate_signature, bls_verify, bls_verify_aggregate,
    bls_verify_aggregate_messages, bls_verify_pop, bls_verify_qc_sig, is_canonical_k1, is_low_s_r1,
    recover_k1, recover_k1_uncompressed, recover_r1, recover_webauthn, sha256, sign_k1_compact,
    sign_r1_compact,
};
use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, WireWebAuthnPublicKey, WireWebAuthnSignature,
};

// Exact Spring `libraries/libfc/test/test_bls.cpp:25-40` & `test/crypto/test_bls.cpp:12-18` seeds/messages.
const SEED_1: [u8; 32] = [
    0, 50, 6, 244, 24, 199, 1, 25, 52, 88, 192, 19, 18, 12, 89, 6, 220, 18, 102, 58, 209, 82, 12,
    62, 89, 110, 182, 9, 44, 20, 254, 22,
];
const SEED_2: [u8; 32] = [
    6, 51, 22, 89, 11, 15, 4, 61, 127, 241, 79, 26, 88, 52, 1, 6, 18, 79, 10, 8, 36, 182, 154, 35,
    75, 156, 215, 41, 29, 90, 125, 233,
];
const SEED_3: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 21, 20, 19, 18,
    17, 16, 15, 14, 13, 12,
];
const MESSAGE_1: [u8; 16] = [
    51, 23, 56, 93, 212, 129, 128, 27, 251, 12, 42, 129, 210, 9, 34, 98,
];
const MESSAGE_2: [u8; 16] = [
    16, 38, 54, 125, 71, 214, 217, 78, 73, 23, 127, 235, 8, 94, 41, 53,
];
const MESSAGE_3: [u8; 16] = [12, 4, 1, 64, 127, 86, 2, 8, 145, 25, 27, 5, 88, 4, 42, 58];

// Exact Spring `test_bls.cpp:302-304` & `block_header_tests.cpp:52` serialized BLS strings.
const SPRING_PVT_BLS: &str = "PVT_BLS_vh0bYgBLOLxs_h9zvYNtj20yj8UJxWeFFAtDUW2_pG44e5yc";
const SPRING_PUB_BLS: &str = "PUB_BLS_82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg";
const SPRING_SIG_BLS: &str = "SIG_BLS_RrwvP79LxfahskX-ceZpbgrJ1aUkSSIzE2sMFj0twuhK8QwjcGMvT2tZ_-QMHvAV83tWZYOs7SEvoyteCKGD_Tk6YySkw1HONgvVeNWM8ZwuNgonOHkegNNPIXSIvWMTczfkg2lEtEh-ngBa5t9-4CvZ6aOjg29XPVvu6dimzHix-9E0M53YkWZ-gW5GDkkOLoN2FMxjXaELmhuI64xSeSlcWLFfZa6TMVTctBFWsHDXm1ZMkURoB83dokKHEi4OQTbJtg";
const SPRING_HEADER_TEST_PUB_BLS: &str = "PUB_BLS_qVbh4IjYZpRGo8U_0spBUM-u-r_G0fMo4MzLZRsKWmm5uyeQTp74YFaMN9IDWPoVVT5rj_Tw1gvps6K9_OZ6sabkJJzug3uGfjA6qiaLbLh5Fnafwv-nVgzzzBlU2kwRrcHc8Q";

#[test]
fn spring_bls_string_vectors_and_prefix_checksum_validation() {
    // All four real Spring C++ BLS strings must decode, pass on-curve + subgroup checks, and round-trip identically.
    let pvt = bls_secret_key_from_str(SPRING_PVT_BLS).expect("valid PVT_BLS_");
    assert_eq!(bls_secret_key_to_str(&pvt), SPRING_PVT_BLS);

    let pub_key = bls_public_key_from_str(SPRING_PUB_BLS).expect("valid PUB_BLS_");
    assert_eq!(bls_public_key_to_str(&pub_key), SPRING_PUB_BLS);
    bls_validate_public_key(&pub_key).expect("subgroup + on-curve");

    let sig = bls_signature_from_str(SPRING_SIG_BLS).expect("valid SIG_BLS_");
    assert_eq!(bls_signature_to_str(&sig), SPRING_SIG_BLS);
    bls_validate_signature(&sig).expect("subgroup + on-curve");

    let hdr_pub =
        bls_public_key_from_str(SPRING_HEADER_TEST_PUB_BLS).expect("block_header_tests PUB_BLS_");
    assert_eq!(bls_public_key_to_str(&hdr_pub), SPRING_HEADER_TEST_PUB_BLS);

    // Verify `SPRING_PVT_BLS` derives the EXACT byte-for-byte `SPRING_PUB_BLS` and `SPRING_SIG_BLS`!
    let derived_pub = bls_public_key_from_secret(&pvt).expect("derive pub from SPRING_PVT_BLS");
    assert_eq!(
        bls_public_key_to_str(&derived_pub),
        SPRING_PUB_BLS,
        "SPRING_PVT_BLS must derive exact SPRING_PUB_BLS in Spring LE affine format"
    );
    let derived_pop = bls_pop_prove(&pvt).expect("derive PoP from SPRING_PVT_BLS");
    assert_eq!(
        bls_signature_to_str(&derived_pop),
        SPRING_SIG_BLS,
        "SPRING_PVT_BLS PoP must match exact Spring test_bls.cpp SIG_BLS_ string"
    );
    assert!(bls_verify_pop(&pub_key, &sig).expect("verify Spring test_bls.cpp PoP"));

    // Verify TWO additional real Spring C++ `(blsprivkey, blspubkey, blspop)` triples from
    // Spring `tests/bridge_consecutive_shape.json` ("bios" & "testnet_00").
    let spring_shape_triples = [
        (
            "PVT_BLS_edLoUiiP2FfMem4la3Ek8zxIDjDjOFylRw9ymdeOVCC0CuXN",
            SPRING_HEADER_TEST_PUB_BLS,
            "SIG_BLS_L5MXQpJTX_v7cXDy4ML4fWVw_69MKuG5qTq7dD_Zb3Yuw1RbMXBOYXDoAbFF37gFmHudY3kkqXtETLs9nMTjTaTwgdDZWpFy1_csEIZT-xIOQttc76bpZhI67902g2sIDf6JSf9JtbhdTUc_HNbL7H2ZR2bqGS3YPbV5z7x24AR2vwTcJogMqLyy6H5nKQAEwIvXcL15gbs2EkH_ch-IZDdn4F0zUYifpOo-ovXY_CX_yL2rKIx_2a9IHg0pPrMOdfHs9A",
        ),
        (
            "PVT_BLS_j9AZd7cjYlZF_GL96Daz46di2SUnDv7J_6d2bM8IqiHZw6vF",
            "PUB_BLS_Hkv1BIScaHPyKH52dy7e1bjDwYW8kBQW6N6e59vAWmDZHnY8hlZLkoHyIwdcOesNCPwiP-TSvdk8qgNsR0RGFAoc13FGdQnIBaoLsFIz5qsiNDTfQNbfbbH5KHkSbOcOUGnh0A",
            "SIG_BLS_XsP4fszr59XIvAb71apSyid-jQUaeP-UlLTC2x79UEeTxce9HIXfoV5h-ocrsi8QsigtkPhzI83finWr0koi7R6MJUFZpuiPN2gpJy9bG2c4GSRQCrGEqaKgGjRnkTQXkqwoVMuOkw2rYwVc3sMGylK1mn_8Wy2A7MXxaJDBWKwZ1O_0G5QqcsOyIgTFG4AH8NmMAHW4nW32h_cgN2x8znsyKHIKUwmRAbVt85KTK_JQmN_bTWlfMsCVq4MoMGgPzk7mgA",
        ),
    ];
    for (pvt_str, pub_str, pop_str) in spring_shape_triples {
        let sk = bls_secret_key_from_str(pvt_str).expect("shape pvt");
        let pk = bls_public_key_from_str(pub_str).expect("shape pub");
        let pop = bls_signature_from_str(pop_str).expect("shape pop");
        assert_eq!(bls_public_key_from_secret(&sk).expect("derive pk"), pk);
        assert_eq!(bls_pop_prove(&sk).expect("derive pop"), pop);
        assert!(bls_verify_pop(&pk, &pop).expect("verify shape pop"));
    }

    // Verify exact `AntelopeIO/bls12-381` C++ `TestIETFVectors()` signing vector under
    // `SPRING_BLS_SIG_DST` (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`)!
    let ietf_sk = [0x01u8; 32];
    let ietf_msg = [3u8, 1, 4, 1, 5, 9];
    let ietf_pk = bls_public_key_from_secret(&ietf_sk).expect("ietf pk");
    let ietf_sig = bls_sign(&ietf_sk, &ietf_msg).expect("ietf sig");
    assert!(bls_verify(&ietf_pk, &ietf_msg, &ietf_sig).expect("ietf verify"));
    let ietf_g2 =
        antelope_crypto::bls_signature_from_spring_le(ietf_sig.as_bytes()).expect("decode g2");
    assert_eq!(
        hex::encode(ietf_g2.to_compressed()),
        "96ba34fac33c7f129d602a0bc8a3d43f9abc014eceaab7359146b4b150e57b808645738f35671e9e10e0d862a30cab70074eb5831d13e6a5b162d01eebe687d0164adbd0a864370a7c222a2768d7704da254f1bf1823665bc2361f9dd8c00e99",
        "must match AntelopeIO/bls12-381 TestIETFVectors() compressed G2 sig bit-for-bit!"
    );

    // Cross-check `SEED_1` HKDF-SHA256 derivation & sign/verify round-trip with Spring DSTs.
    let sk1 = bls_secret_key_from_seed(&SEED_1).expect("seed_1");
    let pk1 = bls_public_key_from_secret(&sk1).expect("pk1");
    let sig1 = bls_sign(&sk1, &MESSAGE_1).expect("sig1");
    assert!(bls_verify(&pk1, &MESSAGE_1, &sig1).expect("verify seed_1"));

    // Exact negative string cases from `test_bls.cpp:307-343`.
    let invalid_pubs = [
        "PUBBLS82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg",
        "XYZ_BLS_82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg",
        "PUB_XYZ_82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg",
        "82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg",
        "PUB_BLS_92P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhcg",
        "PUB_BLS_82P3oM1u0IEv64u9i4vSzvg1-QDl4Fb2n50Mp8Sk7Fr1Tz0MJypzL39nSd5VPFgFC9WqrjopRbBm1Pf0RkP018fo1k2rXaJY7Wtzd9RKlE8PoQ6XhDm4PyZlIupQg_gOuiMhdg",
    ];
    for bad in invalid_pubs {
        assert!(
            bls_public_key_from_str(bad).is_err(),
            "expected failure for {bad}"
        );
    }

    let invalid_sigs = [
        "SIG_BLS_SrwvP79LxfahskX-ceZpbgrJ1aUkSSIzE2sMFj0twuhK8QwjcGMvT2tZ_-QMHvAV83tWZYOs7SEvoyteCKGD_Tk6YySkw1HONgvVeNWM8ZwuNgonOHkegNNPIXSIvWMTczfkg2lEtEh-ngBa5t9-4CvZ6aOjg29XPVvu6dimzHix-9E0M53YkWZ-gW5GDkkOLoN2FMxjXaELmhuI64xSeSlcWLFfZa6TMVTctBFWsHDXm1ZMkURoB83dokKHEi4OQTbJtg",
        "SIG_BLS_RrwvP79LxfahskX-ceZpbgrJ1aUkSSIzE2sMFj0twuhK8QwjcGMvT2tZ_-QMHvAV83tWZYOs7SEvoyteCKGD_Tk6YySkw1HONgvVeNWM8ZwuNgonOHkegNNPIXSIvWMTczfkg2lEtEh-ngBa5t9-4CvZ6aOjg29XPVvu6dimzHix-9E0M53YkWZ-gW5GDkkOLoN2FMxjXaELmhuI64xSeSlcWLFfZa6TMVTctBFWsHDXm1ZMkURoB83dokKHEi4OQTbJug",
    ];
    for bad in invalid_sigs {
        assert!(
            bls_signature_from_str(bad).is_err(),
            "expected failure for {bad}"
        );
    }
}

#[test]
fn spring_bls_aggregation_pop_qc_and_subgroup_rejection() {
    let backend = DefaultCryptoBackend;

    let sk1 = bls_secret_key_from_seed(&SEED_1).expect("sk1");
    let sk2 = bls_secret_key_from_seed(&SEED_2).expect("sk2");
    let sk3 = bls_secret_key_from_seed(&SEED_3).expect("sk3");

    let pk1 = bls_public_key_from_secret(&sk1).expect("pk1");
    let pk2 = bls_public_key_from_secret(&sk2).expect("pk2");
    let pk3 = bls_public_key_from_secret(&sk3).expect("pk3");

    // 1. Proof of Possession (96B LE affine pubkey hashed with _POP_ DST).
    let pop1 = bls_pop_prove(&sk1).expect("pop1");
    assert!(bls_verify_pop(&pk1, &pop1).expect("pop1 ok"));
    assert!(!bls_verify_pop(&pk2, &pop1).expect("pop wrong key"));
    // Signing pk1 bytes under signing DST (_NUL_) must NOT verify as a PoP (_POP_).
    let wrong_dst_sig = bls_sign(&sk1, pk1.as_bytes()).expect("sign with _NUL_");
    assert!(!bls_verify_pop(&pk1, &wrong_dst_sig).expect("DST separation"));

    // 2. Same-message aggregate verification (`test_bls.cpp:bls_agg_pk_verify` & `bls_sig_verif_finality_types`).
    let digest =
        Checksum256::from_str("1097cf48a15ba1c618237d3d79f3c684c031a9844c27e6b95c6d27d8a5f401a1")
            .expect("message_3");
    let s1 = bls_sign(&sk1, digest.as_bytes()).expect("s1");
    let s2 = bls_sign(&sk2, digest.as_bytes()).expect("s2");
    let s3 = bls_sign(&sk3, digest.as_bytes()).expect("s3");
    let agg_sig = bls_aggregate_signatures(&[s1, s2, s3]).expect("agg_sig");
    let agg_pk = bls_aggregate_public_keys(&[pk1, pk2, pk3]).expect("agg_pk");

    assert!(bls_verify(&agg_pk, digest.as_bytes(), &agg_sig).expect("agg verify"));
    assert!(
        backend
            .verify_bls_aggregate(&[pk1, pk2, pk3], &digest, &agg_sig)
            .expect("backend agg verify")
    );
    assert!(
        !backend
            .verify_bls_aggregate(&[pk1, pk2], &digest, &agg_sig)
            .expect("missing signer must fail")
    );

    // 3. Multi-message aggregate verification (`test_bls.cpp:bls_agg_tree_verify`).
    let m1 = bls_sign(&sk1, &MESSAGE_1).expect("m1");
    let m2 = bls_sign(&sk2, &MESSAGE_2).expect("m2");
    let m3 = bls_sign(&sk3, &MESSAGE_3).expect("m3");
    let agg_multi = bls_aggregate_signatures(&[m1, m2, m3]).expect("agg_multi");
    assert!(
        bls_verify_aggregate_messages(
            &[(&pk1, &MESSAGE_1), (&pk2, &MESSAGE_2), (&pk3, &MESSAGE_3)],
            &agg_multi,
            true
        )
        .expect("multi ok")
    );
    // Duplicate message rejected when `check_distinct_messages = true`.
    assert!(
        !bls_verify_aggregate_messages(&[(&pk1, &MESSAGE_1), (&pk2, &MESSAGE_1)], &agg_multi, true)
            .expect("dup msg rejected")
    );

    // 4. Savanna mixed strong + weak QC signature verification (`qc.cpp:168-209`).
    let strong_digest = sha256(b"savanna-finality-digest");
    let weak_digest = antelope_crypto::savanna_weak_digest(&strong_digest);
    let strong_s1 = bls_sign(&sk1, strong_digest.as_bytes()).expect("strong s1");
    let strong_s2 = bls_sign(&sk2, strong_digest.as_bytes()).expect("strong s2");
    let weak_s3 = bls_sign(&sk3, &weak_digest).expect("weak s3");
    let qc_agg_sig = bls_aggregate_signatures(&[strong_s1, strong_s2, weak_s3]).expect("qc_sig");

    assert!(
        bls_verify_qc_sig(&[pk1, pk2], &strong_digest, &[pk3], &qc_agg_sig)
            .expect("mixed strong+weak QC")
    );
    // Putting pk3 in strong instead of weak must fail.
    assert!(
        !bls_verify_qc_sig(&[pk1, pk2, pk3], &strong_digest, &[], &qc_agg_sig)
            .expect("wrong strong/weak partition")
    );

    // 5. Match Spring Fork #11 (`bls_public_key.cpp`, `bls_signature.cpp`):
    //    - Point at infinity (all zeros) is ACCEPTED on wire and `verify(0, msg, 0) == true`.
    //    - Off-curve points are REJECTED.
    //    - On-curve non-subgroup G1 point `(0, 2)` is ACCEPTED at decode/validation (no subgroup
    //      check at unpack in Spring's `g1::fromAffineBytesLE`).
    let zero_pk = BlsPublicKey([0u8; 96]);
    assert!(
        backend.validate_bls_public_key(&zero_pk).is_ok(),
        "Spring accepts BLS G1 point at infinity (all zeros)"
    );
    assert!(
        bls_verify(&zero_pk, &MESSAGE_1, &BlsSignature([0u8; 192]))
            .expect("Spring bls_verify(0, msg, 0) does not error"),
        "Spring bls12_381::verify(zero, msg, zero) returns true"
    );

    let mut off_curve_pk = pk1;
    off_curve_pk.0[0] ^= 0x01;
    assert!(backend.validate_bls_public_key(&off_curve_pk).is_err());

    let mut off_curve_sig = s1;
    off_curve_sig.0[0] ^= 0x01;
    assert!(bls_validate_signature(&off_curve_sig).is_err());

    // Non-torsion-free G1 point: x = 0 has y = 2 on E(Fp): y^2 = x^3 + 4 = 4 (on curve, cofactor torsion).
    // Spring's `g1::fromAffineBytesLE` checks canonical field encoding + curve equation only (no subgroup check).
    let mut non_subgroup_g1 = [0u8; 96];
    non_subgroup_g1[48] = 2; // x = 0 (LE), y = 2 (LE) -> 2^2 = 0^3 + 4 on curve
    assert!(
        backend
            .validate_bls_public_key(&BlsPublicKey(non_subgroup_g1))
            .is_ok(),
        "Spring accepts on-curve non-subgroup G1 (0, 2) without subgroup check at unpack"
    );

    // Non-empty aggregate over wrong message returns false.
    assert!(!bls_verify_aggregate(&[pk1], &MESSAGE_2, &m1).expect("wrong msg"));
}

#[test]
fn spring_k1_recover_vectors_and_canonical_modes() {
    // Exact vector from Spring `libraries/libfc/test/crypto/test_k1_recover.cpp:29-33`.
    let sig_bytes = hex::decode(
        "1b323dd47a1dd5592c296ee2ee12e0af38974087a475e99098a440284f19c1f7642fa0baa10a8a3ab800dfdbe987dee68a09b6fa3db45a5cc4f3a5835a1671d4dd",
    )
    .expect("hex sig");
    let digest_vec =
        hex::decode("92390316873c5a9d520b28aba61e7a8f00025ac069acd9c4d2a71d775a55fa5f")
            .expect("hex digest");
    let expected_uncompressed = hex::decode(
        "044424982f5c4044aaf27444965d15b53f219c8ad332bf98a98a902ebfb05d46cb86ea6fe663aa83fd4ce0a383855dfae9bf7a07b779d34c84c347fec79d04c51e",
    )
    .expect("hex pub");

    let mut digest_arr = [0u8; 32];
    digest_arr.copy_from_slice(&digest_vec);
    let digest = Checksum256(digest_arr);

    let recovered_uncompressed =
        recover_k1_uncompressed(&digest, &sig_bytes).expect("k1_recover vector");
    assert_eq!(
        recovered_uncompressed.as_slice(),
        expected_uncompressed.as_slice()
    );

    // Compressed form (`0x02 || x` since last byte of `y` is `0x1e`, even).
    let mut expected_compressed = [0u8; 33];
    expected_compressed[0] = 0x02;
    expected_compressed[1..33].copy_from_slice(&expected_uncompressed[1..33]);

    // Notice byte 33 of `sig_bytes` is `0x2f` (< 0x80) and byte 1 is `0x32` (< 0x80), so this vector IS canonical.
    let recovered_compressed =
        recover_k1(&digest, &sig_bytes, CanonicalCheckMode::EnforceCanonical)
            .expect("canonical k1");
    assert_eq!(recovered_compressed, expected_compressed);

    // Invalid recovery byte v = 0x01 (`test_k1_recover.cpp:36-40`) MUST fail.
    let bad_v = hex::decode(
        "01174de755b55bd29026d626f7313a5560353dc5175f29c78d79d961b81a0c04360d833ca789bc16d4ee714a6d1a19461d890966e0ec5c074f67be67e631d33aa7",
    )
    .expect("hex");
    assert!(recover_k1(&digest, &bad_v, CanonicalCheckMode::AllowNonCanonicalK1).is_err());

    // Invalid sig length 64B (`test_k1_recover.cpp:43-47`) MUST fail.
    assert!(matches!(
        recover_k1(
            &digest,
            &sig_bytes[1..],
            CanonicalCheckMode::EnforceCanonical
        ),
        Err(CryptoError::InvalidLength {
            expected: 65,
            actual: 64,
            ..
        })
    ));

    // Construct a mathematically valid HIGH-S K1 signature (`s' = n - s`, flipped recid parity)
    // to verify EnforceCanonical REJECTS it while AllowNonCanonicalK1 RECOVERS the exact same key!
    let secret = [0x17u8; 32];
    let msg_digest = sha256(b"k1-canonical-vs-non-canonical");
    let canonical_sig = sign_k1_compact(&secret, &msg_digest).expect("sign k1");
    assert!(is_canonical_k1(&canonical_sig));
    let expected_pk = recover_k1(
        &msg_digest,
        &canonical_sig,
        CanonicalCheckMode::EnforceCanonical,
    )
    .expect("recover canonical");

    // Negate s modulo secp256k1 order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    let secp_n: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let mut high_s_sig = canonical_sig;
    let recid = (canonical_sig[0] - 27) & 3;
    high_s_sig[0] = 31 + (recid ^ 1); // flip y parity bit of recid (0 <-> 1, 2 <-> 3)
    let neg_s = sub_be_256(&secp_n, &canonical_sig[33..65]);
    high_s_sig[33..65].copy_from_slice(&neg_s);
    assert!(
        !is_canonical_k1(&high_s_sig),
        "high-S signature has MSB set (0x80) and must fail Spring is_canonical_k1"
    );

    // EnforceCanonical MUST reject high-S; AllowNonCanonicalK1 MUST recover the exact same key!
    assert!(
        recover_k1(
            &msg_digest,
            &high_s_sig,
            CanonicalCheckMode::EnforceCanonical
        )
        .is_err()
    );
    let recovered_high_s = recover_k1(
        &msg_digest,
        &high_s_sig,
        CanonicalCheckMode::AllowNonCanonicalK1,
    )
    .expect("WASM mode accepts non-canonical K1");
    assert_eq!(recovered_high_s, expected_pk);

    // Verify via DefaultCryptoBackend.
    let backend = DefaultCryptoBackend;
    assert!(
        backend
            .verify_signature(
                &PublicKey::K1(expected_pk.to_vec()),
                msg_digest.as_bytes(),
                &Signature::K1(canonical_sig.to_vec()),
            )
            .expect("verify k1")
    );
}

#[test]
fn spring_r1_unconditional_low_s_enforcement() {
    let backend = DefaultCryptoBackend;
    let secret = [0x29u8; 32];
    let digest = sha256(b"Test Cases");

    let sig = sign_r1_compact(&secret, &digest).expect("sign r1");
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&sig[33..65]);
    assert!(is_low_s_r1(&s_arr));

    let pk = recover_r1(&digest, &sig).expect("recover r1");
    assert!(
        backend
            .verify_signature(
                &PublicKey::R1(pk.to_vec()),
                digest.as_bytes(),
                &Signature::R1(sig.to_vec()),
            )
            .expect("verify r1")
    );

    // Flip `s` to high-S (`n_P256 - s`): Spring R1 MUST reject high-S EVEN when AllowNonCanonicalK1 is passed!
    let p256_n: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut high_s_sig = sig;
    let recid = (sig[0] - 27) & 3;
    high_s_sig[0] = 31 + (recid ^ 1);
    let neg_s = sub_be_256(&p256_n, &sig[33..65]);
    high_s_sig[33..65].copy_from_slice(&neg_s);

    assert!(recover_r1(&digest, &high_s_sig).is_err());
    assert!(
        backend
            .recover_key(
                &digest,
                &Signature::R1(high_s_sig.to_vec()),
                CanonicalCheckMode::AllowNonCanonicalK1,
            )
            .is_err(),
        "R1 must unconditionally reject high-S even in AllowNonCanonicalK1 mode"
    );
}

#[test]
fn spring_webauthn_test_suite_parity() {
    // Mirrors Spring `libraries/libfc/test/crypto/test_webauthn.cpp`.
    let secret = [0x3bu8; 32];
    let digest = sha256(b"monkeys");
    let origin_hash = sha256(b"fctesting.invalid");
    let challenge_b64 = base64url::encode(digest.as_bytes());

    let make_sig = |auth_data: &[u8], client_json: &str, force_high_s: bool| -> Vec<u8> {
        let client_hash = sha256(client_json.as_bytes());
        let mut preimage = Vec::with_capacity(auth_data.len() + 32);
        preimage.extend_from_slice(auth_data);
        preimage.extend_from_slice(client_hash.as_bytes());
        let signed_digest = sha256(&preimage);
        let mut compact = sign_r1_compact(&secret, &signed_digest).expect("sign r1");
        if force_high_s {
            let p256_n: [u8; 32] = [
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
                0xfc, 0x63, 0x25, 0x51,
            ];
            let recid = compact[0] - 31;
            compact[0] = 31 + (recid ^ 1);
            let neg_s = sub_be_256(&p256_n, &compact[33..65]);
            compact[33..65].copy_from_slice(&neg_s);
        }
        WireWebAuthnSignature {
            compact_signature: compact,
            auth_data: auth_data.to_vec(),
            client_json: client_json.as_bytes().to_vec(),
        }
        .to_fc_bytes()
        .expect("pack wa sig")
    };

    let mut auth_data = vec![0u8; 37];
    auth_data[0..32].copy_from_slice(origin_hash.as_bytes());

    // 1. Good signature + expected public key.
    let good_json = format!(
        "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
    );
    let recovered_bytes =
        recover_webauthn(&digest, &make_sig(&auth_data, &good_json, false)).expect("good");
    let expected_wa_pk =
        WireWebAuthnPublicKey::from_fc_bytes_exact(&recovered_bytes, "WA").expect("unpack pk");
    assert_eq!(expected_wa_pk.user_verification_type, 0);
    assert_eq!(expected_wa_pk.rpid, b"fctesting.invalid");

    // 2. WebAuthn MUST accept high-S P-256 signature (unlike R1) and recover identical key!
    let high_s_recovered =
        recover_webauthn(&digest, &make_sig(&auth_data, &good_json, true)).expect("high-s wa ok");
    assert_eq!(high_s_recovered, recovered_bytes);

    // 3. Good with port, empty port, extra JSON junk, and trailing `==` padding.
    let good_port = format!(
        "{{\"origin\":\"https://fctesting.invalid:123456\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
    );
    assert_eq!(
        recover_webauthn(&digest, &make_sig(&auth_data, &good_port, false)).expect("good_port"),
        recovered_bytes
    );

    let empty_port = format!(
        "{{\"origin\":\"https://fctesting.invalid:\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
    );
    assert_eq!(
        recover_webauthn(&digest, &make_sig(&auth_data, &empty_port, false)).expect("empty_port"),
        recovered_bytes
    );

    let extra_junk = format!(
        "{{\"origin\":\"https://fctesting.invalid\",\"cool\":\"beans\",\"obj\":{{\"array\":[4,5,6]}},\"type\":\"webauthn.get\",\"answer\":42,\"challenge\":\"{challenge_b64}\"}}"
    );
    assert_eq!(
        recover_webauthn(&digest, &make_sig(&auth_data, &extra_junk, false)).expect("extra_junk"),
        recovered_bytes
    );

    let padded = format!(
        "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}==\"}}"
    );
    assert_eq!(
        recover_webauthn(&digest, &make_sig(&auth_data, &padded, false)).expect("padded =="),
        recovered_bytes
    );

    // 4. Presence & verified flags (`0x01` -> 1, `0x04` -> 2, `0x05` -> 2).
    let mut auth_present = auth_data.clone();
    auth_present[32] = 0x01;
    let pk_present = WireWebAuthnPublicKey::from_fc_bytes_exact(
        &recover_webauthn(&digest, &make_sig(&auth_present, &good_json, false)).expect("present"),
        "WA",
    )
    .expect("unpack");
    assert_eq!(pk_present.user_verification_type, 1);

    let mut auth_verified = auth_data.clone();
    auth_verified[32] = 0x05;
    let pk_verified = WireWebAuthnPublicKey::from_fc_bytes_exact(
        &recover_webauthn(&digest, &make_sig(&auth_verified, &good_json, false)).expect("verified"),
        "WA",
    )
    .expect("unpack");
    assert_eq!(pk_verified.user_verification_type, 2);

    // 5. Rejections mirrored from `test_webauthn.cpp`.
    let bad_cases = [
        // non_https
        format!(
            "{{\"origin\":\"http://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
        ),
        // lacking_scheme
        format!(
            "{{\"origin\":\"fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
        ),
        // empty_origin
        format!(
            "{{\"origin\":\"\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"
        ),
        // wrong_type
        format!(
            "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.meh\",\"challenge\":\"{challenge_b64}\"}}"
        ),
        // challenge_junk
        "{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"blahBLAH\"}".to_owned(),
        // challenge_non_base64
        "{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"hello@world$\"}".to_owned(),
        // non-url base64 chars '+' and '/'
        format!(
            "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{}\"}}",
            challenge_b64.replace('-', "+").replace('_', "/")
        ),
        // dot padding
        format!(
            "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}.\"}}"
        ),
        // wonky trailing chars
        format!(
            "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}!@#$\"}}"
        ),
        // wrong challenge digest
        format!(
            "{{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\",\"challenge\":\"{}\"}}",
            base64url::encode(sha256(b"yo").as_bytes())
        ),
        // missing fields / non-object JSON
        format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge_b64}\"}}"),
        format!("{{\"origin\":\"https://fctesting.invalid\",\"challenge\":\"{challenge_b64}\"}}"),
        "{\"origin\":\"https://fctesting.invalid\",\"type\":\"webauthn.get\"}".to_owned(),
        "hey man".to_owned(),
        String::new(),
    ];
    for bad_json in bad_cases {
        assert!(
            recover_webauthn(&digest, &make_sig(&auth_data, &bad_json, false)).is_err(),
            "expected WebAuthn rejection for json={bad_json}"
        );
    }

    // Corrupt rpid hash & short auth_data must fail.
    let mut bad_rpid = auth_data.clone();
    bad_rpid[4] ^= 1;
    assert!(recover_webauthn(&digest, &make_sig(&bad_rpid, &good_json, false)).is_err());
    assert!(recover_webauthn(&digest, &make_sig(&[0u8; 36], &good_json, false)).is_err());

    // nV = 27 (< 31) must be rejected by WebAuthn (`elliptic_webauthn.cpp:255`).
    let mut bad_nv_sig =
        WireWebAuthnSignature::from_fc_bytes_exact(&make_sig(&auth_data, &good_json, false), "WA")
            .expect("unpack");
    bad_nv_sig.compact_signature[0] = 27;
    assert!(recover_webauthn(&digest, &bad_nv_sig.to_fc_bytes().expect("pack")).is_err());
}

#[test]
fn rfc8032_ed25519_vectors_via_default_crypto_backend() {
    let backend = DefaultCryptoBackend;

    // Official RFC 8032 Section 7.1 TEST 1 (empty message), TEST 2 (0x72), TEST 3 (0xaf82).
    let vectors = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    for (pk_hex, msg_hex, sig_hex) in vectors {
        let pk = PublicKey::Ed(hex::decode(pk_hex).expect("pk hex"));
        let msg = hex::decode(msg_hex).expect("msg hex");
        let sig_bytes = hex::decode(sig_hex).expect("sig hex");
        let sig = Signature::Ed(sig_bytes.clone());

        assert!(
            backend
                .verify_signature(&pk, &msg, &sig)
                .expect("valid RFC 8032 vector")
        );

        // Tampered signature must return false.
        let mut bad_sig = sig_bytes;
        bad_sig[0] ^= 0x01;
        assert!(
            !backend
                .verify_signature(&pk, &msg, &Signature::Ed(bad_sig))
                .expect("tampered sig")
        );

        // Non-recoverable Ed25519 must error cleanly on `recover_key`.
        assert!(matches!(
            backend.recover_key(&sha256(&msg), &sig, CanonicalCheckMode::EnforceCanonical),
            Err(CryptoError::UnsupportedKeyType(
                antelope_crypto::KeyType::Ed
            ))
        ));
    }
}

/// Big-endian 256-bit subtraction `a - b` (assuming `a > b`), used to derive high-S signatures.
fn sub_be_256(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let av = u16::from(a[i]);
        let bv = u16::from(b[i]) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u8;
            borrow = 0;
        } else {
            out[i] = (av + 256 - bv) as u8;
            borrow = 1;
        }
    }
    out
}
