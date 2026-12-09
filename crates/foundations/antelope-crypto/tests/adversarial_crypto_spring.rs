//! Independent Spring-derived adversarial tests for `antelope-crypto`
//! (Fork #2: R1 & WebAuthn `r >= n` / non-canonical `s` / `s == 0` scalar handling;
//!  Fork #3: WebAuthn `client_json` rapidjson C-string / non-UTF-8 / depth > 128 /
//!           duplicate-key first-failure-wins semantics;
//!  Fork #11: BLS wire decode canonical/on-curve validation, infinity accepted,
//!            no subgroup check at unpack).
//!
//! All assertions are derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/libfc/src/crypto/elliptic_r1.cpp` (`ECDSA_SIG_recover_key_GFp`, `public_key(compact_signature, ...)`)
//! - `libraries/libfc/src/crypto/elliptic_webauthn.cpp` (`webauthn_json_handler`, `public_key(signature, ...)`)
//! - `libraries/libfc/test/crypto/test_webauthn.cpp`
//! - `libraries/libfc/src/crypto/bls_public_key.cpp`, `bls_signature.cpp`

use antelope_crypto::base64url;
use antelope_crypto::bls::{
    bls_aggregate_public_keys, bls_aggregate_signatures, bls_public_key_from_secret,
    bls_public_key_from_spring_le, bls_secret_key_from_seed, bls_sign,
    bls_signature_from_spring_le, bls_validate_public_key, bls_validate_signature, bls_verify,
    bls_verify_aggregate,
};
use antelope_crypto::ecdsa::{recover_r1, recover_webauthn, sign_r1_compact};
use antelope_crypto::keys::{BlsPublicKey, BlsSignature, sha256};
use antelope_primitives::Checksum256;
use antelope_primitives::block::{WireBlsPublicKey, WireBlsSignature};
use antelope_primitives::codec::{FcDecode, FcWriter};

// =============================================================================
// P-256 curve constants (FIPS 186-4 / secp256r1)
// =============================================================================

/// Field prime `p` of secp256r1 (big-endian).
const P256_P_HEX: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
/// Group order `n` of secp256r1 (big-endian).
const P256_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
/// `halforder = n >> 1` (big-endian), exact threshold in `elliptic_r1.cpp:508-509`.
const P256_HALF_N_HEX: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
/// `halforder + 1` (lowest rejected high-S value in `elliptic_r1.cpp:509`).
const P256_HALF_N_PLUS_1_HEX: &str =
    "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9";
/// `r = n + 3` (`n < r < p`), which is a valid P-256 x-coordinate (`r^3 - 3r + b` is QR mod `p`).
const P256_R_GT_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632554";
/// Generator x-coordinate `Gx` (known on-curve x-coordinate `< n`).
const P256_GX_HEX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";

// Independently computed P-256 recovery points for digest = [0x11; 32]:
// Q = ((-e) * r^{-1} mod n) * G + (s * r^{-1} mod n) * R
const EXPECTED_Q_R_GT_N_RECID0_S1_HEX: &str =
    "03e451b17dc7aee81fae7e0f60a90ab874a61a4a61a345f5a13db33e2e3013df61";
const EXPECTED_Q_R_GT_N_RECID1_S1_HEX: &str =
    "0364aa1cc2f8fe3b5fe2dfe6c0230a3d0d17a6e6a9e830402924ec2986a1cf8218";
const EXPECTED_Q_R_GT_N_S0_HEX: &str =
    "03421b58123840ba6f7206788495b46cad7894ac8bf856e456321280cf80aa06b4";
const EXPECTED_Q_GX_S0_HEX: &str =
    "020d1a8e1ead87c56939afdca57f1ce73434e31e54a0a37c1aa56e9946f44b46c8";

fn hex32(h: &str) -> [u8; 32] {
    let v = hex::decode(h).unwrap();
    v.try_into().unwrap()
}

fn hex33(h: &str) -> [u8; 33] {
    let v = hex::decode(h).unwrap();
    v.try_into().unwrap()
}

fn make_compact_sig(nv: u8, r: [u8; 32], s: [u8; 32]) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = nv;
    out[1..33].copy_from_slice(&r);
    out[33..65].copy_from_slice(&s);
    out
}

/// Big-endian 256-bit subtraction `a - b` assuming `a >= b`.
fn sub_be_256(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let diff = (a[i] as i32) - (b[i] as i32) - (borrow as i32);
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    assert_eq!(borrow, 0);
    out
}

/// Big-endian 256-bit addition `a + b` returning `None` on overflow.
fn add_be_256(a: [u8; 32], b: [u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for i in (0..32).rev() {
        let sum = (a[i] as u16) + (b[i] as u16) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry != 0 { None } else { Some(out) }
}

/// Pack a wire WebAuthn signature (`compact_signature(65) || bytes(auth_data) || bytes(client_json)`).
/// Uses raw bytes for `client_json` so adversarial NUL and non-UTF-8 payloads are preserved verbatim.
fn pack_webauthn_sig(compact_sig: [u8; 65], auth_data: &[u8], client_json: &[u8]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_raw(&compact_sig);
    w.write_bytes(auth_data).unwrap();
    w.write_bytes(client_json).unwrap();
    w.into_bytes()
}

/// Compute Spring WebAuthn signed digest: `sha256(auth_data || sha256(client_json))`
/// (`elliptic_webauthn.cpp:247-251`). Note that `client_json` is hashed in FULL (including
/// any bytes after an embedded NUL!).
fn webauthn_signed_digest(auth_data: &[u8], client_json: &[u8]) -> Checksum256 {
    let client_data_hash = sha256(client_json);
    let mut preimage = Vec::with_capacity(auth_data.len() + 32);
    preimage.extend_from_slice(auth_data);
    preimage.extend_from_slice(client_data_hash.as_bytes());
    sha256(&preimage)
}

fn make_auth_data(rpid: &[u8], flags: u8) -> Vec<u8> {
    let rpid_hash = sha256(rpid);
    let mut auth_data = vec![0u8; 37];
    auth_data[..32].copy_from_slice(rpid_hash.as_bytes());
    auth_data[32] = flags;
    auth_data
}

fn sign_webauthn_raw(
    secret: &[u8; 32],
    auth_data: &[u8],
    client_json: &[u8],
) -> (Vec<u8>, [u8; 65], Checksum256) {
    let signed_digest = webauthn_signed_digest(auth_data, client_json);
    let compact = sign_r1_compact(secret, &signed_digest).unwrap();
    let wire = pack_webauthn_sig(compact, auth_data, client_json);
    (wire, compact, signed_digest)
}

fn expected_webauthn_pubkey_bytes(r1_pubkey: [u8; 33], presence: u8, rpid: &[u8]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_raw(&r1_pubkey);
    w.write_u8(presence);
    w.write_bytes(rpid).unwrap();
    w.into_bytes()
}

// =============================================================================
// Fork #2: R1 scalar handling (`r >= n`, `s == 0`, `halforder`, `nV` range)
// =============================================================================

#[test]
fn fork2_r1_accepts_r_in_n_to_p_range() {
    // Spring `elliptic_r1.cpp:91-96`: computes `x = i * n + r` and checks only `x < p`,
    // NEVER `r < n`. For `recid = 0, 1` (`i = 0`), `r = n + 3 < p` is on-curve and
    // `r mod n = 3` is invertible mod `n`, so recovery MUST succeed and match OpenSSL/Spring!
    let digest = Checksum256::from_bytes([0x11; 32]);
    let r = hex32(P256_R_GT_N_HEX);
    let mut s_one = [0u8; 32];
    s_one[31] = 1;

    // recid = 0 (nV = 31 compressed, and nV = 27 uncompressed)
    let sig_rec0 = make_compact_sig(31, r, s_one);
    let got_rec0 = recover_r1(&digest, &sig_rec0)
        .expect("Spring R1 recovery accepts r in (n, p) with recid=0");
    assert_eq!(got_rec0, hex33(EXPECTED_Q_R_GT_N_RECID0_S1_HEX));

    let sig_rec0_uncomp = make_compact_sig(27, r, s_one);
    let got_rec0_uncomp = recover_r1(&digest, &sig_rec0_uncomp)
        .expect("Spring R1 recovery accepts nV=27 with r in (n, p)");
    assert_eq!(got_rec0_uncomp, hex33(EXPECTED_Q_R_GT_N_RECID0_S1_HEX));

    // recid = 1 (nV = 32)
    let sig_rec1 = make_compact_sig(32, r, s_one);
    let got_rec1 = recover_r1(&digest, &sig_rec1)
        .expect("Spring R1 recovery accepts r in (n, p) with recid=1");
    assert_eq!(got_rec1, hex33(EXPECTED_Q_R_GT_N_RECID1_S1_HEX));

    // recid = 2 (nV = 33): x = n + r = 2n + 3 >= p -> MUST fail (`BN_cmp(x, field) >= 0`)
    let sig_rec2 = make_compact_sig(33, r, s_one);
    assert!(
        recover_r1(&digest, &sig_rec2).is_err(),
        "x = n + r >= p must be rejected"
    );

    // r == n -> r mod n == 0 (not invertible) -> MUST fail
    let sig_r_eq_n = make_compact_sig(31, hex32(P256_N_HEX), s_one);
    assert!(
        recover_r1(&digest, &sig_r_eq_n).is_err(),
        "r == n has no modular inverse mod n and must fail"
    );

    // r == p -> x == p >= p -> MUST fail
    let sig_r_eq_p = make_compact_sig(31, hex32(P256_P_HEX), s_one);
    assert!(
        recover_r1(&digest, &sig_r_eq_p).is_err(),
        "r == p violates x < p and must fail"
    );

    // r == 0 -> not invertible mod n -> MUST fail
    let sig_r_zero = make_compact_sig(31, [0u8; 32], s_one);
    assert!(
        recover_r1(&digest, &sig_r_zero).is_err(),
        "r == 0 must fail"
    );
}

#[test]
fn fork2_r1_s_zero_and_halforder_boundaries() {
    let digest = Checksum256::from_bytes([0x11; 32]);

    // Spring `elliptic_r1.cpp:509`: `if (BN_cmp(s, halforder) > 0) throw`.
    // s == 0 satisfies `s <= halforder`, so `sor = 0`, `Q = ((-e) * r^{-1} mod n) * G`!
    let sig_gx_s0 = make_compact_sig(31, hex32(P256_GX_HEX), [0u8; 32]);
    let got_gx_s0 = recover_r1(&digest, &sig_gx_s0)
        .expect("Spring R1 recovery accepts s == 0 (0 <= halforder)");
    assert_eq!(got_gx_s0, hex33(EXPECTED_Q_GX_S0_HEX));

    // Also combine r in (n, p) AND s == 0 simultaneously!
    let sig_r_gt_n_s0 = make_compact_sig(31, hex32(P256_R_GT_N_HEX), [0u8; 32]);
    let got_r_gt_n_s0 = recover_r1(&digest, &sig_r_gt_n_s0)
        .expect("Spring R1 recovery accepts r in (n, p) with s == 0");
    assert_eq!(got_r_gt_n_s0, hex33(EXPECTED_Q_R_GT_N_S0_HEX));

    // s == halforder (exact boundary): MUST be accepted
    let sig_half = make_compact_sig(31, hex32(P256_GX_HEX), hex32(P256_HALF_N_HEX));
    assert!(
        recover_r1(&digest, &sig_half).is_ok(),
        "s == halforder must be accepted in R1"
    );

    // s == halforder + 1: MUST be rejected in R1 (`invalid high s-value`)
    let sig_high = make_compact_sig(31, hex32(P256_GX_HEX), hex32(P256_HALF_N_PLUS_1_HEX));
    assert!(
        recover_r1(&digest, &sig_high).is_err(),
        "s == halforder + 1 must be rejected in R1"
    );

    // s == n: > halforder -> MUST be rejected in R1
    let sig_s_eq_n = make_compact_sig(31, hex32(P256_GX_HEX), hex32(P256_N_HEX));
    assert!(
        recover_r1(&digest, &sig_s_eq_n).is_err(),
        "s == n (> halforder) must be rejected in R1"
    );

    // Invalid header bytes: nV < 27 or nV >= 35 rejected
    assert!(
        recover_r1(
            &digest,
            &make_compact_sig(26, hex32(P256_GX_HEX), [0u8; 32])
        )
        .is_err()
    );
    assert!(
        recover_r1(
            &digest,
            &make_compact_sig(35, hex32(P256_GX_HEX), [0u8; 32])
        )
        .is_err()
    );
}

// =============================================================================
// Fork #2: WebAuthn scalar handling (r >= n, high-S, s == 0, s >= n)
// =============================================================================

#[test]
fn fork2_webauthn_accepts_high_s_s_zero_s_ge_n_and_r_ge_n() {
    // Spring `elliptic_webauthn.cpp:254-273` has NO `halforder` check and NO `r < n` / `s < n` check!
    let secret = [0x42u8; 32];
    let digest = sha256(b"monkeys");
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x00);
    let challenge = base64url::encode(digest.as_bytes());
    let json = format!(
        r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
    );

    let (good_wire, good_compact, _signed_digest) =
        sign_webauthn_raw(&secret, &auth_data, json.as_bytes());
    let expected_wa_pk =
        recover_webauthn(&digest, &good_wire).expect("valid baseline WebAuthn sig");

    // 1. High-S WebAuthn signature: replace (r, s, nV) with (r, n - s, nV ^ 1).
    //    Because (-s)*(-R) == s*R, recovery MUST succeed and produce the EXACT SAME public key!
    let n = hex32(P256_N_HEX);
    let r_bytes: [u8; 32] = good_compact[1..33].try_into().unwrap();
    let s_bytes: [u8; 32] = good_compact[33..65].try_into().unwrap();
    let high_s = sub_be_256(n, s_bytes);
    let flipped_nv = if (good_compact[0] - 31) % 2 == 0 {
        good_compact[0] + 1
    } else {
        good_compact[0] - 1
    };
    let high_s_compact = make_compact_sig(flipped_nv, r_bytes, high_s);
    let high_s_wire = pack_webauthn_sig(high_s_compact, &auth_data, json.as_bytes());
    let recovered_high_s = recover_webauthn(&digest, &high_s_wire)
        .expect("Spring WebAuthn MUST accept high-S (> halforder) signatures");
    assert_eq!(
        recovered_high_s, expected_wa_pk,
        "high-S WebAuthn with negated R parity must recover identical public key"
    );

    // 2. WebAuthn with s == 0 AND WebAuthn with s == n:
    //    Both have `s mod n == 0` -> MUST succeed and recover the EXACT SAME key!
    let r_gt_n = hex32(P256_R_GT_N_HEX);
    let s0_wire = pack_webauthn_sig(
        make_compact_sig(31, r_gt_n, [0u8; 32]),
        &auth_data,
        json.as_bytes(),
    );
    let sn_wire = pack_webauthn_sig(make_compact_sig(31, r_gt_n, n), &auth_data, json.as_bytes());

    let pk_s0 = recover_webauthn(&digest, &s0_wire)
        .expect("Spring WebAuthn MUST accept r in (n, p) with s == 0");
    let pk_sn = recover_webauthn(&digest, &sn_wire)
        .expect("Spring WebAuthn MUST accept r in (n, p) with s == n");
    assert_eq!(pk_s0, pk_sn, "s == 0 and s == n reduce identically mod n");

    // 3. WebAuthn with BOTH r > n AND s > n (s' = n + 1):
    //    `s = 1` vs `s = n + 1` reduce identically mod n -> MUST recover identical key!
    let mut s_one = [0u8; 32];
    s_one[31] = 1;
    let s_n_plus_1 = add_be_256(n, s_one).expect("n + 1 fits in 32 bytes");
    let s1_wire = pack_webauthn_sig(
        make_compact_sig(31, r_gt_n, s_one),
        &auth_data,
        json.as_bytes(),
    );
    let sn1_wire = pack_webauthn_sig(
        make_compact_sig(31, r_gt_n, s_n_plus_1),
        &auth_data,
        json.as_bytes(),
    );

    let pk_s1 = recover_webauthn(&digest, &s1_wire)
        .expect("Spring WebAuthn MUST accept r in (n, p) with s == 1");
    let pk_sn1 = recover_webauthn(&digest, &sn1_wire)
        .expect("Spring WebAuthn MUST accept r in (n, p) AND s = n + 1 > n");
    assert_eq!(
        pk_s1, pk_sn1,
        "s == 1 and s == n + 1 reduce identically mod n"
    );

    // 4. WebAuthn header byte MUST be in 31..=34 (`elliptic_webauthn.cpp:255`: nV < 31 || nV >= 35)
    let bad_nv_30 = pack_webauthn_sig(
        make_compact_sig(30, r_bytes, s_bytes),
        &auth_data,
        json.as_bytes(),
    );
    let bad_nv_35 = pack_webauthn_sig(
        make_compact_sig(35, r_bytes, s_bytes),
        &auth_data,
        json.as_bytes(),
    );
    assert!(
        recover_webauthn(&digest, &bad_nv_30).is_err(),
        "WebAuthn nV=30 must fail"
    );
    assert!(
        recover_webauthn(&digest, &bad_nv_35).is_err(),
        "WebAuthn nV=35 must fail"
    );
}

// =============================================================================
// Fork #3: WebAuthn client_json rapidjson C-string / non-UTF-8 / depth / dup keys
// =============================================================================

#[test]
fn fork3_webauthn_client_json_embedded_nul_with_trailing_garbage() {
    // Spring `elliptic_webauthn.cpp:222`: `StringStream ss(c.client_json.c_str())`
    // stops JSON parsing at the FIRST NUL byte, ignoring any trailing invalid JSON garbage,
    // WHILE line 247 `fc::sha256::hash(c.client_json)` hashes the ENTIRE byte buffer
    // including the NUL and trailing garbage!
    let secret = [0x33u8; 32];
    let digest = sha256(b"nul-test");
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x01); // USER_PRESENCE_PRESENT
    let challenge = base64url::encode(digest.as_bytes());

    let prefix = format!(
        r#"{{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
    );
    let mut full_json = prefix.as_bytes().to_vec();
    full_json.push(0x00); // Embedded NUL!
    full_json.extend_from_slice(b"{{{INVALID JSON GARBAGE \xff\xfe\x80");

    // Sign over the FULL `full_json` bytes (including NUL + trailing garbage)
    let (wire, _compact, signed_digest) = sign_webauthn_raw(&secret, &auth_data, &full_json);
    let expected_r1_pk = recover_r1(&signed_digest, &_compact).unwrap();
    let expected_wa_pk = expected_webauthn_pubkey_bytes(expected_r1_pk, 1, rpid);

    let recovered = recover_webauthn(&digest, &wire)
        .expect("Spring WebAuthn rapidjson MUST stop at first NUL and ignore trailing garbage");
    assert_eq!(
        recovered, expected_wa_pk,
        "client_data_hash MUST hash the full client_json including NUL and trailing bytes"
    );

    // Prove that signing ONLY the pre-NUL prefix produces a DIFFERENT recovered key
    // (confirming full-buffer hashing rather than truncated-at-NUL hashing).
    let prefix_only_digest = webauthn_signed_digest(&auth_data, prefix.as_bytes());
    let wrong_compact = sign_r1_compact(&secret, &prefix_only_digest).unwrap();
    let wrong_wire = pack_webauthn_sig(wrong_compact, &auth_data, &full_json);
    if let Ok(other_pk) = recover_webauthn(&digest, &wrong_wire) {
        assert_ne!(
            other_pk, expected_wa_pk,
            "signing only pre-NUL prefix must NOT match full-buffer client_data_hash"
        );
    }
}

#[test]
fn fork3_webauthn_client_json_non_utf8_bytes_accepted() {
    // Spring rapidjson uses `UTF8<>` without `kParseValidateEncodingFlag`,
    // so non-UTF-8 raw bytes inside JSON strings MUST be accepted!
    let secret = [0x55u8; 32];
    let digest = sha256(b"non-utf8-test");
    let challenge = base64url::encode(digest.as_bytes());

    // Case A: non-UTF-8 bytes in an ignored top-level string field
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x05); // 0x01 | 0x04 -> USER_PRESENCE_VERIFIED (2)
    let mut json = Vec::new();
    json.extend_from_slice(br#"{"extra":""#);
    json.extend_from_slice(&[0xff, 0xfe, 0x80, 0xc0]);
    json.extend_from_slice(
        br#"","origin":"https://fctesting.invalid","type":"webauthn.get","challenge":""#,
    );
    json.extend_from_slice(challenge.as_bytes());
    json.extend_from_slice(br#""}"#);

    let (wire, compact, signed_digest) = sign_webauthn_raw(&secret, &auth_data, &json);
    let expected_r1_pk = recover_r1(&signed_digest, &compact).unwrap();
    let expected_wa_pk = expected_webauthn_pubkey_bytes(expected_r1_pk, 2, rpid);

    let recovered = recover_webauthn(&digest, &wire)
        .expect("Spring rapidjson accepts non-UTF-8 bytes in client_json string values");
    assert_eq!(recovered, expected_wa_pk);
}

#[test]
fn fork3_webauthn_client_json_nesting_depth_over_128() {
    // Spring rapidjson uses `kParseIterativeFlag` with NO 128-level recursion cap
    // (`serde_json` rejects depth > 128 by default!).
    let secret = [0x66u8; 32];
    let digest = sha256(b"deep-nesting");
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x00);
    let challenge = base64url::encode(digest.as_bytes());

    // 256 nested arrays inside an ignored top-level field
    let depth = 256;
    let nested_arrays = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let json_arr = format!(
        r#"{{"deep":{nested_arrays},"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
    );
    let (wire_arr, compact_arr, sd_arr) =
        sign_webauthn_raw(&secret, &auth_data, json_arr.as_bytes());
    let expected_arr =
        expected_webauthn_pubkey_bytes(recover_r1(&sd_arr, &compact_arr).unwrap(), 0, rpid);
    assert_eq!(
        recover_webauthn(&digest, &wire_arr)
            .expect("Spring iterative rapidjson MUST accept >128 nested arrays"),
        expected_arr
    );

    // 256 nested objects inside an ignored top-level field
    let nested_objs = format!("{}0{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
    let json_obj = format!(
        r#"{{"deep":{nested_objs},"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
    );
    let (wire_obj, compact_obj, sd_obj) =
        sign_webauthn_raw(&secret, &auth_data, json_obj.as_bytes());
    let expected_obj =
        expected_webauthn_pubkey_bytes(recover_r1(&sd_obj, &compact_obj).unwrap(), 0, rpid);
    assert_eq!(
        recover_webauthn(&digest, &wire_obj)
            .expect("Spring iterative rapidjson MUST accept >128 nested objects"),
        expected_obj
    );
}

#[test]
fn fork3_webauthn_client_json_duplicate_keys_first_failure_wins() {
    // Spring `webauthn_json_handler` (`elliptic_webauthn.cpp:20-215`):
    // - When key is `"type"`, state becomes `EXPECT_TYPE_VALUE`.
    // - If the value is NOT a string (e.g. number `123`, `null`, `true`, `{}`, `[]`),
    //   the handler returns `false` IMMEDIATELY (first failure wins), even if a later
    //   duplicate `"type": "webauthn.get"` appears!
    // - When BOTH duplicate `"type"` values are strings, the state machine overwrites
    //   `found_type` with the later string (`"bad"` then `"webauthn.get"` succeeds;
    //   `"webauthn.get"` then `"bad"` fails).
    let secret = [0x77u8; 32];
    let digest = sha256(b"dup-key-test");
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x00);
    let challenge = base64url::encode(digest.as_bytes());

    let must_fail_jsons = [
        // Non-string first "type" followed by valid "type": rapidjson fails immediately!
        format!(
            r#"{{"type":123,"type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        format!(
            r#"{{"type":null,"type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        format!(
            r#"{{"type":true,"type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        format!(
            r#"{{"type":{{}},"type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        format!(
            r#"{{"type":[],"type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        // Valid "type" followed by wrong string "type": later string overwrites found_type -> fails!
        format!(
            r#"{{"type":"webauthn.get","type":"webauthn.create","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
        ),
        // Non-string first "origin" followed by valid "origin": first failure wins!
        format!(
            r#"{{"origin":42,"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
        ),
        // Non-string first "challenge" followed by valid "challenge": first failure wins!
        format!(
            r#"{{"challenge":false,"challenge":"{challenge}","origin":"https://fctesting.invalid","type":"webauthn.get"}}"#
        ),
    ];

    for bad_json in &must_fail_jsons {
        let (wire, _, _) = sign_webauthn_raw(&secret, &auth_data, bad_json.as_bytes());
        assert!(
            recover_webauthn(&digest, &wire).is_err(),
            "Spring rapidjson state machine MUST reject: {bad_json}"
        );
    }

    // Two string "type" values where second is "webauthn.get" -> rapidjson overwrites
    // `found_type` cleanly without failing -> MUST SUCCEED!
    let dup_string_ok = format!(
        r#"{{"type":"webauthn.create","type":"webauthn.get","origin":"https://fctesting.invalid","challenge":"{challenge}"}}"#
    );
    let (wire_ok, compact_ok, sd_ok) =
        sign_webauthn_raw(&secret, &auth_data, dup_string_ok.as_bytes());
    let expected_ok =
        expected_webauthn_pubkey_bytes(recover_r1(&sd_ok, &compact_ok).unwrap(), 0, rpid);
    assert_eq!(
        recover_webauthn(&digest, &wire_ok)
            .expect("two string `type` keys ending in webauthn.get must succeed in rapidjson"),
        expected_ok
    );
}

// =============================================================================
// Fork #11: BLS wire decode canonical/on-curve checks, infinity, non-subgroup
// =============================================================================

/// BLS12-381 base field prime `q` in 48-byte little-endian (from Spring `bls_primitives_tests.cpp:678`).
const BLS_FP_MODULUS_LE_HEX: &str = "ABAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A";

/// On-curve BLS12-381 G2 point at `x = (2, 0)` that is NOT in the prime-order `r`-subgroup
/// (`r * P != O`, canonical coordinates `< q`, satisfies `y^2 = x^3 + 4(1 + u)`).
const BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX: &str = concat!(
    "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "38ecfc5bb965a3a16b47cd20048373414a28162737387424757ceb6abca725643066b9efff0342a69ddc17ae64b8c618",
    "5c3dbff3fbfcd0d6b05de624191a29fe2c0ac4b7064001caab1931064a0f2fdae05d6f6b1b07d5a700844a76db932e17"
);

fn wire_encode_fixed(bytes: &[u8]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_bytes(bytes).unwrap();
    w.into_bytes()
}

#[test]
fn fork11_bls_wire_decode_rejects_non_canonical_and_off_curve_points() {
    let q_le = hex::decode(BLS_FP_MODULUS_LE_HEX).unwrap();
    assert_eq!(q_le.len(), 48);

    // --- G1 public key (96 bytes) ---
    // 1. Non-canonical x == q (y == 0) -> MUST FAIL
    let mut g1_non_canon_x = [0u8; 96];
    g1_non_canon_x[..48].copy_from_slice(&q_le);
    assert!(bls_public_key_from_spring_le(&g1_non_canon_x).is_err());
    assert!(bls_validate_public_key(&BlsPublicKey(g1_non_canon_x)).is_err());
    assert!(
        WireBlsPublicKey::from_fc_bytes(&wire_encode_fixed(&g1_non_canon_x)).is_err(),
        "WireBlsPublicKey wire decode MUST reject non-canonical field element x >= q"
    );

    // 2. Non-canonical y == q (x == 0) -> MUST FAIL
    let mut g1_non_canon_y = [0u8; 96];
    g1_non_canon_y[48..96].copy_from_slice(&q_le);
    assert!(bls_public_key_from_spring_le(&g1_non_canon_y).is_err());
    assert!(WireBlsPublicKey::from_fc_bytes(&wire_encode_fixed(&g1_non_canon_y)).is_err());

    // 3. Off-curve point (x = 1, y = 1): 1^2 != 1^3 + 4 -> MUST FAIL
    let mut g1_off_curve = [0u8; 96];
    g1_off_curve[0] = 1;
    g1_off_curve[48] = 1;
    assert!(bls_public_key_from_spring_le(&g1_off_curve).is_err());
    assert!(bls_validate_public_key(&BlsPublicKey(g1_off_curve)).is_err());
    assert!(
        WireBlsPublicKey::from_fc_bytes(&wire_encode_fixed(&g1_off_curve)).is_err(),
        "WireBlsPublicKey wire decode MUST reject off-curve G1 point"
    );

    // --- G2 signature (192 bytes) ---
    // 4. Non-canonical x.c0 == q -> MUST FAIL
    let mut g2_non_canon = [0u8; 192];
    g2_non_canon[..48].copy_from_slice(&q_le);
    assert!(bls_signature_from_spring_le(&g2_non_canon).is_err());
    assert!(bls_validate_signature(&BlsSignature(g2_non_canon)).is_err());
    assert!(
        WireBlsSignature::from_fc_bytes(&wire_encode_fixed(&g2_non_canon)).is_err(),
        "WireBlsSignature wire decode MUST reject non-canonical G2 coordinate"
    );

    // 5. Off-curve G2 point (x=(1,0), y=(1,0)) -> MUST FAIL
    let mut g2_off_curve = [0u8; 192];
    g2_off_curve[0] = 1;
    g2_off_curve[96] = 1;
    assert!(bls_signature_from_spring_le(&g2_off_curve).is_err());
    assert!(bls_validate_signature(&BlsSignature(g2_off_curve)).is_err());
    assert!(
        WireBlsSignature::from_fc_bytes(&wire_encode_fixed(&g2_off_curve)).is_err(),
        "WireBlsSignature wire decode MUST reject off-curve G2 point"
    );
}

#[test]
fn fork11_bls_accepts_infinity_and_on_curve_non_subgroup_matching_spring() {
    // Spring `bls_public_key.cpp:15-20` & `bls_signature.cpp:8-12`:
    //   fromAffineBytesLE(..., {.check_valid = true, .to_mont = true})
    // checks canonical (< q) and curve equation, ACCEPTS point at infinity (all zeros),
    // and performs NO prime-order subgroup check!

    // 1. G1 point at infinity (all zeros)
    let g1_inf = [0u8; 96];
    let pt_g1_inf = bls_public_key_from_spring_le(&g1_inf)
        .expect("Spring BLS G1 decode MUST accept point at infinity (all zeros)");
    assert!(bool::from(pt_g1_inf.is_identity()));
    bls_validate_public_key(&BlsPublicKey(g1_inf))
        .expect("bls_validate_public_key must accept infinity");
    WireBlsPublicKey::from_fc_bytes(&wire_encode_fixed(&g1_inf))
        .expect("WireBlsPublicKey wire decode must accept infinity");

    // 2. G2 point at infinity (all zeros)
    let g2_inf = [0u8; 192];
    let pt_g2_inf = bls_signature_from_spring_le(&g2_inf)
        .expect("Spring BLS G2 decode MUST accept point at infinity (all zeros)");
    assert!(bool::from(pt_g2_inf.is_identity()));
    bls_validate_signature(&BlsSignature(g2_inf))
        .expect("bls_validate_signature must accept infinity");
    WireBlsSignature::from_fc_bytes(&wire_encode_fixed(&g2_inf))
        .expect("WireBlsSignature wire decode must accept infinity");

    // 3. G1 on-curve non-subgroup torsion point (x = 0, y = 2): 2^2 = 0^3 + 4, order 3 != r
    let mut g1_torsion = [0u8; 96];
    g1_torsion[48] = 2; // y = 2 in LE
    let pt_g1_tor = bls_public_key_from_spring_le(&g1_torsion)
        .expect("Spring BLS G1 decode MUST accept on-curve non-subgroup point (0, 2)");
    assert!(!bool::from(pt_g1_tor.is_identity()));
    bls_validate_public_key(&BlsPublicKey(g1_torsion))
        .expect("bls_validate_public_key must accept on-curve non-subgroup G1 point");
    WireBlsPublicKey::from_fc_bytes(&wire_encode_fixed(&g1_torsion))
        .expect("WireBlsPublicKey wire decode must accept on-curve non-subgroup G1 point");

    // 4. G2 on-curve non-subgroup torsion point
    let g2_tor_vec = hex::decode(BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX).unwrap();
    let g2_torsion: [u8; 192] = g2_tor_vec.try_into().unwrap();
    let pt_g2_tor = bls_signature_from_spring_le(&g2_torsion)
        .expect("Spring BLS G2 decode MUST accept on-curve non-subgroup G2 point");
    assert!(!bool::from(pt_g2_tor.is_identity()));
    bls_validate_signature(&BlsSignature(g2_torsion))
        .expect("bls_validate_signature must accept on-curve non-subgroup G2 point");
    WireBlsSignature::from_fc_bytes(&wire_encode_fixed(&g2_torsion))
        .expect("WireBlsSignature wire decode must accept on-curve non-subgroup G2 point");

    // 5. Aggregation & verification with infinity key/signature (Spring `test_bls.cpp` seed_1)
    let seed_1: [u8; 32] = [
        0, 50, 6, 244, 24, 199, 1, 25, 52, 88, 192, 19, 18, 12, 89, 6, 220, 18, 102, 58, 209, 82,
        12, 62, 89, 110, 182, 9, 44, 20, 254, 22,
    ];
    let msg: &[u8] = &[
        51, 23, 56, 93, 212, 129, 128, 27, 251, 12, 42, 129, 210, 9, 34, 98,
    ];
    let sk = bls_secret_key_from_seed(&seed_1).unwrap();
    let pk = bls_public_key_from_secret(&sk).unwrap();
    let sig = bls_sign(&sk, msg).unwrap();

    // Aggregating pk + infinity == pk; sig + infinity == sig; aggregate verify succeeds!
    let agg_pk = bls_aggregate_public_keys(&[pk, BlsPublicKey(g1_inf)])
        .expect("aggregating with G1 infinity must succeed");
    assert_eq!(agg_pk, pk);
    let agg_sig = bls_aggregate_signatures(&[sig, BlsSignature(g2_inf)])
        .expect("aggregating with G2 infinity must succeed");
    assert_eq!(agg_sig, sig);
    assert!(bls_verify(&agg_pk, msg, &agg_sig).unwrap());
    assert!(
        bls_verify_aggregate(&[pk, BlsPublicKey(g1_inf)], msg, &sig).unwrap(),
        "bls_verify_aggregate with an infinity key in the set must match Spring aggregation"
    );
}

// =============================================================================
// PRR-005: WebAuthn challenge raw-byte base64url decode (non-UTF-8 after `=`)
// =============================================================================

#[test]
fn prr005_base64url_and_webauthn_challenge_non_utf8_after_padding() {
    let digest = sha256(b"prr005-webauthn-non-utf8-challenge");
    let b64 = base64url::encode(digest.as_bytes());
    assert_eq!(b64.len(), 43);

    // 1. Direct base64url::decode / decode_bytes parity with Spring `base64.hpp:252-328`:
    //    - `<43 chars>==\xff\x80`: chunk 10 ends at pos=43 (`=`), pos=44 sees `=` -> stops!
    let mut pad2_non_utf8 = b64.as_bytes().to_vec();
    pad2_non_utf8.extend_from_slice(&[b'=', b'=', 0xff, 0x80]);
    assert_eq!(
        base64url::decode(&pad2_non_utf8).expect("== followed by non-UTF-8 must decode"),
        digest.as_bytes()
    );
    assert_eq!(
        base64url::decode_bytes(&pad2_non_utf8).expect("decode_bytes"),
        digest.as_bytes()
    );

    //    - `<43 chars>==garbage\xfe`: stops at pos=44 (`=`), ignores trailing ASCII + non-UTF-8.
    let mut pad2_garbage = b64.as_bytes().to_vec();
    pad2_garbage.extend_from_slice(b"==garbage\xfe");
    assert_eq!(
        base64url::decode(&pad2_garbage).expect("== followed by garbage must decode"),
        digest.as_bytes()
    );

    //    - Chunk with c2 == '=' followed by arbitrary non-UTF-8 c3 byte (e.g. b"AA=\xff"):
    //      Spring skips c3 whenever c2 == '=' without inspecting c3.
    assert_eq!(
        base64url::decode(b"AA=\xff").expect("c2='=' skips non-UTF-8 c3"),
        vec![0u8]
    );
    assert_eq!(
        base64url::decode(b"AA=\xff=\x80\xff").expect("c2='=' skips c3 then stops at next '='"),
        vec![0u8]
    );

    //    - Single `=` after 43 chars followed by non-UTF-8 (`<43 chars>=\xff\x80`):
    //      pos=44 sees 0xff != '=', so Spring calls pos_of_char(0xff) and REJECTS!
    let mut pad1_non_utf8 = b64.as_bytes().to_vec();
    pad1_non_utf8.extend_from_slice(&[b'=', 0xff, 0x80]);
    assert!(
        base64url::decode(&pad1_non_utf8).is_err(),
        "single '=' at pos 43 followed by 0xff at pos 44 must be rejected"
    );

    //    - Invalid non-UTF-8 or non-base64url byte BEFORE `=` MUST be rejected.
    let mut bad_before_eq = b64.as_bytes().to_vec();
    bad_before_eq[10] = 0xff;
    bad_before_eq.extend_from_slice(b"==");
    assert!(base64url::decode(&bad_before_eq).is_err());

    let mut bad_ascii_before_eq = b64.as_bytes().to_vec();
    bad_ascii_before_eq[5] = b'+';
    bad_ascii_before_eq.extend_from_slice(b"==");
    assert!(base64url::decode(&bad_ascii_before_eq).is_err());

    // 2. End-to-end `recover_webauthn` with non-UTF-8 bytes after `==` in client_json challenge:
    let secret = [0x88u8; 32];
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x01);

    let build_client_json = |challenge_bytes: &[u8]| -> Vec<u8> {
        let mut js = Vec::new();
        js.extend_from_slice(
            br#"{"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":""#,
        );
        js.extend_from_slice(challenge_bytes);
        js.extend_from_slice(br#""}"#);
        js
    };

    // Valid challenge + "==\xff\x80" -> MUST ACCEPT and recover exact key!
    let ok_json = build_client_json(&pad2_non_utf8);
    let (ok_wire, ok_compact, ok_sd) = sign_webauthn_raw(&secret, &auth_data, &ok_json);
    let expected_wa_pk =
        expected_webauthn_pubkey_bytes(recover_r1(&ok_sd, &ok_compact).unwrap(), 1, rpid);
    assert_eq!(
        recover_webauthn(&digest, &ok_wire)
            .expect("Spring accepts WebAuthn challenge with == followed by non-UTF-8 0xff 0x80"),
        expected_wa_pk
    );

    // Valid challenge + "==garbage\xfe" -> MUST ACCEPT!
    let ok_json2 = build_client_json(&pad2_garbage);
    let (ok_wire2, ok_compact2, ok_sd2) = sign_webauthn_raw(&secret, &auth_data, &ok_json2);
    let expected_wa_pk2 =
        expected_webauthn_pubkey_bytes(recover_r1(&ok_sd2, &ok_compact2).unwrap(), 1, rpid);
    assert_eq!(
        recover_webauthn(&digest, &ok_wire2)
            .expect("Spring accepts WebAuthn challenge with == followed by arbitrary garbage"),
        expected_wa_pk2
    );

    // Single '=' + "\xff\x80" -> MUST REJECT!
    let bad_json_pad1 = build_client_json(&pad1_non_utf8);
    let (bad_wire_pad1, _, _) = sign_webauthn_raw(&secret, &auth_data, &bad_json_pad1);
    assert!(recover_webauthn(&digest, &bad_wire_pad1).is_err());

    // Invalid non-UTF-8 byte BEFORE `==` -> MUST REJECT!
    let bad_json_before = build_client_json(&bad_before_eq);
    let (bad_wire_before, _, _) = sign_webauthn_raw(&secret, &auth_data, &bad_json_before);
    assert!(recover_webauthn(&digest, &bad_wire_before).is_err());

    // Invalid '+' before `==` -> MUST REJECT!
    let bad_json_plus = build_client_json(&bad_ascii_before_eq);
    let (bad_wire_plus, _, _) = sign_webauthn_raw(&secret, &auth_data, &bad_json_plus);
    assert!(recover_webauthn(&digest, &bad_wire_plus).is_err());
}

// =============================================================================
// PRR-035: End-to-end WebAuthn client_json RapidJSON number parity
// =============================================================================

#[test]
fn prr035_webauthn_recover_client_json_number_exponent_parity() {
    let secret = [0x99u8; 32];
    let digest = sha256(b"prr035-webauthn-number-exponent");
    let rpid = b"fctesting.invalid";
    let auth_data = make_auth_data(rpid, 0x01);
    let challenge = base64url::encode(digest.as_bytes());

    let accepted_numbers = [
        "0e308",
        "-0e308",
        "0.0e309",
        "0.00e310",
        "1e308",
        "1.7976931348623157e308",
        "1e-400",
        "1e-9999999999999999999999999999",
        "0e00000000000000000308",
    ];
    for num in accepted_numbers {
        let json = format!(
            r#"{{"x":{num},"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
        );
        let (wire, compact, sd) = sign_webauthn_raw(&secret, &auth_data, json.as_bytes());
        let expected = expected_webauthn_pubkey_bytes(recover_r1(&sd, &compact).unwrap(), 1, rpid);
        assert_eq!(
            recover_webauthn(&digest, &wire)
                .unwrap_or_else(|e| panic!("Spring RapidJSON accepts `{num}`, got err: {e}")),
            expected
        );
    }

    let rejected_numbers = [
        "0e400",
        "-0e400",
        "0e309",
        "-0e309",
        "0.0e310",
        "1e309",
        "1.7976931348623158e308",
        "0e00000000000000000309",
        "00",
        "01",
    ];
    for num in rejected_numbers {
        let json = format!(
            r#"{{"x":{num},"origin":"https://fctesting.invalid","type":"webauthn.get","challenge":"{challenge}"}}"#
        );
        let (wire, _, _) = sign_webauthn_raw(&secret, &auth_data, json.as_bytes());
        assert!(
            recover_webauthn(&digest, &wire).is_err(),
            "Spring RapidJSON 01950eb7 MUST reject `{num}` in client_json"
        );
    }
}
