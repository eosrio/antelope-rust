//! Differential test & benchmark suite comparing experimental opt-in `fast-ml-dsa 0.1.1`
//! (wired behind `feature = "fast-mldsa"`) against the default `ml-dsa 0.1.2` verifier
//! (and against `antelope-mldsa-native` when `feature = "native-mldsa"` is also enabled) across:
//! - All 71 `mldsa_verify.json` host vectors (68 non-trap + 3 WASM memory traps accounted for)
//! - All 60 `mldsa_oracle_corpus.json` `@noble/post-quantum` vectors
//! - Empty msg/ctx, valid and wrong 255-byte ctx, and 256-byte over-limit ctx across ML-DSA-44 / 65 / 87
//! - Boundary `z` norm checks (`gamma1 - beta - 1` vs `gamma1 - beta`, positive and negative)
//! - Malformed hint encodings (ordering, duplicates, overflow, non-monotonic counts, trailing bytes)
//! - Bit-flips across every section of pk (`rho`, `t1`), sig (`c_tilde`, `z`, `hints`), msg, and ctx
//! - Cross-parameter, truncated/oversized, and `key_hint`-prefixed rejections
//! - All public `antelope-crypto` verification entry points & `mldsa_verifier_status()` reporting
//! - ML-DSA-87 bounded thread stack headroom (`1 MiB` in `opt-level = 0` debug, `512 KiB` in release)

#![cfg(feature = "fast-mldsa")]

use std::collections::BTreeMap;

use antelope_crypto::{
    MLDSA_MAX_CONTEXT_LEN, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN, MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature,
    mldsa_any_verify_bytes, mldsa_fips204_verify_bytes, mldsa_verifier_status, mldsa_verify_bytes,
    mldsa_verify_pop, mldsa_verify_with_context, mldsa65_verify_bytes, mldsa65_verify_pop,
    mldsa65_verify_with_context,
};
use ml_dsa::{
    EncodedSignature as RefEncodedSignature, EncodedVerifyingKey as RefEncodedVerifyingKey,
    Keypair as RefKeypair, MlDsa44 as RefMlDsa44, MlDsa65 as RefMlDsa65, MlDsa87 as RefMlDsa87,
    Seed as RefSeed, Signature as RefSignature, SigningKey as RefSigningKey,
    VerifyingKey as RefVerifyingKey,
};
use serde_json::Value;

fn verify_reference_mldsa_012(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    match (pk.len(), sig.len()) {
        (MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN) => {
            let Ok(enc_vk) = <&RefEncodedVerifyingKey<RefMlDsa44>>::try_from(pk) else {
                return false;
            };
            let Ok(enc_sig) = <&RefEncodedSignature<RefMlDsa44>>::try_from(sig) else {
                return false;
            };
            match RefSignature::<RefMlDsa44>::decode(enc_sig) {
                Some(parsed) => RefVerifyingKey::<RefMlDsa44>::decode(enc_vk)
                    .verify_with_context(msg, ctx, &parsed),
                None => false,
            }
        }
        (MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN) => {
            let Ok(enc_vk) = <&RefEncodedVerifyingKey<RefMlDsa65>>::try_from(pk) else {
                return false;
            };
            let Ok(enc_sig) = <&RefEncodedSignature<RefMlDsa65>>::try_from(sig) else {
                return false;
            };
            match RefSignature::<RefMlDsa65>::decode(enc_sig) {
                Some(parsed) => RefVerifyingKey::<RefMlDsa65>::decode(enc_vk)
                    .verify_with_context(msg, ctx, &parsed),
                None => false,
            }
        }
        (MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN) => {
            let Ok(enc_vk) = <&RefEncodedVerifyingKey<RefMlDsa87>>::try_from(pk) else {
                return false;
            };
            let Ok(enc_sig) = <&RefEncodedSignature<RefMlDsa87>>::try_from(sig) else {
                return false;
            };
            match RefSignature::<RefMlDsa87>::decode(enc_sig) {
                Some(parsed) => RefVerifyingKey::<RefMlDsa87>::decode(enc_vk)
                    .verify_with_context(msg, ctx, &parsed),
                None => false,
            }
        }
        _ => false,
    }
}

fn verify_fast_mldsa_direct(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<bool> {
    match (pk.len(), sig.len()) {
        (MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN) => {
            let enc_vk =
                <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa44>>::try_from(pk).ok()?;
            let enc_sig =
                <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa44>>::try_from(sig).ok()?;
            Some(
                fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa44>::verify_encoded(
                    enc_vk, msg, ctx, enc_sig,
                ),
            )
        }
        (MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN) => {
            let enc_vk =
                <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa65>>::try_from(pk).ok()?;
            let enc_sig =
                <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa65>>::try_from(sig).ok()?;
            Some(
                fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa65>::verify_encoded(
                    enc_vk, msg, ctx, enc_sig,
                ),
            )
        }
        (MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN) => {
            let enc_vk =
                <&fast_ml_dsa::EncodedVerifyingKey<fast_ml_dsa::MlDsa87>>::try_from(pk).ok()?;
            let enc_sig =
                <&fast_ml_dsa::EncodedSignature<fast_ml_dsa::MlDsa87>>::try_from(sig).ok()?;
            Some(
                fast_ml_dsa::VerifyingKey::<fast_ml_dsa::MlDsa87>::verify_encoded(
                    enc_vk, msg, ctx, enc_sig,
                ),
            )
        }
        _ => None,
    }
}

#[cfg(feature = "native-mldsa")]
fn verify_native_dispatch(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<bool> {
    match (pk.len(), sig.len()) {
        (MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN) => {
            let pk_arr: &[u8; MLDSA44_PUBLIC_KEY_LEN] = pk.try_into().ok()?;
            let sig_arr: &[u8; MLDSA44_SIGNATURE_LEN] = sig.try_into().ok()?;
            Some(antelope_mldsa_native::verify_44(pk_arr, msg, ctx, sig_arr))
        }
        (MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN) => {
            let pk_arr: &[u8; MLDSA65_PUBLIC_KEY_LEN] = pk.try_into().ok()?;
            let sig_arr: &[u8; MLDSA65_SIGNATURE_LEN] = sig.try_into().ok()?;
            Some(antelope_mldsa_native::verify_65(pk_arr, msg, ctx, sig_arr))
        }
        (MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN) => {
            let pk_arr: &[u8; MLDSA87_PUBLIC_KEY_LEN] = pk.try_into().ok()?;
            let sig_arr: &[u8; MLDSA87_SIGNATURE_LEN] = sig.try_into().ok()?;
            Some(antelope_mldsa_native::verify_87(pk_arr, msg, ctx, sig_arr))
        }
        _ => None,
    }
}

/// Asserts exact agreement between `ml-dsa 0.1.2` (reference), `antelope_crypto::mldsa_fips204_verify_bytes`
/// (routed through `fast-ml-dsa 0.1.1`), direct `fast_ml_dsa::VerifyingKey::verify_encoded`, and
/// (when compiled with `native-mldsa` on supported targets) `antelope-mldsa-native`.
fn assert_differential(label: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let ref_ok = verify_reference_mldsa_012(pk, msg, ctx, sig);
    let crate_ok = mldsa_fips204_verify_bytes(pk, msg, ctx, sig)
        .unwrap_or_else(|e| panic!("unexpected CryptoError on {label}: {e}"));
    assert_eq!(
        crate_ok, ref_ok,
        "antelope-crypto (fast-ml-dsa 0.1.1) mismatch vs ml-dsa 0.1.2 on {label}"
    );

    if let Some(direct_ok) = verify_fast_mldsa_direct(pk, msg, ctx, sig) {
        assert_eq!(
            direct_ok, ref_ok,
            "direct fast-ml-dsa 0.1.1 verify_encoded mismatch vs ml-dsa 0.1.2 on {label}"
        );
    }

    #[cfg(feature = "native-mldsa")]
    if antelope_mldsa_native::is_supported()
        && let Some(native_ok) = verify_native_dispatch(pk, msg, ctx, sig)
    {
        assert_eq!(
            native_ok, ref_ok,
            "antelope-mldsa-native mismatch vs ml-dsa 0.1.2 / fast-ml-dsa 0.1.1 on {label}"
        );
    }

    crate_ok
}

fn decode_host_vector_data(data: &Value, blobs: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    if let Some(hex_str) = data.get("hex").and_then(Value::as_str) {
        return hex::decode(hex_str).expect("valid hex");
    }
    if let Some(blob_name) = data.get("blob").and_then(Value::as_str) {
        return blobs
            .get(blob_name)
            .unwrap_or_else(|| panic!("missing blob {blob_name}"))
            .clone();
    }
    if let Some(rep) = data.get("repeat") {
        let byte_hex = rep["byte"].as_str().expect("repeat.byte");
        let count = rep["count"].as_u64().expect("repeat.count") as usize;
        let bytes = hex::decode(byte_hex).expect("repeat.byte hex");
        assert_eq!(bytes.len(), 1);
        return vec![bytes[0]; count];
    }
    if let Some(parts) = data.get("concat").and_then(Value::as_array) {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(&decode_host_vector_data(part, blobs));
        }
        return out;
    }
    panic!("unsupported host-vector data encoding: {data}");
}

fn decode_host_vector_input(input: &Value, blobs: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    if let Some(data) = input.get("data") {
        return decode_host_vector_data(data, blobs);
    }
    if input.get("len").and_then(Value::as_u64) == Some(0) {
        return Vec::new();
    }
    panic!("unsupported host-vector input without data: {input}");
}

#[test]
fn verifier_status_and_all_public_entry_points_use_fast_mldsa() {
    let status = mldsa_verifier_status();
    assert_eq!(status.decider, "fast-ml-dsa 0.1.1");
    assert!(status.fast_mldsa_compiled);
    assert_eq!(status.native_compiled, cfg!(feature = "native-mldsa"));

    let ctx255 = [0xABu8; MLDSA_MAX_CONTEXT_LEN];
    let ctx256 = [0xABu8; MLDSA_MAX_CONTEXT_LEN + 1];

    // ML-DSA-87 entry points
    let sk87 = MlDsaSecretKey::generate_from_seed(&[0x31u8; 32]);
    let pk87: MlDsaPublicKey = sk87.public_key();
    let sig87_ctx: MlDsaSignature = sk87
        .sign_with_context(b"fast-87", &ctx255)
        .expect("sign 87");
    let sig87_empty: MlDsaSignature = sk87.sign(b"fast-87-empty").expect("sign 87 empty");
    let pop87: MlDsaSignature = sk87.sign_pop().expect("sign pop 87");

    assert!(mldsa_verify_with_context(&pk87, b"fast-87", &ctx255, &sig87_ctx).unwrap());
    assert!(!mldsa_verify_with_context(&pk87, b"fast-87-bad", &ctx255, &sig87_ctx).unwrap());
    assert!(!mldsa_verify_with_context(&pk87, b"fast-87", &ctx256, &sig87_ctx).unwrap());
    assert!(mldsa_verify_bytes(pk87.as_bytes(), b"fast-87-empty", sig87_empty.as_bytes()).unwrap());
    assert!(
        mldsa_any_verify_bytes(pk87.as_bytes(), b"fast-87-empty", sig87_empty.as_bytes()).unwrap()
    );
    assert!(mldsa_verify_pop(&pk87, &pop87).unwrap());
    assert!(!mldsa_verify_pop(&pk87, &sig87_empty).unwrap());

    // ML-DSA-65 entry points
    let sk65 = MlDsa65SecretKey::generate_from_seed(&[0x62u8; 32]);
    let pk65: MlDsa65PublicKey = sk65.public_key();
    let sig65_ctx: MlDsa65Signature = sk65
        .sign_with_context(b"fast-65", &ctx255)
        .expect("sign 65");
    let sig65_empty: MlDsa65Signature = sk65.sign(b"fast-65-empty").expect("sign 65 empty");
    let pop65: MlDsa65Signature = sk65.sign_pop().expect("sign pop 65");

    assert!(mldsa65_verify_with_context(&pk65, b"fast-65", &ctx255, &sig65_ctx).unwrap());
    assert!(!mldsa65_verify_with_context(&pk65, b"fast-65-bad", &ctx255, &sig65_ctx).unwrap());
    assert!(!mldsa65_verify_with_context(&pk65, b"fast-65", &ctx256, &sig65_ctx).unwrap());
    assert!(
        mldsa65_verify_bytes(pk65.as_bytes(), b"fast-65-empty", sig65_empty.as_bytes()).unwrap()
    );
    assert!(
        mldsa_any_verify_bytes(pk65.as_bytes(), b"fast-65-empty", sig65_empty.as_bytes()).unwrap()
    );
    assert!(mldsa65_verify_pop(&pk65, &pop65).unwrap());
    assert!(!mldsa65_verify_pop(&pk65, &sig65_empty).unwrap());

    // ML-DSA-44 with 255-byte context
    let sk44 = RefSigningKey::<RefMlDsa44>::from_seed(&RefSeed::from([0x44u8; 32]));
    let pk44 = sk44.verifying_key().encode().to_vec();
    let sig44 = sk44
        .expanded_key()
        .sign_deterministic(b"fast-44", &ctx255)
        .expect("sign 44")
        .encode()
        .to_vec();
    assert!(assert_differential(
        "L44:valid_ctx_255",
        &pk44,
        b"fast-44",
        &ctx255,
        &sig44
    ));
    assert!(!assert_differential(
        "L44:invalid_ctx_256",
        &pk44,
        b"fast-44",
        &ctx256,
        &sig44
    ));
}

#[test]
fn differential_all_71_mldsa_verify_host_vectors() {
    let raw: Value = serde_json::from_str(include_str!(
        "../../../core/antelope-chain/tests/fixtures/host-vectors/mldsa_verify.json"
    ))
    .expect("parse mldsa_verify.json");

    let max_message_size = raw["limits"]["max_message_size"]
        .as_u64()
        .expect("max_message_size") as usize;
    assert_eq!(max_message_size, 65_536);

    let mut blobs = BTreeMap::new();
    for (name, hex_val) in raw["blobs"].as_object().expect("blobs object") {
        let bytes = hex::decode(hex_val.as_str().expect("blob hex")).expect("decode blob");
        blobs.insert(name.clone(), bytes);
    }

    let cases = raw["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 71, "mldsa_verify.json must have 71 cases");

    let mut trap_cases = 0usize;
    let mut non_trap_cases = 0usize;

    for c in cases {
        let id = c["id"].as_str().expect("case id");
        if c["expect"].get("trap").is_some() {
            trap_cases += 1;
            continue;
        }
        non_trap_cases += 1;
        let expected_rc = c["expect"]["return"].as_i64().expect("expect.return");
        let inputs = c["inputs"].as_object().expect("inputs");
        let msg = decode_host_vector_input(&inputs["msg"], &blobs);
        let ctx = decode_host_vector_input(&inputs["ctx"], &blobs);
        let sig = decode_host_vector_input(&inputs["sig"], &blobs);
        let pk = decode_host_vector_input(&inputs["pub"], &blobs);

        let ok = assert_differential(&format!("host_vector:{id}"), &pk, &msg, &ctx, &sig);
        let host_rc = if msg.len() <= max_message_size && ok {
            0
        } else {
            -1
        };
        assert_eq!(
            host_rc, expected_rc,
            "host return code mismatch on mldsa_verify.json case {id}"
        );
    }

    assert_eq!(trap_cases, 3);
    assert_eq!(non_trap_cases, 68);
}

#[test]
fn differential_all_60_oracle_corpus_vectors() {
    let raw: Value = serde_json::from_str(include_str!("fixtures/mldsa_oracle_corpus.json"))
        .expect("parse mldsa_oracle_corpus.json");

    let mut keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (k, v) in raw["keys"].as_object().expect("keys") {
        let lvl: u32 = k.parse().expect("level");
        keys.insert(lvl, hex::decode(v.as_str().expect("key hex")).expect("hex"));
    }

    let cases = raw["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 60);

    for c in cases {
        let level = c["level"].as_u64().expect("level") as u32;
        let name = c["case"].as_str().expect("case");
        let noble_valid = c["noble_valid"].as_bool().expect("noble_valid");
        let ctx = hex::decode(c["ctx"].as_str().expect("ctx")).expect("ctx hex");
        let sig = hex::decode(c["sig"].as_str().expect("sig")).expect("sig hex");
        let pk = match c.get("pub").and_then(Value::as_str) {
            Some(h) => hex::decode(h).expect("pub hex"),
            None => keys[&level].clone(),
        };
        let msg = if let Some(rep) = c.get("msg_repeat").and_then(Value::as_array) {
            let b = hex::decode(rep[0].as_str().expect("rep hex")).expect("rep byte")[0];
            let n = rep[1].as_u64().expect("rep count") as usize;
            vec![b; n]
        } else {
            hex::decode(c["msg"].as_str().expect("msg")).expect("msg hex")
        };

        let ok = assert_differential(&format!("oracle:{level}/{name}"), &pk, &msg, &ctx, &sig);
        assert_eq!(ok, noble_valid, "oracle mismatch on ML-DSA-{level}/{name}");
    }
}

struct LevelLayout {
    level: u32,
    c_tilde_len: usize,
    z_offset: usize,
    z_len: usize,
    z_bits: u32,
    gamma1: u32,
    beta: u32,
    h_offset: usize,
    omega: usize,
    k: usize,
}

const LAYOUT_44: LevelLayout = LevelLayout {
    level: 44,
    c_tilde_len: 32,
    z_offset: 32,
    z_len: 4 * 576,
    z_bits: 18,
    gamma1: 1 << 17,
    beta: 78,
    h_offset: 32 + 4 * 576,
    omega: 80,
    k: 4,
};

const LAYOUT_65: LevelLayout = LevelLayout {
    level: 65,
    c_tilde_len: 48,
    z_offset: 48,
    z_len: 5 * 640,
    z_bits: 20,
    gamma1: 1 << 19,
    beta: 196,
    h_offset: 48 + 5 * 640,
    omega: 55,
    k: 6,
};

const LAYOUT_87: LevelLayout = LevelLayout {
    level: 87,
    c_tilde_len: 64,
    z_offset: 64,
    z_len: 7 * 640,
    z_bits: 20,
    gamma1: 1 << 19,
    beta: 120,
    h_offset: 64 + 7 * 640,
    omega: 75,
    k: 8,
};

fn set_first_z_coeff_encoded(sig: &mut [u8], layout: &LevelLayout, encoded: u32) {
    let z = &mut sig[layout.z_offset..layout.z_offset + layout.z_len];
    match layout.z_bits {
        18 => {
            z[0] = (encoded & 0xff) as u8;
            z[1] = ((encoded >> 8) & 0xff) as u8;
            z[2] = (z[2] & 0xfc) | (((encoded >> 16) & 0x03) as u8);
        }
        20 => {
            z[0] = (encoded & 0xff) as u8;
            z[1] = ((encoded >> 8) & 0xff) as u8;
            z[2] = (z[2] & 0xf0) | (((encoded >> 16) & 0x0f) as u8);
        }
        bits => unreachable!("unexpected z bit width {bits}"),
    }
}

type ValidSample = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn load_valid_samples_by_level() -> BTreeMap<u32, ValidSample> {
    let raw: Value = serde_json::from_str(include_str!("fixtures/mldsa_oracle_corpus.json"))
        .expect("parse mldsa_oracle_corpus.json");
    let mut keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (k, v) in raw["keys"].as_object().expect("keys") {
        keys.insert(
            k.parse().expect("level"),
            hex::decode(v.as_str().expect("key hex")).expect("hex"),
        );
    }

    let mut out = BTreeMap::new();
    for c in raw["cases"].as_array().expect("cases") {
        let level = c["level"].as_u64().expect("level") as u32;
        if out.contains_key(&level) {
            continue;
        }
        if c["noble_valid"].as_bool() == Some(true) && c["case"].as_str() == Some("short message") {
            let pk = keys[&level].clone();
            let msg = hex::decode(c["msg"].as_str().expect("msg")).expect("msg hex");
            let ctx = hex::decode(c["ctx"].as_str().expect("ctx")).expect("ctx hex");
            let sig = hex::decode(c["sig"].as_str().expect("sig")).expect("sig hex");
            out.insert(level, (pk, msg, ctx, sig));
        }
    }
    assert_eq!(out.len(), 3);
    out
}

#[test]
fn differential_edge_cases_boundaries_malformed_hints_bitflips_and_cross_param() {
    let samples = load_valid_samples_by_level();

    for layout in [&LAYOUT_44, &LAYOUT_65, &LAYOUT_87] {
        let (pk, msg, ctx, sig) = &samples[&layout.level];
        assert_eq!(sig.len(), layout.h_offset + layout.omega + layout.k);

        // 1. Valid baseline must accept on all verifiers.
        assert!(assert_differential(
            &format!("L{}:baseline_valid", layout.level),
            pk,
            msg,
            ctx,
            sig,
        ));

        // 2. Empty message, empty ctx, 255-byte ctx, and 256-byte ctx (rejected).
        let ctx_255 = vec![0x5Au8; MLDSA_MAX_CONTEXT_LEN];
        let ctx_256 = vec![0x5Au8; MLDSA_MAX_CONTEXT_LEN + 1];
        assert!(!assert_differential(
            &format!("L{}:empty_msg", layout.level),
            pk,
            &[],
            &[],
            sig,
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_255_wrong", layout.level),
            pk,
            msg,
            &ctx_255,
            sig,
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_256_over_limit", layout.level),
            pk,
            msg,
            &ctx_256,
            sig,
        ));

        // 3. Boundary `z` norm checks (positive & negative exact boundary + off-by-one + extremes).
        let max_encoded = (1u32 << layout.z_bits) - 1;
        let boundary_values = [
            ("pos_exact_reject", layout.beta),
            ("pos_in_bound", layout.beta + 1),
            ("neg_exact_reject", 2 * layout.gamma1 - layout.beta),
            ("neg_in_bound", 2 * layout.gamma1 - layout.beta - 1),
            ("extreme_zero", 0),
            ("extreme_max", max_encoded),
        ];
        for (name, encoded) in boundary_values {
            let mut mutated = sig.clone();
            set_first_z_coeff_encoded(&mut mutated, layout, encoded);
            assert!(!assert_differential(
                &format!("L{}:z_norm:{name}", layout.level),
                pk,
                msg,
                ctx,
                &mutated,
            ));
        }

        // 4. Malformed hint encodings: ordering, duplicates, overflow, non-monotonic counts, trailing bytes.
        // 4a. Non-monotonic index order within poly 0: [10, 5]
        {
            let mut bad = sig.clone();
            let h = &mut bad[layout.h_offset..];
            h.fill(0);
            h[0] = 10;
            h[1] = 5;
            for b in &mut h[layout.omega..layout.omega + layout.k] {
                *b = 2;
            }
            assert!(!assert_differential(
                &format!("L{}:hint_non_monotonic_idx", layout.level),
                pk,
                msg,
                ctx,
                &bad,
            ));
        }
        // 4b. Duplicate hint index within poly 0: [7, 7]
        {
            let mut bad = sig.clone();
            let h = &mut bad[layout.h_offset..];
            h.fill(0);
            h[0] = 7;
            h[1] = 7;
            for b in &mut h[layout.omega..layout.omega + layout.k] {
                *b = 2;
            }
            assert!(!assert_differential(
                &format!("L{}:hint_duplicate_idx", layout.level),
                pk,
                msg,
                ctx,
                &bad,
            ));
        }
        // 4c. Hint count overflow (> omega)
        {
            let mut bad = sig.clone();
            let h = &mut bad[layout.h_offset..];
            h[layout.omega + layout.k - 1] = (layout.omega + 1) as u8;
            assert!(!assert_differential(
                &format!("L{}:hint_count_overflow", layout.level),
                pk,
                msg,
                ctx,
                &bad,
            ));
        }
        // 4d. Non-increasing polynomial cumulative counts
        {
            let mut bad = sig.clone();
            let h = &mut bad[layout.h_offset..];
            h.fill(0);
            h[0] = 1;
            h[1] = 2;
            h[layout.omega] = 2;
            h[layout.omega + 1] = 1;
            for b in &mut h[layout.omega + 2..layout.omega + layout.k] {
                *b = 2;
            }
            assert!(!assert_differential(
                &format!("L{}:hint_decreasing_counts", layout.level),
                pk,
                msg,
                ctx,
                &bad,
            ));
        }
        // 4e. Non-zero trailing padding byte in unused hint slot
        {
            let mut bad = sig.clone();
            let h = &mut bad[layout.h_offset..];
            let used = usize::from(h[layout.omega + layout.k - 1]);
            assert!(
                used < layout.omega,
                "sample sig should have spare hint slot"
            );
            h[layout.omega - 1] ^= 0x01;
            assert!(!assert_differential(
                &format!("L{}:hint_nonzero_trailing_padding", layout.level),
                pk,
                msg,
                ctx,
                &bad,
            ));
        }

        // 5. Bit-flips across every section of pk, sig, msg, and ctx.
        for pk_pos in [0usize, 31, 32, pk.len() / 2, pk.len() - 1] {
            let mut bad_pk = pk.clone();
            bad_pk[pk_pos] ^= 0x80;
            assert!(!assert_differential(
                &format!("L{}:pk_bitflip_{pk_pos}", layout.level),
                &bad_pk,
                msg,
                ctx,
                sig,
            ));
        }
        for sig_pos in [
            0usize,
            layout.c_tilde_len / 2,
            layout.c_tilde_len - 1,
            layout.z_offset,
            layout.z_offset + layout.z_len / 2,
            layout.z_offset + layout.z_len - 1,
            layout.h_offset,
            layout.h_offset + layout.omega,
            sig.len() - 1,
        ] {
            let mut bad_sig = sig.clone();
            bad_sig[sig_pos] ^= 0x01;
            assert!(!assert_differential(
                &format!("L{}:sig_bitflip_{sig_pos}", layout.level),
                pk,
                msg,
                ctx,
                &bad_sig,
            ));
        }
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 0x01;
        assert!(!assert_differential(
            &format!("L{}:msg_bitflip", layout.level),
            pk,
            &bad_msg,
            ctx,
            sig,
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_nonempty_mismatch", layout.level),
            pk,
            msg,
            b"\x01",
            sig,
        ));
    }

    // 6. Cross-parameter, truncated/oversized, & key_hint-prefixed rejections via unified verifier.
    let (pk44, msg44, ctx44, sig44) = &samples[&44];
    let (pk65, _, _, sig65) = &samples[&65];
    let (pk87, _, _, sig87) = &samples[&87];
    assert!(!assert_differential(
        "cross:pk44_sig65",
        pk44,
        msg44,
        ctx44,
        sig65
    ));
    assert!(!assert_differential(
        "cross:pk65_sig87",
        pk65,
        msg44,
        ctx44,
        sig87
    ));
    assert!(!assert_differential(
        "cross:pk87_sig44",
        pk87,
        msg44,
        ctx44,
        sig44
    ));
    assert!(!assert_differential(
        "truncated:pk87_minus1",
        &pk87[..pk87.len() - 1],
        msg44,
        ctx44,
        sig87
    ));
    assert!(!assert_differential(
        "truncated:sig87_minus1",
        pk87,
        msg44,
        ctx44,
        &sig87[..sig87.len() - 1]
    ));

    let mut hinted65 = vec![0u8; 32];
    hinted65.extend_from_slice(sig65);
    assert!(!assert_differential(
        "wire_hinted:sig65",
        pk65,
        msg44,
        ctx44,
        &hinted65
    ));

    let mut hinted87 = vec![0u8; 32];
    hinted87.extend_from_slice(sig87);
    assert!(!assert_differential(
        "wire_hinted:sig87",
        pk87,
        msg44,
        ctx44,
        &hinted87
    ));
}

#[test]
fn mldsa87_fast_verify_stack_headroom() {
    // `fast-ml-dsa 0.1.1` documents 512 KiB worker stack headroom in `--release` builds
    // and 1 MiB in unoptimized (`opt-level = 0`) debug builds.
    #[cfg(debug_assertions)]
    const STACK_BYTES: usize = 1024 * 1024;
    #[cfg(not(debug_assertions))]
    const STACK_BYTES: usize = 512 * 1024;

    let sk = MlDsaSecretKey::generate_from_seed(&[0x77u8; 32]);
    let pk = sk.public_key();
    let msg = b"antelope-mldsa87-fast-stack-headroom-test".to_vec();
    let ctx = b"stack-ctx".to_vec();
    let sig = sk.sign_with_context(&msg, &ctx).expect("sign 87");

    let handle = std::thread::Builder::new()
        .name("mldsa87-fast-stack-headroom".to_owned())
        .stack_size(STACK_BYTES)
        .spawn(move || {
            assert!(mldsa_verify_with_context(&pk, &msg, &ctx, &sig).unwrap());
            assert!(assert_differential(
                "stack:valid87",
                pk.as_bytes(),
                &msg,
                &ctx,
                sig.as_bytes(),
            ));
            let mut bad_sig_bytes = *sig.as_bytes();
            bad_sig_bytes[0] ^= 0xFF;
            let bad_sig = MlDsaSignature::from_bytes(bad_sig_bytes);
            assert!(!mldsa_verify_with_context(&pk, &msg, &ctx, &bad_sig).unwrap());
            assert!(!assert_differential(
                "stack:invalid87",
                pk.as_bytes(),
                &msg,
                &ctx,
                bad_sig.as_bytes(),
            ));
        })
        .expect("spawn bounded stack thread");

    handle
        .join()
        .expect("ML-DSA-87 fast-ml-dsa verification must fit inside bounded worker stack");
}

#[test]
#[ignore = "manual/CI release benchmark comparing ml-dsa 0.1.2 vs fast-ml-dsa 0.1.1 (and mldsa-native if enabled)"]
fn mldsa_fast_verify_release_benchmark() {
    use std::hint::black_box;
    use std::time::Instant;

    const ITERS: usize = 200;
    const MSG_64K_LEN: usize = 65_536;
    let samples = load_valid_samples_by_level();

    fn bench_us(iters: usize, expected: bool, mut f: impl FnMut() -> bool) -> f64 {
        for _ in 0..10 {
            assert_eq!(black_box(f()), expected);
        }
        let start = Instant::now();
        for _ in 0..iters {
            assert_eq!(black_box(f()), expected);
        }
        start.elapsed().as_secs_f64() * 1_000_000.0 / (iters as f64)
    }

    fn run_case(
        case_name: &str,
        level: u32,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
        expected: bool,
    ) {
        let ref_us = bench_us(ITERS, expected, || {
            verify_reference_mldsa_012(pk, msg, ctx, sig)
        });
        let fast_us = bench_us(ITERS, expected, || {
            verify_fast_mldsa_direct(pk, msg, ctx, sig).expect("valid fixed sizes")
        });

        #[cfg(feature = "native-mldsa")]
        if antelope_mldsa_native::is_supported() {
            let native_us = bench_us(ITERS, expected, || {
                verify_native_dispatch(pk, msg, ctx, sig).expect("valid fixed sizes")
            });
            println!(
                "ML-DSA-{level} [{case_name}]: ml-dsa 0.1.2 = {ref_us:7.2} us | fast-ml-dsa 0.1.1 = {fast_us:6.2} us ({:5.2}x) | mldsa-native = {native_us:6.2} us ({:5.2}x vs ref, {:5.2}x fast/native)",
                ref_us / fast_us,
                ref_us / native_us,
                native_us / fast_us,
            );
            return;
        }

        println!(
            "ML-DSA-{level} [{case_name}]: ml-dsa 0.1.2 = {ref_us:7.2} us | fast-ml-dsa 0.1.1 = {fast_us:6.2} us ({:5.2}x)",
            ref_us / fast_us,
        );
    }

    println!(
        "\n=== ML-DSA Verify Release Benchmark: ml-dsa 0.1.2 vs fast-ml-dsa 0.1.1 ({ITERS} iterations/case, native_compiled={}) ===",
        cfg!(feature = "native-mldsa")
    );

    // 1. Valid short messages across ML-DSA-44 / 65 / 87.
    for level in [44u32, 65, 87] {
        let (pk, msg, ctx, sig) = &samples[&level];
        run_case("valid-short", level, pk, msg, ctx, sig, true);
    }

    // 2. Malformed-hint rejection timing across ML-DSA-44 / 65 / 87.
    for layout in [&LAYOUT_44, &LAYOUT_65, &LAYOUT_87] {
        let (pk, msg, ctx, sig) = &samples[&layout.level];
        let mut bad_hint = sig.clone();
        let h = &mut bad_hint[layout.h_offset..];
        h[layout.omega + layout.k - 1] = (layout.omega + 1) as u8;
        run_case(
            "malformed-hint",
            layout.level,
            pk,
            msg,
            ctx,
            &bad_hint,
            false,
        );
    }

    // 3. 64 KiB valid message verification across ML-DSA-44 / 65 / 87.
    let msg_64k = vec![0xA5u8; MSG_64K_LEN];
    let seed = RefSeed::from([0x24u8; 32]);

    let sk44 = RefSigningKey::<RefMlDsa44>::from_seed(&seed);
    let pk44_64k = sk44.verifying_key().encode().to_vec();
    let sig44_64k = sk44
        .expanded_key()
        .sign_deterministic(&msg_64k, b"")
        .unwrap()
        .encode()
        .to_vec();
    run_case(
        "valid-64kib",
        44,
        &pk44_64k,
        &msg_64k,
        b"",
        &sig44_64k,
        true,
    );

    let sk65 = RefSigningKey::<RefMlDsa65>::from_seed(&seed);
    let pk65_64k = sk65.verifying_key().encode().to_vec();
    let sig65_64k = sk65
        .expanded_key()
        .sign_deterministic(&msg_64k, b"")
        .unwrap()
        .encode()
        .to_vec();
    run_case(
        "valid-64kib",
        65,
        &pk65_64k,
        &msg_64k,
        b"",
        &sig65_64k,
        true,
    );

    let sk87 = RefSigningKey::<RefMlDsa87>::from_seed(&seed);
    let pk87_64k = sk87.verifying_key().encode().to_vec();
    let sig87_64k = sk87
        .expanded_key()
        .sign_deterministic(&msg_64k, b"")
        .unwrap()
        .encode()
        .to_vec();
    run_case(
        "valid-64kib",
        87,
        &pk87_64k,
        &msg_64k,
        b"",
        &sig87_64k,
        true,
    );
}
