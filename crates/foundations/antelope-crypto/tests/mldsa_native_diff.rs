//! Stage 1 differential test suite comparing vendored `antelope-mldsa-native` (`v2.1.0`)
//! against the deciding pure-Rust verifier (`ml-dsa 0.1.2`) across:
//! - All 71 `mldsa_verify.json` host vectors (68 non-trap + 3 WASM memory traps accounted for)
//! - All 60 `mldsa_oracle_corpus.json` `@noble/post-quantum` vectors
//! - Empty msg/ctx, 255-byte ctx, 256-byte ctx across ML-DSA-44 / 65 / 87
//! - Boundary `z` norm checks (`gamma1 - beta - 1` vs `gamma1 - beta`, positive and negative)
//! - Malformed hint encodings (ordering, duplicates, overflow, non-monotonic counts, trailing bytes)
//! - Bit-flips across every section of pk (`rho`, `t1`), sig (`c_tilde`, `z`, `hints`), msg, and ctx
//! - Cross-parameter & `key_hint`-prefixed rejections
//! - Both `AVX2 auto` AND `forced portable C` with positive capability-probe witness assertions
//! - Off-thread bounded shadow queue integration & ML-DSA-87 256 KiB stack-headroom test

#![cfg(feature = "native-mldsa")]

use std::collections::BTreeMap;
use std::sync::RwLock;

use antelope_crypto::mldsa::mldsa_native_shadow_flush;
#[cfg(feature = "test-hooks")]
use antelope_crypto::mldsa::{
    mldsa_native_shadow_test_clear_samples, mldsa_native_shadow_test_enqueue_87,
    mldsa_native_shadow_test_pause_worker,
};
use antelope_crypto::{
    MLDSA_MAX_CONTEXT_LEN, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN, MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature,
    mldsa_fips204_verify_bytes, mldsa_native_shadow_checked, mldsa_native_shadow_disagreements,
    mldsa_native_shadow_dropped, mldsa_shadow_disagreement_samples, mldsa_verifier_status,
    mldsa_verify_with_context, mldsa65_verify_with_context,
};
use serde_json::Value;

/// Coordinates corpus tests (shared read lock) against shadow-worker isolation tests (exclusive
/// write lock) so global shadow counters/queue-saturation assertions are 100% deterministic.
static SHADOW_TEST_LOCK: RwLock<()> = RwLock::new(());

#[derive(Default)]
struct WitnessTotals {
    auto_avx2_yes: u64,
    auto_avx2_no: u64,
    #[cfg(feature = "test-hooks")]
    portable_avx2_yes: u64,
    #[cfg(feature = "test-hooks")]
    portable_avx2_no: u64,
    cases_checked: usize,
}

fn native_verify_dispatch(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<bool> {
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

/// Runs `ml-dsa 0.1.2` and, on supported targets, compares BOTH `auto` (AVX2 when available)
/// and `forced portable C` paths of `antelope-mldsa-native`, recording capability witness deltas.
fn assert_differential(
    label: &str,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    totals: &mut WitnessTotals,
) -> bool {
    let expected = mldsa_fips204_verify_bytes(pk, msg, ctx, sig)
        .unwrap_or_else(|e| panic!("unexpected CryptoError on {label}: {e}"));

    if antelope_mldsa_native::is_supported() {
        let before_auto = antelope_mldsa_native::thread_capability_probe_counts();
        let auto_opt = native_verify_dispatch(pk, msg, ctx, sig);
        let after_auto = antelope_mldsa_native::thread_capability_probe_counts();

        if let Some(auto_res) = auto_opt {
            assert_eq!(
                auto_res, expected,
                "native AUTO mismatch vs ml-dsa 0.1.2 on {label}"
            );
            let d_yes = after_auto.avx2_yes - before_auto.avx2_yes;
            let d_no = after_auto.avx2_no - before_auto.avx2_no;
            totals.auto_avx2_yes += d_yes;
            totals.auto_avx2_no += d_no;

            #[cfg(feature = "test-hooks")]
            {
                let before_port = antelope_mldsa_native::thread_capability_probe_counts();
                let portable_res = antelope_mldsa_native::verify_with_forced_portable(|| {
                    native_verify_dispatch(pk, msg, ctx, sig).expect("same sizes")
                });
                let after_port = antelope_mldsa_native::thread_capability_probe_counts();

                assert_eq!(
                    portable_res, expected,
                    "native PORTABLE mismatch vs ml-dsa 0.1.2 on {label}"
                );
                let p_yes = after_port.avx2_yes - before_port.avx2_yes;
                let p_no = after_port.avx2_no - before_port.avx2_no;
                assert_eq!(
                    p_yes, 0,
                    "forced portable MUST NEVER report AVX2 yes (case {label})"
                );
                totals.portable_avx2_yes += p_yes;
                totals.portable_avx2_no += p_no;
            }
            totals.cases_checked += 1;
        }
    }

    expected
}

fn assert_witness_invariants(label: &str, totals: &WitnessTotals) {
    if !antelope_mldsa_native::is_supported() {
        return;
    }
    assert!(
        totals.cases_checked > 0,
        "{label}: expected at least one native differential case"
    );
    #[cfg(feature = "test-hooks")]
    {
        assert_eq!(
            totals.portable_avx2_yes, 0,
            "{label}: forced portable must never answer avx2_yes"
        );
        assert!(
            totals.portable_avx2_no > 0,
            "{label}: forced portable must record avx2_no > 0 probes"
        );
    }
    if antelope_mldsa_native::has_runtime_avx2() {
        assert!(
            totals.auto_avx2_yes > 0,
            "{label}: AVX2 host must positively execute AVX2 kernels (avx2_yes > 0)"
        );
        assert_eq!(
            totals.auto_avx2_no, 0,
            "{label}: AVX2 host in auto mode should not fall back to portable"
        );
    } else {
        assert_eq!(
            totals.auto_avx2_yes, 0,
            "{label}: pre-AVX2 CPU must never answer avx2_yes"
        );
        assert!(
            totals.auto_avx2_no > 0,
            "{label}: pre-AVX2 CPU must record avx2_no > 0 probes"
        );
    }
    let global = antelope_mldsa_native::global_capability_probe_counts();
    assert!(global.avx2_yes + global.avx2_no > 0);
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
fn differential_all_71_mldsa_verify_host_vectors() {
    let _shared = SHADOW_TEST_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let mut totals = WitnessTotals::default();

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

        let ok = assert_differential(
            &format!("host_vector:{id}"),
            &pk,
            &msg,
            &ctx,
            &sig,
            &mut totals,
        );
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
    assert_witness_invariants("mldsa_verify.json", &totals);
}

#[test]
fn differential_all_60_oracle_corpus_vectors() {
    let _shared = SHADOW_TEST_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let raw: Value = serde_json::from_str(include_str!("fixtures/mldsa_oracle_corpus.json"))
        .expect("parse mldsa_oracle_corpus.json");

    let mut keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (k, v) in raw["keys"].as_object().expect("keys") {
        let lvl: u32 = k.parse().expect("level");
        keys.insert(lvl, hex::decode(v.as_str().expect("key hex")).expect("hex"));
    }

    let cases = raw["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 60);

    let mut totals = WitnessTotals::default();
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

        let ok = assert_differential(
            &format!("oracle:{level}/{name}"),
            &pk,
            &msg,
            &ctx,
            &sig,
            &mut totals,
        );
        assert_eq!(ok, noble_valid, "oracle mismatch on ML-DSA-{level}/{name}");
    }

    assert_witness_invariants("mldsa_oracle_corpus.json", &totals);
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
    let _shared = SHADOW_TEST_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let samples = load_valid_samples_by_level();
    let mut totals = WitnessTotals::default();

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
            &mut totals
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
            &mut totals
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_255_wrong", layout.level),
            pk,
            msg,
            &ctx_255,
            sig,
            &mut totals
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_256_over_limit", layout.level),
            pk,
            msg,
            &ctx_256,
            sig,
            &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
                &mut totals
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
            &mut totals
        ));
        assert!(!assert_differential(
            &format!("L{}:ctx_nonempty_mismatch", layout.level),
            pk,
            msg,
            b"\x01",
            sig,
            &mut totals
        ));
    }

    // 6. Cross-parameter & key_hint-prefixed rejections via unified verifier.
    let (pk44, msg44, ctx44, sig44) = &samples[&44];
    let (pk65, _, _, sig65) = &samples[&65];
    let (pk87, _, _, sig87) = &samples[&87];
    assert!(!mldsa_fips204_verify_bytes(pk44, msg44, ctx44, sig65).unwrap());
    assert!(!mldsa_fips204_verify_bytes(pk65, msg44, ctx44, sig87).unwrap());
    assert!(!mldsa_fips204_verify_bytes(pk87, msg44, ctx44, sig44).unwrap());

    let mut hinted65 = vec![0u8; 32];
    hinted65.extend_from_slice(sig65);
    assert!(!mldsa_fips204_verify_bytes(pk65, msg44, ctx44, &hinted65).unwrap());

    let mut hinted87 = vec![0u8; 32];
    hinted87.extend_from_slice(sig87);
    assert!(!mldsa_fips204_verify_bytes(pk87, msg44, ctx44, &hinted87).unwrap());

    assert_witness_invariants("edge_cases_suite", &totals);
}

#[test]
fn stage1_shadow_queue_checks_all_three_entry_points_with_zero_disagreements() {
    let _excl = SHADOW_TEST_LOCK
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mldsa_native_shadow_flush();

    let status = mldsa_verifier_status();
    let expected_decider = if cfg!(feature = "fast-mldsa") {
        "fast-ml-dsa 0.1.1"
    } else {
        "ml-dsa 0.1.2"
    };
    assert_eq!(status.decider, expected_decider);
    assert_eq!(status.fast_mldsa_compiled, cfg!(feature = "fast-mldsa"));
    assert!(status.native_compiled);
    assert_eq!(
        status.native_shadow_active,
        antelope_mldsa_native::is_supported()
    );

    let initial_disagreements = mldsa_native_shadow_disagreements();
    let initial_dropped = mldsa_native_shadow_dropped();
    let initial_samples = mldsa_shadow_disagreement_samples().len();

    // 1. mldsa_verify_with_context (ML-DSA-87, valid + invalid + 255-byte ctx) in isolation.
    let before_1 = mldsa_native_shadow_checked();
    let sk87 = MlDsaSecretKey::generate_from_seed(&[0x31u8; 32]);
    let pk87: MlDsaPublicKey = sk87.public_key();
    let ctx255 = [0xABu8; MLDSA_MAX_CONTEXT_LEN];
    let sig87: MlDsaSignature = sk87
        .sign_with_context(b"shadow-87", &ctx255)
        .expect("sign 87");
    assert!(mldsa_verify_with_context(&pk87, b"shadow-87", &ctx255, &sig87).unwrap());
    assert!(!mldsa_verify_with_context(&pk87, b"shadow-87-bad", &ctx255, &sig87).unwrap());
    mldsa_native_shadow_flush();
    if antelope_mldsa_native::is_supported() {
        assert_eq!(
            mldsa_native_shadow_checked() - before_1,
            2,
            "mldsa_verify_with_context must enqueue exactly 2 shadow checks"
        );
    }

    // 2. mldsa65_verify_with_context (ML-DSA-65, valid + invalid) in isolation.
    let before_2 = mldsa_native_shadow_checked();
    let sk65 = MlDsa65SecretKey::generate_from_seed(&[0x62u8; 32]);
    let pk65: MlDsa65PublicKey = sk65.public_key();
    let sig65: MlDsa65Signature = sk65
        .sign_with_context(b"shadow-65", b"ctx")
        .expect("sign 65");
    assert!(mldsa65_verify_with_context(&pk65, b"shadow-65", b"ctx", &sig65).unwrap());
    assert!(!mldsa65_verify_with_context(&pk65, b"shadow-65-bad", b"ctx", &sig65).unwrap());
    mldsa_native_shadow_flush();
    if antelope_mldsa_native::is_supported() {
        assert_eq!(
            mldsa_native_shadow_checked() - before_2,
            2,
            "mldsa65_verify_with_context must enqueue exactly 2 shadow checks"
        );
    }

    // 3. mldsa_fips204_verify_bytes (ML-DSA-44/65/87) in isolation.
    let before_3 = mldsa_native_shadow_checked();
    let samples = load_valid_samples_by_level();
    for level in [44u32, 65, 87] {
        let (pk, msg, ctx, sig) = &samples[&level];
        assert!(mldsa_fips204_verify_bytes(pk, msg, ctx, sig).unwrap());
    }
    mldsa_native_shadow_flush();
    if antelope_mldsa_native::is_supported() {
        assert_eq!(
            mldsa_native_shadow_checked() - before_3,
            3,
            "mldsa_fips204_verify_bytes must enqueue exactly 3 shadow checks (44/65/87)"
        );
    }

    assert_eq!(
        mldsa_native_shadow_disagreements() - initial_disagreements,
        0
    );
    assert_eq!(mldsa_native_shadow_dropped() - initial_dropped, 0);
    assert_eq!(mldsa_shadow_disagreement_samples().len(), initial_samples);
}

#[cfg(feature = "test-hooks")]
#[test]
fn stage1_shadow_disagreement_captures_bounded_samples_and_truncates_large_msg() {
    use sha2::{Digest, Sha256};

    let _excl = SHADOW_TEST_LOCK
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mldsa_native_shadow_flush();
    mldsa_native_shadow_test_clear_samples();

    let sk87 = MlDsaSecretKey::generate_from_seed(&[0x55u8; 32]);
    let pk87 = sk87.public_key();
    let msg0 = b"synthetic-disagreement-small";
    let ctx0 = b"ctx-disagree";
    let valid_sig = sk87.sign_with_context(msg0, ctx0).expect("sign 87");
    let bad_sig = [0u8; MLDSA87_SIGNATURE_LEN];
    let big_msg = vec![0x42u8; 70_000];

    let before_checked = mldsa_native_shadow_checked();
    let before_disagreements = mldsa_native_shadow_disagreements();

    // Sample 0: valid sig with inverted expected=false -> native returns true != false.
    mldsa_native_shadow_test_enqueue_87(pk87.as_bytes(), msg0, ctx0, valid_sig.as_bytes(), false);
    // Sample 1: 70 KiB msg with bad sig and inverted expected=true -> native returns false != true.
    mldsa_native_shadow_test_enqueue_87(pk87.as_bytes(), &big_msg, ctx0, &bad_sig, true);
    // Samples 2..10: 8 more synthetic disagreements to exceed the 8-sample capture cap and burst=5 log limiter.
    for i in 0u8..8 {
        mldsa_native_shadow_test_enqueue_87(pk87.as_bytes(), &[i], ctx0, &bad_sig, true);
    }
    mldsa_native_shadow_flush();

    if antelope_mldsa_native::is_supported() {
        assert_eq!(mldsa_native_shadow_checked() - before_checked, 10);
        assert_eq!(
            mldsa_native_shadow_disagreements() - before_disagreements,
            10
        );

        let captured = mldsa_shadow_disagreement_samples();
        assert_eq!(
            captured.len(),
            8,
            "captured disagreement samples must be capped at 8"
        );

        let s0 = &captured[0];
        assert_eq!(s0.level, 87);
        assert_eq!(s0.pk, pk87.as_bytes());
        assert_eq!(s0.msg, msg0);
        assert!(!s0.msg_truncated);
        assert_eq!(s0.ctx, ctx0);
        assert_eq!(s0.sig, valid_sig.as_bytes());
        assert!(!s0.rust_result);
        assert!(s0.native_result);
        let mut h0 = Sha256::new();
        h0.update([87u8]);
        h0.update(pk87.as_bytes());
        h0.update(msg0);
        h0.update(ctx0);
        h0.update(valid_sig.as_bytes());
        assert_eq!(s0.input_sha256, hex::encode(h0.finalize()));

        let s1 = &captured[1];
        assert_eq!(s1.level, 87);
        assert_eq!(s1.msg.len(), 65_536);
        assert!(s1.msg_truncated);
        assert_eq!(s1.msg, &big_msg[..65_536]);
        assert!(s1.rust_result);
        assert!(!s1.native_result);
        let mut h1 = Sha256::new();
        h1.update([87u8]);
        h1.update(pk87.as_bytes());
        h1.update(&big_msg);
        h1.update(ctx0);
        h1.update(bad_sig);
        assert_eq!(s1.input_sha256, hex::encode(h1.finalize()));
    }

    mldsa_native_shadow_test_clear_samples();
}

#[cfg(feature = "test-hooks")]
#[test]
fn stage1_shadow_queue_overflow_drops_silently_when_64_slots_full() {
    let _excl = SHADOW_TEST_LOCK
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mldsa_native_shadow_flush();

    let pk = [0u8; MLDSA87_PUBLIC_KEY_LEN];
    let sig = [0u8; MLDSA87_SIGNATURE_LEN];

    let before_checked = mldsa_native_shadow_checked();
    let before_dropped = mldsa_native_shadow_dropped();
    let before_disagreements = mldsa_native_shadow_disagreements();

    {
        let _pause = mldsa_native_shadow_test_pause_worker();
        for _ in 0..(64 + 16) {
            mldsa_native_shadow_test_enqueue_87(&pk, b"flood", b"", &sig, false);
        }
    }
    mldsa_native_shadow_flush();

    if antelope_mldsa_native::is_supported() {
        assert_eq!(
            mldsa_native_shadow_dropped() - before_dropped,
            16,
            "64-slot shadow queue must drop exactly the 16 overflow jobs"
        );
        assert_eq!(
            mldsa_native_shadow_checked() - before_checked,
            64,
            "64 queued jobs must all finish once the worker resumes"
        );
        assert_eq!(
            mldsa_native_shadow_disagreements() - before_disagreements,
            0
        );
    }
}

#[test]
fn mldsa87_verify_stack_headroom_256kib() {
    let _shared = SHADOW_TEST_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sk = MlDsaSecretKey::generate_from_seed(&[0x77u8; 32]);
    let pk = sk.public_key();
    let msg = b"antelope-mldsa87-stack-headroom-test".to_vec();
    let ctx = b"stack-ctx".to_vec();
    let sig = sk.sign_with_context(&msg, &ctx).expect("sign 87");
    let pk_bytes = pk.into_boxed();
    let sig_bytes = sig.into_boxed();

    let handle = std::thread::Builder::new()
        .name("mldsa87-256kib-headroom".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut totals = WitnessTotals::default();
            let valid = assert_differential(
                "stack256k:valid87",
                pk_bytes.as_slice(),
                &msg,
                &ctx,
                sig_bytes.as_slice(),
                &mut totals,
            );
            assert!(valid);
            let mut bad_sig = *sig_bytes;
            bad_sig[0] ^= 0xFF;
            let invalid = assert_differential(
                "stack256k:invalid87",
                pk_bytes.as_slice(),
                &msg,
                &ctx,
                bad_sig.as_slice(),
                &mut totals,
            );
            assert!(!invalid);
            assert_witness_invariants("stack256k", &totals);
        })
        .expect("spawn 256 KiB stack thread");

    handle
        .join()
        .expect("ML-DSA-87 verification must fit cleanly inside 256 KiB stack");
}

#[cfg(feature = "test-hooks")]
#[test]
#[ignore = "manual/CI release benchmark comparing ml-dsa 0.1.2 vs mldsa-native AVX2 vs portable C"]
fn mldsa_native_verify_release_benchmark() {
    use std::hint::black_box;
    use std::time::Instant;

    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, Seed,
        Signature as RawSig, SigningKey as RawSk, VerifyingKey as RawVk,
    };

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

    fn verify_rust_raw(level: u32, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        match level {
            44 => {
                let enc_vk = EncodedVerifyingKey::<MlDsa44>::try_from(pk).unwrap();
                let enc_sig = EncodedSignature::<MlDsa44>::try_from(sig).unwrap();
                match RawSig::<MlDsa44>::decode(&enc_sig) {
                    Some(parsed) => {
                        RawVk::<MlDsa44>::decode(&enc_vk).verify_with_context(msg, ctx, &parsed)
                    }
                    None => false,
                }
            }
            65 => {
                let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk).unwrap();
                let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig).unwrap();
                match RawSig::<MlDsa65>::decode(&enc_sig) {
                    Some(parsed) => {
                        RawVk::<MlDsa65>::decode(&enc_vk).verify_with_context(msg, ctx, &parsed)
                    }
                    None => false,
                }
            }
            87 => {
                let enc_vk = EncodedVerifyingKey::<MlDsa87>::try_from(pk).unwrap();
                let enc_sig = EncodedSignature::<MlDsa87>::try_from(sig).unwrap();
                match RawSig::<MlDsa87>::decode(&enc_sig) {
                    Some(parsed) => {
                        RawVk::<MlDsa87>::decode(&enc_vk).verify_with_context(msg, ctx, &parsed)
                    }
                    None => false,
                }
            }
            _ => unreachable!(),
        }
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
        let rust_us = bench_us(ITERS, expected, || {
            verify_rust_raw(level, pk, msg, ctx, sig)
        });
        if !antelope_mldsa_native::is_supported() {
            println!(
                "ML-DSA-{level} [{case_name}]: ml-dsa 0.1.2 = {rust_us:7.2} us/verify (native backend unsupported on this target)"
            );
            return;
        }

        let before_auto = antelope_mldsa_native::thread_capability_probe_counts();
        let auto_us = bench_us(ITERS, expected, || {
            native_verify_dispatch(pk, msg, ctx, sig).expect("valid fixed sizes")
        });
        let after_auto = antelope_mldsa_native::thread_capability_probe_counts();
        if expected && antelope_mldsa_native::has_runtime_avx2() {
            assert!(after_auto.avx2_yes > before_auto.avx2_yes);
        }

        let before_port = antelope_mldsa_native::thread_capability_probe_counts();
        let portable_us = antelope_mldsa_native::verify_with_forced_portable(|| {
            bench_us(ITERS, expected, || {
                native_verify_dispatch(pk, msg, ctx, sig).expect("valid fixed sizes")
            })
        });
        let after_port = antelope_mldsa_native::thread_capability_probe_counts();
        assert_eq!(after_port.avx2_yes, before_port.avx2_yes);
        if expected {
            assert!(after_port.avx2_no > before_port.avx2_no);
        }

        println!(
            "ML-DSA-{level} [{case_name}]: ml-dsa 0.1.2 = {rust_us:7.2} us | native auto = {auto_us:6.2} us ({:5.2}x) | native portable-C = {portable_us:6.2} us ({:5.2}x)",
            rust_us / auto_us,
            rust_us / portable_us,
        );
    }

    println!(
        "\n=== ML-DSA Verify Release Benchmark ({ITERS} iterations/case, supported={}, avx2={}) ===",
        antelope_mldsa_native::is_supported(),
        antelope_mldsa_native::has_runtime_avx2()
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
    let seed = Seed::from([0x24u8; 32]);
    let sk44 = RawSk::<MlDsa44>::from_seed(&seed);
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

    let sk65 = RawSk::<MlDsa65>::from_seed(&seed);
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

    let sk87 = RawSk::<MlDsa87>::from_seed(&seed);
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

    // 4. Shadow enqueue hot-path copy + try_send overhead on the calling thread (ML-DSA-87).
    let pk87_arr: &[u8; MLDSA87_PUBLIC_KEY_LEN] = pk87_64k.as_slice().try_into().unwrap();
    let sig87_arr: &[u8; MLDSA87_SIGNATURE_LEN] = sig87_64k.as_slice().try_into().unwrap();
    let short_msg = b"shadow-enqueue-bench-short";
    // Ensure worker is already spawned before measuring steady-state enqueue cost.
    mldsa_native_shadow_flush();

    let mut short_enqueue_ns = 0u128;
    let mut big_enqueue_ns = 0u128;
    const ENQUEUE_BATCHES: usize = 8;
    const BATCH_SIZE: usize = 32;
    for _ in 0..ENQUEUE_BATCHES {
        let t0 = Instant::now();
        for _ in 0..BATCH_SIZE {
            mldsa_native_shadow_test_enqueue_87(pk87_arr, short_msg, b"", sig87_arr, false);
        }
        short_enqueue_ns += t0.elapsed().as_nanos();
        mldsa_native_shadow_flush();

        let t1 = Instant::now();
        for _ in 0..BATCH_SIZE {
            mldsa_native_shadow_test_enqueue_87(pk87_arr, &msg_64k, b"", sig87_arr, true);
        }
        big_enqueue_ns += t1.elapsed().as_nanos();
        mldsa_native_shadow_flush();
    }
    let total_enqueues = (ENQUEUE_BATCHES * BATCH_SIZE) as f64;
    println!(
        "Shadow enqueue overhead (ML-DSA-87, {} calls): short = {:.2} us/call | 64 KiB = {:.2} us/call",
        ENQUEUE_BATCHES * BATCH_SIZE,
        (short_enqueue_ns as f64) / 1_000.0 / total_enqueues,
        (big_enqueue_ns as f64) / 1_000.0 / total_enqueues,
    );
}
