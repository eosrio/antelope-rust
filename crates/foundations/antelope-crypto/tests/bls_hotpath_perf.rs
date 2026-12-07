//! Parity, edge-case, and release timing tests for pure-Rust BLS12-381 hot-path optimizations.

use std::hint::black_box;
use std::time::Instant;

use antelope_crypto::bls::{
    PreparedBlsMessage, bls_aggregate_public_keys, bls_aggregate_signatures, bls_pop_prove,
    bls_public_key_from_secret, bls_public_key_from_spring_le, bls_public_key_to_spring_le,
    bls_secret_key_from_seed, bls_sign, bls_signature_from_spring_le, bls_verify,
    bls_verify_aggregate, bls_verify_aggregate_messages, bls_verify_pop,
    bls_verify_prepared_message, bls_verify_qc_sig, bls_verify_qc_sig_preparsed,
    bls_verify_qc_sig_refs,
};
use antelope_crypto::{BlsPublicKey, BlsSignature, savanna_weak_digest, sha256};

/// On-curve BLS12-381 G2 point at `x = (2, 0)` that is NOT in the prime-order `r`-subgroup.
const BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX: &str = concat!(
    "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "38ecfc5bb965a3a16b47cd20048373414a28162737387424757ceb6abca725643066b9efff0342a69ddc17ae64b8c618",
    "5c3dbff3fbfcd0d6b05de624191a29fe2c0ac4b7064001caab1931064a0f2fdae05d6f6b1b07d5a700844a76db932e17"
);

fn assert_send_sync<T: Send + Sync>() {}

fn make_finalizer(idx: u8) -> ([u8; 32], BlsPublicKey) {
    let mut seed = [0u8; 32];
    seed[0] = idx.wrapping_add(1);
    seed[15] = idx.wrapping_mul(37).wrapping_add(11);
    seed[31] = idx.wrapping_mul(13).wrapping_add(5);
    let sk = bls_secret_key_from_seed(&seed).expect("seed");
    let pk = bls_public_key_from_secret(&sk).expect("pk");
    (sk, pk)
}

#[test]
fn bls_hotpath_edge_cases_preserve_exact_spring_parity() {
    assert_send_sync::<PreparedBlsMessage>();

    let digest = sha256(b"savanna-edge-case-finality-digest");
    let weak_digest = savanna_weak_digest(&digest);
    let prepared_strong = PreparedBlsMessage::new(digest.as_bytes());
    let prepared_weak = PreparedBlsMessage::new(&weak_digest);

    let (sk0, pk0) = make_finalizer(0);
    let (sk1, pk1) = make_finalizer(1);
    let (sk2, pk2) = make_finalizer(2);
    let (sk3, pk3) = make_finalizer(3);

    let s0 = bls_sign(&sk0, digest.as_bytes()).unwrap();
    let s1 = bls_sign(&sk1, digest.as_bytes()).unwrap();
    let w2 = bls_sign(&sk2, &weak_digest).unwrap();
    let agg_strong = bls_aggregate_signatures(&[s0, s1]).unwrap();
    let agg_mixed = bls_aggregate_signatures(&[s0, s1, w2]).unwrap();

    let g1_0 = bls_public_key_from_spring_le(pk0.as_bytes()).unwrap();
    let g1_1 = bls_public_key_from_spring_le(pk1.as_bytes()).unwrap();
    let g1_2 = bls_public_key_from_spring_le(pk2.as_bytes()).unwrap();
    let g2_s0 = bls_signature_from_spring_le(s0.as_bytes()).unwrap();
    let g2_w2 = bls_signature_from_spring_le(w2.as_bytes()).unwrap();
    let g2_agg_strong = bls_signature_from_spring_le(agg_strong.as_bytes()).unwrap();
    let g2_agg_mixed = bls_signature_from_spring_le(agg_mixed.as_bytes()).unwrap();

    // 1. Empty key sets -> Ok(false) / false.
    assert!(!bls_verify_aggregate(&[], digest.as_bytes(), &s0).unwrap());
    assert!(!bls_verify_qc_sig(&[], &digest, &[], &s0).unwrap());
    assert!(!bls_verify_qc_sig_refs(&[], &digest, &[], &s0).unwrap());
    assert!(!bls_verify_qc_sig_preparsed(&[], &digest, &[], g2_s0));

    // 2. Single-key, strong-only, weak-only, and mixed strong+weak parity across all helpers.
    assert!(bls_verify(&pk0, digest.as_bytes(), &s0).unwrap());
    assert!(bls_verify_prepared_message(&pk0, &prepared_strong, &s0).unwrap());
    assert!(!bls_verify_prepared_message(&pk0, &prepared_weak, &s0).unwrap());
    assert!(bls_verify_prepared_message(&pk2, &prepared_weak, &w2).unwrap());
    assert!(bls_verify_aggregate(&[pk0], digest.as_bytes(), &s0).unwrap());
    assert!(bls_verify_qc_sig(&[pk0], &digest, &[], &s0).unwrap());
    assert!(bls_verify_qc_sig_refs(&[&pk0], &digest, &[], &s0).unwrap());
    assert!(bls_verify_qc_sig_preparsed(&[g1_0], &digest, &[], g2_s0));
    assert!(bls_verify_qc_sig(&[], &digest, &[pk2], &w2).unwrap());
    assert!(bls_verify_qc_sig_refs(&[], &digest, &[&pk2], &w2).unwrap());
    assert!(bls_verify_qc_sig_preparsed(&[], &digest, &[g1_2], g2_w2));
    assert!(bls_verify_qc_sig(&[pk0, pk1], &digest, &[], &agg_strong).unwrap());
    assert!(bls_verify_qc_sig_refs(&[&pk0, &pk1], &digest, &[], &agg_strong).unwrap());
    assert!(bls_verify_qc_sig_preparsed(
        &[g1_0, g1_1],
        &digest,
        &[],
        g2_agg_strong
    ));
    assert!(bls_verify_qc_sig(&[pk0, pk1], &digest, &[pk2], &agg_mixed).unwrap());
    assert!(bls_verify_qc_sig_refs(&[&pk0, &pk1], &digest, &[&pk2], &agg_mixed).unwrap());
    assert!(bls_verify_qc_sig_preparsed(
        &[g1_0, g1_1],
        &digest,
        &[g1_2],
        g2_agg_mixed
    ));

    // 3. Infinity (all-zero) G1/G2 points and additive inverse cancellation (`pk + (-pk) == O`).
    let zero_pk = BlsPublicKey([0u8; 96]);
    let zero_sig = BlsSignature([0u8; 192]);
    let zero_g1 = bls_public_key_from_spring_le(zero_pk.as_bytes()).unwrap();
    let zero_g2 = bls_signature_from_spring_le(zero_sig.as_bytes()).unwrap();
    let neg_pk0 = BlsPublicKey(bls_public_key_to_spring_le(&(-g1_0)));

    assert!(bls_verify(&zero_pk, digest.as_bytes(), &zero_sig).unwrap());
    assert!(bls_verify_prepared_message(&zero_pk, &prepared_strong, &zero_sig).unwrap());
    assert!(!bls_verify(&zero_pk, digest.as_bytes(), &s0).unwrap());
    assert!(!bls_verify_prepared_message(&zero_pk, &prepared_strong, &s0).unwrap());
    assert!(!bls_verify(&pk0, digest.as_bytes(), &zero_sig).unwrap());
    assert!(!bls_verify_prepared_message(&pk0, &prepared_strong, &zero_sig).unwrap());
    assert!(bls_verify_pop(&zero_pk, &zero_sig).unwrap());
    assert!(!bls_verify_pop(&zero_pk, &bls_pop_prove(&sk0).unwrap()).unwrap());

    assert!(bls_verify_aggregate(&[zero_pk], digest.as_bytes(), &zero_sig).unwrap());
    assert!(!bls_verify_aggregate(&[zero_pk], digest.as_bytes(), &s0).unwrap());
    assert!(bls_verify_aggregate(&[pk0, neg_pk0], digest.as_bytes(), &zero_sig).unwrap());
    assert!(!bls_verify_aggregate(&[pk0, neg_pk0], digest.as_bytes(), &s0).unwrap());
    assert!(bls_verify_qc_sig(&[zero_pk], &digest, &[pk2], &w2).unwrap());
    assert!(bls_verify_qc_sig_preparsed(
        &[zero_g1],
        &digest,
        &[g1_2],
        g2_w2
    ));
    assert!(bls_verify_qc_sig(&[zero_pk], &digest, &[zero_pk], &zero_sig).unwrap());
    assert!(bls_verify_qc_sig_preparsed(
        &[zero_g1],
        &digest,
        &[zero_g1],
        zero_g2
    ));

    // 4. Prime-order subgroup enforcement (`is_torsion_free()`) on G1 and G2 torsion points!
    let mut g1_torsion_bytes = [0u8; 96];
    g1_torsion_bytes[48] = 2; // (x=0, y=2) on curve, order 3 != r
    let torsion_pk = BlsPublicKey(g1_torsion_bytes);
    let torsion_g1 = bls_public_key_from_spring_le(&g1_torsion_bytes).unwrap();

    let g2_torsion_bytes: [u8; 192] = hex::decode(BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let torsion_sig = BlsSignature(g2_torsion_bytes);
    let torsion_g2 = bls_signature_from_spring_le(&g2_torsion_bytes).unwrap();

    assert!(!bls_verify(&torsion_pk, digest.as_bytes(), &s0).unwrap());
    assert!(!bls_verify_prepared_message(&torsion_pk, &prepared_strong, &s0).unwrap());
    assert!(!bls_verify(&pk0, digest.as_bytes(), &torsion_sig).unwrap());
    assert!(!bls_verify_prepared_message(&pk0, &prepared_strong, &torsion_sig).unwrap());
    assert!(!bls_verify_aggregate(&[torsion_pk], digest.as_bytes(), &s0).unwrap());
    assert!(!bls_verify_aggregate(&[pk0, torsion_pk], digest.as_bytes(), &s0).unwrap());
    assert!(!bls_verify_aggregate(&[pk0], digest.as_bytes(), &torsion_sig).unwrap());
    assert!(!bls_verify_qc_sig(&[torsion_pk], &digest, &[], &s0).unwrap());
    assert!(!bls_verify_qc_sig(&[pk0, torsion_pk], &digest, &[], &s0).unwrap());
    assert!(!bls_verify_qc_sig(&[pk0], &digest, &[torsion_pk], &s0).unwrap());
    assert!(!bls_verify_qc_sig(&[pk0], &digest, &[], &torsion_sig).unwrap());
    assert!(!bls_verify_qc_sig_preparsed(
        &[torsion_g1],
        &digest,
        &[],
        g2_s0
    ));
    assert!(!bls_verify_qc_sig_preparsed(
        &[g1_0, torsion_g1],
        &digest,
        &[],
        g2_s0
    ));
    assert!(!bls_verify_qc_sig_preparsed(
        &[g1_0],
        &digest,
        &[torsion_g1],
        g2_s0
    ));
    assert!(!bls_verify_qc_sig_preparsed(
        &[g1_0],
        &digest,
        &[],
        torsion_g2
    ));

    // 5. Off-curve wire errors preserved cleanly.
    let mut off_curve_pk = pk0;
    off_curve_pk.0[0] ^= 0x01;
    let mut off_curve_sig = s0;
    off_curve_sig.0[0] ^= 0x01;
    assert!(bls_verify_prepared_message(&off_curve_pk, &prepared_strong, &s0).is_err());
    assert!(bls_verify_prepared_message(&pk0, &prepared_strong, &off_curve_sig).is_err());
    assert!(bls_verify_qc_sig(&[off_curve_pk], &digest, &[], &s0).is_err());
    assert!(bls_verify_qc_sig(&[pk0], &digest, &[off_curve_pk], &s0).is_err());
    assert!(bls_verify_qc_sig(&[pk0], &digest, &[], &off_curve_sig).is_err());

    // 6. Multi-message aggregate verification across stack path (<= 2) and heap fallback (> 2).
    let m0 = b"msg-0";
    let m1 = b"msg-1";
    let m2 = b"msg-2";
    let m3 = b"msg-3";
    let sig_m0 = bls_sign(&sk0, m0).unwrap();
    let sig_m1 = bls_sign(&sk1, m1).unwrap();
    let sig_m2 = bls_sign(&sk2, m2).unwrap();
    let sig_m3 = bls_sign(&sk3, m3).unwrap();
    let agg_2 = bls_aggregate_signatures(&[sig_m0, sig_m1]).unwrap();
    let agg_4 = bls_aggregate_signatures(&[sig_m0, sig_m1, sig_m2, sig_m3]).unwrap();

    assert!(bls_verify_aggregate_messages(&[(&pk0, m0), (&pk1, m1)], &agg_2, true).unwrap());
    assert!(!bls_verify_aggregate_messages(&[(&pk0, m0), (&pk1, m0)], &agg_2, true).unwrap());
    assert!(
        bls_verify_aggregate_messages(
            &[(&pk0, m0), (&pk1, m1), (&pk2, m2), (&pk3, m3)],
            &agg_4,
            true
        )
        .unwrap()
    );
    assert!(
        !bls_verify_aggregate_messages(
            &[(&pk0, m0), (&pk1, m1), (&pk2, m2), (&pk3, m0)],
            &agg_4,
            true
        )
        .unwrap()
    );
}

/// Reproduces the pre-optimization `bls_verify_qc_sig` serialize/deserialize round-trip path
/// (`bls_aggregate_public_keys` -> 96B LE -> `bls_verify_aggregate_messages`) for interleaved
/// comparison against the optimized direct in-memory paths.
fn legacy_roundtrip_verify_qc_sig(
    strong_keys: &[BlsPublicKey],
    strong_digest: &antelope_primitives::Checksum256,
    weak_keys: &[BlsPublicKey],
    sig: &BlsSignature,
) -> bool {
    if strong_keys.is_empty() && weak_keys.is_empty() {
        return false;
    }
    let weak_digest = savanna_weak_digest(strong_digest);
    let strong_agg = if strong_keys.is_empty() {
        None
    } else {
        Some(bls_aggregate_public_keys(strong_keys).unwrap())
    };
    let weak_agg = if weak_keys.is_empty() {
        None
    } else {
        Some(bls_aggregate_public_keys(weak_keys).unwrap())
    };
    let mut pairs: Vec<(&BlsPublicKey, &[u8])> = Vec::with_capacity(2);
    if let Some(ref pk) = strong_agg {
        pairs.push((pk, strong_digest.as_bytes()));
    }
    if let Some(ref pk) = weak_agg {
        pairs.push((pk, &weak_digest));
    }
    bls_verify_aggregate_messages(&pairs, sig, true).unwrap()
}

#[test]
fn bls_hotpath_timing_report() {
    let strong_digest = sha256(b"savanna-bls-hotpath-timing-block-458493548");
    let weak_digest = savanna_weak_digest(&strong_digest);

    let finalizers: Vec<([u8; 32], BlsPublicKey)> = (0..21u8).map(make_finalizer).collect();
    let strong_keys_15: Vec<BlsPublicKey> = finalizers[..15].iter().map(|(_, pk)| *pk).collect();
    let strong_key_refs_15: Vec<&BlsPublicKey> = strong_keys_15.iter().collect();
    let strong_g1_15: Vec<_> = strong_keys_15
        .iter()
        .map(|k| bls_public_key_from_spring_le(k.as_bytes()).unwrap())
        .collect();
    let strong_sigs_15: Vec<BlsSignature> = finalizers[..15]
        .iter()
        .map(|(sk, _)| bls_sign(sk, strong_digest.as_bytes()).expect("sign"))
        .collect();
    let agg_sig_15 = bls_aggregate_signatures(&strong_sigs_15).expect("agg 15");
    let agg_sig_15_g2 = bls_signature_from_spring_le(agg_sig_15.as_bytes()).unwrap();

    let strong_keys_10: Vec<BlsPublicKey> = finalizers[..10].iter().map(|(_, pk)| *pk).collect();
    let weak_keys_5: Vec<BlsPublicKey> = finalizers[10..15].iter().map(|(_, pk)| *pk).collect();
    let mut mixed_sigs = Vec::with_capacity(15);
    for (sk, _) in &finalizers[..10] {
        mixed_sigs.push(bls_sign(sk, strong_digest.as_bytes()).expect("strong"));
    }
    for (sk, _) in &finalizers[10..15] {
        mixed_sigs.push(bls_sign(sk, &weak_digest).expect("weak"));
    }
    let agg_sig_mixed = bls_aggregate_signatures(&mixed_sigs).expect("agg mixed");

    let single_pk = finalizers[0].1;
    let single_sig = strong_sigs_15[0];
    let prepared_strong = PreparedBlsMessage::new(strong_digest.as_bytes());

    // Warm up caches & LazyLock.
    assert!(bls_verify(&single_pk, strong_digest.as_bytes(), &single_sig).unwrap());
    assert!(bls_verify_prepared_message(&single_pk, &prepared_strong, &single_sig).unwrap());
    assert!(bls_verify_qc_sig(&strong_keys_15, &strong_digest, &[], &agg_sig_15).unwrap());
    assert!(bls_verify_qc_sig_refs(&strong_key_refs_15, &strong_digest, &[], &agg_sig_15).unwrap());
    assert!(bls_verify_qc_sig_preparsed(
        &strong_g1_15,
        &strong_digest,
        &[],
        agg_sig_15_g2
    ));
    assert!(legacy_roundtrip_verify_qc_sig(
        &strong_keys_15,
        &strong_digest,
        &[],
        &agg_sig_15
    ));

    let rounds = if cfg!(debug_assertions) {
        1usize
    } else {
        15usize
    };
    let per_round = if cfg!(debug_assertions) { 2u32 } else { 10u32 };

    let mut legacy_qc_15_ns = 0u128;
    let mut new_qc_15_ns = 0u128;
    let mut new_qc_15_refs_ns = 0u128;
    let mut new_qc_15_preparsed_ns = 0u128;
    let mut new_qc_mixed_ns = 0u128;
    let mut single_ns = 0u128;
    let mut prepared_vote_ns = 0u128;

    // Interleave rounds to cancel out CPU frequency / scheduler drift across measurements.
    for _ in 0..rounds {
        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(legacy_roundtrip_verify_qc_sig(
                black_box(&strong_keys_15),
                black_box(&strong_digest),
                black_box(&[]),
                black_box(&agg_sig_15),
            )));
        }
        legacy_qc_15_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(
                bls_verify_qc_sig(
                    black_box(&strong_keys_15),
                    black_box(&strong_digest),
                    black_box(&[]),
                    black_box(&agg_sig_15),
                )
                .unwrap()
            ));
        }
        new_qc_15_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(
                bls_verify_qc_sig_refs(
                    black_box(&strong_key_refs_15),
                    black_box(&strong_digest),
                    black_box(&[]),
                    black_box(&agg_sig_15),
                )
                .unwrap()
            ));
        }
        new_qc_15_refs_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(bls_verify_qc_sig_preparsed(
                black_box(&strong_g1_15),
                black_box(&strong_digest),
                black_box(&[]),
                black_box(agg_sig_15_g2),
            )));
        }
        new_qc_15_preparsed_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(
                bls_verify_qc_sig(
                    black_box(&strong_keys_10),
                    black_box(&strong_digest),
                    black_box(&weak_keys_5),
                    black_box(&agg_sig_mixed),
                )
                .unwrap()
            ));
        }
        new_qc_mixed_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(
                bls_verify(
                    black_box(&single_pk),
                    black_box(strong_digest.as_bytes()),
                    black_box(&single_sig),
                )
                .unwrap()
            ));
        }
        single_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..per_round {
            assert!(black_box(
                bls_verify_prepared_message(
                    black_box(&single_pk),
                    black_box(&prepared_strong),
                    black_box(&single_sig),
                )
                .unwrap()
            ));
        }
        prepared_vote_ns += t.elapsed().as_nanos();
    }

    let iters = (rounds as f64) * f64::from(per_round);
    let to_us = |ns: u128| (ns as f64) / 1_000.0 / iters;
    let legacy_qc_15 = to_us(legacy_qc_15_ns);
    let new_qc_15 = to_us(new_qc_15_ns);
    let new_qc_15_refs = to_us(new_qc_15_refs_ns);
    let new_qc_15_preparsed = to_us(new_qc_15_preparsed_ns);
    let new_qc_mixed = to_us(new_qc_mixed_ns);
    let single_us = to_us(single_ns);
    let prepared_vote_us = to_us(prepared_vote_ns);

    println!(
        "[bls_hotpath_timing] profile={} iters={} (interleaved)\n  \
         legacy_roundtrip_qc(15S)    = {legacy_qc_15:.1} us\n  \
         bls_verify_qc_sig(15S)      = {new_qc_15:.1} us\n  \
         bls_verify_qc_sig_refs(15S) = {new_qc_15_refs:.1} us\n  \
         bls_verify_qc_preparsed(15) = {new_qc_15_preparsed:.1} us\n  \
         bls_verify_qc_sig(10S+5W)   = {new_qc_mixed:.1} us\n  \
         bls_verify(single vote)     = {single_us:.1} us\n  \
         bls_verify_prepared_msg     = {prepared_vote_us:.1} us",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        iters as u64,
    );
}
