//! Adversarial, parity, and single-core timing tests for Track P2 Lane 2:
//! BLS12-381 G2 subset proof fast-path (`AggregatingQc::try_verify_incoming_qc_from_votes`).
//!
//! Proves:
//! 1. Collecting 18 of 21 verified votes in `AggregatingQc` allows ANY 15-of-21 subset
//!    incoming remote `Qc` (strong, weak/mixed, and dual-policy strong/weak) to mint an exact
//!    5-field `VerifiedQcProof` via pure in-memory G2 point summation, with exact parity against
//!    `verify_qc_returning_proof` and `verify_qc_with_proof`.
//! 2. Every adversarial forgery or mismatch (1-bit sig flip, torsion sig, 1 uncached signer,
//!    strong<->weak vote swap, extra bit, bitset length error, wrong `block_num` /
//!    `finality_digest` / `policy_hash`, `SB-01` dual-policy mismatch, legacy unverified
//!    `set_received_qc`) fails closed (`Ok(None)` or `Err(...)`) and NEVER mints a forged proof.
//! 3. Measures single-core latency of `try_verify_incoming_qc_from_votes` vs full `verify_qc`.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use antelope_crypto::{
    BlsSignature, bls_aggregate_signatures, bls_public_key_from_secret, bls_secret_key_from_seed,
    bls_sign, savanna_weak_digest,
};
use antelope_finality::{
    AggregatingQc, FinalityError, FinalizerAuthority, FinalizerPolicy, ResolvedFinalizerPolicies,
    VerifiedQcProof, VoteIngestOutcome, VoteMessage, verify_qc, verify_qc_returning_proof,
    verify_qc_with_proof,
};
use antelope_primitives::{Checksum256, DynamicBitset, Qc, QcSig, WireBlsSignature};

/// On-curve BLS12-381 G2 point at `x = (2, 0)` that is NOT in the prime-order `r`-subgroup.
const BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX: &str = concat!(
    "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "38ecfc5bb965a3a16b47cd20048373414a28162737387424757ceb6abca725643066b9efff0342a69ddc17ae64b8c618",
    "5c3dbff3fbfcd0d6b05de624191a29fe2c0ac4b7064001caab1931064a0f2fdae05d6f6b1b07d5a700844a76db932e17"
);

fn make_finalizer(seed_byte: u8, weight: u64) -> ([u8; 32], FinalizerAuthority) {
    let mut seed = [0u8; 32];
    seed[0] = seed_byte.wrapping_add(1);
    seed[11] = seed_byte.wrapping_mul(31).wrapping_add(5);
    seed[23] = seed_byte.wrapping_mul(17).wrapping_add(9);
    seed[31] = seed_byte.wrapping_mul(7).wrapping_add(1);
    let sk = bls_secret_key_from_seed(&seed).expect("secret key");
    let pk = bls_public_key_from_secret(&sk).expect("public key");
    (
        sk,
        FinalizerAuthority {
            description: format!("fin-{seed_byte}"),
            weight,
            public_key: pk,
        },
    )
}

fn sign_strong(sk: &[u8; 32], digest: &Checksum256) -> BlsSignature {
    bls_sign(sk, digest.as_bytes()).expect("sign strong")
}

fn sign_weak(sk: &[u8; 32], digest: &Checksum256) -> BlsSignature {
    let weak = savanna_weak_digest(digest);
    bls_sign(sk, &weak).expect("sign weak")
}

fn build_policy_sig(
    num_finalizers: usize,
    strong_indices: &[usize],
    weak_indices: &[usize],
    sks: &[[u8; 32]],
    digest: &Checksum256,
) -> QcSig {
    let mut sigs = Vec::with_capacity(strong_indices.len() + weak_indices.len());

    let strong_votes = if strong_indices.is_empty() {
        None
    } else {
        let mut bs = DynamicBitset::new(num_finalizers);
        for &idx in strong_indices {
            bs.set(idx, true);
            sigs.push(sign_strong(&sks[idx], digest));
        }
        Some(bs)
    };

    let weak_votes = if weak_indices.is_empty() {
        None
    } else {
        let mut bs = DynamicBitset::new(num_finalizers);
        for &idx in weak_indices {
            bs.set(idx, true);
            sigs.push(sign_weak(&sks[idx], digest));
        }
        Some(bs)
    };

    let agg = bls_aggregate_signatures(&sigs).expect("aggregate subset signatures");
    QcSig {
        strong_votes,
        weak_votes,
        sig: WireBlsSignature::from(agg),
    }
}

fn ingest_checked(agg: &mut AggregatingQc, vote: &VoteMessage) {
    assert!(
        matches!(
            agg.ingest_vote(vote).expect("ingest_vote ok"),
            VoteIngestOutcome::Accepted { .. }
        ),
        "expected vote to be accepted"
    );
}

#[test]
fn subset_15_of_21_from_18_cached_votes_strong_weak_and_dual_policy_parity() {
    let digest = Checksum256([0x4au8; 32]);
    let block_id = Checksum256([0x19u8; 32]);

    // 25 finalizers: active = 0..21 (W=21, T=15), pending = 4..25 (W=21, T=15, 17 shared dual voters).
    let fins: Vec<([u8; 32], FinalizerAuthority)> =
        (0..25u8).map(|i| make_finalizer(i, 1)).collect();
    let active_sks: Vec<[u8; 32]> = fins[..21].iter().map(|(sk, _)| *sk).collect();
    let pending_sks: Vec<[u8; 32]> = fins[4..25].iter().map(|(sk, _)| *sk).collect();

    let active_policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 15,
        finalizers: fins[..21].iter().map(|(_, f)| f.clone()).collect(),
    });
    let pending_policy = Arc::new(FinalizerPolicy {
        generation: 2,
        threshold: 15,
        finalizers: fins[4..25].iter().map(|(_, f)| f.clone()).collect(),
    });

    // --- Part A: Single-policy 21-finalizer Strong subsets from 18 cached votes ---
    let single_policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&active_policy),
        pending_policy: None,
    };
    let mut agg_strong =
        AggregatingQc::new(digest, Arc::clone(&active_policy), None).expect("agg_strong");
    for idx in 0..18usize {
        ingest_checked(
            &mut agg_strong,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_strong(&active_sks[idx], &digest),
            },
        );
    }

    let local_18_qc = agg_strong.get_best_qc(1_000).unwrap().unwrap();
    assert_eq!(
        local_18_qc
            .active_policy_sig
            .strong_votes
            .as_ref()
            .unwrap()
            .count_ones(),
        18
    );

    // Exhaustive variety of 15-, 16-, 17-, and 18-of-18 subsets (none of the 15-subsets equals local_18_qc!).
    let subsets: &[&[usize]] = &[
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
        &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
        &[0, 1, 3, 4, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17],
        &[0, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17],
        &[1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 17],
        &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
    ];
    for (case_idx, subset) in subsets.iter().enumerate() {
        let block_num = 1_000 + u32::try_from(case_idx).unwrap();
        let remote_qc = Qc {
            block_num,
            active_policy_sig: build_policy_sig(21, subset, &[], &active_sks, &digest),
            pending_policy_sig: None,
        };
        if subset.len() < 18 {
            assert_ne!(
                remote_qc.active_policy_sig, local_18_qc.active_policy_sig,
                "remote subset QC must differ from local 18-voter QC"
            );
        }
        let proof = agg_strong
            .try_verify_incoming_qc_from_votes(&remote_qc)
            .expect("structurally valid remote subset QC")
            .expect("15-of-18 subset MUST hit cached G2 fast-path");
        let full_proof = verify_qc_returning_proof(&remote_qc, &single_policies)
            .expect("full verify_qc must accept");
        assert_eq!(proof, full_proof, "proof binding must match 100%");
        verify_qc_with_proof(&remote_qc, &single_policies, Some(&proof))
            .expect("verify_qc_with_proof must succeed");
    }

    // --- Part B: Single-policy 21-finalizer Weak & Mixed Strong+Weak subsets ---
    // B1: 13 strong (0..13) + 5 weak (13..18) cached -> multiple 15-voter mixed weak subsets hit!
    let mut agg_mixed =
        AggregatingQc::new(digest, Arc::clone(&active_policy), None).expect("agg_mixed");
    for idx in 0..13usize {
        ingest_checked(
            &mut agg_mixed,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_strong(&active_sks[idx], &digest),
            },
        );
    }
    for idx in 13..18usize {
        ingest_checked(
            &mut agg_mixed,
            &VoteMessage {
                block_id,
                strong: false,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_weak(&active_sks[idx], &digest),
            },
        );
    }
    let mixed_cases: &[(&[usize], &[usize])] = &[
        (
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            &[13, 14, 15, 16, 17], // 10S + 5W = 15
        ),
        (
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            &[13, 15, 17], // 12S + 3W = 15
        ),
        (
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            &[14, 16], // 13S + 2W = 15
        ),
    ];
    for (i, &(s_idx, w_idx)) in mixed_cases.iter().enumerate() {
        let remote_weak_qc = Qc {
            block_num: 2_000 + u32::try_from(i).unwrap(),
            active_policy_sig: build_policy_sig(21, s_idx, w_idx, &active_sks, &digest),
            pending_policy_sig: None,
        };
        assert!(remote_weak_qc.is_weak());
        let proof = agg_mixed
            .try_verify_incoming_qc_from_votes(&remote_weak_qc)
            .expect("valid weak QC")
            .expect("mixed strong+weak subset MUST hit");
        assert_eq!(
            proof,
            verify_qc_returning_proof(&remote_weak_qc, &single_policies).unwrap()
        );
        verify_qc_with_proof(&remote_weak_qc, &single_policies, Some(&proof)).unwrap();
    }

    // B2: Local aggregator already reached Strong (15 strong `0..15` + 3 weak `15..18`),
    // while remote producer assembled a Weak QC (12 strong `0..12` + 3 weak `15..18`)!
    let mut agg_strong_plus_weak =
        AggregatingQc::new(digest, Arc::clone(&active_policy), None).unwrap();
    for idx in 0..15usize {
        ingest_checked(
            &mut agg_strong_plus_weak,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_strong(&active_sks[idx], &digest),
            },
        );
    }
    for idx in 15..18usize {
        ingest_checked(
            &mut agg_strong_plus_weak,
            &VoteMessage {
                block_id,
                strong: false,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_weak(&active_sks[idx], &digest),
            },
        );
    }
    assert!(agg_strong_plus_weak.is_strong_met());
    let remote_weak_from_strong_agg = Qc {
        block_num: 2_100,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            &[15, 16, 17],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    let proof_ws = agg_strong_plus_weak
        .try_verify_incoming_qc_from_votes(&remote_weak_from_strong_agg)
        .unwrap()
        .expect("weak subset QC must hit even when local aggregator already reached Strong");
    assert_eq!(
        proof_ws,
        verify_qc_returning_proof(&remote_weak_from_strong_agg, &single_policies).unwrap()
    );
    verify_qc_with_proof(
        &remote_weak_from_strong_agg,
        &single_policies,
        Some(&proof_ws),
    )
    .unwrap();

    // B3: Pure Weak (18 cached weak votes -> 15-of-18 pure weak subset QC, strong_votes = None).
    let mut agg_pure_weak = AggregatingQc::new(digest, Arc::clone(&active_policy), None).unwrap();
    for idx in 0..18usize {
        ingest_checked(
            &mut agg_pure_weak,
            &VoteMessage {
                block_id,
                strong: false,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_weak(&active_sks[idx], &digest),
            },
        );
    }
    let remote_pure_weak = Qc {
        block_num: 2_200,
        active_policy_sig: build_policy_sig(
            21,
            &[],
            &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    let proof_pw = agg_pure_weak
        .try_verify_incoming_qc_from_votes(&remote_pure_weak)
        .unwrap()
        .expect("pure weak 15-of-18 subset must hit");
    assert_eq!(
        proof_pw,
        verify_qc_returning_proof(&remote_pure_weak, &single_policies).unwrap()
    );
    verify_qc_with_proof(&remote_pure_weak, &single_policies, Some(&proof_pw)).unwrap();

    // --- Part C: Dual-policy 21-finalizer Strong AND Mixed Strong+Weak subsets ---
    let dual_policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&active_policy),
        pending_policy: Some(Arc::clone(&pending_policy)),
    };

    // C1: Dual-policy Strong (active caches 0..18, pending caches fins 4..18 + 21..25 = 18 votes each).
    let mut agg_dual_strong = AggregatingQc::new(
        digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .unwrap();
    for &(sk, ref auth) in fins[..18].iter().chain(fins[21..25].iter()) {
        ingest_checked(
            &mut agg_dual_strong,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: auth.public_key,
                sig: sign_strong(&sk, &digest),
            },
        );
    }
    // Remote dual Strong subset:
    // - Shared voters fins[4..16] (12 dual voters): active idx 4..16, pending idx 0..12
    // - Active-only fins[0..3] (3 voters): active idx 0..3 -> total active = 15
    // - Pending-only fins[21..24] (3 voters): pending idx 17..20 -> total pending = 15
    // - Shared fins[16..18] abstain in BOTH policies (SB-01 consistent!)
    let dual_strong_qc = Qc {
        block_num: 3_000,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: Some(build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 18, 19],
            &[],
            &pending_sks,
            &digest,
        )),
    };
    let dual_strong_proof = agg_dual_strong
        .try_verify_incoming_qc_from_votes(&dual_strong_qc)
        .unwrap()
        .expect("dual-policy 15-of-18 strong subset must hit");
    assert_eq!(
        dual_strong_proof,
        verify_qc_returning_proof(&dual_strong_qc, &dual_policies).unwrap()
    );
    verify_qc_with_proof(&dual_strong_qc, &dual_policies, Some(&dual_strong_proof)).unwrap();

    // C2: Dual-policy Mixed Strong+Weak subset:
    // Cached votes:
    // - fins[0..14] STRONG (active 0..14; shared pending 0..10)
    // - fins[14..18] WEAK  (active 14..18; shared pending 10..14)
    // - fins[21..23] STRONG (pending-only 17..19)
    // - fins[23..25] WEAK   (pending-only 19..21)
    let mut agg_dual_mixed = AggregatingQc::new(
        digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .unwrap();
    for (global_idx, &(sk, ref auth)) in fins.iter().enumerate() {
        let strong = match global_idx {
            0..=13 | 21..=22 => true,
            14..=17 | 23..=24 => false,
            _ => continue,
        };
        let sig = if strong {
            sign_strong(&sk, &digest)
        } else {
            sign_weak(&sk, &digest)
        };
        ingest_checked(
            &mut agg_dual_mixed,
            &VoteMessage {
                block_id,
                strong,
                finalizer_key: auth.public_key,
                sig,
            },
        );
    }
    // Remote dual mixed QC (15 active, 15 pending, every shared dual voter 4..18 aligned!):
    // - Shared STRONG: fins[4..14] -> active 4..14 (10), pending 0..10 (10)
    // - Shared WEAK:   fins[14..17] -> active 14..17 (3), pending 10..13 (3)
    // - Shared ABSTAIN: fins[17] -> neither active nor pending
    // - Active-only STRONG: fins[0, 2] -> active [0, 2] (2) -> active total = 12S + 3W = 15
    // - Pending-only STRONG: fins[21] -> pending [17] (1)
    // - Pending-only WEAK:   fins[23] -> pending [19] (1) -> pending total = 11S + 4W = 15
    let dual_mixed_qc = Qc {
        block_num: 3_100,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            &[14, 15, 16],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: Some(build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 17],
            &[10, 11, 12, 19],
            &pending_sks,
            &digest,
        )),
    };
    assert!(dual_mixed_qc.is_weak());
    let dual_mixed_proof = agg_dual_mixed
        .try_verify_incoming_qc_from_votes(&dual_mixed_qc)
        .unwrap()
        .expect("dual-policy mixed strong+weak subset must hit");
    assert_eq!(
        dual_mixed_proof,
        verify_qc_returning_proof(&dual_mixed_qc, &dual_policies).unwrap()
    );
    verify_qc_with_proof(&dual_mixed_qc, &dual_policies, Some(&dual_mixed_proof)).unwrap();
}

#[test]
fn adversarial_fail_closed_matrix_never_mints_forged_proof() {
    let digest = Checksum256([0x6bu8; 32]);
    let other_digest = Checksum256([0x9cu8; 32]);
    let block_id = Checksum256([0x22u8; 32]);

    let fins: Vec<([u8; 32], FinalizerAuthority)> =
        (0..25u8).map(|i| make_finalizer(i + 40, 1)).collect();
    let active_sks: Vec<[u8; 32]> = fins[..21].iter().map(|(sk, _)| *sk).collect();
    let pending_sks: Vec<[u8; 32]> = fins[4..25].iter().map(|(sk, _)| *sk).collect();

    let active_policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 15,
        finalizers: fins[..21].iter().map(|(_, f)| f.clone()).collect(),
    });
    let pending_policy = Arc::new(FinalizerPolicy {
        generation: 2,
        threshold: 15,
        finalizers: fins[4..25].iter().map(|(_, f)| f.clone()).collect(),
    });
    let single_policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&active_policy),
        pending_policy: None,
    };
    let dual_policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&active_policy),
        pending_policy: Some(Arc::clone(&pending_policy)),
    };

    // Single-policy aggregator: 15 strong (`0..15`) + 3 weak (`15..18`), leaving `18, 19, 20` uncached.
    let mut agg = AggregatingQc::new(digest, Arc::clone(&active_policy), None).unwrap();
    for idx in 0..15usize {
        ingest_checked(
            &mut agg,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_strong(&active_sks[idx], &digest),
            },
        );
    }
    for idx in 15..18usize {
        ingest_checked(
            &mut agg,
            &VoteMessage {
                block_id,
                strong: false,
                finalizer_key: active_policy.finalizers[idx].public_key,
                sig: sign_weak(&active_sks[idx], &digest),
            },
        );
    }

    let valid_strong_qc = Qc {
        block_num: 500,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    let valid_proof = agg
        .try_verify_incoming_qc_from_votes(&valid_strong_qc)
        .unwrap()
        .expect("baseline valid QC must hit");

    // 1. 1-bit flip in `incoming_qc.active_policy_sig.sig` across first, middle, and last bytes.
    for byte_idx in [0usize, 47, 95, 96, 143, 191] {
        for bit_mask in [0x01u8, 0x80u8] {
            let mut flipped = valid_strong_qc.clone();
            flipped.active_policy_sig.sig.0[byte_idx] ^= bit_mask;
            assert_eq!(
                agg.try_verify_incoming_qc_from_votes(&flipped).unwrap(),
                None,
                "1-bit sig flip at byte {byte_idx} mask {bit_mask:#x} must fail closed"
            );
            assert_eq!(
                verify_qc(&flipped, &single_policies),
                Err(FinalityError::InvalidQcSignature { block_num: 500 })
            );
        }
    }

    // 2. On-curve non-subgroup torsion G2 signature substituted -> Ok(None).
    let torsion_bytes: [u8; 192] = hex::decode(BLS_G2_ON_CURVE_NON_SUBGROUP_LE_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let mut torsion_qc = valid_strong_qc.clone();
    torsion_qc.active_policy_sig.sig = WireBlsSignature(torsion_bytes);
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&torsion_qc).unwrap(),
        None
    );

    // 3. 1 uncached signer in subset (14 cached `0..14` + 1 uncached `18`, validly signed).
    //    Fast-path MUST return Ok(None) (fail-closed), while full `verify_qc` succeeds!
    let uncached_signer_qc = Qc {
        block_num: 501,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 18],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&uncached_signer_qc)
            .unwrap(),
        None,
        "1 uncached signer in subset MUST return Ok(None)"
    );
    verify_qc(&uncached_signer_qc, &single_policies)
        .expect("uncached-signer QC is genuinely valid under full pairing fallback");

    // 4a. Strong-vote substituted for weak-vote: voter 0 voted STRONG in cache, moved to WEAK in QC!
    //     Both with voter 0's real WEAK signature AND with voter 0's cached STRONG signature -> Ok(None)!
    let swapped_s_to_w_real_sig = Qc {
        block_num: 502,
        active_policy_sig: build_policy_sig(
            21,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            &[0],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&swapped_s_to_w_real_sig)
            .unwrap(),
        None,
        "strong voter moved into weak_votes MUST return Ok(None)"
    );
    let mut swapped_s_to_w_reused_sig = swapped_s_to_w_real_sig.clone();
    swapped_s_to_w_reused_sig.active_policy_sig.sig = valid_strong_qc.active_policy_sig.sig;
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&swapped_s_to_w_reused_sig)
            .unwrap(),
        None
    );

    // 4b. Weak-vote substituted for strong-vote: voter 15 voted WEAK in cache, moved to STRONG in QC!
    let swapped_w_to_s_real_sig = Qc {
        block_num: 503,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&swapped_w_to_s_real_sig)
            .unwrap(),
        None,
        "weak voter moved into strong_votes MUST return Ok(None)"
    );
    let mixed_14s_1w_sig = build_policy_sig(
        21,
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        &[15],
        &active_sks,
        &digest,
    )
    .sig;
    let mut swapped_w_to_s_reused_sig = swapped_w_to_s_real_sig.clone();
    swapped_w_to_s_reused_sig.active_policy_sig.sig = mixed_14s_1w_sig;
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&swapped_w_to_s_reused_sig)
            .unwrap(),
        None
    );

    // 4c. Voter 0 set in BOTH strong_votes and weak_votes -> verify_qc_basic returns Err(InvalidQc)!
    let mut both_bits_qc = valid_strong_qc.clone();
    let mut overlap_weak = DynamicBitset::new(21);
    overlap_weak.set(0, true);
    both_bits_qc.active_policy_sig.weak_votes = Some(overlap_weak);
    assert!(matches!(
        agg.try_verify_incoming_qc_from_votes(&both_bits_qc),
        Err(FinalityError::InvalidQc { block_num: 500, .. })
    ));

    // 5. Extra bit set in bitset:
    // 5a. Extra bit for an uncached voter (20) without changing sig -> Ok(None).
    let mut extra_uncached = valid_strong_qc.clone();
    extra_uncached
        .active_policy_sig
        .strong_votes
        .as_mut()
        .unwrap()
        .set(20, true);
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&extra_uncached)
            .unwrap(),
        None
    );

    // 5b. Extra bit for a CACHED voter (weak voter 16 added to weak_votes without adding its sig!) -> G2 sum differs -> Ok(None).
    let mut extra_cached_without_sig = Qc {
        block_num: 504,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            &[15],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert!(
        agg.try_verify_incoming_qc_from_votes(&extra_cached_without_sig)
            .unwrap()
            .is_some()
    );
    extra_cached_without_sig
        .active_policy_sig
        .weak_votes
        .as_mut()
        .unwrap()
        .set(16, true);
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&extra_cached_without_sig)
            .unwrap(),
        None,
        "extra cached voter bit without its signature in aggregate MUST return Ok(None)"
    );

    // 5c. Oversized / undersized bitsets & sub-quorum weight -> Err(InvalidQc) from verify_qc_basic!
    let mut oversized_bits = DynamicBitset::new(22);
    for i in 0..15 {
        oversized_bits.set(i, true);
    }
    let mut oversized_qc = valid_strong_qc.clone();
    oversized_qc.active_policy_sig.strong_votes = Some(oversized_bits);
    assert!(matches!(
        agg.try_verify_incoming_qc_from_votes(&oversized_qc),
        Err(FinalityError::InvalidQc { block_num: 500, .. })
    ));

    let mut undersized_bits = DynamicBitset::new(20);
    for i in 0..15 {
        undersized_bits.set(i, true);
    }
    let mut undersized_qc = valid_strong_qc.clone();
    undersized_qc.active_policy_sig.strong_votes = Some(undersized_bits);
    assert!(matches!(
        agg.try_verify_incoming_qc_from_votes(&undersized_qc),
        Err(FinalityError::InvalidQc { block_num: 500, .. })
    ));

    let sub_quorum_qc = Qc {
        block_num: 505,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert!(matches!(
        agg.try_verify_incoming_qc_from_votes(&sub_quorum_qc),
        Err(FinalityError::InvalidQc { block_num: 505, .. })
    ));

    // 6. Wrong `finality_digest`, wrong `policy_hash`, and wrong `block_num`:
    // 6a. QC validly signed over a DIFFERENT `finality_digest` -> Ok(None)!
    let wrong_digest_qc = Qc {
        block_num: 506,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            &[],
            &active_sks,
            &other_digest,
        ),
        pending_policy_sig: None,
    };
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&wrong_digest_qc)
            .unwrap(),
        None,
        "QC signed over different finality_digest MUST return Ok(None)"
    );

    // 6b. QC validly signed under a DIFFERENT policy (finalizer 0 replaced by fin 24) -> Ok(None)!
    let mut swapped_policy_sks = active_sks.clone();
    swapped_policy_sks[0] = fins[24].0;
    let wrong_policy_qc = Qc {
        block_num: 507,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            &[],
            &swapped_policy_sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&wrong_policy_qc)
            .unwrap(),
        None,
        "QC signed under different policy key MUST return Ok(None)"
    );

    // 6c. Proof binding checks: `valid_proof` (bound to block 500, `digest`, `active_policy`, `valid_strong_qc`)
    //     MUST NOT match wrong `block_num`, wrong `finality_digest`, or wrong `policy_hash`!
    let mut wrong_bn_qc = valid_strong_qc.clone();
    wrong_bn_qc.block_num = 501;
    assert!(!valid_proof.matches(&wrong_bn_qc, &single_policies).unwrap());

    let wrong_digest_pol = ResolvedFinalizerPolicies {
        finality_digest: other_digest,
        ..single_policies.clone()
    };
    assert!(
        !valid_proof
            .matches(&valid_strong_qc, &wrong_digest_pol)
            .unwrap()
    );
    assert_eq!(
        verify_qc_with_proof(&valid_strong_qc, &wrong_digest_pol, Some(&valid_proof)),
        Err(FinalityError::InvalidQcSignature { block_num: 500 })
    );

    let mut diff_policy = (*active_policy).clone();
    diff_policy.finalizers[0].public_key = fins[24].1.public_key;
    let wrong_active_pol = ResolvedFinalizerPolicies {
        active_policy: Arc::new(diff_policy),
        ..single_policies.clone()
    };
    assert!(
        !valid_proof
            .matches(&valid_strong_qc, &wrong_active_pol)
            .unwrap()
    );
    assert_eq!(
        verify_qc_with_proof(&valid_strong_qc, &wrong_active_pol, Some(&valid_proof)),
        Err(FinalityError::InvalidQcSignature { block_num: 500 })
    );

    let mut diff_gen_policy = (*active_policy).clone();
    diff_gen_policy.generation = 999;
    let diff_gen_pol = ResolvedFinalizerPolicies {
        active_policy: Arc::new(diff_gen_policy),
        ..single_policies.clone()
    };
    assert!(
        !valid_proof
            .matches(&valid_strong_qc, &diff_gen_pol)
            .unwrap()
    );

    // 7. Dual-policy SB-01 mismatch & partial-cache fail-closed tests!
    let mut agg_dual = AggregatingQc::new(
        digest,
        Arc::clone(&active_policy),
        Some(Arc::clone(&pending_policy)),
    )
    .unwrap();
    for &(sk, ref auth) in fins[..18].iter().chain(fins[21..24].iter()) {
        // Note: fin 24 (pending idx 20) is intentionally NOT cached!
        ingest_checked(
            &mut agg_dual,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: auth.public_key,
                sig: sign_strong(&sk, &digest),
            },
        );
    }

    // 7a. SB-01 dual-finalizer mismatch: shared voter fin 4 (active idx 4, pending idx 0)
    //     votes STRONG in active, but ABSTAINS in pending -> Err(DualPolicyMismatch)!
    let dual_mismatch_qc = Qc {
        block_num: 600,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: Some(build_policy_sig(
            21,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 17, 18, 19],
            &[],
            &pending_sks,
            &digest,
        )),
    };
    assert_eq!(
        agg_dual.try_verify_incoming_qc_from_votes(&dual_mismatch_qc),
        Err(FinalityError::DualPolicyMismatch { block_num: 600 })
    );

    // 7b. SB-01 undersized pending bitset -> Err(InvalidQc) strictly BEFORE dual comparison!
    let mut bad_pending_bits = DynamicBitset::new(2);
    bad_pending_bits.set(0, true);
    let sb01_bad_len_qc = Qc {
        block_num: 601,
        active_policy_sig: dual_mismatch_qc.active_policy_sig.clone(),
        pending_policy_sig: Some(QcSig {
            strong_votes: Some(bad_pending_bits),
            weak_votes: None,
            sig: dual_mismatch_qc.pending_policy_sig.as_ref().unwrap().sig,
        }),
    };
    assert!(matches!(
        agg_dual.try_verify_incoming_qc_from_votes(&sb01_bad_len_qc),
        Err(FinalityError::InvalidQc { block_num: 601, .. })
    ));

    // 7c. Missing pending_policy_sig when pending policy exists -> Err(InvalidQc).
    let missing_pending_qc = Qc {
        block_num: 602,
        active_policy_sig: dual_mismatch_qc.active_policy_sig.clone(),
        pending_policy_sig: None,
    };
    assert!(matches!(
        agg_dual.try_verify_incoming_qc_from_votes(&missing_pending_qc),
        Err(FinalityError::InvalidQc { block_num: 602, .. })
    ));

    // 7d. Unexpected pending_policy_sig when single policy only -> Err(InvalidQc).
    let unexpected_pending_qc = Qc {
        block_num: 603,
        active_policy_sig: valid_strong_qc.active_policy_sig.clone(),
        pending_policy_sig: dual_mismatch_qc.pending_policy_sig.clone(),
    };
    assert!(matches!(
        agg.try_verify_incoming_qc_from_votes(&unexpected_pending_qc),
        Err(FinalityError::InvalidQc { block_num: 603, .. })
    ));

    // 7e. Active leg 100% cached & matches, while pending leg has 1 uncached signer (fin 24, pending idx 20)
    //     -> MUST return Ok(None) (never mint proof when pending leg doesn't match)!
    let pending_uncached_qc = Qc {
        block_num: 604,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: Some(build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 18, 20],
            &[],
            &pending_sks,
            &digest,
        )),
    };
    assert_eq!(
        agg_dual
            .try_verify_incoming_qc_from_votes(&pending_uncached_qc)
            .unwrap(),
        None,
        "uncached signer in pending leg MUST fail closed"
    );
    verify_qc(&pending_uncached_qc, &dual_policies)
        .expect("pending_uncached_qc is genuinely valid under full pairing fallback");

    // 7f. Active leg 100% cached & matches, pending leg has 1-bit flip in sig -> Ok(None)!
    let mut pending_bitflip_qc = Qc {
        block_num: 605,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            &[],
            &active_sks,
            &digest,
        ),
        pending_policy_sig: Some(build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 18, 19],
            &[],
            &pending_sks,
            &digest,
        )),
    };
    assert!(
        agg_dual
            .try_verify_incoming_qc_from_votes(&pending_bitflip_qc)
            .unwrap()
            .is_some()
    );
    pending_bitflip_qc
        .pending_policy_sig
        .as_mut()
        .unwrap()
        .sig
        .0[191] ^= 0x01;
    assert_eq!(
        agg_dual
            .try_verify_incoming_qc_from_votes(&pending_bitflip_qc)
            .unwrap(),
        None,
        "1-bit flip in pending_policy_sig MUST return Ok(None)"
    );

    // 8. Legacy unverified `set_received_qc` with a forged QC MUST NEVER poison `try_verify_incoming_qc_from_votes`!
    let mut agg_empty = AggregatingQc::new(digest, Arc::clone(&active_policy), None).unwrap();
    assert!(agg_empty.set_received_qc(&wrong_digest_qc).unwrap());
    assert_eq!(
        agg_empty
            .try_verify_incoming_qc_from_votes(&wrong_digest_qc)
            .unwrap(),
        None,
        "legacy unverified received_qc must NEVER be accepted by try_verify_incoming_qc_from_votes"
    );

    // 9. Zero-weight finalizer parity: 0-weight strong voter + weak quorum.
    let (zsk0, zf0) = make_finalizer(200, 0);
    let (zsk1, zf1) = make_finalizer(201, 1);
    let (zsk2, zf2) = make_finalizer(202, 1);
    let zw_policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![zf0.clone(), zf1.clone(), zf2.clone()],
    });
    let zw_policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&zw_policy),
        pending_policy: None,
    };
    let mut agg_zw = AggregatingQc::new(digest, Arc::clone(&zw_policy), None).unwrap();
    ingest_checked(
        &mut agg_zw,
        &VoteMessage {
            block_id,
            strong: true,
            finalizer_key: zf0.public_key,
            sig: sign_strong(&zsk0, &digest),
        },
    );
    ingest_checked(
        &mut agg_zw,
        &VoteMessage {
            block_id,
            strong: false,
            finalizer_key: zf1.public_key,
            sig: sign_weak(&zsk1, &digest),
        },
    );
    ingest_checked(
        &mut agg_zw,
        &VoteMessage {
            block_id,
            strong: false,
            finalizer_key: zf2.public_key,
            sig: sign_weak(&zsk2, &digest),
        },
    );
    let zw_sks = [zsk0, zsk1, zsk2];
    // Incoming QC excluding 0-weight voter 0 -> still hits!
    let zw_no_zero = Qc {
        block_num: 700,
        active_policy_sig: build_policy_sig(3, &[], &[1, 2], &zw_sks, &digest),
        pending_policy_sig: None,
    };
    let zw_proof: VerifiedQcProof = agg_zw
        .try_verify_incoming_qc_from_votes(&zw_no_zero)
        .unwrap()
        .expect("subset excluding 0-weight voter must hit");
    assert_eq!(
        zw_proof,
        verify_qc_returning_proof(&zw_no_zero, &zw_policies).unwrap()
    );
    // Incoming QC including 0-weight strong voter (exercises Single-vote accumulator merge) -> hits!
    let zw_with_zero = Qc {
        block_num: 701,
        active_policy_sig: build_policy_sig(3, &[0], &[1, 2], &zw_sks, &digest),
        pending_policy_sig: None,
    };
    let zw_with_proof = agg_zw
        .try_verify_incoming_qc_from_votes(&zw_with_zero)
        .unwrap()
        .expect("subset including 0-weight strong voter must hit");
    assert_eq!(
        zw_with_proof,
        verify_qc_returning_proof(&zw_with_zero, &zw_policies).unwrap()
    );
    verify_qc_with_proof(&zw_with_zero, &zw_policies, Some(&zw_with_proof)).unwrap();
    // Incoming QC setting 0-weight voter bit 0 WITHOUT its signature -> MUST fail closed!
    let mut zw_forged_bit = zw_no_zero;
    let mut s_bits = DynamicBitset::new(3);
    s_bits.set(0, true);
    zw_forged_bit.active_policy_sig.strong_votes = Some(s_bits);
    assert_eq!(
        agg_zw
            .try_verify_incoming_qc_from_votes(&zw_forged_bit)
            .unwrap(),
        None
    );
}

#[test]
fn timing_subset_g2_proof_vs_full_pairing_21_finalizers() {
    let digest = Checksum256([0x5du8; 32]);
    let block_id = Checksum256([0x33u8; 32]);

    let fins: Vec<([u8; 32], FinalizerAuthority)> =
        (0..21u8).map(|i| make_finalizer(i + 100, 1)).collect();
    let sks: Vec<[u8; 32]> = fins.iter().map(|(sk, _)| *sk).collect();
    let policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 15,
        finalizers: fins.iter().map(|(_, f)| f.clone()).collect(),
    });
    let policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&policy),
        pending_policy: None,
    };

    let mut agg = AggregatingQc::new(digest, Arc::clone(&policy), None).unwrap();
    for idx in 0..18usize {
        ingest_checked(
            &mut agg,
            &VoteMessage {
                block_id,
                strong: true,
                finalizer_key: policy.finalizers[idx].public_key,
                sig: sign_strong(&sks[idx], &digest),
            },
        );
    }

    // Remote 15-of-21 subset (`3..18`) distinct from local 18-voter QC (`0..18`).
    let remote_hit_qc = Qc {
        block_num: 900,
        active_policy_sig: build_policy_sig(
            21,
            &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
            &[],
            &sks,
            &digest,
        ),
        pending_policy_sig: None,
    };
    // Remote 15-of-21 subset containing 1 uncached signer (`18`) -> O(1) bitset miss.
    let remote_miss_qc = Qc {
        block_num: 901,
        active_policy_sig: build_policy_sig(
            21,
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 18],
            &[],
            &sks,
            &digest,
        ),
        pending_policy_sig: None,
    };

    // Warm up lazy caches (policy digest OnceLock + NEG_G1_GENERATOR).
    let warmup_proof = agg
        .try_verify_incoming_qc_from_votes(&remote_hit_qc)
        .unwrap()
        .expect("warmup hit");
    verify_qc_with_proof(&remote_hit_qc, &policies, Some(&warmup_proof)).unwrap();
    verify_qc(&remote_hit_qc, &policies).unwrap();
    assert_eq!(
        agg.try_verify_incoming_qc_from_votes(&remote_miss_qc)
            .unwrap(),
        None
    );

    let rounds = if cfg!(debug_assertions) {
        2usize
    } else {
        10usize
    };
    let full_per_round = if cfg!(debug_assertions) { 1u32 } else { 10u32 };
    let subset_per_round = if cfg!(debug_assertions) { 5u32 } else { 500u32 };

    let mut full_ns = 0u128;
    let mut subset_ns = 0u128;
    let mut subset_e2e_ns = 0u128;
    let mut miss_ns = 0u128;

    for _ in 0..rounds {
        let t = Instant::now();
        for _ in 0..full_per_round {
            verify_qc(black_box(&remote_hit_qc), black_box(&policies)).unwrap();
        }
        full_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..subset_per_round {
            let p = agg
                .try_verify_incoming_qc_from_votes(black_box(&remote_hit_qc))
                .unwrap()
                .expect("hit");
            black_box(p);
        }
        subset_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..subset_per_round {
            let p = agg
                .try_verify_incoming_qc_from_votes(black_box(&remote_hit_qc))
                .unwrap()
                .expect("hit");
            verify_qc_with_proof(
                black_box(&remote_hit_qc),
                black_box(&policies),
                black_box(Some(&p)),
            )
            .unwrap();
        }
        subset_e2e_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for _ in 0..subset_per_round {
            let res = agg
                .try_verify_incoming_qc_from_votes(black_box(&remote_miss_qc))
                .unwrap();
            assert!(black_box(res).is_none());
        }
        miss_ns += t.elapsed().as_nanos();
    }

    let full_iters = (rounds as f64) * f64::from(full_per_round);
    let subset_iters = (rounds as f64) * f64::from(subset_per_round);
    let full_us = (full_ns as f64) / 1_000.0 / full_iters;
    let subset_us = (subset_ns as f64) / 1_000.0 / subset_iters;
    let subset_e2e_us = (subset_e2e_ns as f64) / 1_000.0 / subset_iters;
    let miss_us = (miss_ns as f64) / 1_000.0 / subset_iters;
    let speedup = full_us / subset_us.max(0.001);

    println!(
        "[qc_subset_proof_timing] profile={} | full verify_qc(15/21)={full_us:.1} us | \
         try_verify_incoming_qc_from_votes(15/18 hit)={subset_us:.2} us | \
         end-to-end(subset+verify_qc_with_proof)={subset_e2e_us:.2} us | \
         miss_fast_reject(1 uncached)={miss_us:.2} us | speedup={speedup:.1}x",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );

    if !cfg!(debug_assertions) {
        assert!(
            subset_us * 10.0 < full_us,
            "expected >=10x speedup in release mode: subset={subset_us:.2} us vs full={full_us:.1} us"
        );
    }
}
