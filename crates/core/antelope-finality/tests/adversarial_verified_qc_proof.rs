//! Adversarial & integration tests for cryptographically-bound [`VerifiedQcProof`] fast paths
//! in `antelope-finality` (`qc.rs` and `header_state.rs`).
//!
//! Because this integration test sits *outside* `antelope-finality`, it also verifies that
//! [`VerifiedQcProof`] fields are strictly private and cannot be forged or mutated externally.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use antelope_crypto::{
    BlsSignature, CanonicalCheckMode, bls_aggregate_signatures, bls_public_key_from_secret,
    bls_secret_key_from_seed, bls_sign, recover_k1, savanna_weak_digest, sign_k1_compact,
};
use antelope_finality::{
    AggregatingQc, FinalityError, FinalizerAuthority, FinalizerPolicy, ResolvedFinalizerPolicies,
    SavannaBlockHeaderState, SavannaBootstrapState, VerifiedQcProof, VoteIngestOutcome,
    VoteMessage, verify_qc, verify_qc_returning_proof, verify_qc_with_proof,
};
use antelope_primitives::{
    BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    Checksum256, DynamicBitset, Extension, FcDecode, FinalityExtension, HeaderExtension, KeyWeight,
    Name, ProducerAuthority, ProducerAuthoritySchedule, Qc, QcClaim, QcSig,
    QuorumCertificateExtension, SignedBlockHeader, TimingSpec, WireBlsSignature, WirePublicKey,
    WireSignature,
};
use serde::Deserialize;

const TELOS_FIXTURE_JSON: &str = include_str!("fixtures/telos_testnet_savanna_v8.json");

#[derive(Debug, Deserialize)]
struct RealSavannaFixture {
    snapshot_block_state_v8_hex: String,
    blocks: Vec<FixtureBlock>,
}

#[derive(Debug, Deserialize)]
struct FixtureBlock {
    block_num: u32,
    expected_block_id: String,
    signed_block_header_hex: String,
    block_extensions_hex: String,
}

fn assert_send_sync<T: Send + Sync>() {}

fn make_finalizer(seed_byte: u8, weight: u64) -> ([u8; 32], FinalizerAuthority) {
    let mut seed = [0u8; 32];
    seed[0] = seed_byte;
    seed[16] = seed_byte.wrapping_mul(19).wrapping_add(3);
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

fn k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
    let mut sk = [0u8; 32];
    sk[0] = seed_byte;
    sk[31] = seed_byte.wrapping_add(1);
    let probe = Checksum256([0x55u8; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk_bytes =
        recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover probe");
    (sk, WirePublicKey::K1(pk_bytes))
}

#[test]
fn verified_qc_proof_single_byte_tamper_matrix_fails_closed() {
    assert_send_sync::<VerifiedQcProof>();
    assert_send_sync::<AggregatingQc>();

    let digest = Checksum256([0x42u8; 32]);
    let other_digest = Checksum256([0x24u8; 32]);
    let block_id = Checksum256([0x11u8; 32]);

    let (sk0, f0) = make_finalizer(1, 1);
    let (sk1, f1) = make_finalizer(2, 1);
    let (sk2, f2) = make_finalizer(3, 1);
    let (sk3, f3) = make_finalizer(4, 1);
    let (_sk4, f4) = make_finalizer(5, 1);

    // Dual-policy setup: Active = [f0, f1, f2] (T=2), Pending = [f1, f2, f3] (T=2).
    // Mixed votes: f0 strong, f1 strong (dual), f2 weak (dual) -> active Strong aligned with
    // pending Weak, exercising BOTH strong_votes AND weak_votes across BOTH policies!
    let active = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
    });
    let pending = Arc::new(FinalizerPolicy {
        generation: 2,
        threshold: 2,
        finalizers: vec![f1.clone(), f2.clone(), f3.clone()],
    });
    let policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&active),
        pending_policy: Some(Arc::clone(&pending)),
    };

    // Assemble QC via AggregatingQc::ingest_vote (trusted constructor #2) and verify proof
    // matches trusted constructor #1 (`verify_qc_returning_proof`) identically!
    let mut agg =
        AggregatingQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending))).unwrap();
    for (pk, strong, sig) in [
        (f0.public_key, true, sign_strong(&sk0, &digest)),
        (f1.public_key, true, sign_strong(&sk1, &digest)),
        (f2.public_key, false, sign_weak(&sk2, &digest)),
    ] {
        assert!(matches!(
            agg.ingest_vote(&VoteMessage {
                block_id,
                strong,
                finalizer_key: pk,
                sig,
            })
            .unwrap(),
            VoteIngestOutcome::Accepted { .. }
        ));
    }
    let (qc, agg_proof) = agg
        .get_best_qc_with_proof(500)
        .unwrap()
        .expect("aligned dual mixed QC");
    let full_proof = verify_qc_returning_proof(&qc, &policies).expect("full verify returns proof");
    assert_eq!(agg_proof, full_proof);
    assert_eq!(agg_proof.block_num(), 500);
    assert_eq!(agg_proof.finality_digest(), digest);
    assert_eq!(agg_proof.active_policy_hash(), active.digest().unwrap());
    assert_eq!(
        agg_proof.pending_policy_hash(),
        Some(pending.digest().unwrap())
    );
    assert!(agg_proof.matches(&qc, &policies).unwrap());
    verify_qc_with_proof(&qc, &policies, Some(&agg_proof)).expect("matching proof verifies");

    // Helper: valid on-curve signature for a different message to test valid-point substitution too.
    let valid_other_sig = WireBlsSignature::from(sign_strong(&sk3, &other_digest));

    // 1. Tamper ANY single byte in `qc.active_policy_sig.sig` (first, middle, last) + valid sig swap.
    for byte_idx in [0usize, 95, 191] {
        let mut t = qc.clone();
        t.active_policy_sig.sig.0[byte_idx] ^= 0x01;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let mut t = qc.clone();
        t.active_policy_sig.sig = valid_other_sig;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }

    // 2. Tamper ANY single byte in `qc.pending_policy_sig.sig` + valid sig swap.
    for byte_idx in [0usize, 96, 191] {
        let mut t = qc.clone();
        t.pending_policy_sig.as_mut().unwrap().sig.0[byte_idx] ^= 0x01;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let mut t = qc.clone();
        t.pending_policy_sig.as_mut().unwrap().sig = valid_other_sig;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }

    // 3. Tamper `strong_votes` in active and pending.
    {
        // Active: drop f0 from strong_votes -> weight drops from 3 to 2 (still >= threshold 2),
        // passes basic checks, MUST fail proof binding and fail BLS signature check!
        let mut t = qc.clone();
        t.active_policy_sig
            .strong_votes
            .as_mut()
            .unwrap()
            .set(0, false);
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        // Pending: set f3 (index 2) strong -> still passes basic + dual checks, MUST fail!
        let mut t = qc.clone();
        t.pending_policy_sig
            .as_mut()
            .unwrap()
            .strong_votes
            .as_mut()
            .unwrap()
            .set(2, true);
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }

    // 4. Tamper `weak_votes` in active and pending.
    {
        // Drop f2 weak in active -> DualPolicyMismatch in verify_qc_basic!
        let mut t = qc.clone();
        t.active_policy_sig.weak_votes = None;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::DualPolicyMismatch { block_num: 500 })
        );
    }
    {
        // Set f3 (index 2) weak in pending -> passes basic + dual checks, MUST fail crypto!
        let mut t = qc.clone();
        t.pending_policy_sig
            .as_mut()
            .unwrap()
            .weak_votes
            .as_mut()
            .unwrap()
            .set(2, true);
        assert!(!agg_proof.matches(&t, &policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &policies, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        // Single-policy weak_votes tamper (still passes threshold via strong_votes alone, must fail crypto).
        let single_pol = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0.clone(), f1.clone(), f2.clone()],
        });
        let single_policies = ResolvedFinalizerPolicies {
            finality_digest: digest,
            active_policy: Arc::clone(&single_pol),
            pending_policy: None,
        };
        let mut s_agg = AggregatingQc::new(digest, Arc::clone(&single_pol), None).unwrap();
        s_agg
            .ingest_vote(&VoteMessage {
                block_id,
                strong: true,
                finalizer_key: f0.public_key,
                sig: sign_strong(&sk0, &digest),
            })
            .unwrap();
        s_agg
            .ingest_vote(&VoteMessage {
                block_id,
                strong: false,
                finalizer_key: f2.public_key,
                sig: sign_weak(&sk2, &digest),
            })
            .unwrap();
        let (single_weak_qc, single_proof) = s_agg.get_best_qc_with_proof(501).unwrap().unwrap();
        verify_qc_with_proof(&single_weak_qc, &single_policies, Some(&single_proof)).unwrap();

        let mut t = single_weak_qc.clone();
        t.active_policy_sig
            .weak_votes
            .as_mut()
            .unwrap()
            .set(1, true);
        assert!(!single_proof.matches(&t, &single_policies).unwrap());
        assert_eq!(
            verify_qc_with_proof(&t, &single_policies, Some(&single_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 501 })
        );
    }

    // 5. Tamper `finality_digest` (first, middle, last byte).
    for byte_idx in [0usize, 15, 31] {
        let mut bad_pol = policies.clone();
        bad_pol.finality_digest.0[byte_idx] ^= 0x01;
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        assert_eq!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }

    // 6. Tamper `active_policy` (1-bit key flip, swapped valid key, raised threshold, metadata).
    {
        let mut bad_active = (*active).clone();
        bad_active.finalizers[0].public_key.0[10] ^= 0x01;
        let bad_pol = ResolvedFinalizerPolicies {
            active_policy: Arc::new(bad_active),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        assert_eq!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let mut bad_active = (*active).clone();
        bad_active.finalizers[0].public_key = f4.public_key;
        let bad_pol = ResolvedFinalizerPolicies {
            active_policy: Arc::new(bad_active),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        assert_eq!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let mut bad_active = (*active).clone();
        bad_active.threshold = 4; // exceeds total voted weight 3
        let bad_pol = ResolvedFinalizerPolicies {
            active_policy: Arc::new(bad_active),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        assert!(matches!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQc { block_num: 500, .. })
        ));
    }
    {
        // Even a 1-byte metadata change (generation/description) invalidates `matches()`!
        let mut meta_active = (*active).clone();
        meta_active.generation = 99;
        let meta_pol = ResolvedFinalizerPolicies {
            active_policy: Arc::new(meta_active),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &meta_pol).unwrap());
    }

    // 7. Tamper `pending_policy` (1-bit key flip, swapped valid key, removed pending, metadata).
    {
        let mut bad_pending = (*pending).clone();
        bad_pending.finalizers[1].public_key.0[44] ^= 0x01; // f2 voted weak
        let bad_pol = ResolvedFinalizerPolicies {
            pending_policy: Some(Arc::new(bad_pending)),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        // Note: changing f2's key breaks dual-finalizer matching only by key identity, so basic
        // checks still pass and fallback crypto verification rejects with InvalidQcSignature!
        assert_eq!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let mut bad_pending = (*pending).clone();
        bad_pending.finalizers[0].public_key = f4.public_key; // replace f1 with f4
        let bad_pol = ResolvedFinalizerPolicies {
            pending_policy: Some(Arc::new(bad_pending)),
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &bad_pol).unwrap());
        assert_eq!(
            verify_qc_with_proof(&qc, &bad_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQcSignature { block_num: 500 })
        );
    }
    {
        let no_pending_pol = ResolvedFinalizerPolicies {
            pending_policy: None,
            ..policies.clone()
        };
        assert!(!agg_proof.matches(&qc, &no_pending_pol).unwrap());
        assert!(matches!(
            verify_qc_with_proof(&qc, &no_pending_pol, Some(&agg_proof)),
            Err(FinalityError::InvalidQc { block_num: 500, .. })
        ));
    }

    // 8. Tamper `qc.block_num`: `matches` MUST return false.
    {
        let mut t = qc.clone();
        t.block_num = 501;
        assert!(!agg_proof.matches(&t, &policies).unwrap());
    }
}

#[test]
fn aggregating_qc_never_mints_proof_from_unverified_received_qc() {
    let digest = Checksum256([0x77u8; 32]);
    let other_digest = Checksum256([0x88u8; 32]);
    let (sk0, f0) = make_finalizer(20, 1);
    let (sk1, f1) = make_finalizer(21, 1);
    let (_sk2, f2) = make_finalizer(22, 1);

    let policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![f0, f1, f2],
    });
    let policies = ResolvedFinalizerPolicies {
        finality_digest: digest,
        active_policy: Arc::clone(&policy),
        pending_policy: None,
    };

    let mut bits = DynamicBitset::new(3);
    bits.set(0, true);
    bits.set(1, true);

    let valid_strong_qc = Qc {
        block_num: 800,
        active_policy_sig: QcSig {
            strong_votes: Some(bits.clone()),
            weak_votes: None,
            sig: WireBlsSignature::from(
                bls_aggregate_signatures(&[sign_strong(&sk0, &digest), sign_strong(&sk1, &digest)])
                    .unwrap(),
            ),
        },
        pending_policy_sig: None,
    };
    let valid_proof = verify_qc_returning_proof(&valid_strong_qc, &policies).unwrap();

    // Forged strong QC: valid bitsets & weights, but signed over `other_digest`!
    let forged_strong_qc = Qc {
        block_num: 800,
        active_policy_sig: QcSig {
            strong_votes: Some(bits),
            weak_votes: None,
            sig: WireBlsSignature::from(
                bls_aggregate_signatures(&[
                    sign_strong(&sk0, &other_digest),
                    sign_strong(&sk1, &other_digest),
                ])
                .unwrap(),
            ),
        },
        pending_policy_sig: None,
    };

    // 1. Legacy `set_received_qc` accepts structurally valid forged QC, so `get_best_qc_with_proof`
    //    MUST NOT trust it — it MUST fail closed with InvalidQcSignature!
    let mut agg_legacy = AggregatingQc::new(digest, Arc::clone(&policy), None).unwrap();
    assert!(agg_legacy.set_received_qc(&forged_strong_qc).unwrap());
    assert_eq!(
        agg_legacy.get_best_qc_with_proof(800),
        Err(FinalityError::InvalidQcSignature { block_num: 800 })
    );

    // 2. `set_received_qc_with_proof` with forged QC + unrelated valid proof MUST fail closed!
    let mut agg_checked = AggregatingQc::new(digest, Arc::clone(&policy), None).unwrap();
    assert_eq!(
        agg_checked.set_received_qc_with_proof(&forged_strong_qc, Some(&valid_proof)),
        Err(FinalityError::InvalidQcSignature { block_num: 800 })
    );
    assert!(!agg_checked.is_quorum_met());

    // 3. `set_received_qc_with_proof` with valid QC + matching proof stores proof and serves
    //    `get_best_qc_with_proof(800)` directly; requesting a different block_num (801) detects
    //    mismatch and re-binds cleanly!
    assert!(
        agg_checked
            .set_received_qc_with_proof(&valid_strong_qc, Some(&valid_proof))
            .unwrap()
    );
    let (got_qc, got_proof) = agg_checked.get_best_qc_with_proof(800).unwrap().unwrap();
    assert_eq!(got_qc, valid_strong_qc);
    assert_eq!(got_proof, valid_proof);

    let (rebound_qc, rebound_proof) = agg_checked.get_best_qc_with_proof(801).unwrap().unwrap();
    assert_eq!(rebound_qc.block_num, 801);
    assert_eq!(rebound_proof.block_num(), 801);
    assert_ne!(rebound_proof.qc_digest(), valid_proof.qc_digest());
    verify_qc_with_proof(&rebound_qc, &policies, Some(&rebound_proof)).unwrap();

    // 4. Upgrading a verified Weak QC via legacy unverified `set_received_qc(forged_strong_qc)`
    //    MUST clear `received_qc_proof` so `get_best_qc_with_proof` fails closed!
    let mut w_bits = DynamicBitset::new(3);
    w_bits.set(0, true);
    w_bits.set(1, true);
    let valid_weak_qc = Qc {
        block_num: 800,
        active_policy_sig: QcSig {
            strong_votes: None,
            weak_votes: Some(w_bits),
            sig: WireBlsSignature::from(
                bls_aggregate_signatures(&[sign_weak(&sk0, &digest), sign_weak(&sk1, &digest)])
                    .unwrap(),
            ),
        },
        pending_policy_sig: None,
    };
    let weak_proof = verify_qc_returning_proof(&valid_weak_qc, &policies).unwrap();
    let mut agg_upgrade = AggregatingQc::new(digest, Arc::clone(&policy), None).unwrap();
    assert!(
        agg_upgrade
            .set_received_qc_with_proof(&valid_weak_qc, Some(&weak_proof))
            .unwrap()
    );
    assert!(agg_upgrade.set_received_qc(&forged_strong_qc).unwrap());
    assert_eq!(
        agg_upgrade.get_best_qc_with_proof(800),
        Err(FinalityError::InvalidQcSignature { block_num: 800 })
    );
}

#[test]
fn apply_block_header_with_verified_qc_end_to_end_and_real_telos_blocks() {
    // Part 1: Synthetic chain with AggregatingQc -> get_best_qc_with_proof ->
    // apply_block_header_with_verified_qc + cross-block mismatch & tamper rejection.
    let (prod_sk, prod_pk) = k1_keypair(90);
    let prod_name = Name::from_str("eosio").unwrap();
    let schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![ProducerAuthority {
            producer_name: prod_name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk,
                    weight: 1,
                }],
            }),
        }],
    };
    let (fsk0, f0) = make_finalizer(91, 1);
    let (fsk1, f1) = make_finalizer(92, 1);
    let (_fsk2, f2) = make_finalizer(93, 1);
    let policy = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: 2,
        finalizers: vec![f0.clone(), f1.clone(), f2],
    });
    let mut prev_id = [0x01u8; 32];
    prev_id[0..4].copy_from_slice(&9u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: BlockSlot::new(1000),
        producer: prod_name,
        confirmed: 0,
        previous: Checksum256(prev_id),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256([0xABu8; 32]),
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 10,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: Some(
                    FinalizerPolicy::default().create_diff(&policy).unwrap(),
                ),
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
    };
    let timing = TimingSpec::ANTELOPE_500MS;
    let s10 =
        SavannaBlockHeaderState::from_savanna_genesis(genesis_header, BTreeSet::new(), schedule)
            .unwrap();

    let build_block = |prev: &SavannaBlockHeaderState,
                       slot: u32,
                       action_mroot: Checksum256,
                       qc_claim: QcClaim,
                       qc_opt: Option<Qc>|
     -> (SignedBlockHeader, Vec<Extension>) {
        let header = BlockHeader {
            timestamp: BlockSlot::new(slot),
            producer: prod_name,
            confirmed: 0,
            previous: prev.block_id(),
            transaction_mroot: Checksum256::ZERO,
            action_mroot,
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(FinalityExtension {
                    qc_claim,
                    new_finalizer_policy_diff: None,
                    new_proposer_policy_diff: None,
                })
                .to_extension()
                .unwrap(),
            ],
        };
        let id = header.block_id().unwrap();
        let sig = sign_k1_compact(&prod_sk, &id).unwrap();
        let exts = match qc_opt {
            Some(qc) => vec![
                BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                    .to_extension()
                    .unwrap(),
            ],
            None => Vec::new(),
        };
        (
            SignedBlockHeader {
                header,
                producer_signature: WireSignature::K1(sig),
            },
            exts,
        )
    };

    let (b11, e11) = build_block(
        &s10,
        1001,
        Checksum256::ZERO,
        QcClaim {
            block_num: 10,
            is_strong_qc: false,
        },
        None,
    );
    let a11 = s10
        .apply_block_header_with_verified_qc(&b11, &e11, &timing, None)
        .unwrap();

    // Aggregate votes on block 11 via AggregatingQc and get `(qc11, proof11)`.
    let mut agg11 = AggregatingQc::new(a11.strong_digest, Arc::clone(&policy), None).unwrap();
    agg11
        .ingest_vote(&VoteMessage {
            block_id: a11.block_id,
            strong: true,
            finalizer_key: f0.public_key,
            sig: sign_strong(&fsk0, &a11.strong_digest),
        })
        .unwrap();
    agg11
        .ingest_vote(&VoteMessage {
            block_id: a11.block_id,
            strong: true,
            finalizer_key: f1.public_key,
            sig: sign_strong(&fsk1, &a11.strong_digest),
        })
        .unwrap();
    let (qc11, proof11) = agg11.get_best_qc_with_proof(11).unwrap().unwrap();

    // Apply block 12 with matching proof11 -> succeeds and matches full apply_block_header!
    let (b12, e12) = build_block(
        &a11.state,
        1002,
        Checksum256([0x22u8; 32]),
        QcClaim {
            block_num: 11,
            is_strong_qc: true,
        },
        Some(qc11.clone()),
    );
    let a12_fast = a11
        .state
        .apply_block_header_with_verified_qc(&b12, &e12, &timing, Some(&proof11))
        .unwrap();
    let a12_full = a11.state.apply_block_header(&b12, &e12, &timing).unwrap();
    assert_eq!(a12_fast, a12_full);

    // Tamper QC in block 12 with a valid signature for a DIFFERENT digest, while still passing
    // the original `proof11` -> MUST fail closed with InvalidQcSignature!
    let mut tampered_qc11 = qc11;
    tampered_qc11.active_policy_sig.sig =
        WireBlsSignature::from(sign_strong(&fsk0, &Checksum256([0xeeu8; 32])));
    let (b12_bad, e12_bad) = build_block(
        &a11.state,
        1002,
        Checksum256([0x22u8; 32]),
        QcClaim {
            block_num: 11,
            is_strong_qc: true,
        },
        Some(tampered_qc11),
    );
    assert_eq!(
        a11.state
            .apply_block_header_with_verified_qc(&b12_bad, &e12_bad, &timing, Some(&proof11)),
        Err(FinalityError::InvalidQcSignature { block_num: 11 })
    );

    // Part 2: Real live 21-finalizer `telos-testnet` Savanna blocks + timing comparison!
    let fixture: RealSavannaFixture = serde_json::from_str(TELOS_FIXTURE_JSON).unwrap();
    let section_bytes = hex::decode(&fixture.snapshot_block_state_v8_hex).unwrap();
    let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&section_bytes).unwrap();
    let mut state = SavannaBlockHeaderState::from_bootstrap(bootstrap).unwrap();

    let mut first_qc_and_policies: Option<(Qc, ResolvedFinalizerPolicies, VerifiedQcProof)> = None;

    for blk in &fixture.blocks {
        let sbh = SignedBlockHeader::from_fc_bytes_exact(
            &hex::decode(&blk.signed_block_header_hex).unwrap(),
            "SignedBlockHeader",
        )
        .unwrap();
        let exts = Vec::<Extension>::from_fc_bytes_exact(
            &hex::decode(&blk.block_extensions_hex).unwrap(),
            "Vec<Extension>",
        )
        .unwrap();
        let expected_id: Checksum256 = blk.expected_block_id.parse().unwrap();

        let qc_ext = exts
            .iter()
            .find(|e| e.kind == QuorumCertificateExtension::EXTENSION_ID)
            .expect("real telos block carries QC");
        let BlockExtension::QuorumCertificate(qc_box) =
            BlockExtension::from_extension(qc_ext).unwrap()
        else {
            unreachable!();
        };
        let policies = state.get_finalizer_policies(qc_box.qc.block_num).unwrap();
        let proof = verify_qc_returning_proof(&qc_box.qc, &policies).unwrap();

        if first_qc_and_policies.is_none() {
            first_qc_and_policies = Some((qc_box.qc.clone(), policies, proof.clone()));
        }

        // Verify `apply_block_header_with_feature_validator_and_verified_qc` with matching proof.
        let mut validator_called = false;
        let applied = state
            .apply_block_header_with_feature_validator_and_verified_qc(
                &sbh,
                &exts,
                &TimingSpec::ANTELOPE_500MS,
                Some(&proof),
                |_, _, _| {
                    validator_called = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(validator_called);
        assert_eq!(applied.block_num, blk.block_num);
        assert_eq!(applied.block_id, expected_id);
        assert!(applied.qc_verified);
        state = applied.state;
    }

    // Measure `verify_qc` vs `verify_qc_with_proof` on real 21-finalizer Telos QC!
    let (real_qc, real_policies, real_proof) = first_qc_and_policies.unwrap();
    let full_iters = if cfg!(debug_assertions) { 2 } else { 50 };
    let fast_iters = if cfg!(debug_assertions) { 20 } else { 2000 };

    let t_full = Instant::now();
    for _ in 0..full_iters {
        verify_qc(black_box(&real_qc), black_box(&real_policies)).unwrap();
    }
    let full_us = t_full.elapsed().as_secs_f64() * 1e6 / f64::from(full_iters);

    let t_fast = Instant::now();
    for _ in 0..fast_iters {
        verify_qc_with_proof(
            black_box(&real_qc),
            black_box(&real_policies),
            black_box(Some(&real_proof)),
        )
        .unwrap();
    }
    let fast_us = t_fast.elapsed().as_secs_f64() * 1e6 / f64::from(fast_iters);

    println!(
        "[verified_qc_proof_timing] profile={} | full verify_qc(21-fin)={full_us:.1} us | verify_qc_with_proof(hit)={fast_us:.2} us | speedup={:.1}x",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        full_us / fast_us.max(0.001)
    );
    assert!(
        fast_us * 5.0 < full_us,
        "matching VerifiedQcProof fast path ({fast_us:.2} us) must be dramatically faster than full verify_qc ({full_us:.1} us)"
    );
}
