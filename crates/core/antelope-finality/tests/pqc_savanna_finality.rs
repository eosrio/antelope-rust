//! End-to-end integration tests for Track P1 Wave 2 Savanna Post-Quantum Finality:
//! - `SB-04` `safety.dat` v2 (persist-before-sign monotonic PQ leaf state, v0/v1 backward
//!   read compatibility, trailing IEEE CRC-32, leaf exhaustion, crash-jump stride, 75%/90% alerts)
//! - Tagged `FinalizerKeyScheme` + `PqFinalizerPolicy` + `verify_pq_qc` (`SB-01`, `SB-02`,
//!   shared voter signature table deduplication, real BLS12-381 / ML-DSA-87 / LMS / 2-level HSS)
//! - Live `BLS12-381 -> PQ` dual-policy hot-swap state machine (`PqFinalityState`) with zero
//!   finality pause and aborted-cutover rollback safety
//! - Deterministic 21-finalizer (`W=21, T=15`) Savanna PQ DST campaigns (`ML-DSA-87` and `LMS`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_crypto::{
    HssSecretState, LmsParamSet, LmsSecretState, MlDsaSecretKey, bls_public_key_from_secret,
    bls_secret_key_from_seed, savanna_weak_digest, sha256,
};
use antelope_finality::{
    AggregatingPqQc, BlockRef, CrashablePqSafetyStore, FileSafetyStore, FinalityError,
    FinalizerAuthority, FinalizerKeyScheme, FinalizerPolicy, FinalizerSafetyInfo, PqDstConfig,
    PqDstScheme, PqFinalityState, PqFinalizerAuthority, PqFinalizerKeyId, PqFinalizerPolicy,
    PqLeafAlertLevel, PqLeafState, PqQcPolicyAggregator, PqSafetyRecord, PqSafetyStore,
    PqVoteMessage, QcAggregatorState, QuorumError, SAFETY_FILE_MAGIC, SAFETY_FILE_VERSION_0,
    SAFETY_FILE_VERSION_2, SafetyStore, SafetyStoreError, VoteAggregateOutcome, VoteIngestOutcome,
    crc32_ieee, decode_safety_file_v2, encode_safety_file_v1, pq_sign_vote_bls, pq_sign_vote_hss,
    pq_sign_vote_lms, pq_sign_vote_mldsa, run_pq_dst_simulation, verify_pq_qc,
};
use antelope_primitives::{
    BlockSlot, Checksum256, DynamicBitset, PqQc, PqQcSignatureEntry, PqQcVoteSignature,
    WireFinalizerPublicKey,
};

fn temp_safety_path(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "antelope-pqc-safety-{tag}-{}-{nanos}.dat",
        std::process::id()
    ))
}

fn make_block_ref(block_num: u32, slot: u32, salt: u8) -> BlockRef {
    let mut id_bytes = sha256(&[block_num.to_be_bytes().as_slice(), &[salt]].concat()).0;
    id_bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
    let id = Checksum256(id_bytes);
    let fd = sha256(&[id.as_bytes().as_slice(), b"FD"].concat());
    BlockRef::new(id, BlockSlot::new(slot), fd, 0, 0)
}

fn make_bls_set(
    count: usize,
    seed_tag: u8,
    threshold: u64,
    generation: u32,
) -> (FinalizerPolicy, Vec<[u8; 32]>) {
    let mut sks = Vec::with_capacity(count);
    let mut fins = Vec::with_capacity(count);
    for i in 0..count {
        let seed = sha256(&[b"BLS_TEST".as_slice(), &[seed_tag, i as u8]].concat()).0;
        let sk = bls_secret_key_from_seed(&seed).expect("bls sk");
        let pk = bls_public_key_from_secret(&sk).expect("bls pk");
        sks.push(sk);
        fins.push(FinalizerAuthority {
            description: format!("bls-{generation}-{i}"),
            weight: 1,
            public_key: pk,
        });
    }
    (
        FinalizerPolicy {
            generation,
            threshold,
            finalizers: fins,
        },
        sks,
    )
}

fn make_mldsa_policy(
    count: usize,
    seed_tag: u8,
    threshold: u64,
    generation: u32,
) -> (PqFinalizerPolicy, Vec<MlDsaSecretKey>) {
    let mut sks = Vec::with_capacity(count);
    let mut fins = Vec::with_capacity(count);
    for i in 0..count {
        let seed = sha256(&[b"MLDSA_TEST".as_slice(), &[seed_tag, i as u8]].concat()).0;
        let sk = MlDsaSecretKey::generate_from_seed(&seed);
        let pk = WireFinalizerPublicKey::MlDsa87(Box::new(*sk.public_key().as_bytes()));
        sks.push(sk);
        fins.push(PqFinalizerAuthority {
            description: format!("mldsa-{generation}-{i}"),
            weight: 1,
            public_key: pk,
        });
    }
    (
        PqFinalizerPolicy {
            generation,
            threshold,
            finalizers: fins,
        },
        sks,
    )
}

fn make_lms_policy(
    count: usize,
    seed_tag: u8,
    threshold: u64,
    generation: u32,
) -> (PqFinalizerPolicy, Vec<LmsSecretState>) {
    let mut sks = Vec::with_capacity(count);
    let mut fins = Vec::with_capacity(count);
    for i in 0..count {
        let seed = sha256(&[b"LMS_TEST".as_slice(), &[seed_tag, i as u8]].concat()).0;
        let mut id = [0u8; 16];
        id.copy_from_slice(&sha256(&[b"LMS_ID".as_slice(), &[seed_tag, i as u8]].concat()).0[..16]);
        let st = LmsSecretState::from_seed(&seed, id, LmsParamSet::H5_W4).expect("lms H5_W4");
        let pk = WireFinalizerPublicKey::LmsHss(st.public_key().to_bytes().to_vec());
        sks.push(st);
        fins.push(PqFinalizerAuthority {
            description: format!("lms-{generation}-{i}"),
            weight: 1,
            public_key: pk,
        });
    }
    (
        PqFinalizerPolicy {
            generation,
            threshold,
            finalizers: fins,
        },
        sks,
    )
}

#[test]
fn safety_dat_v2_roundtrip_backward_compat_v0_v1_and_crc_tamper() {
    // 1. Backward compatibility with legacy v0 (no CRC) and v1 (CRC-32) BLS safety.dat files.
    let bls_sk = bls_secret_key_from_seed(&[0x11u8; 32]).expect("bls sk");
    let bls_pk = bls_public_key_from_secret(&bls_sk).expect("bls pk");
    let bls_info = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(10, 100, 1)),
        lock: Some(make_block_ref(9, 98, 2)),
        other_branch_latest_time: BlockSlot::new(0),
    };

    // Write a genuine Spring v0 file (magic(u64) || version=0(u64) || count || (pk, last_vote, lock, forked: u8), no CRC-32).
    let v0_path = temp_safety_path("v0");
    {
        let mut map = std::collections::BTreeMap::new();
        map.insert(bls_pk, bls_info.clone());
        let v1_bytes = encode_safety_file_v1(&map).expect("encode v1");
        // v1 ends with `other_branch_latest_time: u32 (4 B)` + `crc32: u32 (4 B)`;
        // v0 ends with `forked: bool (1 B)` and no trailing CRC-32.
        let mut v0_bytes = v1_bytes[..v1_bytes.len() - 8].to_vec();
        v0_bytes.push(0u8); // forked = false -> other_branch_latest_time = BlockSlot::ZERO
        assert_eq!(
            u64::from_le_bytes(v0_bytes[0..8].try_into().unwrap()),
            SAFETY_FILE_MAGIC
        );
        v0_bytes[8..16].copy_from_slice(&SAFETY_FILE_VERSION_0.to_le_bytes());
        std::fs::write(&v0_path, &v0_bytes).expect("write v0");
    }
    let store_v0 = FileSafetyStore::open_without_dir_sync_for_dev(&v0_path).expect("open v0");
    assert_eq!(
        store_v0.load(&bls_pk).expect("load v0"),
        Some(bls_info.clone())
    );
    let _ = std::fs::remove_file(&v0_path);

    // Write a v1 file and reload, then persist a PQ record -> upgrades to v2 while keeping BLS intact!
    let v2_path = temp_safety_path("v1_to_v2");
    {
        let mut map = std::collections::BTreeMap::new();
        map.insert(bls_pk, bls_info.clone());
        let v1_bytes = encode_safety_file_v1(&map).expect("encode v1");
        std::fs::write(&v2_path, &v1_bytes).expect("write v1");
    }

    let mut store = FileSafetyStore::open_without_dir_sync_for_dev(&v2_path).expect("open v1");
    assert_eq!(
        store.load(&bls_pk).expect("bls preserved"),
        Some(bls_info.clone())
    );

    let mldsa_key_id = PqFinalizerKeyId::from_bytes([0x22u8; 32]);
    let lms_key_id = PqFinalizerKeyId::from_bytes([0x33u8; 32]);

    let mldsa_rec = PqSafetyRecord {
        safety: FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(11, 102, 3)),
            lock: Some(make_block_ref(10, 100, 1)),
            other_branch_latest_time: BlockSlot::ZERO,
        },
        leaf_state: PqLeafState::stateless(),
    };
    let lms_rec = PqSafetyRecord {
        safety: FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(11, 102, 3)),
            lock: Some(make_block_ref(10, 100, 1)),
            other_branch_latest_time: BlockSlot::ZERO,
        },
        leaf_state: PqLeafState::stateful(1, 32),
    };

    store
        .persist_pq_before_vote(&mldsa_key_id, &mldsa_rec)
        .expect("persist stateless ML-DSA record");
    store
        .persist_pq_before_vote(&lms_key_id, &lms_rec)
        .expect("persist stateful LMS record");

    // Verify raw on-disk header is SAFETY_FILE_VERSION_2 and trailing CRC-32 matches.
    let on_disk = std::fs::read(&v2_path).expect("read v2 file");
    let version = u64::from_le_bytes(on_disk[8..16].try_into().unwrap());
    assert_eq!(version, SAFETY_FILE_VERSION_2);
    let stored_crc = u32::from_le_bytes(on_disk[on_disk.len() - 4..].try_into().unwrap());
    assert_eq!(stored_crc, crc32_ieee(&on_disk[..on_disk.len() - 4]));

    let decoded = decode_safety_file_v2(&on_disk).expect("decode v2");
    assert_eq!(decoded.bls_records.get(&bls_pk), Some(&bls_info));
    assert_eq!(decoded.pq_records.get(&mldsa_key_id), Some(&mldsa_rec));
    assert_eq!(decoded.pq_records.get(&lms_key_id), Some(&lms_rec));

    // Reopen from disk and confirm all BLS + PQ records round-trip cleanly.
    let reopened = FileSafetyStore::open_without_dir_sync_for_dev(&v2_path).expect("reopen v2");
    assert_eq!(reopened.load(&bls_pk).expect("load bls"), Some(bls_info));
    assert_eq!(
        reopened.load_pq(&mldsa_key_id).expect("load mldsa"),
        Some(mldsa_rec)
    );
    assert_eq!(
        reopened.load_pq(&lms_key_id).expect("load lms"),
        Some(lms_rec)
    );

    // Corrupt a single payload byte -> CRC-32 check MUST fail closed!
    let mut corrupted = on_disk.clone();
    corrupted[18] ^= 0x01;
    let corrupt_path = temp_safety_path("corrupt");
    std::fs::write(&corrupt_path, &corrupted).expect("write corrupt");
    assert!(matches!(
        FileSafetyStore::open_without_dir_sync_for_dev(&corrupt_path),
        Err(SafetyStoreError::CorruptedChecksum)
    ));

    // Future version (v3) MUST be rejected!
    let mut future_ver = on_disk;
    future_ver[8..16].copy_from_slice(&3u64.to_le_bytes());
    let new_crc = crc32_ieee(&future_ver[..future_ver.len() - 4]);
    let n = future_ver.len();
    future_ver[n - 4..].copy_from_slice(&new_crc.to_le_bytes());
    let future_path = temp_safety_path("v3");
    std::fs::write(&future_path, &future_ver).expect("write v3");
    assert!(matches!(
        FileSafetyStore::open_without_dir_sync_for_dev(&future_path),
        Err(SafetyStoreError::UnsupportedVersion(3))
    ));

    let _ = std::fs::remove_file(&v2_path);
    let _ = std::fs::remove_file(&corrupt_path);
    let _ = std::fs::remove_file(&future_path);
}

#[test]
fn safety_dat_v2_enforces_strict_leaf_monotonicity_exhaustion_jump_stride_and_alerts() {
    let path = temp_safety_path("lms_monotonic");
    let mut store = FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("open");

    let seed = [0x5Au8; 32];
    let id = [0xA5u8; 16];
    let mut lms = LmsSecretState::from_seed(&seed, id, LmsParamSet::H5_W4).expect("lms H5_W4");
    let key_id = PqFinalizerKeyId::from_bytes(lms.key_hint());

    // Reserve & sign leaves 0, 1, 2 with strict SB-04 persist-before-sign ordering.
    let mut signed_leaves = BTreeSet::new();
    for step in 0u32..3 {
        let info = FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(10 + step, 100 + step * 2, step as u8)),
            lock: Some(make_block_ref(9 + step, 98 + step * 2, step as u8)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let leaf = store
            .reserve_pq_leaf_before_vote(&key_id, &info, 32)
            .expect("reserve leaf");
        assert_eq!(leaf, u64::from(step));
        assert!(signed_leaves.insert(leaf));
        let sig = lms.sign_at_leaf(leaf, b"savanna-vote").expect("lms sign");
        assert!(antelope_crypto::lms_verify(&lms.public_key(), b"savanna-vote", &sig).unwrap());
    }
    assert_eq!(store.leaves_remaining(&key_id), Some((29, 32)));

    // Same-leaf reuse or regression MUST fail closed without mutating disk!
    let reuse_rec = PqSafetyRecord {
        safety: FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(14, 108, 4)),
            lock: Some(make_block_ref(13, 106, 4)),
            other_branch_latest_time: BlockSlot::ZERO,
        },
        leaf_state: PqLeafState::stateful(3, 32), // prev.next_leaf_index == 3 -> NOT strictly > 3!
    };
    assert!(matches!(
        store.persist_pq_before_vote(&key_id, &reuse_rec),
        Err(SafetyStoreError::MonotonicityViolation { .. })
    ));
    let regressed_rec = PqSafetyRecord {
        safety: reuse_rec.safety.clone(),
        leaf_state: PqLeafState::stateful(2, 32),
    };
    assert!(matches!(
        store.persist_pq_before_vote(&key_id, &regressed_rec),
        Err(SafetyStoreError::MonotonicityViolation { .. })
    ));

    // Crash-jump stride advances durably by +21 -> next_leaf_index = 24 / 32 (75% consumed -> Warning75!).
    let jumped = store
        .apply_crash_jump_stride(&key_id, 21)
        .expect("crash jump stride");
    assert_eq!(jumped.next_leaf_index, 24);
    assert_eq!(jumped.leaves_remaining(), 8);
    assert_eq!(jumped.alert_level(), PqLeafAlertLevel::Warning75);
    assert_eq!(store.leaves_remaining(&key_id), Some((8, 32)));

    // Advance by +5 -> 29 / 32 (90.625% consumed -> Critical90!).
    let jumped90 = store
        .apply_crash_jump_stride(&key_id, 5)
        .expect("jump to 90%");
    assert_eq!(jumped90.next_leaf_index, 29);
    assert_eq!(jumped90.alert_level(), PqLeafAlertLevel::Critical90);

    // Simulate cold restart from disk and resume LMS signer strictly at persisted next_leaf_index = 29!
    let mut restarted_store =
        FileSafetyStore::open_without_dir_sync_for_dev(&path).expect("reopen");
    let durable = restarted_store
        .load_pq(&key_id)
        .expect("load")
        .expect("record present");
    assert_eq!(durable.leaf_state.next_leaf_index, 29);
    let mut restarted_lms = LmsSecretState::from_seed_at(
        &seed,
        id,
        LmsParamSet::H5_W4,
        durable.leaf_state.next_leaf_index,
    )
    .expect("reload lms");

    // Consume remaining 3 leaves (29, 30, 31).
    for offset in 0u32..3 {
        let info = FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(20 + offset, 120 + offset * 2, offset as u8)),
            lock: Some(make_block_ref(19 + offset, 118 + offset * 2, offset as u8)),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        let leaf = restarted_store
            .reserve_pq_leaf_before_vote(&key_id, &info, 32)
            .expect("reserve tail leaf");
        assert_eq!(leaf, 29 + u64::from(offset));
        assert!(signed_leaves.insert(leaf), "ZERO leaf reuse allowed!");
        let sig = restarted_lms
            .sign_at_leaf(leaf, b"post-crash-vote")
            .expect("sign post-crash");
        assert!(
            antelope_crypto::lms_verify(&restarted_lms.public_key(), b"post-crash-vote", &sig)
                .unwrap()
        );
    }

    assert_eq!(restarted_store.leaves_remaining(&key_id), Some((0, 32)));
    assert_eq!(
        restarted_store
            .load_pq(&key_id)
            .unwrap()
            .unwrap()
            .leaf_state
            .alert_level(),
        PqLeafAlertLevel::Exhausted
    );

    // 33rd reservation MUST fail closed with LeafExhausted!
    let extra_info = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(30, 140, 9)),
        lock: Some(make_block_ref(29, 138, 9)),
        other_branch_latest_time: BlockSlot::ZERO,
    };
    assert!(matches!(
        restarted_store.reserve_pq_leaf_before_vote(&key_id, &extra_info, 32),
        Err(SafetyStoreError::LeafExhausted {
            next_leaf_index: 32,
            max_leaves: 32
        })
    ));

    // Also verify CrashablePqSafetyStore mid-write crash preserves durable state untouched!
    let mut crash_store = CrashablePqSafetyStore::new();
    let fsi0 = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(1, 10, 1)),
        lock: Some(make_block_ref(1, 10, 1)),
        other_branch_latest_time: BlockSlot::ZERO,
    };
    assert_eq!(
        crash_store
            .reserve_pq_leaf_before_vote(&key_id, &fsi0, 32)
            .unwrap(),
        0
    );
    crash_store.inject_next_crash();
    let fsi1 = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(2, 12, 2)),
        lock: Some(make_block_ref(1, 10, 1)),
        other_branch_latest_time: BlockSlot::ZERO,
    };
    assert!(matches!(
        crash_store.reserve_pq_leaf_before_vote(&key_id, &fsi1, 32),
        Err(SafetyStoreError::Io(_))
    ));
    assert_eq!(crash_store.leaves_remaining(&key_id), Some((31, 32)));
    let jumped_after_crash = crash_store.apply_crash_jump_stride(&key_id, 4).unwrap();
    assert_eq!(jumped_after_crash.next_leaf_index, 5);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn verify_pq_qc_bls_to_mldsa_bls_to_lms_hss_and_pq_to_pq_dedup() {
    let block_id = Checksum256([0x44u8; 32]);
    let digest = Checksum256([0x77u8; 32]);

    // 1. Active BLS12-381 -> Pending ML-DSA-87 dual-policy strong QC.
    let (bls_pol, bls_sks) = make_bls_set(5, 1, 4, 1);
    let active_bls = Arc::new(PqFinalizerPolicy::from_bls_policy(&bls_pol));
    let (mldsa_pol_raw, mldsa_sks) = make_mldsa_policy(5, 2, 4, 2);
    let pending_mldsa = Arc::new(mldsa_pol_raw);

    assert!(active_bls.is_pure_bls());
    assert!(!active_bls.is_post_quantum());
    assert!(pending_mldsa.is_post_quantum());
    assert!(
        pending_mldsa
            .schemes()
            .contains(&FinalizerKeyScheme::MlDsa87)
    );

    let mut agg = AggregatingPqQc::new(
        digest,
        Arc::clone(&active_bls),
        Some(Arc::clone(&pending_mldsa)),
    )
    .expect("agg");
    for i in 0..4 {
        let bls_sig = pq_sign_vote_bls(&bls_sks[i], &digest, true).unwrap();
        let outcome = agg
            .ingest_vote(&PqVoteMessage {
                block_id,
                strong: true,
                key_hint: active_bls.finalizers[i].key_hint(),
                signature: bls_sig,
            })
            .unwrap();
        assert!(matches!(outcome, VoteIngestOutcome::Accepted { .. }));
    }
    assert!(!agg.is_quorum_met(), "pending ML-DSA-87 has not voted yet");

    for i in 0..4 {
        let pq_sig = pq_sign_vote_mldsa(&mldsa_sks[i], &digest, true).unwrap();
        let outcome = agg
            .ingest_vote(&PqVoteMessage {
                block_id,
                strong: true,
                key_hint: pending_mldsa.finalizers[i].key_hint(),
                signature: pq_sig,
            })
            .unwrap();
        assert!(matches!(outcome, VoteIngestOutcome::Accepted { .. }));
    }
    assert!(agg.is_strong_met());
    let dual_qc = agg.extract_best_pq_qc(100).unwrap().expect("dual PqQc");
    assert!(dual_qc.is_strong());
    assert!(dual_qc.active_policy_sig.bls_aggregate_sig.is_some());
    assert!(
        dual_qc
            .pending_policy_sig
            .as_ref()
            .unwrap()
            .bls_aggregate_sig
            .is_none()
    );
    assert_eq!(dual_qc.unique_signature_count(), 4);

    verify_pq_qc(&dual_qc, &active_bls, Some(&pending_mldsa), &digest)
        .expect("valid BLS -> ML-DSA-87 dual PqQc");

    // Tamper 1 bit of an ML-DSA-87 signature -> MUST fail closed!
    let mut tampered = dual_qc.clone();
    if let PqQcVoteSignature::MlDsa87(ref mut bytes) = tampered.signatures[0].signature {
        bytes[100] ^= 0x80;
    }
    assert!(matches!(
        verify_pq_qc(&tampered, &active_bls, Some(&pending_mldsa), &digest),
        Err(FinalityError::InvalidQcSignature { block_num: 100 })
    ));

    // Wrong digest -> MUST fail closed!
    assert!(
        verify_pq_qc(
            &dual_qc,
            &active_bls,
            Some(&pending_mldsa),
            &Checksum256([0x99u8; 32])
        )
        .is_err()
    );

    // 2. Active BLS12-381 -> Pending mixed LMS (56B) + 2-level HSS (60B) dual-policy strong QC!
    let (mut lms_pol_raw, mut lms_sks) = make_lms_policy(3, 3, 3, 3);
    let hss_seed = sha256(b"HSS_FINALIZER_TEST").0;
    let mut hss_id = [0u8; 16];
    hss_id.copy_from_slice(&sha256(b"HSS_ID_TEST").0[..16]);
    let mut hss_sk =
        HssSecretState::from_seed(&hss_seed, hss_id, LmsParamSet::H5_W4, LmsParamSet::H5_W4)
            .expect("hss");
    lms_pol_raw.finalizers.push(PqFinalizerAuthority {
        description: "hss-fin-3".into(),
        weight: 1,
        public_key: WireFinalizerPublicKey::LmsHss(hss_sk.public_key().to_bytes().to_vec()),
    });
    let pending_lms_hss = Arc::new(lms_pol_raw);
    assert!(pending_lms_hss.validate().is_ok());

    let mut agg_lms = AggregatingPqQc::new(
        digest,
        Arc::clone(&active_bls),
        Some(Arc::clone(&pending_lms_hss)),
    )
    .expect("agg lms");
    for i in 0..4 {
        let bls_sig = pq_sign_vote_bls(&bls_sks[i], &digest, true).unwrap();
        agg_lms
            .ingest_vote(&PqVoteMessage {
                block_id,
                strong: true,
                key_hint: active_bls.finalizers[i].key_hint(),
                signature: bls_sig,
            })
            .unwrap();
    }
    for i in 0..2 {
        let sig = pq_sign_vote_lms(&mut lms_sks[i], &digest, true).unwrap();
        agg_lms
            .ingest_vote(&PqVoteMessage {
                block_id,
                strong: true,
                key_hint: pending_lms_hss.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let hss_sig = pq_sign_vote_hss(&mut hss_sk, &digest, true).unwrap();
    agg_lms
        .ingest_vote(&PqVoteMessage {
            block_id,
            strong: true,
            key_hint: pending_lms_hss.finalizers[3].key_hint(),
            signature: hss_sig,
        })
        .unwrap();
    let lms_hss_qc = agg_lms
        .extract_best_pq_qc(101)
        .unwrap()
        .expect("lms+hss qc");
    verify_pq_qc(&lms_hss_qc, &active_bls, Some(&pending_lms_hss), &digest)
        .expect("valid BLS -> LMS + 2-level HSS dual PqQc");

    // 3. PQ-to-PQ rotation with overlapping voters MUST deduplicate signatures in `PqQc::signatures`!
    let new_mldsa = MlDsaSecretKey::generate_from_seed(&sha256(b"NEW_MLDSA_FIN").0);
    let mut rotated_fins = pending_mldsa.finalizers[0..4].to_vec();
    rotated_fins.push(PqFinalizerAuthority {
        description: "mldsa-rotated-4".into(),
        weight: 1,
        public_key: WireFinalizerPublicKey::MlDsa87(Box::new(*new_mldsa.public_key().as_bytes())),
    });
    let next_mldsa = Arc::new(PqFinalizerPolicy {
        generation: 3,
        threshold: 4,
        finalizers: rotated_fins,
    });
    let mut agg_dedup = AggregatingPqQc::new(
        digest,
        Arc::clone(&pending_mldsa),
        Some(Arc::clone(&next_mldsa)),
    )
    .expect("agg dedup");
    // 4 overlapping voters sign ONCE and satisfy BOTH active and pending policies!
    for i in 0..4 {
        let sig = pq_sign_vote_mldsa(&mldsa_sks[i], &digest, true).unwrap();
        agg_dedup
            .ingest_vote(&PqVoteMessage {
                block_id,
                strong: true,
                key_hint: pending_mldsa.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let dedup_qc = agg_dedup
        .extract_best_pq_qc(102)
        .unwrap()
        .expect("dedup qc");
    assert_eq!(
        dedup_qc.unique_signature_count(),
        4,
        "4 dual voters across active+pending MUST occupy only 4 deduplicated slots, not 8!"
    );
    assert_eq!(dedup_qc.active_policy_sig.signature_indices.len(), 4);
    assert_eq!(
        dedup_qc
            .pending_policy_sig
            .as_ref()
            .unwrap()
            .signature_indices
            .len(),
        4
    );
    verify_pq_qc(&dedup_qc, &pending_mldsa, Some(&next_mldsa), &digest)
        .expect("deduplicated PQ -> PQ dual PqQc verifies cleanly");
}

#[test]
fn verify_pq_qc_enforces_sb01_validation_order_and_sb02_weak_boundary() {
    let digest = Checksum256([0x55u8; 32]);
    let (mldsa_pol, mldsa_sks) = make_mldsa_policy(5, 10, 4, 2);
    let active = Arc::new(mldsa_pol.clone());

    // Build a valid dual PQ->PQ QC first, then mutate to test SB-01 failure modes!
    let mut pending_raw = mldsa_pol;
    pending_raw.generation = 3;
    let pending = Arc::new(pending_raw);

    let mut agg =
        AggregatingPqQc::new(digest, Arc::clone(&active), Some(Arc::clone(&pending))).expect("agg");
    for i in 0..4 {
        let sig = pq_sign_vote_mldsa(&mldsa_sks[i], &digest, true).unwrap();
        agg.ingest_vote(&PqVoteMessage {
            block_id: Checksum256([0x12u8; 32]),
            strong: true,
            key_hint: active.finalizers[i].key_hint(),
            signature: sig,
        })
        .unwrap();
    }
    let valid_qc = agg.extract_best_pq_qc(50).unwrap().unwrap();

    // SB-01a: Undersized pending bitset MUST fail before dual-voter check (zero panic!).
    let mut bad_pending_len = valid_qc.clone();
    bad_pending_len
        .pending_policy_sig
        .as_mut()
        .unwrap()
        .strong_votes = Some(DynamicBitset::new(2));
    assert!(matches!(
        verify_pq_qc(&bad_pending_len, &active, Some(&pending), &digest),
        Err(FinalityError::InvalidQc { block_num: 50, .. })
    ));

    // SB-01b: Dual-voter votes strong in active and weak in pending -> DualPolicyMismatch!
    let mut mismatch = valid_qc.clone();
    let mut p_strong = DynamicBitset::new(5);
    let mut p_weak = DynamicBitset::new(5);
    p_strong.set(0, true);
    p_strong.set(1, true);
    p_strong.set(2, true);
    p_weak.set(3, true);
    let ps = mismatch.pending_policy_sig.as_mut().unwrap();
    ps.strong_votes = Some(p_strong);
    ps.weak_votes = Some(p_weak);
    assert!(matches!(
        verify_pq_qc(&mismatch, &active, Some(&pending), &digest),
        Err(FinalityError::DualPolicyMismatch { block_num: 50 })
    ));

    // SB-01c: Unreferenced junk signature entry in `PqQc::signatures` -> InvalidQc!
    let mut junk = valid_qc;
    let extra_sig = pq_sign_vote_mldsa(&mldsa_sks[4], &digest, true).unwrap();
    junk.signatures.push(PqQcSignatureEntry {
        key_hint: active.finalizers[4].key_hint(),
        signature: extra_sig,
    });
    assert!(matches!(
        verify_pq_qc(&junk, &active, Some(&pending), &digest),
        Err(FinalityError::InvalidQc { block_num: 50, .. })
    ));

    // SB-02a: 40-bit weights (exceeding u32::MAX!) MUST accumulate in checked u64 without truncation!
    let big_w = u64::from(u32::MAX) + 100;
    let mut big_fins = Vec::new();
    for i in 0..3 {
        let sk =
            MlDsaSecretKey::generate_from_seed(&sha256(&[b"BIG_W".as_slice(), &[i]].concat()).0);
        big_fins.push(PqFinalizerAuthority {
            description: format!("big-{i}"),
            weight: big_w,
            public_key: WireFinalizerPublicKey::MlDsa87(Box::new(*sk.public_key().as_bytes())),
        });
    }
    let big_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: big_w * 2,
        finalizers: big_fins,
    };
    let thresholds = big_policy.validate().expect("valid 40-bit policy");
    assert_eq!(thresholds.total_weight, big_w * 3);
    assert_eq!(thresholds.max_weak_sum_before_weak_final, big_w);

    // Overflowing u64 sum MUST fail closed with WeightOverflow!
    let mut ovf_policy = big_policy.clone();
    ovf_policy.finalizers[0].weight = u64::MAX;
    assert_eq!(ovf_policy.validate(), Err(QuorumError::WeightOverflow));

    // SB-02b: Exact boundary `weak_sum == W - T` (6 for W=21, T=15) MUST stay WeakAchieved and
    // STILL reach Strong when the remaining 15 strong votes arrive!
    let (pol21, sks21) = make_mldsa_policy(21, 99, 15, 1);
    let pol21 = Arc::new(pol21);
    let mut agg21 = PqQcPolicyAggregator::new(Arc::clone(&pol21)).expect("agg21");
    // 6 weak votes (== W - T) + 9 strong votes -> combined = 15 >= T -> WeakAchieved (NOT WeakFinal!).
    for (i, sk) in sks21.iter().enumerate().take(6) {
        let sig = pq_sign_vote_mldsa(sk, &digest, false).unwrap();
        assert_eq!(
            agg21.add_vote(i, false, sig).unwrap(),
            VoteAggregateOutcome::Accepted
        );
    }
    assert_eq!(agg21.weak_sum(), 6);
    assert_eq!(
        agg21.state(),
        QcAggregatorState::Unrestricted,
        "weak_sum == W - T MUST NOT enter Restricted!"
    );
    for (i, sk) in sks21.iter().enumerate().take(15).skip(6) {
        let sig = pq_sign_vote_mldsa(sk, &digest, true).unwrap();
        agg21.add_vote(i, true, sig).unwrap();
    }
    assert_eq!(agg21.state(), QcAggregatorState::WeakAchieved);
    // Now remaining 6 strong votes arrive (total strong = 15 >= T) -> upgrades cleanly to Strong!
    for (i, sk) in sks21.iter().enumerate().take(21).skip(15) {
        let sig = pq_sign_vote_mldsa(sk, &digest, true).unwrap();
        agg21.add_vote(i, true, sig).unwrap();
    }
    assert_eq!(agg21.state(), QcAggregatorState::Strong);

    // Conversely, 7 weak votes (> W - T = 6) MUST lock into Restricted -> WeakFinal!
    let mut agg21_halt = PqQcPolicyAggregator::new(Arc::clone(&pol21)).expect("agg21_halt");
    for (i, sk) in sks21.iter().enumerate().take(7) {
        let sig = pq_sign_vote_mldsa(sk, &digest, false).unwrap();
        agg21_halt.add_vote(i, false, sig).unwrap();
    }
    assert_eq!(agg21_halt.state(), QcAggregatorState::Restricted);
    for (i, sk) in sks21.iter().enumerate().take(15).skip(7) {
        let sig = pq_sign_vote_mldsa(sk, &digest, true).unwrap();
        agg21_halt.add_vote(i, true, sig).unwrap();
    }
    assert_eq!(agg21_halt.state(), QcAggregatorState::WeakFinal);
    let weak_msg = savanna_weak_digest(&digest);
    assert_eq!(weak_msg.len(), 36);
}

fn sign_dual_or_single_qc(
    state: &PqFinalityState,
    bls_sks: &[[u8; 32]],
    mldsa_sks: Option<&[MlDsaSecretKey]>,
    lms_sks: Option<&mut [LmsSecretState]>,
    withhold_pending: bool,
) -> PqQc {
    let head = state.head_ref().clone();
    let active = Arc::clone(state.active_policy());
    let pending = state.pending_policy().map(|(_, p)| Arc::clone(p));
    let mut agg = AggregatingPqQc::new(head.finality_digest, Arc::clone(&active), pending.clone())
        .expect("agg");

    let mut lms_opt = lms_sks;
    let vote_leg = |pol: &PqFinalizerPolicy,
                    count: usize,
                    agg: &mut AggregatingPqQc,
                    lms_slot: &mut Option<&mut [LmsSecretState]>| {
        if pol.is_pure_bls() {
            for (i, sk) in bls_sks.iter().enumerate().take(count) {
                let sig = pq_sign_vote_bls(sk, &head.finality_digest, true).unwrap();
                agg.ingest_vote(&PqVoteMessage {
                    block_id: head.block_id,
                    strong: true,
                    key_hint: pol.finalizers[i].key_hint(),
                    signature: sig,
                })
                .unwrap();
            }
        } else if let Some(sks) = mldsa_sks {
            for (i, sk) in sks.iter().enumerate().take(count) {
                let sig = pq_sign_vote_mldsa(sk, &head.finality_digest, true).unwrap();
                agg.ingest_vote(&PqVoteMessage {
                    block_id: head.block_id,
                    strong: true,
                    key_hint: pol.finalizers[i].key_hint(),
                    signature: sig,
                })
                .unwrap();
            }
        } else if let Some(sks) = lms_slot.as_mut() {
            for (i, sk) in sks.iter_mut().enumerate().take(count) {
                let sig = pq_sign_vote_lms(sk, &head.finality_digest, true).unwrap();
                agg.ingest_vote(&PqVoteMessage {
                    block_id: head.block_id,
                    strong: true,
                    key_hint: pol.finalizers[i].key_hint(),
                    signature: sig,
                })
                .unwrap();
            }
        }
    };

    vote_leg(&active, active.finalizers.len(), &mut agg, &mut lms_opt);
    if let Some(ref pend) = pending {
        let cnt = if withhold_pending {
            (pend.threshold as usize) - 1
        } else {
            pend.finalizers.len()
        };
        vote_leg(pend, cnt, &mut agg, &mut lms_opt);
    }

    if withhold_pending && pending.is_some() {
        assert!(agg.extract_best_pq_qc(head.block_num).unwrap().is_none());
        agg.extract_active_only_pq_qc(head.block_num)
            .unwrap()
            .expect("active-only BLS fallback QC")
    } else {
        agg.extract_best_pq_qc(head.block_num)
            .unwrap()
            .expect("full PqQc")
    }
}

#[test]
fn pq_finality_state_live_bls_to_mldsa_and_bls_to_lms_hot_swap_zero_pause() {
    // Part A: Live BLS -> ML-DSA-87 hot-swap with zero finality pause.
    let (bls_pol, bls_sks) = make_bls_set(5, 20, 4, 1);
    let (mldsa_pol, mldsa_sks) = make_mldsa_policy(5, 21, 4, 2);

    let g1 = make_block_ref(1, 100, 1);
    let mut state =
        PqFinalityState::from_bls_genesis(g1.block_id, g1.timestamp, g1.finality_digest, &bls_pol)
            .unwrap();

    // Block 2: propose ML-DSA-87 gen 2.
    let b2 = make_block_ref(2, 102, 2);
    let o2 = state
        .apply_block(
            b2.block_id,
            b2.timestamp,
            b2.finality_digest,
            None,
            Some(mldsa_pol.clone()),
        )
        .unwrap();
    assert_eq!(o2.active_policy_generation, 1);
    assert_eq!(o2.pending_policy_generation, 0);

    // Block 3: strong BLS QC for block 2 -> LIB still 1.
    let qc2 = sign_dual_or_single_qc(&state, &bls_sks, Some(&mldsa_sks), None, false);
    let b3 = make_block_ref(3, 104, 3);
    let o3 = state
        .apply_block(
            b3.block_id,
            b3.timestamp,
            b3.finality_digest,
            Some(&qc2),
            None,
        )
        .unwrap();
    assert!(o3.qc_verified);
    assert_eq!(o3.new_lib, 1);

    // Block 4: strong BLS QC for block 3 -> LIB advances to 2 -> ML-DSA-87 gen 2 stages as pending!
    let qc3 = sign_dual_or_single_qc(&state, &bls_sks, Some(&mldsa_sks), None, false);
    let b4 = make_block_ref(4, 106, 4);
    let o4 = state
        .apply_block(
            b4.block_id,
            b4.timestamp,
            b4.finality_digest,
            Some(&qc3),
            None,
        )
        .unwrap();
    assert_eq!(o4.new_lib, 2);
    assert_eq!(o4.pending_policy_generation, 2);
    assert_eq!(state.consecutive_strong_dual_qcs(), 0);

    // Block 5: 1st consecutive strong dual-policy QC (for block 4) -> LIB advances to 3, NOT yet promoted!
    let qc4 = sign_dual_or_single_qc(&state, &bls_sks, Some(&mldsa_sks), None, false);
    let b5 = make_block_ref(5, 108, 5);
    let o5 = state
        .apply_block(
            b5.block_id,
            b5.timestamp,
            b5.finality_digest,
            Some(&qc4),
            None,
        )
        .unwrap();
    assert!(o5.dual_policy_qc_verified);
    assert!(!o5.policy_promoted);
    assert_eq!(o5.new_lib, 3);
    assert_eq!(state.consecutive_strong_dual_qcs(), 1);

    // Block 6: 2nd consecutive strong dual-policy QC (for block 5) -> LIB advances to 4 AND ML-DSA-87 PROMOTES ATOMICALLY!
    let qc5 = sign_dual_or_single_qc(&state, &bls_sks, Some(&mldsa_sks), None, false);
    let b6 = make_block_ref(6, 110, 6);
    let o6 = state
        .apply_block(
            b6.block_id,
            b6.timestamp,
            b6.finality_digest,
            Some(&qc5),
            None,
        )
        .unwrap();
    assert!(o6.dual_policy_qc_verified);
    assert!(o6.policy_promoted);
    assert_eq!(o6.active_policy_generation, 2);
    assert_eq!(o6.pending_policy_generation, 0);
    assert_eq!(o6.new_lib, 4);
    assert_eq!(state.promotions_completed(), 1);
    assert!(state.active_policy().is_post_quantum());

    // Block 7: pure ML-DSA-87 QC for block 6 -> LIB advances to 5 with zero pause!
    let qc6 = sign_dual_or_single_qc(&state, &bls_sks, Some(&mldsa_sks), None, false);
    assert!(qc6.active_policy_sig.bls_aggregate_sig.is_none());
    let b7 = make_block_ref(7, 112, 7);
    let o7 = state
        .apply_block(
            b7.block_id,
            b7.timestamp,
            b7.finality_digest,
            Some(&qc6),
            None,
        )
        .unwrap();
    assert!(o7.qc_verified);
    assert!(!o7.dual_policy_qc_verified);
    assert_eq!(o7.new_lib, 5);

    // Part B: Live BLS -> stateful LMS hot-swap with zero finality pause.
    let (lms_pol, mut lms_sks) = make_lms_policy(5, 22, 4, 2);
    let mut lms_state =
        PqFinalityState::from_bls_genesis(g1.block_id, g1.timestamp, g1.finality_digest, &bls_pol)
            .unwrap();
    lms_state.stage_pending_policy(lms_pol).unwrap();
    let mut prev_lib = 1u32;
    for bn in 2u32..=6 {
        let qc = sign_dual_or_single_qc(&lms_state, &bls_sks, None, Some(&mut lms_sks), false);
        let br = make_block_ref(bn, 100 + bn * 2, bn as u8);
        let out = lms_state
            .apply_block(
                br.block_id,
                br.timestamp,
                br.finality_digest,
                Some(&qc),
                None,
            )
            .unwrap();
        assert!(out.new_lib >= prev_lib);
        prev_lib = out.new_lib;
    }
    assert_eq!(lms_state.promotions_completed(), 1);
    assert_eq!(lms_state.active_policy().generation, 2);
    assert!(
        lms_state
            .active_policy()
            .schemes()
            .contains(&FinalizerKeyScheme::LmsHss)
    );
    assert!(prev_lib >= 4);
}

#[test]
fn pq_finality_state_aborted_cutover_keeps_active_bls_live_and_recovers() {
    let (bls_pol, bls_sks) = make_bls_set(5, 30, 4, 1);
    let (broken_pq, broken_sks) = make_mldsa_policy(5, 31, 4, 2);
    let (healthy_pq, healthy_sks) = make_mldsa_policy(5, 32, 4, 3);

    let g1 = make_block_ref(1, 100, 1);
    let mut state =
        PqFinalityState::from_bls_genesis(g1.block_id, g1.timestamp, g1.finality_digest, &bls_pol)
            .unwrap();
    state.stage_pending_policy(broken_pq).unwrap();

    // For 3 consecutive blocks, pending PQ lacks quorum (only 3/5 < 4), while active BLS keeps
    // finalizing blocks uninterrupted via active-only fallback!
    for bn in 2u32..=4 {
        let fallback_qc = sign_dual_or_single_qc(&state, &bls_sks, Some(&broken_sks), None, true);
        assert!(fallback_qc.pending_policy_sig.is_none());
        let br = make_block_ref(bn, 100 + bn * 2, bn as u8);
        let out = state
            .apply_block(
                br.block_id,
                br.timestamp,
                br.finality_digest,
                Some(&fallback_qc),
                None,
            )
            .unwrap();
        assert!(out.active_only_fallback_used);
        assert!(!out.policy_promoted);
        assert_eq!(out.active_policy_generation, 1);
    }
    assert_eq!(
        state.last_final_block_num(),
        2,
        "active BLS finality kept advancing uninterrupted!"
    );
    assert_eq!(state.promotions_completed(), 0);

    // Operator supersedes stalled gen 2 with healthy gen 3 and completes the hot-swap!
    state.supersede_pending_policy(healthy_pq).unwrap();
    assert_eq!(state.aborted_cutovers(), 1);

    for bn in 5u32..=7 {
        let qc = sign_dual_or_single_qc(&state, &bls_sks, Some(&healthy_sks), None, false);
        let br = make_block_ref(bn, 100 + bn * 2, bn as u8);
        let _ = state
            .apply_block(
                br.block_id,
                br.timestamp,
                br.finality_digest,
                Some(&qc),
                None,
            )
            .unwrap();
    }
    assert_eq!(state.promotions_completed(), 1);
    assert_eq!(state.active_policy().generation, 3);
    assert!(state.last_final_block_num() >= 5);
}

#[test]
fn pq_dst_21_finalizer_bls_to_mldsa_and_bls_to_lms_and_aborted_cutover() {
    // 1. 21-finalizer (W=21, T=15) BLS -> ML-DSA-87 DST + determinism check.
    let cfg_mldsa = PqDstConfig::default_21_mldsa(0x2026_0001);
    let out_mldsa = run_pq_dst_simulation(&cfg_mldsa);
    let out_mldsa_repeat = run_pq_dst_simulation(&cfg_mldsa);
    assert_eq!(
        out_mldsa, out_mldsa_repeat,
        "PQ DST MUST be 100% deterministic"
    );
    assert!(out_mldsa.safety_violations.is_empty());
    assert_eq!(out_mldsa.leaf_reuse_violations, 0);
    assert_eq!(out_mldsa.policy_promotions, 1);
    assert_eq!(out_mldsa.final_active_policy_generation, 2);
    assert!(out_mldsa.bls_qcs_verified > 0);
    assert!(out_mldsa.dual_policy_qcs_verified >= 2);
    assert!(out_mldsa.pure_pq_qcs_verified > 0);
    assert!(out_mldsa.equivocations_rejected > 0);
    assert!(out_mldsa.malformed_qcs_rejected > 0);
    assert!(out_mldsa.max_finalized_block_num >= 10);

    // 2. 21-finalizer (W=21, T=15) BLS -> stateful LMS DST with SB-04 crash-restart + jump stride!
    let cfg_lms = PqDstConfig::default_21_lms(0x2026_0002);
    let out_lms = run_pq_dst_simulation(&cfg_lms);
    assert!(out_lms.safety_violations.is_empty());
    assert_eq!(
        out_lms.leaf_reuse_violations, 0,
        "SB-04 safety.dat v2 MUST guarantee ZERO LMS leaf reuse across crashes & restarts!"
    );
    assert_eq!(out_lms.policy_promotions, 1);
    assert_eq!(out_lms.final_active_policy_generation, 2);
    assert!(out_lms.dual_policy_qcs_verified >= 2);
    assert!(out_lms.pure_pq_qcs_verified > 0);
    assert!(out_lms.crashes_injected > 0);
    assert_eq!(out_lms.crashes_injected, out_lms.restarts_completed);
    assert!(out_lms.equivocations_rejected > 0);
    assert!(out_lms.malformed_qcs_rejected > 0);

    // 3. 21-finalizer aborted-cutover safety drill (pending PQ stalls -> BLS stays live -> gen 3 recovers).
    let cfg_abort = PqDstConfig::aborted_cutover_21(0x2026_0003, PqDstScheme::MlDsa87);
    let out_abort = run_pq_dst_simulation(&cfg_abort);
    assert!(out_abort.safety_violations.is_empty());
    assert_eq!(out_abort.leaf_reuse_violations, 0);
    assert_eq!(out_abort.aborted_cutovers, 1);
    assert!(out_abort.active_only_fallbacks >= 3);
    assert_eq!(out_abort.policy_promotions, 1);
    assert_eq!(out_abort.final_active_policy_generation, 3);
    assert!(out_abort.max_finalized_block_num >= 14);
}

fn sign_dual_qc_for_block(
    state: &PqFinalityState,
    target_block_num: u32,
    target_block_id: Checksum256,
    bls_sks: &[[u8; 32]],
    mldsa_sks: &[MlDsaSecretKey],
) -> PqQc {
    let resolved = state
        .policies_for_block(target_block_num)
        .expect("resolve policies for target block");
    let mut agg = AggregatingPqQc::new(
        resolved.finality_digest,
        Arc::clone(&resolved.active_policy),
        resolved.pending_policy.clone(),
    )
    .expect("agg");
    for (i, sk) in bls_sks.iter().enumerate() {
        let sig = pq_sign_vote_bls(sk, &resolved.finality_digest, true).unwrap();
        agg.ingest_vote(&PqVoteMessage {
            block_id: target_block_id,
            strong: true,
            key_hint: resolved.active_policy.finalizers[i].key_hint(),
            signature: sig,
        })
        .unwrap();
    }
    if let Some(ref pend) = resolved.pending_policy {
        for (i, sk) in mldsa_sks.iter().enumerate() {
            let sig = pq_sign_vote_mldsa(sk, &resolved.finality_digest, true).unwrap();
            agg.ingest_vote(&PqVoteMessage {
                block_id: target_block_id,
                strong: true,
                key_hint: pend.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
        }
    }
    agg.extract_best_pq_qc(target_block_num)
        .unwrap()
        .expect("dual strong PqQc")
}

#[test]
fn pq_finality_state_apply_block_is_atomic_on_error_and_blocks_premature_post_fallback_promotion() {
    let (bls_pol, bls_sks) = make_bls_set(5, 40, 4, 1);
    let (pq_pol, pq_sks) = make_mldsa_policy(5, 41, 4, 2);

    let g1 = make_block_ref(1, 100, 1);
    let mut state =
        PqFinalityState::from_bls_genesis(g1.block_id, g1.timestamp, g1.finality_digest, &bls_pol)
            .unwrap();
    state.stage_pending_policy(pq_pol.clone()).unwrap();

    // 1. Advance blocks 2..=4 with active-only BLS fallbacks so `new_lib == 2 >= pending_start_bn (1)`.
    let mut refs = vec![g1];
    for bn in 2u32..=4 {
        let fallback_qc = sign_dual_or_single_qc(&state, &bls_sks, Some(&pq_sks), None, true);
        let br = make_block_ref(bn, 100 + bn * 2, bn as u8);
        let out = state
            .apply_block(
                br.block_id,
                br.timestamp,
                br.finality_digest,
                Some(&fallback_qc),
                None,
            )
            .unwrap();
        assert!(out.active_only_fallback_used);
        assert!(!out.policy_promoted);
        refs.push(br);
    }
    assert_eq!(state.last_final_block_num(), 2);

    // 2. Atomicity on `Err`: valid dual QC paired with an invalid `new_policy_proposal` (stale gen)
    //    MUST fail without mutating ANY field of `state` (`core`, `head_ref`, streaks, policies).
    let snapshot_before = state.clone();
    let b5_try = make_block_ref(5, 110, 5);
    let valid_dual_qc_4 = sign_dual_qc_for_block(&state, 4, refs[3].block_id, &bls_sks, &pq_sks);
    let err = state
        .apply_block(
            b5_try.block_id,
            b5_try.timestamp,
            b5_try.finality_digest,
            Some(&valid_dual_qc_4),
            Some(pq_pol.clone()), // generation 2 <= current 2 -> InvalidPolicy!
        )
        .expect_err("stale new_policy_proposal MUST fail");
    assert!(matches!(err, FinalityError::InvalidPolicy { .. }));
    assert_eq!(
        state, snapshot_before,
        "failed apply_block MUST leave PqFinalityState 100% unmodified"
    );

    // 3. Premature post-fallback promotion guard:
    //    Block 5 carries NO QC -> its QC claim remains block 3 (NOT block 4!).
    let b5 = make_block_ref(5, 110, 5);
    let o5 = state
        .apply_block(b5.block_id, b5.timestamp, b5.finality_digest, None, None)
        .unwrap();
    assert!(!o5.policy_promoted);
    assert_eq!(o5.new_lib, 2);
    refs.push(b5.clone());

    //    Block 6 carries 1st dual-strong QC targeting block 4 (`new_lib = 3`, `streak = 1`, `start = 4`).
    let b6 = make_block_ref(6, 112, 6);
    let o6 = state
        .apply_block(
            b6.block_id,
            b6.timestamp,
            b6.finality_digest,
            Some(&valid_dual_qc_4),
            None,
        )
        .unwrap();
    assert!(o6.dual_policy_qc_verified);
    assert!(!o6.policy_promoted);
    assert_eq!(o6.new_lib, 3);
    assert_eq!(state.consecutive_strong_dual_qcs(), 1);
    refs.push(b6.clone());

    //    Block 7 carries 2nd dual-strong QC targeting block 5, which does NOT link to block 4
    //    (block 5 claimed block 3, so `new_lib` remains `3 < streak_start = 4`!).
    //    Even though `new_lib (3) >= pending_start_bn (1)` AND `consecutive_strong_dual_qcs == 2`,
    //    promotion MUST be blocked until `new_lib >= 4`!
    let dual_qc_5 = sign_dual_qc_for_block(&state, 5, b5.block_id, &bls_sks, &pq_sks);
    let b7 = make_block_ref(7, 114, 7);
    let o7 = state
        .apply_block(
            b7.block_id,
            b7.timestamp,
            b7.finality_digest,
            Some(&dual_qc_5),
            None,
        )
        .unwrap();
    assert!(o7.dual_policy_qc_verified);
    assert_eq!(o7.new_lib, 3);
    assert_eq!(state.consecutive_strong_dual_qcs(), 2);
    assert!(
        !o7.policy_promoted,
        "unlinked (4, 5) dual QCs MUST NOT promote before block 4 reaches 2-chain finality"
    );
    assert_eq!(state.active_policy().generation, 1);

    //    Block 8 carries dual-strong QC targeting block 6 (which links `6 -> 4` strong -> `new_lib = 4 >= 4`):
    //    NOW block 4 is genuinely 2-chain finalized under dual-policy QCs and promotion commits!
    let dual_qc_6 = sign_dual_qc_for_block(&state, 6, b6.block_id, &bls_sks, &pq_sks);
    let b8 = make_block_ref(8, 116, 8);
    let o8 = state
        .apply_block(
            b8.block_id,
            b8.timestamp,
            b8.finality_digest,
            Some(&dual_qc_6),
            None,
        )
        .unwrap();
    assert!(o8.dual_policy_qc_verified);
    assert_eq!(o8.new_lib, 4);
    assert!(o8.policy_promoted);
    assert_eq!(o8.active_policy_generation, 2);
    assert_eq!(state.promotions_completed(), 1);
}

#[test]
fn crashable_pq_safety_store_matches_production_monotonicity_and_clamp_contract() {
    let mut store = CrashablePqSafetyStore::with_seed(0xC4A5_0099);

    // 1. Initial insert of stateless key with `next_leaf_index > 0` MUST fail closed!
    let stateless_id = PqFinalizerKeyId::from_bytes([0xA1u8; 32]);
    let bad_stateless = PqSafetyRecord {
        safety: FinalizerSafetyInfo::default(),
        leaf_state: PqLeafState {
            next_leaf_index: 1,
            max_leaves: 0,
        },
    };
    assert!(matches!(
        store.persist_pq_before_vote(&stateless_id, &bad_stateless),
        Err(SafetyStoreError::MonotonicityViolation { .. })
    ));
    assert_eq!(store.load_pq(&stateless_id).unwrap(), None);

    // 2. Stateful `apply_crash_jump_stride` clamps at `max_leaves` (matching FileSafetyStore &
    //    InMemorySafetyStore), then rejects further strides/reservations with `LeafExhausted`.
    let lms_id = PqFinalizerKeyId::from_bytes([0xB2u8; 32]);
    let rec = PqSafetyRecord {
        safety: FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(1, 10, 1)),
            lock: None,
            other_branch_latest_time: BlockSlot::ZERO,
        },
        leaf_state: PqLeafState::stateful(1, 4),
    };
    store.persist_pq_before_vote(&lms_id, &rec).unwrap();
    let clamped = store
        .apply_crash_jump_stride(&lms_id, 10)
        .expect("overshooting stride clamps cleanly at max_leaves");
    assert_eq!(clamped, PqLeafState::stateful(4, 4));
    assert_eq!(store.leaves_remaining(&lms_id), Some((0, 4)));

    // Once exhausted at `max_leaves`, subsequent stride and reservation fail closed!
    assert_eq!(
        store.apply_crash_jump_stride(&lms_id, 1),
        Err(SafetyStoreError::LeafExhausted {
            next_leaf_index: 4,
            max_leaves: 4,
        })
    );
    let next_safety = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(2, 12, 2)),
        lock: Some(make_block_ref(1, 10, 1)),
        other_branch_latest_time: BlockSlot::ZERO,
    };
    assert_eq!(
        store.reserve_pq_leaf_before_vote(&lms_id, &next_safety, 4),
        Err(SafetyStoreError::LeafExhausted {
            next_leaf_index: 4,
            max_leaves: 4,
        })
    );
}

#[test]
fn verified_pq_qc_proof_gossip_cache_parallel_verify_and_five_field_tamper_rejection() {
    use antelope_crypto::{FnDsa512SecretKey, MlDsa65SecretKey};
    use antelope_finality::{
        pq_sign_vote_fndsa512, pq_sign_vote_mldsa65, verify_pq_qc_parallel,
        verify_pq_qc_returning_proof, verify_pq_qc_sequential, verify_pq_qc_with_proof,
    };

    // Build a 21-finalizer FN-DSA-512 policy (W=21, T=15) and an alternate ML-DSA-65 policy.
    let mut f512_fins = Vec::new();
    let mut f512_sks = Vec::new();
    for i in 0..21u8 {
        let sk = FnDsa512SecretKey::generate_from_seed(
            &sha256(&[b"F512_FIN".as_slice(), &[i]].concat()).0,
        );
        f512_fins.push(PqFinalizerAuthority {
            description: format!("fndsa512-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed()),
        });
        f512_sks.push(sk);
    }
    let f512_policy = Arc::new(PqFinalizerPolicy {
        generation: 1,
        threshold: 15,
        finalizers: f512_fins,
    });
    assert_eq!(f512_policy.validate().unwrap().threshold, 15);

    let mut m65_fins = Vec::new();
    let mut m65_sks = Vec::new();
    for i in 0..21u8 {
        let sk = MlDsa65SecretKey::generate_from_seed(
            &sha256(&[b"M65_FIN".as_slice(), &[i]].concat()).0,
        );
        m65_fins.push(PqFinalizerAuthority {
            description: format!("mldsa65-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::MlDsa65(sk.public_key().into_boxed()),
        });
        m65_sks.push(sk);
    }
    let m65_policy = Arc::new(PqFinalizerPolicy {
        generation: 2,
        threshold: 15,
        finalizers: m65_fins,
    });
    assert_eq!(m65_policy.validate().unwrap().threshold, 15);

    let b10 = make_block_ref(10, 200, 10);
    let mut agg_local =
        AggregatingPqQc::new(b10.finality_digest, Arc::clone(&f512_policy), None).unwrap();
    let mut agg_peer =
        AggregatingPqQc::new(b10.finality_digest, Arc::clone(&f512_policy), None).unwrap();

    // Producer collects 15 votes; peer only saw 14 of those 15 votes via gossip.
    for (i, sk) in f512_sks.iter().enumerate().take(15) {
        let sig = pq_sign_vote_fndsa512(sk, &b10.finality_digest, true).unwrap();
        let vote = PqVoteMessage {
            block_id: b10.block_id,
            strong: true,
            key_hint: f512_policy.finalizers[i].key_hint(),
            signature: sig,
        };
        agg_local.ingest_vote(&vote).unwrap();
        if i < 14 {
            agg_peer.ingest_vote(&vote).unwrap();
        }
    }

    let (qc, local_proof) = agg_local
        .extract_best_pq_qc_with_proof(10)
        .unwrap()
        .expect("local FN-DSA-512 QC + proof");
    assert_eq!(local_proof.block_num(), 10);
    assert_eq!(local_proof.finality_digest(), b10.finality_digest);

    // Parallel & sequential verification agree and succeed.
    verify_pq_qc_sequential(&qc, &f512_policy, None, &b10.finality_digest).unwrap();
    verify_pq_qc_parallel(&qc, &f512_policy, None, &b10.finality_digest).unwrap();
    verify_pq_qc_with_proof(
        &qc,
        &f512_policy,
        None,
        &b10.finality_digest,
        Some(&local_proof),
    )
    .unwrap();

    // Local aggregator hits 100% gossip cache (0 PQ re-verifies).
    let hit_proof = agg_local
        .try_verify_incoming_pq_qc_from_votes(&qc)
        .unwrap()
        .expect("100% gossip hit");
    assert_eq!(hit_proof, local_proof);

    // Peer with 14/15 cached votes returns None from full-hit check, and partial-cache verifies ONLY 1 sig!
    assert!(
        agg_peer
            .try_verify_incoming_pq_qc_from_votes(&qc)
            .unwrap()
            .is_none()
    );
    let (peer_proof, cache_hits, uncached_verified) =
        agg_peer.verify_incoming_pq_qc_using_cache(&qc).unwrap();
    assert_eq!(cache_hits, 14);
    assert_eq!(uncached_verified, 1);
    assert_eq!(peer_proof, local_proof);

    // Tamper ALL 5 bound fields of VerifiedPqQcProof -> matches MUST return false and
    // verify_pq_qc_with_proof MUST fall back fail-closed!
    // 1. Different block_num:
    let mut wrong_bn_qc = qc.clone();
    wrong_bn_qc.block_num = 11;
    assert!(
        !local_proof
            .matches(&wrong_bn_qc, &f512_policy, None, &b10.finality_digest)
            .unwrap()
    );
    // 2. Different finality_digest:
    let wrong_digest = sha256(b"wrong-digest");
    assert!(
        !local_proof
            .matches(&qc, &f512_policy, None, &wrong_digest)
            .unwrap()
    );
    assert!(
        verify_pq_qc_with_proof(&qc, &f512_policy, None, &wrong_digest, Some(&local_proof))
            .is_err()
    );
    // 3. Different active_policy:
    assert!(
        !local_proof
            .matches(&qc, &m65_policy, None, &b10.finality_digest)
            .unwrap()
    );
    assert!(
        verify_pq_qc_with_proof(
            &qc,
            &m65_policy,
            None,
            &b10.finality_digest,
            Some(&local_proof)
        )
        .is_err()
    );
    // 4. Different pending_policy (Some vs None):
    assert!(
        !local_proof
            .matches(&qc, &f512_policy, Some(&m65_policy), &b10.finality_digest)
            .unwrap()
    );
    assert!(
        verify_pq_qc_with_proof(
            &qc,
            &f512_policy,
            Some(&m65_policy),
            &b10.finality_digest,
            Some(&local_proof)
        )
        .is_err()
    );
    // 5. 1-bit signature tamper inside PqQc:
    let mut tampered_qc = qc.clone();
    if let PqQcVoteSignature::FnDsa512(ref mut bytes) = tampered_qc.signatures[7].signature {
        bytes[100] ^= 0x01;
    }
    assert!(
        !local_proof
            .matches(&tampered_qc, &f512_policy, None, &b10.finality_digest)
            .unwrap()
    );
    assert!(matches!(
        verify_pq_qc_with_proof(
            &tampered_qc,
            &f512_policy,
            None,
            &b10.finality_digest,
            Some(&local_proof)
        ),
        Err(FinalityError::InvalidQcSignature { block_num: 10 })
    ));
    assert!(matches!(
        agg_peer.verify_incoming_pq_qc_using_cache(&tampered_qc),
        Err(FinalityError::InvalidQcSignature { block_num: 10 })
    ));

    // Also verify ML-DSA-65 15-of-21 parallel verification + proof minting!
    let mut agg_m65 =
        AggregatingPqQc::new(b10.finality_digest, Arc::clone(&m65_policy), None).unwrap();
    for (i, sk) in m65_sks.iter().enumerate().take(15) {
        let sig = pq_sign_vote_mldsa65(sk, &b10.finality_digest, true).unwrap();
        agg_m65
            .ingest_vote(&PqVoteMessage {
                block_id: b10.block_id,
                strong: true,
                key_hint: m65_policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let m65_qc = agg_m65.extract_best_pq_qc(10).unwrap().unwrap();
    let m65_proof =
        verify_pq_qc_returning_proof(&m65_qc, &m65_policy, None, &b10.finality_digest).unwrap();
    verify_pq_qc_with_proof(
        &m65_qc,
        &m65_policy,
        None,
        &b10.finality_digest,
        Some(&m65_proof),
    )
    .unwrap();
}

#[test]
fn pq_dst_21_finalizer_bls_to_fndsa512_and_bls_to_mldsa65_hot_swap_zero_violations() {
    let mut f512_cfg = PqDstConfig::default_21_fndsa512(0x512_2026);
    let mut f1024_cfg = PqDstConfig::default_21_fndsa1024(0x1024_2026);
    if cfg!(debug_assertions) {
        // Keep debug builds snappy (<5s) while exercising full 21-finalizer committees in --release.
        f512_cfg.num_finalizers = 7;
        f512_cfg.quorum_threshold = 5;
        f512_cfg.num_byzantine = 1;
        f512_cfg.blocks = 12;
        f1024_cfg.num_finalizers = 5;
        f1024_cfg.quorum_threshold = 4;
        f1024_cfg.num_byzantine = 1;
        f1024_cfg.blocks = 12;
    }
    for (label, cfg) in [
        ("ML-DSA-65", PqDstConfig::default_21_mldsa65(0x65_2026)),
        ("FN-DSA-512", f512_cfg),
        ("FN-DSA-1024", f1024_cfg),
    ] {
        let run1 = run_pq_dst_simulation(&cfg);
        let run2 = run_pq_dst_simulation(&cfg);
        assert_eq!(
            run1, run2,
            "{label} DST simulation must be 100% deterministic"
        );
        assert!(
            run1.safety_violations.is_empty(),
            "{label} DST safety violations: {:?}",
            run1.safety_violations
        );
        assert_eq!(run1.policy_promotions, 1, "{label} must promote BLS -> PQ");
        assert!(run1.dual_policy_qcs_verified >= 2, "{label} dual QCs");
        assert!(run1.pure_pq_qcs_verified >= 2, "{label} pure PQ QCs");
        assert!(
            run1.equivocations_rejected > 0,
            "{label} Byzantine rejections"
        );
        assert!(
            run1.malformed_qcs_rejected > 0,
            "{label} SB-01/SB-02 rejections"
        );
        assert_eq!(run1.final_active_policy_generation, 2);
    }
}

#[test]
fn measure_15_of_21_pq_qc_sequential_parallel_and_gossip_cache_timings() {
    use std::time::Instant;

    use antelope_crypto::{
        FnDsa512SecretKey, FnDsa1024SecretKey, LmotsParam, LmsTreeParam, MlDsa65SecretKey,
        build_single_leaf_lms_proof,
    };
    use antelope_finality::{
        pq_sign_vote_fndsa512, pq_sign_vote_fndsa1024, pq_sign_vote_mldsa65, verify_pq_qc_parallel,
        verify_pq_qc_sequential, verify_pq_qc_with_proof,
    };
    use antelope_primitives::FcEncode;

    let digest = sha256(b"BENCH_15_OF_21_SAVANNA_PQ_QC_FINALITY_DIGEST");
    let block_ref = make_block_ref(500, 5_000, 0x77);
    let iters: u32 = if cfg!(debug_assertions) { 2 } else { 20 };

    let measure_scheme = |label: &str,
                          policy: Arc<PqFinalizerPolicy>,
                          votes: Vec<PqVoteMessage>| {
        let mut agg = AggregatingPqQc::new(digest, Arc::clone(&policy), None).expect("agg");
        for v in &votes {
            agg.ingest_vote(v).expect("ingest vote");
        }
        let (qc, proof) = agg
            .extract_best_pq_qc_with_proof(block_ref.block_num)
            .expect("extract")
            .expect("quorum met");
        let wire_bytes = qc.to_fc_bytes().expect("fc encode PqQc").len();

        // Warmup
        verify_pq_qc_sequential(&qc, &policy, None, &digest).unwrap();
        verify_pq_qc_parallel(&qc, &policy, None, &digest).unwrap();

        let t_seq = Instant::now();
        for _ in 0..iters {
            verify_pq_qc_sequential(&qc, &policy, None, &digest).unwrap();
        }
        let seq_ms = t_seq.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);

        let t_par = Instant::now();
        for _ in 0..iters {
            verify_pq_qc_parallel(&qc, &policy, None, &digest).unwrap();
        }
        let par_ms = t_par.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);

        let t_cache = Instant::now();
        for _ in 0..iters {
            let p = agg
                .try_verify_incoming_pq_qc_from_votes(&qc)
                .unwrap()
                .expect("100% cache hit");
            assert_eq!(p, proof);
        }
        let cache_us = t_cache.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);

        let t_proof = Instant::now();
        for _ in 0..iters {
            verify_pq_qc_with_proof(&qc, &policy, None, &digest, Some(&proof)).unwrap();
        }
        let proof_us = t_proof.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);

        eprintln!(
            "{label:<16} | {wire_bytes:>6} B ({:>5.2} KiB, {:>4.2}% 1MiB) | 1c: {seq_ms:>6.3} ms | par: {par_ms:>6.3} ms | cache-hit: {cache_us:>6.1} us | proof: {proof_us:>5.1} us",
            wire_bytes as f64 / 1024.0,
            wire_bytes as f64 * 100.0 / 1_048_576.0,
        );
    };

    // 1. FN-DSA-512
    {
        let sks: Vec<FnDsa512SecretKey> = (0..21u8)
            .map(|i| {
                FnDsa512SecretKey::generate_from_seed(
                    &sha256(&[b"B_F512".as_slice(), &[i]].concat()).0,
                )
            })
            .collect();
        let pol = Arc::new(PqFinalizerPolicy {
            generation: 1,
            threshold: 15,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| PqFinalizerAuthority {
                    description: format!("f512-{i}"),
                    weight: 1,
                    public_key: WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed()),
                })
                .collect(),
        });
        let votes = sks
            .iter()
            .enumerate()
            .take(15)
            .map(|(i, sk)| PqVoteMessage {
                block_id: block_ref.block_id,
                strong: true,
                key_hint: pol.finalizers[i].key_hint(),
                signature: pq_sign_vote_fndsa512(sk, &digest, true).unwrap(),
            })
            .collect();
        measure_scheme("FN-DSA-512", pol, votes);
    }

    // 2. FN-DSA-1024
    {
        let sks: Vec<FnDsa1024SecretKey> = (0..21u8)
            .map(|i| {
                FnDsa1024SecretKey::generate_from_seed(
                    &sha256(&[b"B_F1024".as_slice(), &[i]].concat()).0,
                )
            })
            .collect();
        let pol = Arc::new(PqFinalizerPolicy {
            generation: 1,
            threshold: 15,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| PqFinalizerAuthority {
                    description: format!("f1024-{i}"),
                    weight: 1,
                    public_key: WireFinalizerPublicKey::FnDsa1024(sk.public_key().into_boxed()),
                })
                .collect(),
        });
        let votes = sks
            .iter()
            .enumerate()
            .take(15)
            .map(|(i, sk)| PqVoteMessage {
                block_id: block_ref.block_id,
                strong: true,
                key_hint: pol.finalizers[i].key_hint(),
                signature: pq_sign_vote_fndsa1024(sk, &digest, true).unwrap(),
            })
            .collect();
        measure_scheme("FN-DSA-1024", pol, votes);
    }

    // 3. LMS H25 W8 & 4. LMS H25 W4 (using single-leaf proof helper for instant H25 setup)
    for (label, ots) in [
        ("LMS H25 W8", LmotsParam::Sha256N32W8),
        ("LMS H25 W4", LmotsParam::Sha256N32W4),
    ] {
        let param_set = LmsParamSet::new(LmsTreeParam::H25, ots);
        let mut fins = Vec::with_capacity(21);
        let mut votes = Vec::with_capacity(15);
        for i in 0..21u8 {
            let seed = sha256(&[label.as_bytes(), &[i]].concat()).0;
            let mut tree_id = [0u8; 16];
            tree_id.copy_from_slice(&seed[..16]);
            let (pk, sig) =
                build_single_leaf_lms_proof(&seed, tree_id, param_set, digest.as_bytes());
            let fin = PqFinalizerAuthority {
                description: format!("{label}-{i}"),
                weight: 1,
                public_key: WireFinalizerPublicKey::LmsHss(pk.to_bytes().to_vec()),
            };
            if i < 15 {
                votes.push(PqVoteMessage {
                    block_id: block_ref.block_id,
                    strong: true,
                    key_hint: fin.key_hint(),
                    signature: PqQcVoteSignature::LmsHss(sig.to_bytes()),
                });
            }
            fins.push(fin);
        }
        let pol = Arc::new(PqFinalizerPolicy {
            generation: 1,
            threshold: 15,
            finalizers: fins,
        });
        measure_scheme(label, pol, votes);
    }

    // 5. ML-DSA-65
    {
        let sks: Vec<MlDsa65SecretKey> = (0..21u8)
            .map(|i| {
                MlDsa65SecretKey::generate_from_seed(
                    &sha256(&[b"B_M65".as_slice(), &[i]].concat()).0,
                )
            })
            .collect();
        let pol = Arc::new(PqFinalizerPolicy {
            generation: 1,
            threshold: 15,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| PqFinalizerAuthority {
                    description: format!("m65-{i}"),
                    weight: 1,
                    public_key: WireFinalizerPublicKey::MlDsa65(sk.public_key().into_boxed()),
                })
                .collect(),
        });
        let votes = sks
            .iter()
            .enumerate()
            .take(15)
            .map(|(i, sk)| PqVoteMessage {
                block_id: block_ref.block_id,
                strong: true,
                key_hint: pol.finalizers[i].key_hint(),
                signature: pq_sign_vote_mldsa65(sk, &digest, true).unwrap(),
            })
            .collect();
        measure_scheme("ML-DSA-65", pol, votes);
    }

    // 6. ML-DSA-87
    {
        let sks: Vec<MlDsaSecretKey> = (0..21u8)
            .map(|i| {
                MlDsaSecretKey::generate_from_seed(&sha256(&[b"B_M87".as_slice(), &[i]].concat()).0)
            })
            .collect();
        let pol = Arc::new(PqFinalizerPolicy {
            generation: 1,
            threshold: 15,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| PqFinalizerAuthority {
                    description: format!("m87-{i}"),
                    weight: 1,
                    public_key: WireFinalizerPublicKey::MlDsa87(sk.public_key().into_boxed()),
                })
                .collect(),
        });
        let votes = sks
            .iter()
            .enumerate()
            .take(15)
            .map(|(i, sk)| PqVoteMessage {
                block_id: block_ref.block_id,
                strong: true,
                key_hint: pol.finalizers[i].key_hint(),
                signature: pq_sign_vote_mldsa(sk, &digest, true).unwrap(),
            })
            .collect();
        measure_scheme("ML-DSA-87", pol, votes);
    }
}
