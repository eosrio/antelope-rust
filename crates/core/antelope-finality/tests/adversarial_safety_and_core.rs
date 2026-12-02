//! Independent Spring-derived adversarial tests for `antelope-finality`
//! - Safety equivocation: `persist_before_vote` MUST reject a different `block_id`
//!   at the SAME timestamp slot (`next.timestamp <= prev.timestamp`), not just `<`.
//! - Safety honesty & Windows durability: missing/corrupt `safety.dat` fails honestly;
//!   Windows default `FileSafetyStore::open` refuses to silently claim dir-fsync
//!   durability unless explicit non-prod opt-in (`open_without_dir_sync_for_dev`) is used.
//! - Crafted snapshot panic: `FinalityCore::from_parts` with `target > source` or
//!   out-of-bounds / inconsistent link & ref indices MUST return `Err`, never panic.
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/finalizer.cpp` (`decide_vote`, `maybe_update_fsi`, safety file v0/v1)
//! - `libraries/chain/finality_core.cpp` (`finality_core` invariants 1–9)

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_crypto::BlsPublicKey;
use antelope_finality::{
    BlockRef, FileSafetyStore, FinalityCore, FinalizerSafetyInfo, InMemorySafetyStore, QcClaim,
    QcLink, SAFETY_FILE_MAGIC, SAFETY_FILE_VERSION_1, SafetyStore, SafetyStoreError,
    encode_safety_file_v1,
};
use antelope_primitives::{BlockSlot, Checksum256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "antelope-adversarial-finality-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a canonical Antelope `block_id` whose first 4 bytes encode `block_num` in big-endian
/// (`block_header.cpp:14-26`: `num_from_id` reverses first u32).
fn make_block_id(block_num: u32, tag: u8) -> Checksum256 {
    let mut bytes = [tag; 32];
    bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(bytes)
}

fn make_block_ref(block_num: u32, slot: u32, tag: u8) -> BlockRef {
    BlockRef::new(
        make_block_id(block_num, tag),
        BlockSlot::new(slot),
        Checksum256::from_bytes([tag.wrapping_add(0x50); 32]),
        1,
        0,
    )
}

fn test_bls_key(seed: u8) -> BlsPublicKey {
    // Use all-zero infinity (valid BLS key) or a valid key derived from seed
    let mut seed_bytes = [seed; 32];
    seed_bytes[0] = seed.wrapping_add(1);
    let sk = antelope_crypto::bls::bls_secret_key_from_seed(&seed_bytes).unwrap();
    antelope_crypto::bls::bls_public_key_from_secret(&sk).unwrap()
}

fn open_test_file_store(path: &PathBuf) -> Result<FileSafetyStore, SafetyStoreError> {
    #[cfg(unix)]
    {
        FileSafetyStore::open(path)
    }
    #[cfg(not(unix))]
    {
        FileSafetyStore::open_without_dir_sync_for_dev(path)
    }
}

// =============================================================================
// 1. Safety Equivocation: strict timestamp monotonicity (`next.ts > prev.ts`)
// =============================================================================

#[test]
fn safety_store_rejects_same_slot_equivocation_in_memory_and_file() {
    // Spring `finalizer.cpp:11`:
    //   res.monotony_check = fsi.last_vote.empty() || bsp->timestamp() > fsi.last_vote.timestamp;
    // Voting on a DIFFERENT block_id at the SAME timestamp slot is double-voting
    // (equivocation) and MUST be rejected with `MonotonicityViolation`!
    let pk = test_bls_key(1);
    let lock_ref = make_block_ref(10, 100, 0x01);
    let vote_a = make_block_ref(11, 101, 0xAA);
    let vote_b_same_slot = make_block_ref(11, 101, 0xBB); // DIFFERENT block_id, SAME slot 101!
    let vote_earlier_slot = make_block_ref(10, 100, 0xCC);
    let vote_next_slot = make_block_ref(12, 102, 0xDD);

    assert_ne!(vote_a.block_id, vote_b_same_slot.block_id);
    assert_eq!(vote_a.timestamp, vote_b_same_slot.timestamp);

    let initial = FinalizerSafetyInfo {
        last_vote: Some(vote_a.clone()),
        lock: Some(lock_ref.clone()),
        other_branch_latest_time: BlockSlot::new(0),
    };
    let same_slot_equiv = FinalizerSafetyInfo {
        last_vote: Some(vote_b_same_slot),
        lock: Some(lock_ref.clone()),
        other_branch_latest_time: BlockSlot::new(0),
    };
    let earlier_slot = FinalizerSafetyInfo {
        last_vote: Some(vote_earlier_slot),
        lock: Some(lock_ref.clone()),
        other_branch_latest_time: BlockSlot::new(0),
    };
    let cleared_vote = FinalizerSafetyInfo {
        last_vote: None,
        lock: Some(lock_ref.clone()),
        other_branch_latest_time: BlockSlot::new(0),
    };
    let lock_regressed = FinalizerSafetyInfo {
        last_vote: Some(vote_next_slot.clone()),
        lock: Some(make_block_ref(9, 99, 0x09)),
        other_branch_latest_time: BlockSlot::new(0),
    };
    let lock_same_slot_diff_id = FinalizerSafetyInfo {
        last_vote: Some(vote_next_slot.clone()),
        lock: Some(make_block_ref(10, 100, 0xEE)), // different lock block_id at same lock slot!
        other_branch_latest_time: BlockSlot::new(0),
    };
    let valid_advance = FinalizerSafetyInfo {
        last_vote: Some(vote_next_slot),
        lock: Some(lock_ref),
        other_branch_latest_time: BlockSlot::new(0),
    };

    // --- Check InMemorySafetyStore ---
    let mut mem = InMemorySafetyStore::new();
    mem.persist_before_vote(&pk, &initial)
        .expect("initial vote must persist");

    assert!(
        matches!(
            mem.persist_before_vote(&pk, &same_slot_equiv),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "MUST reject different block_id at SAME timestamp slot (equivocation!)"
    );
    assert!(
        matches!(
            mem.persist_before_vote(&pk, &earlier_slot),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "MUST reject earlier timestamp slot"
    );
    assert!(
        matches!(
            mem.persist_before_vote(&pk, &cleared_vote),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "MUST reject clearing last_vote back to None"
    );
    assert!(
        matches!(
            mem.persist_before_vote(&pk, &lock_regressed),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "MUST reject lock timestamp regression"
    );
    assert!(
        matches!(
            mem.persist_before_vote(&pk, &lock_same_slot_diff_id),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "MUST reject conflicting lock block_id at same lock timestamp"
    );
    // Stored state must remain intact after rejected attempts
    assert_eq!(mem.load(&pk).unwrap().unwrap(), initial);

    // Strictly greater vote timestamp with same lock MUST succeed
    mem.persist_before_vote(&pk, &valid_advance)
        .expect("strictly advancing timestamp must succeed");
    assert_eq!(mem.load(&pk).unwrap().unwrap(), valid_advance);

    // --- Check FileSafetyStore (including reload durability) ---
    let dir = unique_temp_dir("equivocation");
    let safety_path = dir.join("safety.dat");
    let mut file_store = open_test_file_store(&safety_path).expect("open dev/unix safety store");
    file_store
        .persist_before_vote(&pk, &initial)
        .expect("initial file persist");

    assert!(
        matches!(
            file_store.persist_before_vote(&pk, &same_slot_equiv),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "FileSafetyStore MUST reject same-slot equivocation"
    );
    drop(file_store);

    // Reopen from disk and verify same-slot equivocation is STILL rejected across restart!
    // Note: Spring `safety.dat` v1 (`finalizer.cpp:200-228` `pack_v0`/`unpack_v0`) intentionally
    // omits policy generation numbers on disk, persisting `(block_id, timestamp, finality_digest)`
    // and `other_branch_latest_time`.
    let mut reopened = open_test_file_store(&safety_path).expect("reopen safety.dat");
    let loaded = reopened
        .load(&pk)
        .unwrap()
        .expect("record present after restart");
    assert_eq!(
        loaded
            .last_vote
            .as_ref()
            .map(|r| (r.block_id, r.timestamp, r.finality_digest)),
        initial
            .last_vote
            .as_ref()
            .map(|r| (r.block_id, r.timestamp, r.finality_digest))
    );
    assert_eq!(
        loaded
            .lock
            .as_ref()
            .map(|r| (r.block_id, r.timestamp, r.finality_digest)),
        initial
            .lock
            .as_ref()
            .map(|r| (r.block_id, r.timestamp, r.finality_digest))
    );
    assert_eq!(
        loaded.other_branch_latest_time,
        initial.other_branch_latest_time
    );
    assert!(
        matches!(
            reopened.persist_before_vote(&pk, &same_slot_equiv),
            Err(SafetyStoreError::MonotonicityViolation { .. })
        ),
        "reopened FileSafetyStore MUST reject same-slot equivocation after restart"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================
// 2. Safety Honesty & Windows Durability
// =============================================================================

#[cfg(not(unix))]
#[test]
fn windows_default_open_refuses_to_claim_dir_fsync_durability() {
    let dir = unique_temp_dir("win-durability");
    let safety_path = dir.join("safety.dat");

    let res = FileSafetyStore::open(&safety_path);
    assert!(
        matches!(res, Err(SafetyStoreError::UnsupportedDurability)),
        "Windows FileSafetyStore::open MUST fail with UnsupportedDurability instead of silently no-oping dir fsync; got: {res:?}"
    );

    // Explicit non-prod opt-in constructor works for local dev/testing
    let mut dev_store = FileSafetyStore::open_without_dir_sync_for_dev(&safety_path)
        .expect("explicit non-prod dev constructor should succeed on Windows");
    let pk = test_bls_key(2);
    let info = FinalizerSafetyInfo {
        last_vote: Some(make_block_ref(10, 100, 0x11)),
        lock: Some(make_block_ref(9, 99, 0x10)),
        other_branch_latest_time: BlockSlot::new(0),
    };
    dev_store.persist_before_vote(&pk, &info).unwrap();
    assert_eq!(dev_store.load(&pk).unwrap().unwrap(), info);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_and_unreadable_safety_files_fail_honestly() {
    let dir = unique_temp_dir("corrupt");

    // 1. Corrupt checksum on an otherwise valid v1 safety.dat
    let pk = test_bls_key(3);
    let mut map = BTreeMap::new();
    map.insert(
        pk,
        FinalizerSafetyInfo {
            last_vote: Some(make_block_ref(20, 200, 0x22)),
            lock: Some(make_block_ref(19, 199, 0x21)),
            other_branch_latest_time: BlockSlot::new(0),
        },
    );
    let valid_bytes = encode_safety_file_v1(&map).unwrap();

    let mut bad_crc = valid_bytes.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0xff;
    let bad_crc_path = dir.join("bad_crc.dat");
    fs::write(&bad_crc_path, &bad_crc).unwrap();
    assert!(
        matches!(
            open_test_file_store(&bad_crc_path),
            Err(SafetyStoreError::CorruptedChecksum)
        ),
        "corrupted CRC32 in safety.dat MUST fail with CorruptedChecksum"
    );

    // 2. Truncated file
    let trunc_path = dir.join("truncated.dat");
    fs::write(&trunc_path, &valid_bytes[..10]).unwrap();
    assert!(
        open_test_file_store(&trunc_path).is_err(),
        "truncated safety.dat MUST return Err"
    );

    // 3. Unsupported future version (e.g. version = 99) with valid CRC32
    let mut future_ver = Vec::new();
    future_ver.extend_from_slice(&SAFETY_FILE_MAGIC.to_le_bytes());
    future_ver.extend_from_slice(&99u64.to_le_bytes());
    future_ver.extend_from_slice(&0u64.to_le_bytes());
    let crc = antelope_finality::crc32_ieee(&future_ver);
    future_ver.extend_from_slice(&crc.to_le_bytes());
    let future_path = dir.join("future_ver.dat");
    fs::write(&future_path, &future_ver).unwrap();
    assert!(
        matches!(
            open_test_file_store(&future_path),
            Err(SafetyStoreError::UnsupportedVersion(99))
        ),
        "unsupported safety.dat version MUST fail with UnsupportedVersion(99)"
    );

    // 4. Wrong magic header with valid CRC32
    let mut bad_magic = Vec::new();
    bad_magic.extend_from_slice(&0xDEAD_BEEF_DEAD_BEEFu64.to_le_bytes());
    bad_magic.extend_from_slice(&SAFETY_FILE_VERSION_1.to_le_bytes());
    bad_magic.extend_from_slice(&0u64.to_le_bytes());
    let crc_m = antelope_finality::crc32_ieee(&bad_magic);
    bad_magic.extend_from_slice(&crc_m.to_le_bytes());
    let bad_magic_path = dir.join("bad_magic.dat");
    fs::write(&bad_magic_path, &bad_magic).unwrap();
    assert!(
        open_test_file_store(&bad_magic_path).is_err(),
        "bad magic in safety.dat MUST return Err"
    );

    // 5. Unreadable path (a directory instead of a file!)
    assert!(
        open_test_file_store(&dir).is_err(),
        "opening a directory as safety.dat MUST fail honestly"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================
// 3. Crafted Snapshot Panic: `FinalityCore::from_parts` MUST return Err, never panic
// =============================================================================

#[test]
fn crafted_finality_core_from_parts_never_panics() {
    // 1. Empty links -> Err
    assert!(
        FinalityCore::from_parts(vec![], vec![], BlockSlot::new(100)).is_err(),
        "empty links must return Err"
    );

    // 2. Single link with target_block_num > source_block_num -> MUST return Err, NEVER panic!
    let bad_target_gt_source = vec![QcLink {
        source_block_num: 10,
        target_block_num: 15,
        is_strong: true,
    }];
    assert!(
        FinalityCore::from_parts(bad_target_gt_source, vec![], BlockSlot::new(100)).is_err(),
        "link with target > source must return Err, never panic"
    );

    // 3. Multi-link chain where a later link has target_block_num > source_block_num
    let refs_10_to_12 = vec![
        make_block_ref(10, 100, 1),
        make_block_ref(11, 101, 2),
        make_block_ref(12, 102, 3),
    ];
    let bad_later_link = vec![
        QcLink {
            source_block_num: 11,
            target_block_num: 10,
            is_strong: true,
        },
        QcLink {
            source_block_num: 12,
            target_block_num: 11,
            is_strong: true,
        },
        QcLink {
            source_block_num: 13,
            target_block_num: 20, // target > source AND out-of-bounds of refs!
            is_strong: true,
        },
    ];
    assert!(
        FinalityCore::from_parts(bad_later_link, refs_10_to_12.clone(), BlockSlot::new(0)).is_err(),
        "multi-link with target > source must return Err, never panic"
    );

    // 4. Target regresses (non-monotonic target_block_num across links)
    let non_mono_target = vec![
        QcLink {
            source_block_num: 11,
            target_block_num: 11,
            is_strong: false,
        },
        QcLink {
            source_block_num: 12,
            target_block_num: 10, // regressed below link[0].target!
            is_strong: false,
        },
        QcLink {
            source_block_num: 13,
            target_block_num: 11,
            is_strong: false,
        },
    ];
    assert!(
        FinalityCore::from_parts(non_mono_target, refs_10_to_12.clone(), BlockSlot::new(0))
            .is_err(),
        "non-monotone link target_block_num must return Err"
    );

    // 5. Gap in link source_block_num (non-contiguous links: 11 then 13)
    let gapped_links = vec![
        QcLink {
            source_block_num: 11,
            target_block_num: 10,
            is_strong: true,
        },
        QcLink {
            source_block_num: 13,
            target_block_num: 11,
            is_strong: true,
        },
    ];
    assert!(
        FinalityCore::from_parts(gapped_links, refs_10_to_12.clone(), BlockSlot::new(0)).is_err(),
        "gapped source_block_num in links must return Err"
    );

    // 6. Out-of-bounds refs length (too short for current_block_num - last_final_block_num)
    let valid_links_11_13 = vec![
        QcLink {
            source_block_num: 11,
            target_block_num: 10,
            is_strong: true,
        },
        QcLink {
            source_block_num: 12,
            target_block_num: 11,
            is_strong: true,
        },
        QcLink {
            source_block_num: 13,
            target_block_num: 12,
            is_strong: true,
        },
    ];
    assert!(
        FinalityCore::from_parts(
            valid_links_11_13.clone(),
            vec![make_block_ref(10, 100, 1)], // missing refs for 11 and 12!
            BlockSlot::new(0),
        )
        .is_err(),
        "short refs vector must return Err"
    );

    // 7. Mismatched ref block_num (ref at index 1 claims block_num 99 instead of 11)
    let bad_ref_num = vec![
        make_block_ref(10, 100, 1),
        make_block_ref(99, 101, 2),
        make_block_ref(12, 102, 3),
    ];
    assert!(
        FinalityCore::from_parts(valid_links_11_13.clone(), bad_ref_num, BlockSlot::new(0))
            .is_err(),
        "mismatched ref block_num must return Err"
    );

    // 8. Non-strictly-increasing ref timestamps (refs[1].timestamp <= refs[0].timestamp)
    let bad_ref_ts = vec![
        make_block_ref(10, 100, 1),
        make_block_ref(11, 100, 2), // duplicate timestamp!
        make_block_ref(12, 102, 3),
    ];
    assert!(
        FinalityCore::from_parts(valid_links_11_13.clone(), bad_ref_ts, BlockSlot::new(0)).is_err(),
        "non-strictly-increasing ref timestamps must return Err"
    );

    // 9. Sanity check: valid links + refs succeeds and advances cleanly without panic
    let valid_core = FinalityCore::from_parts(valid_links_11_13, refs_10_to_12, BlockSlot::new(0))
        .expect("valid FinalityCore parts must succeed");
    assert_eq!(valid_core.current_block_num(), 13);
    assert_eq!(valid_core.last_final_block_num(), 10);
    let next_core = valid_core
        .next(
            make_block_ref(13, 103, 4),
            QcClaim {
                block_num: 13,
                is_strong: true,
            },
        )
        .expect("advancing valid core must succeed");
    assert_eq!(next_core.current_block_num(), 14);
    assert_eq!(next_core.last_final_block_num(), 12);
}
