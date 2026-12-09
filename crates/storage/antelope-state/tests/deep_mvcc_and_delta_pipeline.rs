use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use antelope_primitives::Checksum256;
use antelope_state::types::AccountRow;
use antelope_state::{
    BlockWriteSet, ChainState, ChainbaseTable, DeltaFilter, DeltaSink, DurabilityMode,
    FanoutDeltaSink, FinalizedBackend, FinalizedCheckpoint, Float64Key, Float128Key, Key256,
    KeyValuePair, META_CHECKPOINT_KEY, MdbxBackend, MemBackend, MvccScanPage, MvccWatermark,
    RedbBackend, ReversibleLimits, RollingSha256CommitmentHook, STATE_COMMITMENT_DOMAIN_V1,
    SlotVisitor, StateCommitmentHook, StateError, StateStore, StorageSlot, StorageWriteOp,
    TableMutation, decode_contract_mutation_key, decode_primary_row_key, encode_primary_row_key,
    encode_table_key, is_contract_table, scan_contract_kv_at_watermark,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn block_id_for(block_num: u32) -> Checksum256 {
    let mut bytes = [0u8; 32];
    bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
    for (idx, byte) in bytes[4..].iter_mut().enumerate() {
        *byte = (block_num.wrapping_mul(31).wrapping_add(idx as u32) & 0xff) as u8;
    }
    Checksum256::from_bytes(bytes)
}

fn checkpoint_op(block_num: u32) -> StorageWriteOp {
    let ckpt = FinalizedCheckpoint {
        block_num,
        block_id: *block_id_for(block_num).as_bytes(),
    };
    StorageWriteOp::Put {
        slot: StorageSlot::SnapshotMeta,
        key: META_CHECKPOINT_KEY.to_vec(),
        value: ckpt.encode().to_vec(),
    }
}

/// Thin wrapper delegating all methods EXCEPT `scan_prefix_at_watermark` so the
/// `FinalizedBackend` default fallback implementation is explicitly verified for exact parity.
struct DefaultFallbackBackend<'a, B: FinalizedBackend>(&'a B);

impl<B: FinalizedBackend> FinalizedBackend for DefaultFallbackBackend<'_, B> {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.0.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.0.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.0.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.0.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.0.prev_le(slot, target)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.0.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.0.for_each_in_slot(slot, f)
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.0.apply_batch(ops, durability_override)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.0.clear_all()
    }

    fn sync(&self) -> Result<(), StateError> {
        self.0.sync()
    }

    fn disk_bytes(&self) -> u64 {
        self.0.disk_bytes()
    }
}

fn collect_all_pages<B: FinalizedBackend + ?Sized>(
    backend: &B,
    slot: StorageSlot,
    prefix: &[u8],
    page_size: usize,
) -> (Vec<MvccScanPage>, Vec<KeyValuePair>) {
    let mut pages = Vec::new();
    let mut all_rows = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = backend
            .scan_prefix_at_watermark(slot, prefix, cursor.as_deref(), page_size)
            .expect("scan_prefix_at_watermark should succeed");
        all_rows.extend(page.rows.iter().cloned());
        let has_more = page.has_more;
        cursor = page.next_cursor.clone();
        pages.push(page);
        if !has_more {
            assert!(
                cursor.is_none(),
                "next_cursor must be None when has_more == false"
            );
            break;
        }
        assert!(
            cursor.is_some(),
            "next_cursor must be Some when has_more == true"
        );
    }
    (pages, all_rows)
}

#[test]
fn mvcc_scan_prefix_pagination_and_edge_cases_match_across_all_backends() {
    let tmp = TempDir::new().unwrap();
    let mem = MemBackend::new();
    let redb = RedbBackend::open_or_create(tmp.path().join("scan.redb"), DurabilityMode::Deferred)
        .unwrap();
    let mdbx =
        MdbxBackend::open_or_create(tmp.path().join("scan_mdbx"), DurabilityMode::NoMetaSync)
            .unwrap();
    let fallback = DefaultFallbackBackend(&mem);

    let backends: [(&str, &dyn FinalizedBackend); 4] = [
        ("mem", &mem),
        ("redb", &redb),
        ("mdbx", &mdbx),
        ("fallback", &fallback),
    ];

    // 1. Empty backend returns zero watermark and empty page.
    for (name, b) in backends {
        let page = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", None, 10)
            .unwrap();
        assert!(
            page.watermark.is_empty(),
            "{name}: expected empty watermark"
        );
        assert!(page.rows.is_empty(), "{name}: expected empty rows");
        assert!(!page.has_more);
        assert!(page.next_cursor.is_none());
    }

    // 2. Corrupt checkpoint metadata surfaces StateError::Snapshot.
    let corrupt_ops = [StorageWriteOp::Put {
        slot: StorageSlot::SnapshotMeta,
        key: META_CHECKPOINT_KEY.to_vec(),
        value: b"truncated".to_vec(),
    }];
    mem.apply_batch(&corrupt_ops, None).unwrap();
    redb.apply_batch(&corrupt_ops, None).unwrap();
    mdbx.apply_batch(&corrupt_ops, None).unwrap();
    for (name, b) in backends {
        let err = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"", None, 1)
            .unwrap_err();
        assert!(
            matches!(err, StateError::Snapshot(_)),
            "{name}: expected Snapshot error on corrupt checkpoint, got {err:?}"
        );
    }

    // 3. Populate keys including empty key, sibling prefixes, and exact prefix key.
    let expected_wm = MvccWatermark {
        lib_block_num: 42,
        lib_block_id: block_id_for(42),
        lib_block_time_us: None,
    };
    let ops = vec![
        checkpoint_op(42),
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: b"trail:account".to_vec(),
            value: b"meta_v".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"".to_vec(),
            value: b"empty_key_val".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"aaa:0".to_vec(),
            value: b"before".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfx:".to_vec(),
            value: b"exact_prefix".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfx:1".to_vec(),
            value: b"v1".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfx:2".to_vec(),
            value: b"v2".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfx:3".to_vec(),
            value: b"v3".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfx:4".to_vec(),
            value: b"v4".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"pfy:0".to_vec(),
            value: b"after".to_vec(),
        },
    ];
    mem.apply_batch(&ops, None).unwrap();
    redb.apply_batch(&ops, None).unwrap();
    mdbx.apply_batch(&ops, None).unwrap();

    let expected_pfx_rows: Vec<KeyValuePair> = vec![
        (b"pfx:".to_vec(), b"exact_prefix".to_vec()),
        (b"pfx:1".to_vec(), b"v1".to_vec()),
        (b"pfx:2".to_vec(), b"v2".to_vec()),
        (b"pfx:3".to_vec(), b"v3".to_vec()),
        (b"pfx:4".to_vec(), b"v4".to_vec()),
    ];

    for (name, b) in backends {
        // limit == 0 returns watermark with empty rows and has_more == false.
        let zero_page = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", None, 0)
            .unwrap();
        assert_eq!(
            zero_page.watermark, expected_wm,
            "{name}: limit=0 watermark"
        );
        assert!(zero_page.rows.is_empty(), "{name}: limit=0 rows");
        assert!(!zero_page.has_more, "{name}: limit=0 has_more");
        assert!(zero_page.next_cursor.is_none(), "{name}: limit=0 cursor");

        // Paginate with page sizes 1, 2, 3, exact (5), oversized (50), and usize::MAX.
        for page_size in [1usize, 2, 3, 5, 50, usize::MAX] {
            let (pages, collected) =
                collect_all_pages(b, StorageSlot::KeyValue, b"pfx:", page_size);
            assert_eq!(
                collected, expected_pfx_rows,
                "{name}: page_size={page_size} row mismatch"
            );
            for p in &pages {
                assert_eq!(p.watermark, expected_wm, "{name}: page watermark mismatch");
            }
            if page_size == 5 {
                assert_eq!(pages.len(), 1, "{name}: exact limit must finish in 1 page");
                assert!(!pages[0].has_more);
                assert!(pages[0].next_cursor.is_none());
            } else if page_size == 2 {
                assert_eq!(pages.len(), 3, "{name}: 5 rows at limit=2 takes 3 pages");
                assert!(pages[0].has_more);
                assert_eq!(pages[0].next_cursor.as_deref(), Some(b"pfx:1".as_slice()));
                assert!(pages[1].has_more);
                assert_eq!(pages[1].next_cursor.as_deref(), Some(b"pfx:3".as_slice()));
                assert!(!pages[2].has_more);
                assert!(pages[2].next_cursor.is_none());
            }
        }

        // Edge case: after_key < prefix MUST still yield the full prefix range.
        let ak_before = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", Some(b"aaa:0"), 10)
            .unwrap();
        assert_eq!(
            ak_before.rows, expected_pfx_rows,
            "{name}: after_key < prefix"
        );

        // Edge case: after_key == prefix skips exact key "pfx:" and starts at "pfx:1".
        let ak_eq = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", Some(b"pfx:"), 10)
            .unwrap();
        assert_eq!(
            ak_eq.rows,
            expected_pfx_rows[1..].to_vec(),
            "{name}: after_key == prefix"
        );

        // Edge case: absent/deleted after_key strictly between "pfx:2" and "pfx:3" resumes at "pfx:3" without skipping it.
        let ak_absent = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", Some(b"pfx:2_deleted"), 10)
            .unwrap();
        assert_eq!(
            ak_absent.rows,
            expected_pfx_rows[3..].to_vec(),
            "{name}: absent/deleted after_key"
        );

        // Edge case: all-0xFF prefix boundary.
        let ff_ops = [
            StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: vec![0xff, 0xff, 0x00],
                value: b"ff0".to_vec(),
            },
            StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: vec![0xff, 0xff, 0x01],
                value: b"ff1".to_vec(),
            },
        ];
        b.apply_batch(&ff_ops, None).unwrap();
        let ff_page = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, &[0xff, 0xff], None, 10)
            .unwrap();
        assert_eq!(
            ff_page.rows,
            vec![
                (vec![0xff, 0xff, 0x00], b"ff0".to_vec()),
                (vec![0xff, 0xff, 0x01], b"ff1".to_vec()),
            ],
            "{name}: 0xFF boundary prefix"
        );
        b.apply_batch(
            &[
                StorageWriteOp::Delete {
                    slot: StorageSlot::KeyValue,
                    key: vec![0xff, 0xff, 0x00],
                },
                StorageWriteOp::Delete {
                    slot: StorageSlot::KeyValue,
                    key: vec![0xff, 0xff, 0x01],
                },
            ],
            None,
        )
        .unwrap();

        // Edge case: after_key strictly past prefix yields empty.
        let ak_past = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"pfx:", Some(b"pfy:0"), 10)
            .unwrap();
        assert!(ak_past.rows.is_empty(), "{name}: after_key past prefix");
        assert!(!ak_past.has_more);
        assert!(ak_past.next_cursor.is_none());

        // Edge case: empty prefix scans entire slot including empty key b"".
        let (_, all_slot_rows) = collect_all_pages(b, StorageSlot::KeyValue, b"", 3);
        assert_eq!(all_slot_rows.len(), 8, "{name}: full empty-prefix scan");
        assert_eq!(all_slot_rows[0].0, b"", "{name}: empty key must sort first");

        // Edge case: empty prefix with after_key = Some(b"") skips empty key b"".
        let after_empty = b
            .scan_prefix_at_watermark(StorageSlot::KeyValue, b"", Some(b""), 2)
            .unwrap();
        assert_eq!(after_empty.rows.len(), 2);
        assert_eq!(after_empty.rows[0].0, b"aaa:0", "{name}: skip empty key");
        assert!(after_empty.has_more);

        // Edge case: scanning StorageSlot::SnapshotMeta itself in the same RO txn.
        let meta_page = b
            .scan_prefix_at_watermark(StorageSlot::SnapshotMeta, b"trail:", None, 10)
            .unwrap();
        assert_eq!(meta_page.watermark, expected_wm);
        assert_eq!(
            meta_page.rows,
            vec![(b"trail:account".to_vec(), b"meta_v".to_vec())]
        );
        assert!(!meta_page.has_more);
    }

    // Verify MDBX released every RO txn pin after all scans.
    let stats = mdbx.ro_pool_stats();
    assert_eq!(
        stats.txns_reset,
        stats.txns_created + stats.txns_renewed,
        "MDBX must have zero leaked RO pins: {stats:?}"
    );
    assert!(
        stats.txns_renewed > 0,
        "MDBX scan_prefix_at_watermark must reuse parked RO pool: {stats:?}"
    );
}

fn run_concurrent_mvcc_consistency_stress<B: FinalizedBackend + 'static>(
    backend: Arc<B>,
    total_blocks: u32,
) {
    const ROW_COUNT: u8 = 12;
    let build_block_ops = |blk: u32| -> Vec<StorageWriteOp> {
        let mut ops = Vec::with_capacity(usize::from(ROW_COUNT) + 1);
        ops.push(checkpoint_op(blk));
        for idx in 0..ROW_COUNT {
            let mut val = [0u8; 5];
            val[0..4].copy_from_slice(&blk.to_le_bytes());
            val[4] = idx;
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: format!("acct:{idx:02}").into_bytes(),
                value: val.to_vec(),
            });
        }
        ops
    };

    // Seed block 1 before launching readers.
    backend
        .apply_batch(&build_block_ops(1), Some(DurabilityMode::Durable))
        .unwrap();

    let writer_done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for tid in 0..4usize {
        let db = Arc::clone(&backend);
        let done = Arc::clone(&writer_done);
        readers.push(thread::spawn(move || {
            let mut pages_checked = 0u64;
            let mut last_seen_blk = 0u32;
            let page_sizes = [3usize, 4, 5, 12, 0];
            let mut iter = 0usize;
            while !done.load(Ordering::Acquire) || iter < 16 {
                let page_size = page_sizes[(iter + tid) % page_sizes.len()];
                iter += 1;

                if page_size == 0 {
                    let p = db
                        .scan_prefix_at_watermark(StorageSlot::KeyValue, b"acct:", None, 0)
                        .unwrap();
                    assert!(p.rows.is_empty());
                    assert!(!p.has_more);
                    assert!(p.watermark.lib_block_num >= last_seen_blk);
                    assert_eq!(
                        p.watermark.lib_block_id,
                        block_id_for(p.watermark.lib_block_num)
                    );
                    last_seen_blk = p.watermark.lib_block_num;
                    pages_checked += 1;
                    continue;
                }

                let mut cursor: Option<Vec<u8>> = None;
                let mut first_page_wm: Option<MvccWatermark> = None;
                let mut single_snapshot_rows = Vec::new();
                let mut same_watermark_all_pages = true;

                loop {
                    let page = db
                        .scan_prefix_at_watermark(
                            StorageSlot::KeyValue,
                            b"acct:",
                            cursor.as_deref(),
                            page_size,
                        )
                        .unwrap();
                    let wm = page.watermark;
                    assert!(wm.lib_block_num >= 1 && wm.lib_block_num <= total_blocks);
                    assert_eq!(wm.lib_block_id, block_id_for(wm.lib_block_num));
                    assert!(
                        wm.lib_block_num >= last_seen_blk,
                        "watermark regressed from {last_seen_blk} to {}",
                        wm.lib_block_num
                    );
                    last_seen_blk = wm.lib_block_num;

                    // CRITICAL MVCC INVARIANT: EVERY row in this page MUST match this page's
                    // watermark block number (zero torn reads between watermark and rows!).
                    for (k, v) in &page.rows {
                        assert_eq!(v.len(), 5);
                        let row_blk = u32::from_le_bytes(v[0..4].try_into().unwrap());
                        assert_eq!(
                            row_blk, wm.lib_block_num,
                            "torn MVCC read detected on key {k:?}: row_blk={row_blk} != watermark={}",
                            wm.lib_block_num
                        );
                    }

                    match first_page_wm {
                        None => first_page_wm = Some(wm),
                        Some(first) if first != wm => same_watermark_all_pages = false,
                        _ => {}
                    }
                    single_snapshot_rows.extend(page.rows.iter().map(|(k, _)| k.clone()));
                    pages_checked += 1;

                    if !page.has_more {
                        assert!(page.next_cursor.is_none());
                        break;
                    }
                    cursor = page.next_cursor;
                }

                // When all pages observed the same watermark, the paginated union MUST be complete.
                if same_watermark_all_pages {
                    let expected_keys: Vec<Vec<u8>> = (0..ROW_COUNT)
                        .map(|i| format!("acct:{i:02}").into_bytes())
                        .collect();
                    assert_eq!(single_snapshot_rows, expected_keys);
                }
            }
            assert!(pages_checked >= 16);
        }));
    }

    for blk in 2..=total_blocks {
        backend.apply_batch(&build_block_ops(blk), None).unwrap();
    }
    writer_done.store(true, Ordering::Release);

    for h in readers {
        h.join().expect("reader thread panicked");
    }

    // Final quiesced full scan must match block `total_blocks`.
    let (_, final_rows) = collect_all_pages(backend.as_ref(), StorageSlot::KeyValue, b"acct:", 5);
    assert_eq!(final_rows.len(), usize::from(ROW_COUNT));
    for (idx, (k, v)) in final_rows.iter().enumerate() {
        assert_eq!(k, format!("acct:{idx:02}").as_bytes());
        assert_eq!(
            u32::from_le_bytes(v[0..4].try_into().unwrap()),
            total_blocks
        );
    }
}

#[test]
fn mvcc_concurrent_writer_and_readers_zero_torn_reads_and_zero_leaked_ro_pins() {
    let tmp = TempDir::new().unwrap();

    // 1. MdbxBackend: verify MVCC snapshot atomicity + zero leaked RO pins via ro_pool_stats().
    let mdbx = Arc::new(
        MdbxBackend::open_or_create(tmp.path().join("conc_mdbx"), DurabilityMode::NoMetaSync)
            .unwrap(),
    );
    run_concurrent_mvcc_consistency_stress(Arc::clone(&mdbx), 60);
    let stats = mdbx.ro_pool_stats();
    assert_eq!(
        stats.txns_reset,
        stats.txns_created + stats.txns_renewed,
        "MDBX leaked RO transaction pin(s) after concurrent scans: {stats:?}"
    );
    assert!(
        stats.txns_renewed > 0,
        "expected parked RO txn reuse under concurrent scans: {stats:?}"
    );

    // 2. RedbBackend: verify MVCC single-ReadTransaction atomicity.
    let redb = Arc::new(
        RedbBackend::open_or_create(tmp.path().join("conc.redb"), DurabilityMode::Deferred)
            .unwrap(),
    );
    run_concurrent_mvcc_consistency_stress(redb, 35);

    // 3. MemBackend: verify single-RwLock read-guard atomicity.
    let mem = Arc::new(MemBackend::new());
    run_concurrent_mvcc_consistency_stress(mem, 60);
}

fn populate_contract_state<B: FinalizedBackend>(state: &mut ChainState<B>) {
    {
        let mut blk = state.open_block_session().unwrap();
        // Contract 100, scope 1, table 10 -> pks 1, 2, 3, 4
        for pk in 1..=4u64 {
            blk.kv_store(100, 1, 10, 100, pk, format!("c100_s1_t10_{pk}").as_bytes())
                .unwrap();
        }
        // Contract 100, scope 1, table 20 -> pks 10, 20
        for pk in [10u64, 20] {
            blk.kv_store(100, 1, 20, 100, pk, format!("c100_s1_t20_{pk}").as_bytes())
                .unwrap();
        }
        // Contract 100, scope 2, table 10 -> pk 100
        blk.kv_store(100, 2, 10, 100, 100, b"c100_s2_t10_100")
            .unwrap();
        // Contract 200, scope 1, table 10 -> pks 1, 2
        for pk in [1u64, 2] {
            blk.kv_store(200, 1, 10, 200, pk, format!("c200_s1_t10_{pk}").as_bytes())
                .unwrap();
        }
        blk.put_checkpoint_staged(FinalizedCheckpoint {
            block_num: 50,
            block_id: *block_id_for(50).as_bytes(),
        })
        .unwrap();
        blk.commit_block(50, block_id_for(50)).unwrap();
    }
    state.commit_irreversible(50).unwrap();

    // Unfinalized reversible block 51 must NOT leak into finalized backend MVCC scans.
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(100, 1, 10, 100, 999, b"unfinalized_row")
            .unwrap();
        blk.put_checkpoint_staged(FinalizedCheckpoint {
            block_num: 51,
            block_id: *block_id_for(51).as_bytes(),
        })
        .unwrap();
        blk.commit_block(51, block_id_for(51)).unwrap();
    }
}

#[test]
fn scan_contract_kv_at_watermark_filters_code_scope_table_against_chain_state_all_backends() {
    let tmp = TempDir::new().unwrap();

    let mut mem_state = ChainState::new_in_memory(ReversibleLimits::default());
    populate_contract_state(&mut mem_state);

    let mut redb_state = ChainState::open_redb(
        tmp.path().join("contract_kv.redb"),
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    populate_contract_state(&mut redb_state);

    let mut mdbx_state = ChainState::open_mdbx(
        tmp.path().join("contract_kv_mdbx"),
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .unwrap();
    populate_contract_state(&mut mdbx_state);

    let expected_wm = MvccWatermark {
        lib_block_num: 50,
        lib_block_id: block_id_for(50),
        lib_block_time_us: None,
    };

    let backends: [(&str, &dyn FinalizedBackend); 3] = [
        ("mem", mem_state.backend()),
        ("redb", redb_state.backend()),
        ("mdbx", mdbx_state.backend()),
    ];

    let mut baseline_by_code: Option<Vec<KeyValuePair>> = None;

    for (name, b) in backends {
        // 1. Filter by `code` only -> all 7 finalized rows of contract 100, zero from 200 or blk 51.
        let by_code = scan_contract_kv_at_watermark(b, 100, None, None, None, 100).unwrap();
        assert_eq!(by_code.watermark, expected_wm, "{name}: code watermark");
        assert!(!by_code.has_more);
        assert!(by_code.next_cursor.is_none());
        let decoded_code: Vec<(u64, u64, u64, u64)> = by_code
            .rows
            .iter()
            .map(|(k, _)| decode_primary_row_key(k).expect("32-byte primary key"))
            .collect();
        assert_eq!(
            decoded_code,
            vec![
                (100, 1, 10, 1),
                (100, 1, 10, 2),
                (100, 1, 10, 3),
                (100, 1, 10, 4),
                (100, 1, 20, 10),
                (100, 1, 20, 20),
                (100, 2, 10, 100),
            ],
            "{name}: code scan rows"
        );
        if let Some(ref expected) = baseline_by_code {
            assert_eq!(&by_code.rows, expected, "{name}: backend parity mismatch");
        } else {
            baseline_by_code = Some(by_code.rows.clone());
        }

        // 2. Filter by `(code, Some(scope))` -> all 6 rows of (100, 1).
        let by_scope = scan_contract_kv_at_watermark(b, 100, Some(1), None, None, 100).unwrap();
        assert_eq!(by_scope.watermark, expected_wm);
        let decoded_scope: Vec<(u64, u64, u64, u64)> = by_scope
            .rows
            .iter()
            .map(|(k, _)| decode_primary_row_key(k).unwrap())
            .collect();
        assert_eq!(
            decoded_scope,
            vec![
                (100, 1, 10, 1),
                (100, 1, 10, 2),
                (100, 1, 10, 3),
                (100, 1, 10, 4),
                (100, 1, 20, 10),
                (100, 1, 20, 20),
            ],
            "{name}: (code, scope) scan rows"
        );

        // 3. Filter by `(code, Some(scope), Some(table))` with pagination (limit = 2).
        let p1 = scan_contract_kv_at_watermark(b, 100, Some(1), Some(10), None, 2).unwrap();
        assert_eq!(p1.watermark, expected_wm);
        assert!(p1.has_more);
        assert!(p1.next_cursor.is_some());
        let p2 =
            scan_contract_kv_at_watermark(b, 100, Some(1), Some(10), p1.next_cursor.as_deref(), 2)
                .unwrap();
        assert_eq!(p2.watermark, expected_wm);
        assert!(!p2.has_more);
        assert!(p2.next_cursor.is_none());

        let pks: Vec<u64> = p1
            .rows
            .iter()
            .chain(p2.rows.iter())
            .map(|(k, _)| decode_primary_row_key(k).unwrap().3)
            .collect();
        assert_eq!(pks, vec![1, 2, 3, 4], "{name}: (code, scope, table) pks");

        // 4. Reject `(code, None, Some(table))` cleanly as InvalidOperation.
        let err = scan_contract_kv_at_watermark(b, 100, None, Some(10), None, 10).unwrap_err();
        assert!(
            matches!(err, StateError::InvalidOperation(_)),
            "{name}: expected InvalidOperation when table is set without scope, got {err:?}"
        );
    }

    let stats = mdbx_state.backend().ro_pool_stats();
    assert_eq!(stats.txns_reset, stats.txns_created + stats.txns_renewed);
}

#[test]
fn delta_filter_covers_tables_contract_codes_contract_tables_and_all_7_contract_table_kinds() {
    let code_a = 0x5530_ea03_3482_a600u64; // eosio.token-like u64 name
    let code_b = 0x35d2_d400_0000_0000u64;
    let tbl_accounts = 11u64;
    let tbl_stat = 22u64;

    let contract_tables_all = [
        ChainbaseTable::TableId,
        ChainbaseTable::KeyValue,
        ChainbaseTable::Index64,
        ChainbaseTable::Index128,
        ChainbaseTable::Index256,
        ChainbaseTable::IndexDouble,
        ChainbaseTable::IndexLongDouble,
    ];
    for t in contract_tables_all {
        assert!(is_contract_table(t));
    }
    assert!(!is_contract_table(ChainbaseTable::Account));
    assert!(!is_contract_table(ChainbaseTable::GlobalProperty));
    assert!(!is_contract_table(ChainbaseTable::Permission));

    let mut mutations = Vec::new();
    // System table mutations
    let sys_acc = TableMutation::Upsert {
        table: ChainbaseTable::Account,
        key: code_a.to_be_bytes().to_vec(),
        value: b"acc".to_vec(),
    };
    let sys_gp = TableMutation::Upsert {
        table: ChainbaseTable::GlobalProperty,
        key: vec![0],
        value: b"gp".to_vec(),
    };
    mutations.push(sys_acc.clone());
    mutations.push(sys_gp.clone());

    // All 7 contract table types for `(code_a, scope=7, tbl_accounts)` (mix of Upsert + Delete)
    for (idx, table) in contract_tables_all.iter().enumerate() {
        let key = if *table == ChainbaseTable::TableId {
            encode_table_key(code_a, 7, tbl_accounts).to_vec()
        } else {
            encode_primary_row_key(code_a, 7, tbl_accounts, idx as u64).to_vec()
        };
        let m = if idx % 2 == 0 {
            TableMutation::Upsert {
                table: *table,
                key,
                value: vec![idx as u8],
            }
        } else {
            TableMutation::Delete { table: *table, key }
        };
        assert_eq!(
            decode_contract_mutation_key(&m),
            Some((code_a, 7, tbl_accounts))
        );
        mutations.push(m);
    }

    // Additional rows: (code_a, scope=99, tbl_stat) and (code_b, scope=7, tbl_accounts)
    let code_a_stat = TableMutation::Upsert {
        table: ChainbaseTable::KeyValue,
        key: encode_primary_row_key(code_a, 99, tbl_stat, 1).to_vec(),
        value: b"stat".to_vec(),
    };
    let code_b_acc = TableMutation::Upsert {
        table: ChainbaseTable::KeyValue,
        key: encode_primary_row_key(code_b, 7, tbl_accounts, 1).to_vec(),
        value: b"other_code".to_vec(),
    };
    let malformed_kv = TableMutation::Upsert {
        table: ChainbaseTable::KeyValue,
        key: vec![1, 2, 3], // < 24 bytes
        value: b"bad".to_vec(),
    };
    assert_eq!(decode_contract_mutation_key(&sys_acc), None);
    assert_eq!(decode_contract_mutation_key(&malformed_kv), None);

    mutations.push(code_a_stat);
    mutations.push(code_b_acc);
    mutations.push(malformed_kv.clone());

    let ws = BlockWriteSet {
        block_num: 123,
        block_id: block_id_for(123),
        mutations,
    };

    // 1. allow_all passes everything.
    let all_filtered = DeltaFilter::allow_all().filter_write_set(&ws);
    assert_eq!(all_filtered, ws);

    // 2. Filter by `tables` only (Account + Index64).
    let by_tables = DeltaFilter::for_tables([ChainbaseTable::Account, ChainbaseTable::Index64]);
    let res_tables = by_tables.filter_write_set(&ws);
    assert_eq!(res_tables.block_num, 123);
    assert_eq!(res_tables.block_id, block_id_for(123));
    assert_eq!(res_tables.mutations.len(), 2);
    assert!(matches!(
        res_tables.mutations[0],
        TableMutation::Upsert {
            table: ChainbaseTable::Account,
            ..
        }
    ));
    assert!(matches!(
        res_tables.mutations[1],
        TableMutation::Upsert {
            table: ChainbaseTable::Index64,
            ..
        }
    ));

    // 3. Filter by `contract_codes` = [code_a] without system tables:
    //    matches all 7 contract table kinds for (code_a, tbl_accounts) + (code_a, tbl_stat) = 8.
    let by_code = DeltaFilter::for_contract_codes([code_a]);
    let res_code = by_code.filter_write_set(&ws);
    assert_eq!(res_code.mutations.len(), 8);
    assert!(!by_code.matches_mutation(&malformed_kv));
    assert!(!by_code.matches_mutation(&sys_acc));

    // 4. Filter by `contract_codes` = [code_a] WITH `include_system_tables = true`:
    //    matches the 8 contract mutations + 2 system mutations = 10.
    let by_code_plus_sys = DeltaFilter::for_contract_codes([code_a]).with_system_tables(true);
    assert_eq!(by_code_plus_sys.filter_write_set(&ws).mutations.len(), 10);

    // 5. Filter by `contract_tables` = [(code_a, tbl_accounts)]:
    //    matches the 7 contract table kinds for (code_a, tbl_accounts) across any scope.
    let by_ct = DeltaFilter::for_contract_tables([(code_a, tbl_accounts)]);
    assert_eq!(by_ct.filter_write_set(&ws).mutations.len(), 7);

    // 6. Conjunctive filter: `contract_codes = [code_a]` AND `contract_tables = [(code_a, tbl_stat), (code_b, tbl_accounts)]`
    //    -> intersection is ONLY (code_a, tbl_stat) (1 row)!
    let conj = DeltaFilter {
        tables: Some(vec![ChainbaseTable::KeyValue]),
        contract_codes: Some(vec![code_a]),
        contract_tables: Some(vec![(code_a, tbl_stat), (code_b, tbl_accounts)]),
        include_system_tables: false,
    };
    let res_conj = conj.filter_write_set(&ws);
    assert_eq!(res_conj.mutations.len(), 1);
    assert_eq!(
        decode_contract_mutation_key(&res_conj.mutations[0]),
        Some((code_a, 99, tbl_stat))
    );
}

struct VecSink {
    batches: Arc<Mutex<Vec<BlockWriteSet>>>,
}

impl VecSink {
    fn new() -> (Self, Arc<Mutex<Vec<BlockWriteSet>>>) {
        let batches = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                batches: Arc::clone(&batches),
            },
            batches,
        )
    }
}

impl DeltaSink for VecSink {
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError> {
        self.batches.lock().unwrap().push(write_set.clone());
        Ok(())
    }
}

struct FailingSink;

impl DeltaSink for FailingSink {
    fn on_block_deltas(&mut self, _write_set: &BlockWriteSet) -> Result<(), StateError> {
        Err(StateError::Backend("subscriber boom".to_owned()))
    }
}

#[test]
fn fanout_delta_sink_dispatches_per_subscriber_filters_skip_empty_and_error_rollback() {
    let code_a = 1000u64;
    let code_b = 2000u64;

    // Run twice: skip_empty = false, then skip_empty = true.
    for skip_empty in [false, true] {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let (sink_code_a, recv_code_a) = VecSink::new();
        let (sink_code_b_t9, recv_code_b_t9) = VecSink::new();
        let (sink_sys_acc, recv_sys_acc) = VecSink::new();
        let (sink_all, recv_all) = VecSink::new();

        let mut fanout = FanoutDeltaSink::new()
            .with_skip_empty(skip_empty)
            .with_subscriber(
                DeltaFilter::for_contract_codes([code_a])
                    .with_tables([ChainbaseTable::KeyValue, ChainbaseTable::Index64]),
                Box::new(sink_code_a),
            )
            .with_subscriber(
                DeltaFilter::for_contract_tables([(code_b, 9)]),
                Box::new(sink_code_b_t9),
            )
            .with_subscriber(
                DeltaFilter::for_tables([ChainbaseTable::Account]),
                Box::new(sink_sys_acc),
            )
            .with_subscriber(DeltaFilter::allow_all(), Box::new(sink_all));
        assert_eq!(fanout.subscriber_count(), 4);
        assert_eq!(fanout.skip_empty(), skip_empty);

        // Block 1: Account + code_a (kv + idx64) + code_b (table 1)
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put_account(&AccountRow {
                name: code_a,
                creation_date: 1,
                abi: Vec::new(),
            })
            .unwrap();
            blk.kv_store(code_a, 1, 10, code_a, 1, b"a_kv").unwrap();
            blk.idx64_store(code_a, 1, 10, code_a, 1, 777).unwrap();
            blk.kv_store(code_b, 1, 1, code_b, 1, b"b_kv_t1").unwrap();
            blk.commit_block_with_sink(1, block_id_for(1), &mut fanout)
                .unwrap();
        }

        // Block 2: ONLY code_b (table 9)
        {
            let mut blk = state.open_block_session().unwrap();
            blk.kv_store(code_b, 5, 9, code_b, 42, b"b_kv_t9").unwrap();
            blk.commit_block_with_sink(2, block_id_for(2), &mut fanout)
                .unwrap();
        }

        // Block 3: completely empty block
        {
            let blk = state.open_block_session().unwrap();
            blk.commit_block_with_sink(3, block_id_for(3), &mut fanout)
                .unwrap();
        }

        let got_a = recv_code_a.lock().unwrap();
        let got_b9 = recv_code_b_t9.lock().unwrap();
        let got_sys = recv_sys_acc.lock().unwrap();
        let got_all = recv_all.lock().unwrap();

        if skip_empty {
            // Only non-empty batches delivered!
            assert_eq!(got_a.len(), 1);
            assert_eq!(got_a[0].block_num, 1);
            assert_eq!(got_a[0].mutations.len(), 2); // KeyValue + Index64 for code_a

            assert_eq!(got_b9.len(), 1);
            assert_eq!(got_b9[0].block_num, 2);
            assert_eq!(got_b9[0].mutations.len(), 2); // TableId + KeyValue for (code_b, 9)

            assert_eq!(got_sys.len(), 1);
            assert_eq!(got_sys[0].block_num, 1);
            assert_eq!(got_sys[0].mutations.len(), 1); // Account

            assert_eq!(got_all.len(), 2); // Blocks 1 & 2 (Block 3 was empty)
        } else {
            // Every subscriber receives all 3 block heartbeats.
            assert_eq!(got_a.len(), 3);
            assert_eq!(got_a[0].mutations.len(), 2);
            assert!(got_a[1].mutations.is_empty());
            assert!(got_a[2].mutations.is_empty());

            assert_eq!(got_b9.len(), 3);
            assert!(got_b9[0].mutations.is_empty());
            assert_eq!(got_b9[1].mutations.len(), 2);
            assert!(got_b9[2].mutations.is_empty());

            assert_eq!(got_sys.len(), 3);
            assert_eq!(got_sys[0].mutations.len(), 1);
            assert!(got_sys[1].mutations.is_empty());
            assert!(got_sys[2].mutations.is_empty());

            assert_eq!(got_all.len(), 3);
            assert!(got_all[2].mutations.is_empty());
        }
    }

    // Error propagation from a failing subscriber triggers ChainState atomic reversible rollback.
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut failing_fanout =
        FanoutDeltaSink::new().with_subscriber(DeltaFilter::allow_all(), Box::new(FailingSink));
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(100, 1, 10, 100, 1, b"should_rollback")
            .unwrap();
        let err = blk
            .commit_block_with_sink(1, block_id_for(1), &mut failing_fanout)
            .unwrap_err();
        assert!(matches!(err, StateError::Backend(_)));
    }
    assert_eq!(state.reversible_block_count(), 0);
    assert!(state.kv_get(100, 1, 10, 1).unwrap().is_none());
}

fn manual_rolling_step(prev: Checksum256, ws: &BlockWriteSet) -> Checksum256 {
    let mut hasher = Sha256::new();
    hasher.update(STATE_COMMITMENT_DOMAIN_V1);
    hasher.update(prev.as_bytes());
    hasher.update(ws.block_num.to_le_bytes());
    hasher.update(ws.block_id.as_bytes());
    hasher.update((ws.mutations.len() as u64).to_le_bytes());
    for m in &ws.mutations {
        match m {
            TableMutation::Upsert { table, key, value } => {
                hasher.update([1u8, StorageSlot::from_chainbase_table(*table) as u8]);
                hasher.update((key.len() as u64).to_le_bytes());
                hasher.update(key);
                hasher.update((value.len() as u64).to_le_bytes());
                hasher.update(value);
            }
            TableMutation::Delete { table, key } => {
                hasher.update([0u8, StorageSlot::from_chainbase_table(*table) as u8]);
                hasher.update((key.len() as u64).to_le_bytes());
                hasher.update(key);
            }
        }
    }
    Checksum256::from_bytes(hasher.finalize().into())
}

fn execute_five_block_workload<B: FinalizedBackend>(
    state: &mut ChainState<B>,
) -> (
    Vec<BlockWriteSet>,
    Vec<Checksum256>,
    RollingSha256CommitmentHook,
) {
    let mut hook = RollingSha256CommitmentHook::new();
    assert_eq!(hook.latest(), None);
    assert_eq!(hook.blocks_committed(), 0);

    let mut write_sets = Vec::new();
    let mut digests = Vec::new();

    // Block 1: account + kv + idx64 + idx128
    {
        let mut blk = state.open_block_session().unwrap();
        blk.put_account(&AccountRow {
            name: 500,
            creation_date: 100,
            abi: b"abi_v1".to_vec(),
        })
        .unwrap();
        blk.kv_store(500, 1, 10, 500, 1, b"row_1").unwrap();
        blk.kv_store(500, 1, 10, 500, 2, b"row_2").unwrap();
        blk.idx64_store(500, 1, 10, 500, 1, 42).unwrap();
        blk.idx128_store(500, 1, 10, 500, 1, 123_456_789).unwrap();
        write_sets.push(blk.commit_block(1, block_id_for(1)).unwrap());
    }

    // Block 2: idx256 + idx_double + idx_long_double + kv_update
    {
        let mut blk = state.open_block_session().unwrap();
        blk.idx256_store(500, 1, 10, 500, 1, Key256([7, 9]))
            .unwrap();
        blk.idx_double_store(500, 1, 10, 500, 1, Float64Key::new(-3.25).unwrap())
            .unwrap();
        blk.idx_long_double_store(
            500,
            1,
            10,
            500,
            1,
            Float128Key::from_bytes(Float128Key::NEG_ZERO_BYTES).unwrap(),
        )
        .unwrap();
        blk.kv_update(500, 1, 10, 1, 0, b"row_1_updated").unwrap();
        write_sets.push(blk.commit_block(2, block_id_for(2)).unwrap());
    }

    // Finalize blocks 1..=2 together in a batch.
    let batch1 = state
        .commit_irreversible_with_hook(2, Some(&mut hook))
        .unwrap();
    assert_eq!(batch1.len(), 2);
    for d in batch1 {
        digests.push(d.expect("hook must emit digest"));
    }
    assert_eq!(hook.blocks_committed(), 2);
    assert_eq!(hook.latest(), Some((2, digests[1])));

    // Block 3: empty block
    {
        let blk = state.open_block_session().unwrap();
        write_sets.push(blk.commit_block(3, block_id_for(3)).unwrap());
    }
    let batch2 = state
        .commit_irreversible_with_hook(3, Some(&mut hook))
        .unwrap();
    assert_eq!(batch2.len(), 1);
    digests.push(batch2[0].unwrap());
    assert_eq!(hook.blocks_committed(), 3);

    // Block 4: delete row_2
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_remove(500, 1, 10, 2).unwrap();
        write_sets.push(blk.commit_block(4, block_id_for(4)).unwrap());
    }

    // Block 5: delete row_1 and insert new contract row
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_remove(500, 1, 10, 1).unwrap();
        blk.kv_store(600, 2, 20, 600, 99, b"fresh_contract_row")
            .unwrap();
        write_sets.push(blk.commit_block(5, block_id_for(5)).unwrap());
    }
    let batch3 = state
        .commit_irreversible_with_hook(5, Some(&mut hook))
        .unwrap();
    assert_eq!(batch3.len(), 2);
    for d in batch3 {
        digests.push(d.unwrap());
    }
    assert_eq!(hook.blocks_committed(), 5);
    assert_eq!(hook.latest(), Some((5, digests[4])));

    (write_sets, digests, hook)
}

#[test]
fn rolling_sha256_commitment_hook_is_bit_exact_across_mem_redb_and_mdbx_and_matches_spec() {
    let tmp = TempDir::new().unwrap();

    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let mut redb = ChainState::open_redb(
        tmp.path().join("commit.redb"),
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    let mut mdbx = ChainState::open_mdbx(
        tmp.path().join("commit_mdbx"),
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .unwrap();

    let (ws_mem, digests_mem, hook_mem) = execute_five_block_workload(&mut mem);
    let (ws_redb, digests_redb, hook_redb) = execute_five_block_workload(&mut redb);
    let (ws_mdbx, digests_mdbx, hook_mdbx) = execute_five_block_workload(&mut mdbx);

    // 1. Bit-exact parity across all 3 backends on every single block and final commitment.
    assert_eq!(ws_mem, ws_redb);
    assert_eq!(ws_mem, ws_mdbx);
    assert_eq!(digests_mem, digests_redb);
    assert_eq!(digests_mem, digests_mdbx);
    assert_eq!(hook_mem.latest(), hook_redb.latest());
    assert_eq!(hook_mem.latest(), hook_mdbx.latest());
    assert_eq!(hook_mem.blocks_committed(), 5);
    assert_eq!(hook_redb.blocks_committed(), 5);
    assert_eq!(hook_mdbx.blocks_committed(), 5);

    // 2. Verify independent spec formula matches every block bit-for-bit.
    let mut running = Checksum256::ZERO;
    for (ws, actual) in ws_mem.iter().zip(digests_mem.iter()) {
        running = manual_rolling_step(running, ws);
        assert_eq!(
            running, *actual,
            "spec formula mismatch on block {}",
            ws.block_num
        );
    }

    // 3. Resuming from checkpoint at block 2 produces the exact same final digest at block 5.
    let mut resumed = RollingSha256CommitmentHook::from_checkpoint(2, digests_mem[1], 2);
    for ws in &ws_mem[2..] {
        let d = resumed.on_irreversible_write_set(ws).unwrap().unwrap();
        assert_eq!(d, digests_mem[(ws.block_num - 1) as usize]);
    }
    assert_eq!(resumed.latest(), hook_mem.latest());
    assert_eq!(resumed.blocks_committed(), 5);

    // 4. Domain / tag collision resistance: Upsert(empty_val) != Delete on identical (table, key).
    let ws_upsert_empty = BlockWriteSet {
        block_num: 1,
        block_id: block_id_for(1),
        mutations: vec![TableMutation::Upsert {
            table: ChainbaseTable::KeyValue,
            key: b"same_key".to_vec(),
            value: Vec::new(),
        }],
    };
    let ws_delete = BlockWriteSet {
        block_num: 1,
        block_id: block_id_for(1),
        mutations: vec![TableMutation::Delete {
            table: ChainbaseTable::KeyValue,
            key: b"same_key".to_vec(),
        }],
    };
    assert_ne!(
        RollingSha256CommitmentHook::compute_next(Checksum256::ZERO, &ws_upsert_empty),
        RollingSha256CommitmentHook::compute_next(Checksum256::ZERO, &ws_delete)
    );
}

#[test]
fn prr045_pinned_read_scope_keeps_mdbx_and_redb_scans_consistent_with_concurrent_writer() {
    use antelope_state::{
        FinalizedCheckpointV2, META_CHECKPOINT_V2_KEY, scan_contract_kv_at_watermark_bounded,
    };

    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(MemBackend::new());
    let redb = Arc::new(
        RedbBackend::open_or_create(tmp.path().join("pinned.redb"), DurabilityMode::Deferred)
            .unwrap(),
    );
    let mdbx = Arc::new(
        MdbxBackend::open_or_create(tmp.path().join("pinned_mdbx"), DurabilityMode::NoMetaSync)
            .unwrap(),
    );

    assert!(!mem.supports_snapshot_reads());
    assert!(redb.supports_snapshot_reads());
    assert!(mdbx.supports_snapshot_reads());
    let shared_mdbx: Arc<dyn FinalizedBackend> = Arc::clone(&mdbx) as Arc<dyn FinalizedBackend>;
    assert!(shared_mdbx.supports_snapshot_reads());

    let ckpt_v2_10 = FinalizedCheckpointV2 {
        block_num: 10,
        block_id: *block_id_for(10).as_bytes(),
        block_time_us: 1_700_000_010_000_000,
    };
    let seed_ops = vec![
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_KEY.to_vec(),
            value: FinalizedCheckpoint {
                block_num: 10,
                block_id: *block_id_for(10).as_bytes(),
            }
            .encode()
            .to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_V2_KEY.to_vec(),
            value: ckpt_v2_10.encode().to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: encode_primary_row_key(100, 1, 10, 1).to_vec(),
            value: b"row_v1_a".to_vec(),
        },
        StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: encode_primary_row_key(100, 1, 10, 2).to_vec(),
            value: b"row_v1_b".to_vec(),
        },
    ];
    redb.apply_batch(&seed_ops, None).unwrap();
    mdbx.apply_batch(&seed_ops, None).unwrap();

    // Test both true MVCC snapshot backends (Redb + MDBX): while reader thread holds
    // `begin_read_scope()`, a writer thread commits block 11 + a new key + overwritten key;
    // `read_watermark`, `for_each_in_slot`, `scan_prefix_at_watermark`, and
    // `scan_contract_kv_at_watermark_bounded` MUST all still observe block 10's exact snapshot!
    for (name, backend) in [
        ("redb", Arc::clone(&redb) as Arc<dyn FinalizedBackend>),
        ("mdbx", Arc::clone(&mdbx) as Arc<dyn FinalizedBackend>),
    ] {
        let scope = backend
            .begin_read_scope()
            .unwrap()
            .expect("MVCC backend returns pinned scope guard");

        let wm_before = backend.read_watermark().unwrap();
        assert_eq!(wm_before.lib_block_num, 10, "{name}");
        assert_eq!(
            wm_before.lib_block_time_us,
            Some(1_700_000_010_000_000),
            "{name}"
        );

        let writer_backend = Arc::clone(&backend);
        let writer = std::thread::spawn(move || {
            let ckpt_v2_11 = FinalizedCheckpointV2 {
                block_num: 11,
                block_id: *block_id_for(11).as_bytes(),
                block_time_us: 1_700_000_011_000_000,
            };
            writer_backend
                .apply_batch(
                    &[
                        StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: META_CHECKPOINT_KEY.to_vec(),
                            value: FinalizedCheckpoint {
                                block_num: 11,
                                block_id: *block_id_for(11).as_bytes(),
                            }
                            .encode()
                            .to_vec(),
                        },
                        StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: META_CHECKPOINT_V2_KEY.to_vec(),
                            value: ckpt_v2_11.encode().to_vec(),
                        },
                        StorageWriteOp::Put {
                            slot: StorageSlot::KeyValue,
                            key: encode_primary_row_key(100, 1, 10, 1).to_vec(),
                            value: b"row_v2_updated".to_vec(),
                        },
                        StorageWriteOp::Put {
                            slot: StorageSlot::KeyValue,
                            key: encode_primary_row_key(100, 1, 10, 3).to_vec(),
                            value: b"row_v2_added".to_vec(),
                        },
                    ],
                    None,
                )
                .unwrap();
        });
        writer.join().unwrap();

        // Still inside pinned read scope -> MUST observe block 10 snapshot across every API!
        let wm_pinned = backend.read_watermark().unwrap();
        assert_eq!(
            wm_pinned.lib_block_num, 10,
            "{name}: read_watermark drifted inside scope"
        );
        assert_eq!(wm_pinned.lib_block_time_us, Some(1_700_000_010_000_000));

        let mut visited = Vec::new();
        backend
            .for_each_in_slot(StorageSlot::KeyValue, &mut |k, v| {
                visited.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            visited.len(),
            2,
            "{name}: for_each_in_slot must reuse pinned snapshot"
        );
        assert_eq!(visited[0].1, b"row_v1_a");
        assert_eq!(visited[1].1, b"row_v1_b");

        let page = backend
            .scan_prefix_at_watermark(StorageSlot::KeyValue, &[], None, 10)
            .unwrap();
        assert_eq!(
            page.watermark.lib_block_num, 10,
            "{name}: scan_prefix_at_watermark must reuse pinned snapshot"
        );
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[0].1, b"row_v1_a");

        let bounded =
            scan_contract_kv_at_watermark_bounded(&*backend, 100, Some(1), Some(10), None, 10, 45)
                .unwrap();
        assert_eq!(bounded.watermark.lib_block_num, 10);
        assert_eq!(bounded.rows.len(), 1);
        assert!(bounded.has_more);

        // Dropping the scope releases the pinned snapshot; next read observes block 11!
        drop(scope);
        let wm_after = backend.read_watermark().unwrap();
        assert_eq!(wm_after.lib_block_num, 11, "{name}");
        assert_eq!(wm_after.lib_block_time_us, Some(1_700_000_011_000_000));
        let page_after = backend
            .scan_prefix_at_watermark(StorageSlot::KeyValue, &[], None, 10)
            .unwrap();
        assert_eq!(page_after.rows.len(), 3);
        assert_eq!(page_after.rows[0].1, b"row_v2_updated");

        // Writing only a newer ckpt:v1 without touching ckpt:v2 must NOT return stale timestamp!
        backend
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_KEY.to_vec(),
                    value: FinalizedCheckpoint {
                        block_num: 12,
                        block_id: *block_id_for(12).as_bytes(),
                    }
                    .encode()
                    .to_vec(),
                }],
                None,
            )
            .unwrap();
        let wm_v1_newer = backend.read_watermark().unwrap();
        assert_eq!(wm_v1_newer.lib_block_num, 12);
        assert_eq!(wm_v1_newer.lib_block_time_us, None);
    }
}

#[test]
fn prr066_bounded_mvcc_scan_enforces_byte_budget_and_progress_across_all_backends() {
    use antelope_state::scan_contract_kv_at_watermark_bounded;

    let tmp = TempDir::new().unwrap();
    let mem = MemBackend::new();
    let redb =
        RedbBackend::open_or_create(tmp.path().join("bounded.redb"), DurabilityMode::Deferred)
            .unwrap();
    let mdbx =
        MdbxBackend::open_or_create(tmp.path().join("bounded_mdbx"), DurabilityMode::NoMetaSync)
            .unwrap();

    // 4 rows under (code=7, scope=1, table=2): each key is 32 bytes; values are 200, 30, 30, 500 bytes.
    let rows_spec: [(u64, usize); 4] = [(1, 200), (2, 30), (3, 30), (4, 500)];
    let mut ops = vec![checkpoint_op(77)];
    for (pk, vlen) in rows_spec {
        ops.push(StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: encode_primary_row_key(7, 1, 2, pk).to_vec(),
            value: vec![pk as u8; vlen],
        });
    }
    mem.apply_batch(&ops, None).unwrap();
    redb.apply_batch(&ops, None).unwrap();
    mdbx.apply_batch(&ops, None).unwrap();

    let backends: [(&str, &dyn FinalizedBackend); 3] =
        [("mem", &mem), ("redb", &redb), ("mdbx", &mdbx)];

    for (name, b) in backends {
        // Budget = 100 bytes: row 1 is 32+200 = 232B (> 100B), so page 1 MUST still admit row 1
        // to guarantee forward pagination progress, with has_more=true!
        let p1 =
            scan_contract_kv_at_watermark_bounded(b, 7, Some(1), Some(2), None, 100, 100).unwrap();
        assert_eq!(
            p1.rows.len(),
            1,
            "{name}: oversized first row must still progress"
        );
        assert!(p1.has_more, "{name}");
        assert_eq!(decode_primary_row_key(&p1.rows[0].0).unwrap().3, 1);

        // Page 2 with budget = 130 bytes: row 2 (62B) + row 3 (62B) = 124B <= 130B; row 4 (532B) overflows.
        let p2 = scan_contract_kv_at_watermark_bounded(
            b,
            7,
            Some(1),
            Some(2),
            p1.next_cursor.as_deref(),
            100,
            130,
        )
        .unwrap();
        assert_eq!(p2.rows.len(), 2, "{name}: rows 2 and 3 should fit in 130B");
        assert!(p2.has_more, "{name}");
        assert_eq!(decode_primary_row_key(&p2.rows[0].0).unwrap().3, 2);
        assert_eq!(decode_primary_row_key(&p2.rows[1].0).unwrap().3, 3);

        // Page 3: oversized row 4 (532B) admitted alone, has_more = false.
        let p3 = scan_contract_kv_at_watermark_bounded(
            b,
            7,
            Some(1),
            Some(2),
            p2.next_cursor.as_deref(),
            100,
            100,
        )
        .unwrap();
        assert_eq!(p3.rows.len(), 1, "{name}");
        assert!(!p3.has_more, "{name}");
        assert!(p3.next_cursor.is_none(), "{name}");
        assert_eq!(decode_primary_row_key(&p3.rows[0].0).unwrap().3, 4);
    }
}

#[test]
fn prr061_chain_state_slot_entry_count_and_overlay_empty_check() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    assert!(state.is_overlay_empty());
    assert_eq!(state.slot_entry_count(StorageSlot::KeyValue).unwrap(), 0);

    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(10, 1, 1, 10, 1, b"a").unwrap();
        blk.kv_store(10, 1, 1, 10, 2, b"b").unwrap();
        assert!(!blk.is_overlay_empty());
        assert_eq!(blk.slot_entry_count(StorageSlot::KeyValue).unwrap(), 2);
        blk.commit_block(1, block_id_for(1)).unwrap();
    }
    assert!(!state.is_overlay_empty());
    assert_eq!(state.slot_entry_count(StorageSlot::KeyValue).unwrap(), 2);

    state.commit_irreversible(1).unwrap();
    assert!(state.is_overlay_empty());
    assert_eq!(state.slot_entry_count(StorageSlot::KeyValue).unwrap(), 2);

    // Overlay delete + overwrite + new insert reflected accurately before finalization.
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_remove(10, 1, 1, 1).unwrap();
        blk.kv_update(10, 1, 1, 2, 10, b"b2").unwrap();
        blk.kv_store(10, 1, 1, 10, 3, b"c").unwrap();
        blk.kv_store(10, 1, 1, 10, 4, b"d").unwrap();
        assert_eq!(blk.slot_entry_count(StorageSlot::KeyValue).unwrap(), 3);
        blk.commit_block(2, block_id_for(2)).unwrap();
    }
    assert_eq!(state.slot_entry_count(StorageSlot::KeyValue).unwrap(), 3);
    state.commit_irreversible(2).unwrap();
    assert!(state.is_overlay_empty());
    assert_eq!(state.slot_entry_count(StorageSlot::KeyValue).unwrap(), 3);
}

#[test]
fn prr079_pop_reversible_block_with_restore_reconstructs_exact_pre_images() {
    use std::collections::BTreeMap;

    fn run_case<B: FinalizedBackend>(mut state: ChainState<B>) {
        let mut mirror: BTreeMap<(ChainbaseTable, Vec<u8>), Vec<u8>> = BTreeMap::new();
        let apply_muts = |mirror: &mut BTreeMap<(ChainbaseTable, Vec<u8>), Vec<u8>>,
                          muts: &[TableMutation]| {
            for m in muts {
                match m {
                    TableMutation::Upsert { table, key, value } => {
                        mirror.insert((*table, key.clone()), value.clone());
                    }
                    TableMutation::Delete { table, key } => {
                        mirror.remove(&(*table, key.clone()));
                    }
                }
            }
        };

        // Block 1 (finalized): k1="fin1", k2="fin2", k3="fin3"
        {
            let mut b1 = state.open_block_session().unwrap();
            b1.kv_store(10, 1, 1, 10, 1, b"fin1").unwrap();
            b1.kv_store(10, 1, 1, 10, 2, b"fin2").unwrap();
            b1.kv_store(10, 1, 1, 10, 3, b"fin3").unwrap();
            let ws1 = b1.commit_block(1, block_id_for(1)).unwrap();
            apply_muts(&mut mirror, &ws1.mutations);
        }
        state.commit_irreversible(1).unwrap();
        let mirror_at_1 = mirror.clone();

        // Block 2 (reversible):
        // - k1 updated ("fin1" -> "rev2_k1")
        // - k2 deleted (tombstone shadowing finalized "fin2")
        // - k4 newly created ("rev2_k4")
        {
            let mut b2 = state.open_block_session().unwrap();
            b2.kv_update(10, 1, 1, 1, 10, b"rev2_k1").unwrap();
            b2.kv_remove(10, 1, 1, 2).unwrap();
            b2.kv_store(10, 1, 1, 10, 4, b"rev2_k4").unwrap();
            let ws2 = b2.commit_block(2, block_id_for(2)).unwrap();
            apply_muts(&mut mirror, &ws2.mutations);
        }
        let mirror_at_2 = mirror.clone();

        // Block 3 (reversible):
        // - k1 written MULTIPLE times in one block ("rev3_tmp" -> "rev3_final")
        // - k2 re-created ("rev3_reborn") over block 2's tombstone!
        // - k3 modified directly from finalized ("fin3" -> "rev3_k3")
        // - k4 deleted
        // - k5 newly created ("rev3_k5")
        {
            let mut b3 = state.open_block_session().unwrap();
            b3.kv_update(10, 1, 1, 1, 10, b"rev3_tmp").unwrap();
            b3.kv_update(10, 1, 1, 1, 10, b"rev3_final").unwrap();
            b3.kv_store(10, 1, 1, 10, 2, b"rev3_reborn").unwrap();
            b3.kv_update(10, 1, 1, 3, 10, b"rev3_k3").unwrap();
            b3.kv_remove(10, 1, 1, 4).unwrap();
            b3.kv_store(10, 1, 1, 10, 5, b"rev3_k5").unwrap();
            let ws3 = b3.commit_block(3, block_id_for(3)).unwrap();
            apply_muts(&mut mirror, &ws3.mutations);
        }

        // Pop block 3 with `collect_restore = true`: mirror must equal exact `mirror_at_2`!
        let (bn3, id3, restore3) = state
            .pop_reversible_block_with_restore(true)
            .unwrap()
            .expect("pop 3");
        assert_eq!((bn3, id3), (3, block_id_for(3)));
        assert!(!restore3.is_empty());
        apply_muts(&mut mirror, &restore3);
        assert_eq!(
            mirror, mirror_at_2,
            "popping block 3 must restore exact pre-block-3 state including tombstones & multi-writes"
        );

        // Pop block 2 with `collect_restore = true`: mirror must equal exact finalized `mirror_at_1`!
        let (bn2, id2, restore2) = state
            .pop_reversible_block_with_restore(true)
            .unwrap()
            .expect("pop 2");
        assert_eq!((bn2, id2), (2, block_id_for(2)));
        apply_muts(&mut mirror, &restore2);
        assert_eq!(
            mirror, mirror_at_1,
            "popping block 2 must restore finalized backend values and remove block-2 inserts"
        );

        // Verify `collect_restore = false` returns empty Vec with zero work.
        {
            let mut b2b = state.open_block_session().unwrap();
            b2b.kv_store(10, 1, 1, 10, 99, b"ephemeral").unwrap();
            b2b.commit_block(2, block_id_for(22)).unwrap();
        }
        let (_, _, empty_restore) = state
            .pop_reversible_block_with_restore(false)
            .unwrap()
            .expect("pop 2b");
        assert!(empty_restore.is_empty());
    }

    // Exercise across MemBackend, RedbBackend, and MdbxBackend!
    let tmp = TempDir::new().unwrap();
    run_case(ChainState::with_backend(
        MemBackend::new(),
        ReversibleLimits::default(),
    ));
    run_case(ChainState::with_backend(
        RedbBackend::open_or_create(tmp.path().join("restore.redb"), DurabilityMode::Deferred)
            .unwrap(),
        ReversibleLimits::default(),
    ));
    run_case(ChainState::with_backend(
        MdbxBackend::open_or_create(tmp.path().join("restore_mdbx"), DurabilityMode::NoMetaSync)
            .unwrap(),
        ReversibleLimits::default(),
    ));
}
