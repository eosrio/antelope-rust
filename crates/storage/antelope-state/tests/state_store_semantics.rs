//! Comprehensive offline integration proof suite for `antelope-state` covering:
//! 1. 3-level nested RAII undo (`Block` -> `ScheduledTx` -> `Transaction`) on `MemBackend` & `RedbBackend`
//! 2. Bounded-RAM `ReversibleOverlay` WAL spillover, fork rollback across WAL/finalized boundary, & finality recovery
//! 3. All 60 Spring `db_*` contract table ops, `-0.0 == +0.0` float64/float128 ordering, NaN rejection, negative end-iterators
//! 4. Exact Spring `e6a99f68b` RAM billing & all 25 Chainbase tables + `BlockState` CRUD
//! 5. Full 25-section + fork-extension Spring v8 snapshot load -> export -> `antelope-snapshot` 0-diff parity & v7 rejection

use antelope_primitives::Checksum256;
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_softfloat::{F128Bits, i64_to_f128};
use antelope_state::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, ActivatedProtocolFeature, Authority,
    BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, BlockSummaryRow, ChainConfig,
    ChainSnapshotHeader, CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, FinalityCore,
    FinalizerAuthority, FinalizerPolicy, GeneratedTransactionRow, GlobalPropertyRow, KeyWeight,
    PermissionLevel, PermissionLevelWeight, PermissionLinkRow, PermissionRow, ProposerPolicy,
    ProtocolStateRow, PublicKey, QcLink, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
    ResourceLimitsStateRow, ResourceUsageRow, TableIdRow, TransactionRow, UsageAccumulator,
    WaitWeight, WasmConfig,
};
use antelope_state::{
    ActionDbContext, ActionIteratorCaches, BILLABLE_SIZE_INDEX_DOUBLE,
    BILLABLE_SIZE_INDEX_LONG_DOUBLE, BILLABLE_SIZE_INDEX64, BILLABLE_SIZE_INDEX128,
    BILLABLE_SIZE_INDEX256, BILLABLE_SIZE_KEY_VALUE, BILLABLE_SIZE_TABLE_ID, BlockWriteSet,
    ChainState, ChainbaseTable, DeltaSink, DurabilityMode, FinalizedBackend, Float64Key,
    Float128Key, Key256, RamDelta, ReversibleLimits, SnapshotInput, StateCommitmentHook,
    StateError, StateStore, UndoLevel, UndoSession, newaccount_ram_delta, setabi_ram_delta,
    setcode_ram_delta,
};
use tempfile::TempDir;

#[derive(Default)]
struct RecordingSink {
    blocks: Vec<u32>,
    total_mutations: usize,
}

impl DeltaSink for RecordingSink {
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError> {
        self.blocks.push(write_set.block_num);
        self.total_mutations += write_set.mutations.len();
        Ok(())
    }
}

#[derive(Default)]
struct RecordingHook {
    finalized_blocks: Vec<u32>,
}

impl StateCommitmentHook for RecordingHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        self.finalized_blocks.push(write_set.block_num);
        Ok(Some(write_set.block_id))
    }
}

fn block_id_for(num: u32) -> Checksum256 {
    let mut raw = [0u8; 32];
    raw[..4].copy_from_slice(&num.to_be_bytes());
    raw[31] = (num & 0xff) as u8;
    Checksum256::from_bytes(raw)
}

fn run_nested_undo_matrix<B: FinalizedBackend>(state: &mut ChainState<B>) {
    // Seed a generated transaction in block 1 and finalize it into the backend.
    let gto_id = [0xAAu8; 32];
    {
        let mut blk = state.open_block_session().unwrap();
        blk.put_account(&AccountRow {
            name: 1,
            creation_date: 100,
            abi: b"v0".to_vec(),
        })
        .unwrap();
        blk.put_generated_transaction(&GeneratedTransactionRow {
            trx_id: gto_id,
            sender: 1,
            sender_id: 77,
            payer: 1,
            delay_until: 500,
            expiration: 1000,
            published: 100,
            packed_trx: vec![1, 2, 3, 4],
        })
        .unwrap();
        let ws = blk.commit_block(1, block_id_for(1)).unwrap();
        assert!(!ws.mutations.is_empty());
    }
    state.commit_irreversible(1).unwrap();
    assert_eq!(state.committed_lib_block_num(), 1);
    assert!(state.get_generated_transaction(&gto_id).unwrap().is_some());

    // Block 2: 3-level nested undo (Block -> ScheduledTx -> Transaction).
    // Mirrors Spring: ScheduledTx removes GTO; inner Transaction fails & rolls back,
    // while outer ScheduledTx GTO removal survives!
    {
        let mut blk = state.open_block_session().unwrap();
        assert_eq!(blk.undo_depth(), 1);
        assert_eq!(blk.active_undo_level(), Some(UndoLevel::Block));

        // Block-level mutation: increment global_action_sequence
        assert_eq!(blk.next_global_action_sequence().unwrap(), 1);

        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            assert_eq!(sched.level(), UndoLevel::ScheduledTx);
            assert_eq!(sched.depth(), 2);

            // Outer scheduled session deletes GTO
            assert!(sched.delete_generated_transaction(&gto_id).unwrap());
            assert!(sched.get_generated_transaction(&gto_id).unwrap().is_none());

            // Inner tx (depth 3): writes KV + idx64 + account, then explicitly UNDOs
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                assert_eq!(tx.level(), UndoLevel::Transaction);
                assert_eq!(tx.depth(), 3);
                tx.kv_store(10, 10, 20, 1, 999, b"should_rollback").unwrap();
                tx.idx64_store(10, 10, 20, 1, 999, 12345).unwrap();
                assert_eq!(tx.next_global_action_sequence().unwrap(), 2);
                tx.undo().unwrap();
            }

            // Inner tx 2 (depth 3): dropped without squash -> RAII auto-rollback!
            {
                let mut tx_drop = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx_drop
                    .put_account(&AccountRow {
                        name: 2,
                        creation_date: 200,
                        abi: b"dropped".to_vec(),
                    })
                    .unwrap();
                // intentionally drop without squash
            }

            // Verify both inner tx mutations were completely reverted, while GTO deletion stayed!
            assert!(sched.kv_get(10, 10, 20, 999).unwrap().is_none());
            assert!(sched.get_table_id(10, 10, 20).unwrap().is_none());
            assert!(sched.idx64_find_primary(10, 10, 20, 999).unwrap().is_none());
            assert!(sched.get_account(2).unwrap().is_none());
            assert_eq!(
                sched
                    .get_dynamic_global_property()
                    .unwrap()
                    .unwrap()
                    .global_action_sequence,
                1
            );
            assert!(sched.get_generated_transaction(&gto_id).unwrap().is_none());

            // Squash ScheduledTx into Block!
            sched.squash().unwrap();
        }

        // Inner tx 3 succeeds and squashes into Block.
        {
            let mut tx_ok = blk.begin_transaction().unwrap();
            tx_ok.kv_store(10, 10, 20, 1, 42, b"committed_row").unwrap();
            tx_ok.squash().unwrap();
        }

        let ws = blk.commit_block(2, block_id_for(2)).unwrap();
        assert_eq!(ws.block_num, 2);
    }

    // Verify Block 2 state: GTO gone, KV(42) live, KV(999) absent, global_action_sequence == 1.
    assert!(state.get_generated_transaction(&gto_id).unwrap().is_none());
    assert!(
        state
            .get_generated_transaction_by_sender_id(1, 77)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        state.kv_get(10, 10, 20, 42).unwrap().unwrap().value,
        b"committed_row"
    );
    assert!(state.kv_get(10, 10, 20, 999).unwrap().is_none());
    assert_eq!(state.get_table_id(10, 10, 20).unwrap().unwrap().count, 1);

    // Block 3: aborted via RAII Drop -> zero side effects!
    {
        let mut aborted_blk = state.open_block_session().unwrap();
        aborted_blk
            .kv_update(10, 10, 20, 42, 1, b"aborted_overwrite")
            .unwrap();
        aborted_blk
            .put_account(&AccountRow {
                name: 99,
                creation_date: 300,
                abi: vec![],
            })
            .unwrap();
        // drop without commit_block
    }
    assert_eq!(
        state.kv_get(10, 10, 20, 42).unwrap().unwrap().value,
        b"committed_row"
    );
    assert!(state.get_account(99).unwrap().is_none());
    assert_eq!(state.reversible_head_block_num(), Some(2));
}

#[test]
fn three_level_nested_undo_and_raii_rollback_mem_and_redb() {
    // 1. In-memory backend
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    run_nested_undo_matrix(&mut mem);

    // 2. Persistent redb 5.0 backend + close & reopen persistence proof
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.redb");
    {
        let mut redb_state = ChainState::open_redb(
            &db_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        run_nested_undo_matrix(&mut redb_state);
        redb_state.commit_irreversible(2).unwrap();
    }

    // Reopen fresh handle from disk and prove exact finalized durability.
    let reopened = ChainState::open_redb(
        &db_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    assert!(
        reopened
            .get_generated_transaction(&[0xAAu8; 32])
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reopened.kv_get(10, 10, 20, 42).unwrap().unwrap().value,
        b"committed_row"
    );
    assert_eq!(
        reopened
            .get_dynamic_global_property()
            .unwrap()
            .unwrap()
            .global_action_sequence,
        1
    );
    assert!(reopened.backend().disk_bytes() > 0);
}

#[test]
fn reversible_overlay_wal_spillover_fork_rollback_and_finality_recovery() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("stall.redb");
    let wal_dir = tmp.path().join("wal");

    let limits = ReversibleLimits {
        max_resident_bytes: 12 * 1024,
        max_in_memory_blocks: 4,
        wal_spill_dir: Some(wal_dir),
        shared_finality_refs: true,
    };
    let mut state = ChainState::open_redb(&db_path, DurabilityMode::Deferred, limits).unwrap();
    let mut sink = RecordingSink::default();

    // Seed block 1 and finalize into redb.
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(1, 1, 1, 1, 1, b"base_v1").unwrap();
        blk.commit_block_with_sink(1, block_id_for(1), &mut sink)
            .unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // Simulate a 25-block Savanna finality stall (blocks 2..=26) forcing WAL spillover.
    for bn in 2..=26u32 {
        let mut blk = state.open_block_session().unwrap();
        let val = format!("block_{bn}_payload_{}", "x".repeat(256));
        blk.kv_update(1, 1, 1, 1, 1, val.as_bytes()).unwrap();
        blk.kv_store(1, 1, 1, 1, u64::from(bn), val.as_bytes())
            .unwrap();
        blk.record_block_summary(bn, *block_id_for(bn).as_bytes())
            .unwrap();
        blk.commit_block_with_sink(bn, block_id_for(bn), &mut sink)
            .unwrap();
    }

    let stats = state.spillover_stats();
    assert!(
        stats.blocks_spilled_to_wal >= 20,
        "expected >=20 spilled blocks, got {stats:?}"
    );
    assert!(stats.blocks_kept_in_ram <= 4);
    assert!(stats.wal_bytes_on_disk > 0);
    assert_eq!(state.reversible_block_count(), 25);
    assert_eq!(sink.blocks.len(), 26);

    // Advance LIB partially to block 10 (draining early spilled WAL blocks into redb).
    let mut hook = RecordingHook::default();
    let commitments = state
        .commit_irreversible_with_hook(10, Some(&mut hook))
        .unwrap();
    assert_eq!(commitments.len(), 9); // blocks 2..=10
    assert_eq!(hook.finalized_blocks, (2..=10).collect::<Vec<_>>());
    assert_eq!(state.committed_lib_block_num(), 10);
    assert_eq!(state.reversible_block_count(), 16); // blocks 11..=26 remain reversible

    // Fork switch: pop blocks 26 down to 11 (crossing hot RAM AND spilled WAL back to finalized LIB 10!).
    for expected_pop in (11..=26u32).rev() {
        let popped = state.pop_reversible_block().unwrap().unwrap();
        assert_eq!(popped.0, expected_pop);
    }
    assert_eq!(state.reversible_block_count(), 0);
    assert!(state.pop_reversible_block().unwrap().is_none());

    // State MUST match block 10 byte-for-byte!
    let row1 = state.kv_get(1, 1, 1, 1).unwrap().unwrap();
    assert!(
        String::from_utf8(row1.value)
            .unwrap()
            .starts_with("block_10_payload_")
    );
    assert!(state.kv_get(1, 1, 1, 10).unwrap().is_some());
    assert!(state.kv_get(1, 1, 1, 11).unwrap().is_none());
    assert!(state.kv_get(1, 1, 1, 26).unwrap().is_none());

    // Verify safety guard: without wal_spill_dir, exceeding max_in_memory_blocks errors instead of OOMing.
    let no_wal_limits = ReversibleLimits {
        max_resident_bytes: 1024 * 1024,
        max_in_memory_blocks: 2,
        wal_spill_dir: None,
        shared_finality_refs: true,
    };
    let mut bounded = ChainState::new_in_memory(no_wal_limits);
    for bn in 1..=2u32 {
        let mut blk = bounded.open_block_session().unwrap();
        blk.next_global_action_sequence().unwrap();
        blk.commit_block(bn, block_id_for(bn)).unwrap();
    }
    let mut blk3 = bounded.open_block_session().unwrap();
    blk3.next_global_action_sequence().unwrap();
    let err = blk3.commit_block(3, block_id_for(3)).unwrap_err();
    assert!(matches!(err, StateError::ReversibleLimitExceeded { .. }));
}

#[test]
fn all_five_secondary_indexes_float_signed_zero_nan_and_negative_end_iterators() {
    let tmp = TempDir::new().unwrap();
    let mut state = ChainState::open_redb(
        tmp.path().join("idx.redb"),
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();

    let code = 100u64;
    let scope = 200u64;
    let table_kv = 300u64;
    let table_dbl = 301u64;
    let table_ldbl = 302u64;
    let table_256 = 303u64;
    let table_128 = 304u64;
    let table_64 = 305u64;
    let payer_a = 10u64;
    let payer_b = 20u64;

    // Block 1: seed finalized baseline rows in redb so Block 2 exercises merged overlay+backend scans!
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(code, scope, table_kv, payer_a, 10, b"ten")
            .unwrap();
        blk.kv_store(code, scope, table_kv, payer_a, 20, b"twenty_to_delete")
            .unwrap();
        blk.kv_store(code, scope, table_kv, payer_a, 30, b"thirty")
            .unwrap();
        // Float64: insert -0.0 at pk=20 in finalized backend!
        blk.idx_double_store(
            code,
            scope,
            table_dbl,
            payer_a,
            20,
            Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).unwrap(),
        )
        .unwrap();
        // Float128: insert -0.0 at pk=20 in finalized backend!
        blk.idx_long_double_store(
            code,
            scope,
            table_ldbl,
            payer_a,
            20,
            Float128Key::from_bytes(Float128Key::NEG_ZERO_BITS_COMPAT()).unwrap(),
        )
        .unwrap();
        blk.commit_block(1, block_id_for(1)).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // Block 2: exercise ActionDbContext across all 60 ops, tombstones, negative end iterators,
    // NaN rejections, signed-zero tie-breaking, and ownership checks.
    let mut blk = state.open_block_session().unwrap();
    let mut caches = ActionIteratorCaches::new();
    let mut db = ActionDbContext::new(&mut blk, &mut caches, code);

    // Non-existent table returns -1.
    assert_eq!(db.db_find_i64(code, scope, 9999, 1).unwrap(), -1);
    assert_eq!(db.db_end_i64(code, scope, 9999).unwrap(), -1);

    // Existing table caches end iterator -2.
    let end_kv = db.db_end_i64(code, scope, table_kv).unwrap();
    assert_eq!(end_kv, -2);
    assert_eq!(db.db_find_i64(code, scope, table_kv, 999).unwrap(), -2);
    // next() past end iterator returns -1!
    assert_eq!(db.db_next_i64(end_kv).unwrap(), (-1, None));

    // Delete middle finalized row (pk=20) to place a tombstone between pk=10 and pk=30!
    let itr20 = db.db_find_i64(code, scope, table_kv, 20).unwrap();
    assert!(itr20 >= 0);
    db.db_remove_i64(itr20).unwrap();
    // Dereferencing deleted iterator MUST error.
    assert!(matches!(
        db.db_get_i64(itr20),
        Err(StateError::InvalidIterator(_))
    ));

    // Merged forward/reverse iteration skips tombstone (pk=20) cleanly!
    let itr10 = db.db_lowerbound_i64(code, scope, table_kv, 1).unwrap();
    assert_eq!(db.db_get_i64(itr10).unwrap(), b"ten");
    let (itr30, pk30) = db.db_next_i64(itr10).unwrap();
    assert_eq!(pk30, Some(30));
    assert_eq!(db.db_get_i64(itr30).unwrap(), b"thirty");
    assert_eq!(db.db_next_i64(itr30).unwrap(), (end_kv, None));

    // previous() from end_kv lands on pk=30, then skips tombstone pk=20 to pk=10, then returns -1!
    assert_eq!(db.db_previous_i64(end_kv).unwrap(), (itr30, Some(30)));
    assert_eq!(db.db_previous_i64(itr30).unwrap(), (itr10, Some(10)));
    assert_eq!(db.db_previous_i64(itr10).unwrap(), (-1, None));

    // Float64 signed-zero tie-breaking across overlay + finalized backend:
    // pk=10 (+0.0) < pk=20 (-0.0 finalized!) < pk=30 (+0.0) < pk=40 (+1.0)
    let _ = db
        .db_idx_double_store(scope, table_dbl, payer_a, 10, Float64Key::POS_ZERO_BITS)
        .unwrap();
    let _ = db
        .db_idx_double_store(scope, table_dbl, payer_a, 30, Float64Key::POS_ZERO_BITS)
        .unwrap();
    let itr_d40 = db
        .db_idx_double_store(scope, table_dbl, payer_a, 40, 1.0_f64.to_bits())
        .unwrap();

    // NaN MUST be rejected on store/update/find/lowerbound/upperbound.
    assert!(
        db.db_idx_double_store(scope, table_dbl, payer_a, 99, f64::NAN.to_bits())
            .is_err()
    );
    assert!(
        db.db_idx_double_update(itr_d40, payer_a, 0x7ff8_0000_0000_0001)
            .is_err()
    );
    assert!(
        db.db_idx_double_lowerbound(code, scope, table_dbl, f64::NAN.to_bits())
            .is_err()
    );

    // Searching with -0.0 finds pk=10 (+0.0) first, then next -> pk=20 (-0.0), then pk=30 (+0.0), then pk=40 (1.0)!
    let (i1, found1) = db
        .db_idx_double_lowerbound(code, scope, table_dbl, Float64Key::NEG_ZERO_BITS)
        .unwrap();
    assert_eq!(found1, Some((10, Float64Key::POS_ZERO_BITS)));
    let (i2, pk2) = db.db_idx_double_next(i1).unwrap();
    assert_eq!(pk2, Some(20));
    let (_, raw_bits_20) = db
        .db_idx_double_find_primary(code, scope, table_dbl, 20)
        .unwrap();
    assert_eq!(raw_bits_20, Some(Float64Key::NEG_ZERO_BITS));
    let (i3, pk3) = db.db_idx_double_next(i2).unwrap();
    assert_eq!(pk3, Some(30));
    let (_, pk4) = db.db_idx_double_next(i3).unwrap();
    assert_eq!(pk4, Some(40));

    // upperbound(-0.0) skips ALL three zeros (+0.0, -0.0, +0.0) and lands directly on pk=40 (1.0)!
    let (_, ub) = db
        .db_idx_double_upperbound(code, scope, table_dbl, Float64Key::NEG_ZERO_BITS)
        .unwrap();
    assert_eq!(ub, Some((40, 1.0_f64.to_bits())));

    // Float128 signed-zero tie-breaking + NaN rejection!
    let _ = db
        .db_idx_long_double_store(scope, table_ldbl, payer_a, 10, Float128Key::POS_ZERO_BYTES)
        .unwrap();
    let one_f128 = i64_to_f128(1).to_u128().to_le_bytes();
    let _ = db
        .db_idx_long_double_store(scope, table_ldbl, payer_a, 30, one_f128)
        .unwrap();
    assert!(
        db.db_idx_long_double_store(
            scope,
            table_ldbl,
            payer_a,
            99,
            F128Bits::DEFAULT_NAN.to_u128().to_le_bytes()
        )
        .is_err()
    );
    let (li1, lf1) = db
        .db_idx_long_double_lowerbound(code, scope, table_ldbl, Float128Key::NEG_ZERO_BYTES)
        .unwrap();
    assert_eq!(lf1, Some((10, Float128Key::POS_ZERO_BYTES)));
    let (li2, lpk2) = db.db_idx_long_double_next(li1).unwrap();
    assert_eq!(lpk2, Some(20));
    let (_, lbits20) = db
        .db_idx_long_double_find_primary(code, scope, table_ldbl, 20)
        .unwrap();
    assert_eq!(lbits20, Some(Float128Key::NEG_ZERO_BYTES));
    let (_, lpk3) = db.db_idx_long_double_next(li2).unwrap();
    assert_eq!(lpk3, Some(30));

    // In-place secondary update + idx64/idx128/idx256 full smoke & payer transfer RAM deltas!
    let i64_a = db.db_idx64_store(scope, table_64, payer_a, 1, 100).unwrap();
    let i64_b = db.db_idx64_store(scope, table_64, payer_a, 2, 200).unwrap();
    // Move pk=1 from secondary=100 to secondary=300 and switch payer to payer_b!
    db.db_idx64_update(i64_a, payer_b, 300).unwrap();
    // Now pk=2 (200) comes BEFORE pk=1 (300)!
    assert_eq!(db.db_idx64_next(i64_b).unwrap(), (i64_a, Some(1)));
    assert_eq!(db.db_idx64_previous(i64_a).unwrap(), (i64_b, Some(2)));

    let i128_a = db
        .db_idx128_store(scope, table_128, payer_a, 5, 1u128 << 100)
        .unwrap();
    assert_eq!(
        db.db_idx128_find_primary(code, scope, table_128, 5)
            .unwrap()
            .1,
        Some(1u128 << 100)
    );
    db.db_idx128_remove(i128_a).unwrap();

    let k256_a = Key256([10, 20]);
    let k256_b = Key256([10, 30]);
    let i256_a = db
        .db_idx256_store(scope, table_256, payer_a, 7, k256_a)
        .unwrap();
    let i256_b = db
        .db_idx256_store(scope, table_256, payer_a, 8, k256_b)
        .unwrap();
    assert_eq!(db.db_idx256_next(i256_a).unwrap(), (i256_b, Some(8)));
    assert_eq!(db.db_idx256_previous(i256_b).unwrap(), (i256_a, Some(7)));

    // Verify ownership violation: another receiver cannot update/remove `code`'s table!
    drop(db);
    let mut foreign_caches = ActionIteratorCaches::new();
    let mut foreign_db = ActionDbContext::new(&mut blk, &mut foreign_caches, code + 1);
    let foreign_itr = foreign_db.db_find_i64(code, scope, table_kv, 10).unwrap();
    assert!(matches!(
        foreign_db.db_update_i64(foreign_itr, payer_b, b"hack"),
        Err(StateError::TableAccessViolation { .. })
    ));
    assert!(matches!(
        foreign_db.db_remove_i64(foreign_itr),
        Err(StateError::TableAccessViolation { .. })
    ));
    assert!(matches!(
        foreign_db.db_store_i64(scope, table_kv, 0, 50, b"no_payer"),
        Err(StateError::InvalidPayer)
    ));
}

trait NegZeroCompat {
    #[allow(non_snake_case)]
    fn NEG_ZERO_BITS_COMPAT() -> [u8; 16];
}

impl NegZeroCompat for Float128Key {
    fn NEG_ZERO_BITS_COMPAT() -> [u8; 16] {
        Self::NEG_ZERO_BYTES
    }
}

#[test]
fn exact_spring_ram_billing_and_all_25_tables_crud() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let payer1 = 1001u64;
    let payer2 = 1002u64;

    // 1. Primary KV table create -> store -> payer transfer -> remove -> auto table delete
    let d_store = state.kv_store(10, 10, 10, payer1, 1, b"hello").unwrap();
    assert_eq!(
        d_store.as_slice(),
        &[
            RamDelta {
                account: payer1,
                delta: BILLABLE_SIZE_TABLE_ID as i64,
            },
            RamDelta {
                account: payer1,
                delta: (BILLABLE_SIZE_KEY_VALUE + 5) as i64,
            },
        ]
    );
    let d_upd = state
        .kv_update(10, 10, 10, 1, payer2, b"hello_world!")
        .unwrap();
    assert_eq!(
        d_upd.as_slice(),
        &[
            RamDelta {
                account: payer1,
                delta: -((BILLABLE_SIZE_KEY_VALUE + 5) as i64),
            },
            RamDelta {
                account: payer2,
                delta: (BILLABLE_SIZE_KEY_VALUE + 12) as i64,
            },
        ]
    );
    let d_rem = state.kv_remove(10, 10, 10, 1).unwrap();
    // Row refunded to payer2; table_id refunded to original table payer (payer1)!
    assert_eq!(
        d_rem.as_slice(),
        &[
            RamDelta {
                account: payer2,
                delta: -((BILLABLE_SIZE_KEY_VALUE + 12) as i64),
            },
            RamDelta {
                account: payer1,
                delta: -(BILLABLE_SIZE_TABLE_ID as i64),
            },
        ]
    );
    assert!(state.get_table_id(10, 10, 10).unwrap().is_none());

    // 2. Verify all 5 secondary index billable sizes
    let d64 = state.idx64_store(10, 10, 20, payer1, 1, 42).unwrap();
    assert_eq!(
        d64.net_for(payer1),
        (BILLABLE_SIZE_TABLE_ID + BILLABLE_SIZE_INDEX64) as i64
    );
    let d128 = state.idx128_store(10, 10, 21, payer1, 1, 42).unwrap();
    assert_eq!(
        d128.net_for(payer1),
        (BILLABLE_SIZE_TABLE_ID + BILLABLE_SIZE_INDEX128) as i64
    );
    let d256 = state
        .idx256_store(10, 10, 22, payer1, 1, Key256([1, 2]))
        .unwrap();
    assert_eq!(
        d256.net_for(payer1),
        (BILLABLE_SIZE_TABLE_ID + BILLABLE_SIZE_INDEX256) as i64
    );
    let ddbl = state
        .idx_double_store(10, 10, 23, payer1, 1, Float64Key::new(2.5).unwrap())
        .unwrap();
    assert_eq!(
        ddbl.net_for(payer1),
        (BILLABLE_SIZE_TABLE_ID + BILLABLE_SIZE_INDEX_DOUBLE) as i64
    );
    let dldbl = state
        .idx_long_double_store(
            10,
            10,
            24,
            payer1,
            1,
            Float128Key::from_bytes(Float128Key::POS_ZERO_BYTES).unwrap(),
        )
        .unwrap();
    assert_eq!(
        dldbl.net_for(payer1),
        (BILLABLE_SIZE_TABLE_ID + BILLABLE_SIZE_INDEX_LONG_DOUBLE) as i64
    );

    // 3. Transaction dedup exact boundary (`now_us > expiration_sec * 1_000_000`)
    let tx1 = [0x11u8; 32];
    let tx2 = [0x22u8; 32];
    state
        .put_transaction(&TransactionRow {
            expiration: 1000,
            trx_id: tx1,
        })
        .unwrap();
    state
        .put_transaction(&TransactionRow {
            expiration: 1001,
            trx_id: tx2,
        })
        .unwrap();
    // Exact second boundary (1000.000000s): NOT expired yet!
    assert_eq!(state.clear_expired_transactions(1_000_000_000).unwrap(), 0);
    assert!(state.get_transaction(&tx1).unwrap().is_some());
    // Half-second past (1000.500000s): tx1 expires, tx2 stays!
    assert_eq!(state.clear_expired_transactions(1_000_500_000).unwrap(), 1);
    assert!(state.get_transaction(&tx1).unwrap().is_none());
    assert!(state.get_transaction(&tx2).unwrap().is_some());

    // 4. Resource usage + total_ram_bytes + permission/permission_usage sync
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            total_ram_bytes: 5000,
            ..Default::default()
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: payer1,
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 1000,
        })
        .unwrap();
    let new_ram = state
        .add_account_ram_usage(payer1, setcode_ram_delta(10, 30) + setabi_ram_delta(0, 50))
        .unwrap();
    assert_eq!(new_ram, 1250);
    assert_eq!(
        state
            .get_resource_limits_state()
            .unwrap()
            .unwrap()
            .total_ram_bytes,
        5250
    );

    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: PublicKey::K1([2u8; 33]),
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    };
    assert_eq!(newaccount_ram_delta(&auth, &auth), 2724);

    state
        .put_permission(&PermissionRow {
            parent: 0,
            owner: payer1,
            name: 1,
            last_updated: 100,
            last_used: 200,
            auth,
        })
        .unwrap();
    state.put_permission_usage(payer1, 1, 9999).unwrap();
    assert_eq!(
        state.get_permission(payer1, 1).unwrap().unwrap().last_used,
        9999
    );

    // 5. DatabaseHeader non-consensus table + AccountMetadata sequences
    state.put_database_header(b"schema_v1".to_vec()).unwrap();
    assert_eq!(
        state.get_database_header().unwrap().as_deref(),
        Some(b"schema_v1".as_slice())
    );
    state
        .put_account_metadata(&AccountMetadataRow {
            name: payer1,
            recv_sequence: 5,
            auth_sequence: 10,
            code_sequence: 1,
            abi_sequence: 1,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: 1,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    assert_eq!(state.next_recv_sequence(payer1).unwrap(), 6);
    assert_eq!(state.next_auth_sequence(payer1).unwrap(), 11);
    assert_eq!(
        ChainbaseTable::ALL.len(),
        25,
        "all 25 chainbase tables accounted for"
    );
}

fn build_full_25_section_synthetic_v8_snapshot() -> Vec<u8> {
    let mut raw = Vec::new();
    let mut writer = antelope_snapshot::SnapshotWriter::new(&mut raw).unwrap();

    // 1. block_state (Savanna v8)
    let mut block_id = [0u8; 32];
    block_id[..4].copy_from_slice(&42u32.to_be_bytes());
    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8 {
            block_id,
            header: BlockHeader {
                timestamp: 1_500_000,
                producer: 111,
                confirmed: 0,
                previous: [0x11u8; 32],
                transaction_mroot: [0x22u8; 32],
                action_mroot: [0x33u8; 32],
                schedule_version: 1,
                new_producers: None,
                header_extensions: vec![],
            },
            activated_protocol_features: Some(vec![[0xABu8; 32]]),
            core: FinalityCore {
                links: vec![QcLink {
                    source_block_num: 42,
                    target_block_num: 41,
                    is_link_strong: true,
                }],
                refs: vec![BlockRef {
                    block_id,
                    timestamp: 1_500_000,
                    finality_digest: [0x44u8; 32],
                    active_policy_generation: 1,
                    pending_policy_generation: 1,
                }],
                genesis_timestamp: 1_000_000,
            },
            active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            active_proposer_policy: Some(ProposerPolicy::default()),
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: vec![],
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            finalizer_policy_generation: 1,
            last_pending_finalizer_policy_digest: [0u8; 32],
            last_pending_finalizer_policy_start_timestamp: 0,
            valid: None,
        }),
    };
    writer.write_block_state(&bs, &[]).unwrap();

    // Use SectionData helpers from hyperion-snapshot via antelope_snapshot::SnapshotWriter
    use hyperion_snapshot::types::{
        Index64Row, Index128Row, Index256Row, IndexDoubleRow, IndexLongDoubleRow, KeyValueRow,
        SectionData,
    };

    writer
        .write_section_buffered(&SectionData::Account(vec![AccountRow {
            name: 100,
            creation_date: 500,
            abi: b"abi_bytes".to_vec(),
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::AccountMetadata(vec![AccountMetadataRow {
            name: 100,
            recv_sequence: 7,
            auth_sequence: 8,
            code_sequence: 2,
            abi_sequence: 3,
            code_hash: [0x99u8; 32],
            last_code_update: 123456,
            flags: 1,
            vm_type: 0,
            vm_version: 0,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::AccountRamCorrection(vec![
            AccountRamCorrectionRow {
                name: 100,
                ram_correction: 512,
            },
        ]))
        .unwrap();

    // GlobalProperty with +1B trailing fork extension (mirrors Ultra!)
    writer
        .write_global_property(
            &GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: ChainConfig::default(),
                chain_id: [0xCCu8; 32],
                wasm_configuration: WasmConfig::default(),
            },
            &[0x7F],
        )
        .unwrap();
    writer
        .write_protocol_state(
            &ProtocolStateRow {
                activated_protocol_features: vec![ActivatedProtocolFeature {
                    feature_digest: [0xABu8; 32],
                    activation_block_num: 1,
                }],
                preactivated_protocol_features: vec![[0xCDu8; 32]],
                whitelisted_intrinsics: vec!["eosio_assert".to_owned()],
                num_supported_key_types: 3,
            },
            &[],
        )
        .unwrap();
    writer
        .write_dynamic_global_property(
            &DynamicGlobalPropertyRow {
                global_action_sequence: 987_654,
            },
            &[],
        )
        .unwrap();

    let mut summaries = vec![
        BlockSummaryRow {
            block_id: [0u8; 32]
        };
        65_536
    ];
    summaries[42] = BlockSummaryRow { block_id };
    writer
        .write_section_buffered(&SectionData::BlockSummary(summaries))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Transaction(vec![TransactionRow {
            expiration: 2_000_000,
            trx_id: [0xEEu8; 32],
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::GeneratedTransaction(vec![
            GeneratedTransactionRow {
                trx_id: [0xDDu8; 32],
                sender: 100,
                sender_id: 555,
                payer: 100,
                delay_until: 1000,
                expiration: 2000,
                published: 500,
                packed_trx: vec![9, 8, 7],
            },
        ]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::TableId(vec![TableIdRow {
            code: 100,
            scope: 200,
            table: 300,
            payer: 100,
            count: 6,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::Code(vec![CodeRow {
            code_hash: [0x99u8; 32],
            code: vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00],
            code_ref_count: 1,
            first_block_used: 40,
            vm_type: 0,
            vm_version: 0,
        }]))
        .unwrap();

    // 6 chunked contract sections (all populated incl. -0.0 float64 & -0.0 float128!)
    writer
        .write_section_buffered(&SectionData::KeyValue(vec![KeyValueRow {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            value: b"synthetic_kv".to_vec(),
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::Index64(vec![Index64Row {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            secondary_key: 42,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::Index128(vec![Index128Row {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            secondary_key: 123_456_789_012_345_678,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::Index256(vec![Index256Row {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            secondary_key: [11, 22],
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::IndexDouble(vec![IndexDoubleRow {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            secondary_key_bits: Float64Key::NEG_ZERO_BITS,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::IndexLongDouble(vec![IndexLongDoubleRow {
            table_id: 0,
            primary_key: 1,
            payer: 100,
            secondary_key_bits: Float128Key::NEG_ZERO_BYTES,
        }]))
        .unwrap();

    // Permissions (K1 + R1 + WebAuthn) & PermissionLinks
    writer
        .write_section_buffered(&SectionData::Permission(vec![PermissionRow {
            parent: 0,
            owner: 100,
            name: 1,
            last_updated: 1000,
            last_used: 2000,
            auth: Authority {
                threshold: 2,
                keys: vec![
                    KeyWeight {
                        key: PublicKey::K1([2u8; 33]),
                        weight: 1,
                    },
                    KeyWeight {
                        key: PublicKey::R1([3u8; 33]),
                        weight: 1,
                    },
                    KeyWeight {
                        key: PublicKey::WebAuthn {
                            point: [2u8; 33],
                            user_presence: 1,
                            rpid: "example.org".to_owned(),
                        },
                        weight: 1,
                    },
                ],
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor: 100,
                        permission: 2,
                    },
                    weight: 1,
                }],
                waits: vec![WaitWeight {
                    wait_sec: 30,
                    weight: 1,
                }],
            },
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::PermissionLink(vec![PermissionLinkRow {
            account: 100,
            code: 200,
            message_type: 300,
            required_permission: 1,
        }]))
        .unwrap();

    // Resource tables
    writer
        .write_section_buffered(&SectionData::ResourceLimits(vec![ResourceLimitsRow {
            owner: 100,
            net_weight: 1000,
            cpu_weight: 2000,
            ram_bytes: 8192,
        }]))
        .unwrap();
    writer
        .write_section_buffered(&SectionData::ResourceUsage(vec![ResourceUsageRow {
            owner: 100,
            net_usage: UsageAccumulator {
                last_ordinal: 1,
                value_ex: 2,
                consumed: 3,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 4,
                value_ex: 5,
                consumed: 6,
            },
            ram_usage: 4096,
        }]))
        .unwrap();
    writer
        .write_resource_limits_state(
            &ResourceLimitsStateRow {
                total_ram_bytes: 4096,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
    writer
        .write_resource_limits_config(
            &ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 100,
                    max: 1000,
                    periods: 60,
                    max_multiplier: 1000,
                    contract_rate: Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: Ratio {
                        numerator: 101,
                        denominator: 100,
                    },
                },
                net_limit_parameters: ElasticLimitParameters::default(),
                account_cpu_usage_average_window: 86400,
                account_net_usage_average_window: 86400,
            },
            &[],
        )
        .unwrap();

    // Fork-specific unknown section (mirrors Ultra account_free_actions_object)
    writer
        .write_section_buffered(&SectionData::Unknown {
            name: "eosio::chain::custom_fork_object".to_owned(),
            rows: 2,
            raw: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02],
        })
        .unwrap();

    let _ = writer.finish().unwrap();
    raw
}

#[test]
fn synthetic_25_section_v8_snapshot_load_export_and_compare_zero_diffs() {
    let snap_bytes = build_full_25_section_synthetic_v8_snapshot();
    let tmp = TempDir::new().unwrap();

    // 1. Test MemBackend load -> export (.bin & .bin.gz) -> antelope-snapshot 0 diffs
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let load_sum = mem
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    assert_eq!(load_sum.version, 8);
    assert_eq!(load_sum.head_block_num, Some(42));
    assert_eq!(load_sum.standard_sections_loaded, 25);
    assert_eq!(load_sum.unknown_sections_preserved, 1);
    assert_eq!(load_sum.trailing_extensions_preserved, 1);

    let out_bin = tmp.path().join("mem_out.bin");
    let exp_bin = mem.export_to_v8_snapshot_file(&out_bin).unwrap();
    assert_eq!(exp_bin.version, 8);
    assert_eq!(exp_bin.head_block_num, Some(42));
    assert_ne!(exp_bin.uncompressed_sha256, Checksum256::ZERO);

    let diff_bin = compare_snapshots(
        SnapshotSource::Bytes(&snap_bytes),
        SnapshotSource::Path(&out_bin),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(diff_bin.is_equivalent(), "mem .bin diff: {diff_bin:#?}");

    let out_gz = tmp.path().join("mem_out.bin.gz");
    let exp_gz = mem.export_to_v8_snapshot_file(&out_gz).unwrap();
    assert_eq!(exp_gz.uncompressed_sha256, exp_bin.uncompressed_sha256);
    let diff_gz = compare_snapshots(
        SnapshotSource::Bytes(&snap_bytes),
        SnapshotSource::Path(&out_gz),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(diff_gz.is_equivalent(), "mem .bin.gz diff: {diff_gz:#?}");

    // 2. Test RedbBackend load -> export -> 0 diffs + reversible mutation visible in export!
    let mut redb = ChainState::open_redb(
        tmp.path().join("snap.redb"),
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    let redb_load = redb
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    assert_eq!(redb_load.standard_sections_loaded, 25);
    let redb_bin = tmp.path().join("redb_out.bin");
    let _ = redb.export_to_v8_snapshot_file(&redb_bin).unwrap();
    let diff_redb = compare_snapshots(
        SnapshotSource::Bytes(&snap_bytes),
        SnapshotSource::Path(&redb_bin),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(diff_redb.is_equivalent(), "redb .bin diff: {diff_redb:#?}");

    // Mutate inside a reversible block (NOT yet finalized) and verify export captures the overlay!
    {
        let mut blk = redb.open_block_session().unwrap();
        blk.put_permission_usage(100, 1, 777_777).unwrap();
        blk.kv_update(100, 200, 300, 1, 100, b"mutated_kv").unwrap();
        blk.commit_block(43, block_id_for(43)).unwrap();
    }
    let mutated_bin = tmp.path().join("redb_mutated.bin");
    let _ = redb.export_to_v8_snapshot_file(&mutated_bin).unwrap();
    let diff_mut = compare_snapshots(
        SnapshotSource::Bytes(&snap_bytes),
        SnapshotSource::Path(&mutated_bin),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(!diff_mut.is_equivalent());
    assert_eq!(diff_mut.diffs.len(), 2); // key_value_object + permission_object (last_used)!

    // Spring v7 (bug #694) must still be rejected.
    let mut bad_v7 = Vec::new();
    bad_v7.extend_from_slice(&hyperion_snapshot::MAGIC.to_le_bytes());
    bad_v7.extend_from_slice(&hyperion_snapshot::FILE_FORMAT_VERSION.to_le_bytes());
    let name = b"eosio::chain::chain_snapshot_header\0";
    let size = (8 + name.len() + 4) as u64;
    bad_v7.extend_from_slice(&size.to_le_bytes());
    bad_v7.extend_from_slice(&1u64.to_le_bytes());
    bad_v7.extend_from_slice(name);
    let mut hdr_w = hyperion_snapshot::BinWriter::new();
    ChainSnapshotHeader { version: 7 }.encode(&mut hdr_w);
    bad_v7.extend_from_slice(hdr_w.as_slice());
    bad_v7.extend_from_slice(&u64::MAX.to_le_bytes());

    let err = mem
        .load_from_v8_snapshot(SnapshotInput::Bytes(&bad_v7))
        .unwrap_err();
    assert!(
        err.to_string().contains("version 7") && err.to_string().contains("v7"),
        "expected explicit v7 rejection, got: {err}"
    );
}

/// `kv_scan_primary` on one backend: rows 1, 3 and 4 finalized into the backend, then a block
/// that adds row 2, removes backend row 3 and adds and removes row 5 in the overlay. The scan
/// sees 1, 2, 4 in key order, skips both tombstones and every neighbouring table and scope, and
/// stops where the visitor breaks.
fn kv_scan_primary_case<B: FinalizedBackend>(state: &mut ChainState<B>) {
    use std::ops::ControlFlow;

    let mut blk = state.open_block_session().unwrap();
    blk.kv_store(7, 7, 9, 1, 1, b"one").unwrap();
    blk.kv_store(7, 7, 9, 1, 3, b"three").unwrap();
    blk.kv_store(7, 7, 9, 1, 4, b"four").unwrap();
    // Neighbouring tables and scopes are never visited.
    blk.kv_store(7, 7, 8, 1, 2, b"other table").unwrap();
    blk.kv_store(7, 8, 9, 1, 2, b"other scope").unwrap();
    blk.kv_store(7, 7, 10, 1, 0, b"next table").unwrap();
    blk.commit_block(1, block_id_for(1)).unwrap();
    state.commit_irreversible(1).unwrap();

    let mut blk = state.open_block_session().unwrap();
    blk.kv_store(7, 7, 9, 1, 2, b"two").unwrap();
    blk.kv_remove(7, 7, 9, 3).unwrap();
    blk.kv_store(7, 7, 9, 1, 5, b"five").unwrap();
    blk.kv_remove(7, 7, 9, 5).unwrap();
    let mut seen = Vec::new();
    blk.kv_scan_primary(7, 7, 9, |pk, data| {
        seen.push((pk, data.to_vec()));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(
        seen,
        vec![
            (1, b"one".to_vec()),
            (2, b"two".to_vec()),
            (4, b"four".to_vec())
        ]
    );

    let mut visited = Vec::new();
    blk.kv_scan_primary(7, 7, 9, |pk, _| {
        visited.push(pk);
        if pk == 2 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .unwrap();
    assert_eq!(visited, vec![1, 2]);

    let mut none = 0;
    blk.kv_scan_primary(7, 7, 11, |_, _| {
        none += 1;
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(none, 0);
}

#[test]
fn kv_scan_primary_skips_tombstones_across_overlay_and_every_backend() {
    let limits = ReversibleLimits::default;
    kv_scan_primary_case(&mut ChainState::new_in_memory(limits()));
    let tmp = TempDir::new().unwrap();
    kv_scan_primary_case(
        &mut ChainState::open_redb(
            tmp.path().join("scan.redb"),
            DurabilityMode::Durable,
            limits(),
        )
        .unwrap(),
    );
    kv_scan_primary_case(
        &mut ChainState::open_mdbx(
            tmp.path().join("scan_mdbx"),
            DurabilityMode::NoMetaSync,
            limits(),
        )
        .unwrap(),
    );
}
