//! Adversarial correctness and performance tests for the Track P2 Lane 1
//! zero-allocation stack-key `ChainState` + `ApplyHostBackend` DB fast path.
//!
//! Verifies:
//! 1. Empty table creation/deletion inline cache invalidation (primary, secondary, mixed
//!    `table_id_object.count`, and >8 table eviction).
//! 2. 3-level nested RAII `UndoSession` drop / explicit rollback cache consistency.
//! 3. Shared `ActionIteratorCaches` across primary, notified, and inline actions with
//!    strict mutation visibility and `last_kv_raw` / `sec_key_cache` invalidation.
//! 4. Consensus secondary-index tie-breaking (`-0.0 == +0.0` for `Float64Key` & `Float128Key`,
//!    exact raw IEEE-754 sign-bit preservation, NaN precondition order, and `Key256` order).
//! 5. Exact single-byte Spring RAM billing deltas across primary & all 5 secondary index kinds.
//! 6. Deterministic probe-count verification (`TableId`, `KeyValue`, `Index64` cache hits) and
//!    wall-clock throughput/latency measurement for `db_find_i64` + `db_get_i64` + `db_store_i64`
//!    + `db_idx64_*`.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use antelope_chain::{ApplyActionParams, ApplyHostBackend, FeatureSet, well_known_name};
use antelope_host::{DbSecondaryKey, DbSecondaryKind, HostBackend};
use antelope_primitives::{
    Action, Checksum256, Name, TimingSpec, Transaction, TransactionHeader, VarUint32,
};
use antelope_state::backend::{DurabilityMode, FinalizedBackend, SlotVisitor, StorageWriteOp};
use antelope_state::iterators::ActionIteratorCaches;
use antelope_state::ram::{
    BILLABLE_SIZE_INDEX_DOUBLE, BILLABLE_SIZE_INDEX_LONG_DOUBLE, BILLABLE_SIZE_INDEX64,
    BILLABLE_SIZE_INDEX128, BILLABLE_SIZE_INDEX256, BILLABLE_SIZE_KEY_VALUE,
    BILLABLE_SIZE_TABLE_ID,
};
use antelope_state::types::{ResourceUsageRow, UsageAccumulator};
use antelope_state::{
    ChainState, Float64Key, Float128Key, KeyValuePair, MemBackend, NUM_STORAGE_SLOTS,
    ReversibleLimits, StateError, StateStore, StorageSlot, UndoLevel, UndoSession,
};

fn dummy_trx() -> Transaction {
    Transaction {
        header: TransactionHeader {
            expiration: 1_800_000_000,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions: vec![],
        transaction_extensions: vec![],
    }
}

fn dummy_params<'a>(
    features: &'a FeatureSet,
    act: &'a Action,
    trx: &'a Transaction,
    receiver: Name,
) -> ApplyActionParams<'a> {
    ApplyActionParams {
        features,
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: 1,
        receiver,
        act,
        sender: Name::EMPTY,
        context_free: false,
        privileged: true,
        read_only: false,
        block_num: 1,
        pending_block_time_us: 1_000_000,
        publication_time_us: 1_000_000,
        trx,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        contracts_console: false,
        is_speculative_block: false,
        already_notified: BTreeSet::new(),
    }
}

fn seed_account_ram<B: FinalizedBackend>(state: &mut ChainState<B>, acct: Name) {
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: acct.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .expect("seed resource_usage");
}

fn account_ram_usage<B: FinalizedBackend>(state: &ChainState<B>, acct: Name) -> u64 {
    state
        .get_resource_usage(acct.as_u64())
        .expect("get_resource_usage")
        .expect("account resource_usage exists")
        .ram_usage
}

/// Finalized backend wrapper counting exact per-slot read probes so cache hit-rate invariants
/// are verified deterministically independent of wall-clock noise.
struct CountingBackend {
    inner: MemBackend,
    gets: [AtomicUsize; NUM_STORAGE_SLOTS],
    bounds: [AtomicUsize; NUM_STORAGE_SLOTS],
}

impl CountingBackend {
    fn new() -> Self {
        Self {
            inner: MemBackend::new(),
            gets: std::array::from_fn(|_| AtomicUsize::new(0)),
            bounds: std::array::from_fn(|_| AtomicUsize::new(0)),
        }
    }

    fn reset_counts(&self) {
        for c in &self.gets {
            c.store(0, Ordering::SeqCst);
        }
        for c in &self.bounds {
            c.store(0, Ordering::SeqCst);
        }
    }

    fn get_count(&self, slot: StorageSlot) -> usize {
        self.gets[slot as usize].load(Ordering::SeqCst)
    }

    fn bound_count(&self, slot: StorageSlot) -> usize {
        self.bounds[slot as usize].load(Ordering::SeqCst)
    }
}

impl FinalizedBackend for CountingBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.gets[slot as usize].fetch_add(1, Ordering::SeqCst);
        self.inner.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.bounds[slot as usize].fetch_add(1, Ordering::SeqCst);
        self.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.bounds[slot as usize].fetch_add(1, Ordering::SeqCst);
        self.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.bounds[slot as usize].fetch_add(1, Ordering::SeqCst);
        self.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.bounds[slot as usize].fetch_add(1, Ordering::SeqCst);
        self.inner.prev_le(slot, target)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.inner.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.inner.for_each_in_slot(slot, f)
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.inner.apply_batch(ops, durability_override)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.inner.clear_all()
    }

    fn sync(&self) -> Result<(), StateError> {
        self.inner.sync()
    }

    fn disk_bytes(&self) -> u64 {
        self.inner.disk_bytes()
    }
}

#[test]
fn empty_table_creation_deletion_mixed_counts_and_eviction_cache_invalidation() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("alice");
    let scope = well_known_name("scope1");
    let tbl = well_known_name("orders");
    seed_account_ram(&mut state, alice);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("run"),
        authorization: vec![],
        data: vec![],
    };

    let mut host = ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));

    // 1. Non-existent table caches absence and returns -1 for all probes.
    assert_eq!(host.db_find_i64(alice, scope, tbl, 1).unwrap(), -1);
    assert_eq!(host.db_lowerbound_i64(alice, scope, tbl, 1).unwrap(), -1);
    assert_eq!(host.db_upperbound_i64(alice, scope, tbl, 1).unwrap(), -1);
    assert_eq!(host.db_end_i64(alice, scope, tbl).unwrap(), -1);
    assert_eq!(
        host.db_sec_end(DbSecondaryKind::Idx64, alice, scope, tbl)
            .unwrap(),
        -1
    );

    // 2. Store primary row + secondary row on same (code, scope, table): count = 2.
    let kv_itr = host.db_store_i64(scope, tbl, alice, 10, b"first").unwrap();
    let sec_itr = host
        .db_sec_store(scope, tbl, alice, 10, DbSecondaryKey::Idx64(777))
        .unwrap();
    assert_eq!(host.db_find_i64(alice, scope, tbl, 10).unwrap(), kv_itr);
    assert_eq!(host.db_get_i64(kv_itr).unwrap(), b"first");
    assert_eq!(host.db_end_i64(alice, scope, tbl).unwrap(), -2);
    assert_eq!(
        host.db_sec_end(DbSecondaryKind::Idx64, alice, scope, tbl)
            .unwrap(),
        -2
    );

    // 3. Remove primary row -> count drops 2 -> 1; TableId MUST STILL EXIST!
    host.db_remove_i64(kv_itr).unwrap();
    assert_eq!(host.db_find_i64(alice, scope, tbl, 10).unwrap(), -2);
    assert_eq!(host.db_end_i64(alice, scope, tbl).unwrap(), -2);
    assert_eq!(
        host.db_sec_find_primary(DbSecondaryKind::Idx64, alice, scope, tbl, 10)
            .unwrap(),
        (sec_itr, Some(DbSecondaryKey::Idx64(777)))
    );

    // 4. Remove last secondary row -> count drops 1 -> 0; TableId MUST BE ERASED and cache
    //    MUST immediately reflect absence (-1) across BOTH primary and secondary queries!
    host.db_sec_remove(DbSecondaryKind::Idx64, sec_itr).unwrap();
    assert_eq!(host.db_find_i64(alice, scope, tbl, 10).unwrap(), -1);
    assert_eq!(host.db_end_i64(alice, scope, tbl).unwrap(), -1);
    assert_eq!(
        host.db_sec_end(DbSecondaryKind::Idx64, alice, scope, tbl)
            .unwrap(),
        -1
    );
    assert_eq!(
        host.db_sec_lowerbound(alice, scope, tbl, DbSecondaryKey::Idx64(0))
            .unwrap(),
        (-1, None)
    );

    // 5. Recreate table in the exact same action -> cache MUST flip back to present with a
    //    FRESH incarnation end iterator (-3), while the retired end iterator (-2) yields (-1, None)
    //    on `db_previous_i64` (exact Spring `table_id_object` identity, PRR-004).
    let kv_itr2 = host.db_store_i64(scope, tbl, alice, 20, b"reborn").unwrap();
    assert_eq!(host.db_find_i64(alice, scope, tbl, 20).unwrap(), kv_itr2);
    assert_eq!(host.db_find_i64(alice, scope, tbl, 99).unwrap(), -3);
    assert_eq!(host.db_previous_i64(-2).unwrap(), (-1, None));
    assert_eq!(host.db_previous_i64(-3).unwrap(), (kv_itr2, Some(20)));
    assert_eq!(host.db_get_i64(kv_itr2).unwrap(), b"reborn");

    // 6. Exercise >8 distinct tables to force inline cache eviction & re-probe correctness.
    let mut table_itrs = Vec::new();
    for i in 1u64..=14 {
        let t = Name::from_raw(0x1000 + i);
        let itr = host
            .db_store_i64(scope, t, alice, i, format!("row-{i}").as_bytes())
            .unwrap();
        table_itrs.push((t, i, itr));
    }
    for &(t, id, itr) in &table_itrs {
        assert_eq!(host.db_find_i64(alice, scope, t, id).unwrap(), itr);
        assert_eq!(
            host.db_get_i64(itr).unwrap(),
            format!("row-{id}").as_bytes()
        );
    }
    // Delete every odd table after eviction and verify all odd return -1, all even still live.
    for &(t, id, itr) in &table_itrs {
        if id % 2 == 1 {
            host.db_remove_i64(itr).unwrap();
            assert_eq!(host.db_find_i64(alice, scope, t, id).unwrap(), -1);
            assert_eq!(host.db_end_i64(alice, scope, t).unwrap(), -1);
        }
    }
    for &(t, id, itr) in &table_itrs {
        if id % 2 == 0 {
            assert_eq!(host.db_find_i64(alice, scope, t, id).unwrap(), itr);
            assert_eq!(
                host.db_get_i64(itr).unwrap(),
                format!("row-{id}").as_bytes()
            );
        } else {
            assert_eq!(host.db_find_i64(alice, scope, t, id).unwrap(), -1);
        }
    }
}

#[test]
fn inner_undo_session_drop_and_rollback_maintain_exact_cache_and_state_consistency() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("alice");
    let scope = well_known_name("main");
    let tbl_keep = well_known_name("keep");
    let tbl_temp = well_known_name("temp");
    seed_account_ram(&mut state, alice);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("run"),
        authorization: vec![],
        data: vec![],
    };

    // Block 1: seed row 1 in `tbl_keep` and finalize into backend.
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            let _ = host.db_store_i64(scope, tbl_keep, alice, 1, b"v0").unwrap();
            let _ = host
                .db_sec_store(scope, tbl_keep, alice, 1, DbSecondaryKey::Idx64(100))
                .unwrap();
        }
        blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
    }
    state.commit_irreversible(1).unwrap();
    let base_ram = account_ram_usage(&state, alice);

    // Block 2: open outer BlockSession + inner Transaction UndoSession that mutates `tbl_keep`,
    // creates `tbl_temp`, and then DROPS without squash (RAII automatic rollback)!
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut inner_tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            {
                let mut host = ApplyHostBackend::new(
                    &mut inner_tx,
                    dummy_params(&features, &act, &trx, alice),
                );
                let itr = host.db_find_i64(alice, scope, tbl_keep, 1).unwrap();
                assert_eq!(host.db_get_i64(itr).unwrap(), b"v0");
                host.db_update_i64(itr, alice, b"mutated-in-rolled-back-tx")
                    .unwrap();
                assert_eq!(host.db_get_i64(itr).unwrap(), b"mutated-in-rolled-back-tx");
                let (sec_itr, _) = host
                    .db_sec_find_primary(DbSecondaryKind::Idx64, alice, scope, tbl_keep, 1)
                    .unwrap();
                host.db_sec_update(
                    DbSecondaryKind::Idx64,
                    sec_itr,
                    alice,
                    DbSecondaryKey::Idx64(999),
                )
                .unwrap();
                let _ = host
                    .db_store_i64(scope, tbl_temp, alice, 7, b"ephemeral")
                    .unwrap();
                assert!(host.db_find_i64(alice, scope, tbl_temp, 7).unwrap() >= 0);
            }
            // Drop `inner_tx` without calling `.squash()` -> RAII rollback!
        }

        // Fresh action in the same block MUST observe exact pre-rollback state:
        // `tbl_temp` absent (-1), `tbl_keep[1]` still "v0", secondary key still 100, RAM unchanged!
        assert_eq!(account_ram_usage(&blk, alice), base_ram);
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            assert_eq!(host.db_find_i64(alice, scope, tbl_temp, 7).unwrap(), -1);
            assert_eq!(host.db_end_i64(alice, scope, tbl_temp).unwrap(), -1);

            let itr = host.db_find_i64(alice, scope, tbl_keep, 1).unwrap();
            assert!(itr >= 0);
            assert_eq!(host.db_get_i64(itr).unwrap(), b"v0");

            let (_, sec_val) = host
                .db_sec_find_primary(DbSecondaryKind::Idx64, alice, scope, tbl_keep, 1)
                .unwrap();
            assert_eq!(sec_val, Some(DbSecondaryKey::Idx64(100)));
            let (_, found_pk) = host
                .db_sec_find_secondary(alice, scope, tbl_keep, DbSecondaryKey::Idx64(999))
                .unwrap();
            assert_eq!(found_pk, None);
        }

        // Also test explicit `undo()` after deleting `tbl_keep`'s last rows -> table MUST return!
        {
            let mut inner_tx2 = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            {
                let mut host = ApplyHostBackend::new(
                    &mut inner_tx2,
                    dummy_params(&features, &act, &trx, alice),
                );
                let itr = host.db_find_i64(alice, scope, tbl_keep, 1).unwrap();
                host.db_remove_i64(itr).unwrap();
                let (sec_itr, _) = host
                    .db_sec_find_primary(DbSecondaryKind::Idx64, alice, scope, tbl_keep, 1)
                    .unwrap();
                host.db_sec_remove(DbSecondaryKind::Idx64, sec_itr).unwrap();
                assert_eq!(host.db_end_i64(alice, scope, tbl_keep).unwrap(), -1);
            }
            inner_tx2.undo().unwrap();
        }

        assert_eq!(account_ram_usage(&blk, alice), base_ram);
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            let itr = host.db_find_i64(alice, scope, tbl_keep, 1).unwrap();
            assert!(itr >= 0);
            assert_eq!(host.db_get_i64(itr).unwrap(), b"v0");
        }
        blk.abort_block().unwrap();
    }
}

#[test]
fn notification_and_inline_action_sharing_mutation_visibility_and_last_kv_invalidation() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");
    let scope = well_known_name("acct");
    let tbl = well_known_name("bal");
    seed_account_ram(&mut state, alice);
    seed_account_ram(&mut state, bob);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("transfer"),
        authorization: vec![],
        data: vec![],
    };

    // Finalize an initial row in backend so `last_kv_raw` cache is exercised on backend reads.
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            let _ = host.db_store_i64(scope, tbl, alice, 1, b"seed-1").unwrap();
            let _ = host.db_store_i64(scope, tbl, alice, 2, b"seed-2").unwrap();
        }
        blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // Shared `ActionIteratorCaches` across primary receiver (`alice`) and notified receiver (`bob`).
    let mut shared_caches = ActionIteratorCaches::new();

    // Step 1 (primary receiver `alice`):
    // - `db_find_i64(1)` populates `last_kv_raw` from backend; calling `db_get_i64` twice (like
    //   CDT size-probe + data-read) returns identical bytes.
    // - `db_update_i64(1)` MUST invalidate `last_kv_raw` so subsequent `db_get_i64(1)` returns
    //   the updated bytes, NOT stale backend bytes!
    // - `db_remove_i64(2)` deletes row 2.
    let (itr1, itr3) = {
        let mut host_a = ApplyHostBackend::with_caches(
            &mut state,
            &mut shared_caches,
            dummy_params(&features, &act, &trx, alice),
        );
        let itr1 = host_a.db_find_i64(alice, scope, tbl, 1).unwrap();
        assert_eq!(host_a.db_get_i64(itr1).unwrap(), b"seed-1");
        assert_eq!(host_a.db_get_i64(itr1).unwrap(), b"seed-1"); // repeat read!

        host_a.db_update_i64(itr1, alice, b"updated-1").unwrap();
        assert_eq!(host_a.db_get_i64(itr1).unwrap(), b"updated-1");

        let itr2 = host_a.db_find_i64(alice, scope, tbl, 2).unwrap();
        assert_eq!(host_a.db_get_i64(itr2).unwrap(), b"seed-2");
        host_a.db_remove_i64(itr2).unwrap();
        assert!(host_a.db_get_i64(itr2).is_err());

        let itr3 = host_a.db_store_i64(scope, tbl, alice, 3, b"new-3").unwrap();
        (itr1, itr3)
    };

    // Step 2 (notified receiver `bob` sharing `shared_caches`):
    // - Sees `alice`'s updates via shared iterators AND fresh probes, and cannot mutate `alice`'s table!
    {
        let mut host_b = ApplyHostBackend::with_caches(
            &mut state,
            &mut shared_caches,
            dummy_params(&features, &act, &trx, bob),
        );
        assert_eq!(host_b.db_get_i64(itr1).unwrap(), b"updated-1");
        assert_eq!(host_b.db_get_i64(itr3).unwrap(), b"new-3");
        assert_eq!(host_b.db_find_i64(alice, scope, tbl, 2).unwrap(), -2); // end itr!
        // Table ownership violation still strictly enforced!
        assert!(host_b.db_update_i64(itr1, bob, b"hijack").is_err());
        assert!(host_b.db_remove_i64(itr1).is_err());
    }

    // Step 3 (inline action back on `alice` with fresh `ActionIteratorCaches`):
    // - Deletes remaining rows (1 & 3), erasing `TableId`, then a subsequent notified action sees `-1`!
    {
        let mut inline_caches = ActionIteratorCaches::new();
        {
            let mut host_inl = ApplyHostBackend::with_caches(
                &mut state,
                &mut inline_caches,
                dummy_params(&features, &act, &trx, alice),
            );
            let i1 = host_inl.db_find_i64(alice, scope, tbl, 1).unwrap();
            let i3 = host_inl.db_find_i64(alice, scope, tbl, 3).unwrap();
            host_inl.db_remove_i64(i1).unwrap();
            host_inl.db_remove_i64(i3).unwrap();
            assert_eq!(host_inl.db_end_i64(alice, scope, tbl).unwrap(), -1);
        }
        {
            let mut host_notify = ApplyHostBackend::with_caches(
                &mut state,
                &mut inline_caches,
                dummy_params(&features, &act, &trx, bob),
            );
            assert_eq!(host_notify.db_find_i64(alice, scope, tbl, 1).unwrap(), -1);
            assert_eq!(host_notify.db_end_i64(alice, scope, tbl).unwrap(), -1);
        }
    }
}

#[test]
fn secondary_index_signed_zero_nan_preconditions_and_key256_ordering() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("alice");
    let scope = well_known_name("flt");
    let tbl_f64 = well_known_name("fltidx");
    let tbl_f128 = well_known_name("ldidx");
    let tbl_256 = well_known_name("keyidx");
    let tbl_missing = well_known_name("missing");
    seed_account_ram(&mut state, alice);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("run"),
        authorization: vec![],
        data: vec![],
    };

    let mut host = ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));

    // 1. NaN MUST be rejected even on a non-existent table (exact Spring precondition order).
    let nan64 = DbSecondaryKey::IdxDouble(f64::NAN.to_bits());
    let nan128 = DbSecondaryKey::IdxLongDouble([1, 0x7FFF_8000_0000_0000]);
    assert!(
        host.db_sec_find_secondary(alice, scope, tbl_missing, nan64)
            .is_err()
    );
    assert!(
        host.db_sec_lowerbound(alice, scope, tbl_missing, nan64)
            .is_err()
    );
    assert!(
        host.db_sec_upperbound(alice, scope, tbl_missing, nan64)
            .is_err()
    );
    assert!(
        host.db_sec_find_secondary(alice, scope, tbl_missing, nan128)
            .is_err()
    );
    assert!(
        host.db_sec_lowerbound(alice, scope, tbl_missing, nan128)
            .is_err()
    );
    assert!(
        host.db_sec_upperbound(alice, scope, tbl_missing, nan128)
            .is_err()
    );

    // 2. Float64 (-0.0 == +0.0) tie-breaking by primary_key + exact raw sign-bit preservation
    //    across lowerbound / next / previous / update (exercising `InlineSecKeyCache`!).
    let neg_zero_64 = Float64Key::NEG_ZERO_BITS;
    let pos_zero_64 = Float64Key::POS_ZERO_BITS;
    let neg_one_64 = (-1.0_f64).to_bits();
    let pos_one_64 = 1.0_f64.to_bits();

    let itr_pk2 = host
        .db_sec_store(
            scope,
            tbl_f64,
            alice,
            2,
            DbSecondaryKey::IdxDouble(neg_zero_64),
        )
        .unwrap();
    let itr_pk1 = host
        .db_sec_store(
            scope,
            tbl_f64,
            alice,
            1,
            DbSecondaryKey::IdxDouble(pos_zero_64),
        )
        .unwrap();
    let itr_pk3 = host
        .db_sec_store(
            scope,
            tbl_f64,
            alice,
            3,
            DbSecondaryKey::IdxDouble(neg_one_64),
        )
        .unwrap();
    let itr_pk4 = host
        .db_sec_store(
            scope,
            tbl_f64,
            alice,
            4,
            DbSecondaryKey::IdxDouble(pos_one_64),
        )
        .unwrap();

    // Forward scan from -inf: pk=3 (-1.0), pk=1 (+0.0), pk=2 (-0.0), pk=4 (+1.0)!
    let (i0, lb) = host
        .db_sec_lowerbound(
            alice,
            scope,
            tbl_f64,
            DbSecondaryKey::IdxDouble(f64::NEG_INFINITY.to_bits()),
        )
        .unwrap();
    assert_eq!(i0, itr_pk3);
    assert_eq!(lb, Some((3, DbSecondaryKey::IdxDouble(neg_one_64))));

    let (i1, pk1) = host.db_sec_next(DbSecondaryKind::IdxDouble, i0).unwrap();
    assert_eq!((i1, pk1), (itr_pk1, Some(1)));
    let (i2, pk2) = host.db_sec_next(DbSecondaryKind::IdxDouble, i1).unwrap();
    assert_eq!((i2, pk2), (itr_pk2, Some(2)));
    let (i3, pk4) = host.db_sec_next(DbSecondaryKind::IdxDouble, i2).unwrap();
    assert_eq!((i3, pk4), (itr_pk4, Some(4)));
    let (i_end, none_pk) = host.db_sec_next(DbSecondaryKind::IdxDouble, i3).unwrap();
    assert_eq!((i_end, none_pk), (-2, None));

    // Backward scan from end iterator (-2) MUST mirror exact reverse order!
    let (p3, b_pk4) = host
        .db_sec_previous(DbSecondaryKind::IdxDouble, i_end)
        .unwrap();
    assert_eq!((p3, b_pk4), (itr_pk4, Some(4)));
    let (p2, b_pk2) = host
        .db_sec_previous(DbSecondaryKind::IdxDouble, p3)
        .unwrap();
    assert_eq!((p2, b_pk2), (itr_pk2, Some(2)));
    let (p1, b_pk1) = host
        .db_sec_previous(DbSecondaryKind::IdxDouble, p2)
        .unwrap();
    assert_eq!((p1, b_pk1), (itr_pk1, Some(1)));
    let (p0, b_pk3) = host
        .db_sec_previous(DbSecondaryKind::IdxDouble, p1)
        .unwrap();
    assert_eq!((p0, b_pk3), (itr_pk3, Some(3)));

    // Exact raw bits preserved & sign flip update (-0.0 -> +0.0) works cleanly!
    assert_eq!(
        host.db_sec_find_primary(DbSecondaryKind::IdxDouble, alice, scope, tbl_f64, 2)
            .unwrap(),
        (itr_pk2, Some(DbSecondaryKey::IdxDouble(neg_zero_64)))
    );
    host.db_sec_update(
        DbSecondaryKind::IdxDouble,
        itr_pk2,
        alice,
        DbSecondaryKey::IdxDouble(pos_zero_64),
    )
    .unwrap();
    assert_eq!(
        host.db_sec_find_primary(DbSecondaryKind::IdxDouble, alice, scope, tbl_f64, 2)
            .unwrap(),
        (itr_pk2, Some(DbSecondaryKey::IdxDouble(pos_zero_64)))
    );
    // Searching for -0.0 still finds pk=1 first (+0.0 == -0.0, lower pk wins)!
    assert_eq!(
        host.db_sec_find_secondary(
            alice,
            scope,
            tbl_f64,
            DbSecondaryKey::IdxDouble(neg_zero_64)
        )
        .unwrap(),
        (itr_pk1, Some(1))
    );

    // 3. Float128 (-0.0 == +0.0) tie-breaking & exact raw 16-byte preservation.
    let neg_zero_128_words = [
        u64::from_le_bytes(Float128Key::NEG_ZERO_BYTES[0..8].try_into().unwrap()),
        u64::from_le_bytes(Float128Key::NEG_ZERO_BYTES[8..16].try_into().unwrap()),
    ];
    let pos_zero_128_words = [0u64, 0u64];
    let f128_pk2 = host
        .db_sec_store(
            scope,
            tbl_f128,
            alice,
            2,
            DbSecondaryKey::IdxLongDouble(neg_zero_128_words),
        )
        .unwrap();
    let f128_pk1 = host
        .db_sec_store(
            scope,
            tbl_f128,
            alice,
            1,
            DbSecondaryKey::IdxLongDouble(pos_zero_128_words),
        )
        .unwrap();
    let (lb_i, lb_res) = host
        .db_sec_lowerbound(
            alice,
            scope,
            tbl_f128,
            DbSecondaryKey::IdxLongDouble(neg_zero_128_words),
        )
        .unwrap();
    assert_eq!(lb_i, f128_pk1);
    assert_eq!(
        lb_res,
        Some((1, DbSecondaryKey::IdxLongDouble(pos_zero_128_words)))
    );
    let (next_i, next_pk) = host
        .db_sec_next(DbSecondaryKind::IdxLongDouble, lb_i)
        .unwrap();
    assert_eq!((next_i, next_pk), (f128_pk2, Some(2)));
    assert_eq!(
        host.db_sec_find_primary(DbSecondaryKind::IdxLongDouble, alice, scope, tbl_f128, 2)
            .unwrap(),
        (
            f128_pk2,
            Some(DbSecondaryKey::IdxLongDouble(neg_zero_128_words))
        )
    );

    // 4. Key256 ordering as `(u128, u128)` + `sec_key_cache` invalidation on update.
    let k_a = host
        .db_sec_store(
            scope,
            tbl_256,
            alice,
            10,
            DbSecondaryKey::Idx256([1, u128::MAX]),
        )
        .unwrap();
    let k_b = host
        .db_sec_store(scope, tbl_256, alice, 20, DbSecondaryKey::Idx256([2, 0]))
        .unwrap();
    let (lb256, val256) = host
        .db_sec_lowerbound(alice, scope, tbl_256, DbSecondaryKey::Idx256([0, 0]))
        .unwrap();
    assert_eq!(lb256, k_a);
    assert_eq!(val256, Some((10, DbSecondaryKey::Idx256([1, u128::MAX]))));
    assert_eq!(
        host.db_sec_next(DbSecondaryKind::Idx256, lb256).unwrap(),
        (k_b, Some(20))
    );
    // Update k_a to sort AFTER k_b -> `next(k_a)` must hit end, `previous(k_a)` must be `k_b`!
    host.db_sec_update(
        DbSecondaryKind::Idx256,
        k_a,
        alice,
        DbSecondaryKey::Idx256([3, 0]),
    )
    .unwrap();
    assert_eq!(
        host.db_sec_previous(DbSecondaryKind::Idx256, k_a).unwrap(),
        (k_b, Some(20))
    );
    assert_eq!(
        host.db_sec_next(DbSecondaryKind::Idx256, k_b).unwrap(),
        (k_a, Some(10))
    );
}

#[test]
fn exact_single_byte_ram_deltas_primary_and_all_five_secondary_indexes() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");
    let scope = well_known_name("ram");
    let tbl = well_known_name("ledger");
    seed_account_ram(&mut state, alice);
    seed_account_ram(&mut state, bob);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("ramtest"),
        authorization: vec![],
        data: vec![],
    };

    let outputs = {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));

        // 1. Primary store #1 (creates table): +112 (table) + 112 (kv) + 17 (payload) = +241 B
        let itr1 = host
            .db_store_i64(scope, tbl, alice, 1, &[0xAA; 17])
            .unwrap();

        // 2. Single-byte grow (+1 B) and shrink (-1 B) on same payer
        host.db_update_i64(itr1, alice, &[0xBB; 18]).unwrap();
        host.db_update_i64(itr1, Name::EMPTY, &[0xCC; 17]).unwrap(); // payer=0 keeps alice!

        // 3. Payer transfer alice -> bob with +3 B payload growth:
        //    alice: -(112 + 17) = -129; bob: +(112 + 20) = +132
        host.db_update_i64(itr1, bob, &[0xDD; 20]).unwrap();

        // 4. All 5 secondary index stores (table already exists -> no +112 table charge)
        let s64 = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx64(1))
            .unwrap();
        let s128 = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx128(2))
            .unwrap();
        let s256 = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx256([3, 4]))
            .unwrap();
        let sdbl = host
            .db_sec_store(
                scope,
                tbl,
                alice,
                1,
                DbSecondaryKey::IdxDouble(1.5_f64.to_bits()),
            )
            .unwrap();
        let sldbl = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::IdxLongDouble([0, 0]))
            .unwrap();

        // Transfer idx64 payer alice -> bob (-128 alice, +128 bob)
        host.db_sec_update(DbSecondaryKind::Idx64, s64, bob, DbSecondaryKey::Idx64(9))
            .unwrap();

        // Remove primary row (paid by bob: -(112 + 20) = -132; table count still 5!)
        host.db_remove_i64(itr1).unwrap();

        // Remove all 5 secondary rows; the very last removal refunds table creator (`alice`: -112)!
        host.db_sec_remove(DbSecondaryKind::Idx64, s64).unwrap();
        host.db_sec_remove(DbSecondaryKind::Idx128, s128).unwrap();
        host.db_sec_remove(DbSecondaryKind::Idx256, s256).unwrap();
        host.db_sec_remove(DbSecondaryKind::IdxDouble, sdbl)
            .unwrap();
        host.db_sec_remove(DbSecondaryKind::IdxLongDouble, sldbl)
            .unwrap();

        host.into_outputs()
    };

    // Every single byte allocated must net back to EXACTLY 0 for both alice and bob!
    assert_eq!(outputs.ram_deltas.net_for(alice.as_u64()), 0);
    assert_eq!(outputs.ram_deltas.net_for(bob.as_u64()), 0);
    assert_eq!(account_ram_usage(&state, alice), 0);
    assert_eq!(account_ram_usage(&state, bob), 0);
    assert!(
        state
            .get_table_id(alice.as_u64(), scope.as_u64(), tbl.as_u64())
            .unwrap()
            .is_none()
    );

    // Double-check exact single-event deltas while rows remain live.
    let live_out = {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        let _ = host.db_store_i64(scope, tbl, alice, 1, &[7u8; 1]).unwrap();
        let _ = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx64(1))
            .unwrap();
        let _ = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx128(1))
            .unwrap();
        let _ = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::Idx256([1, 0]))
            .unwrap();
        let _ = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::IdxDouble(0))
            .unwrap();
        let _ = host
            .db_sec_store(scope, tbl, alice, 1, DbSecondaryKey::IdxLongDouble([0, 0]))
            .unwrap();
        host.into_outputs()
    };
    let expected_total = BILLABLE_SIZE_TABLE_ID
        + (BILLABLE_SIZE_KEY_VALUE + 1)
        + BILLABLE_SIZE_INDEX64
        + BILLABLE_SIZE_INDEX128
        + BILLABLE_SIZE_INDEX256
        + BILLABLE_SIZE_INDEX_DOUBLE
        + BILLABLE_SIZE_INDEX_LONG_DOUBLE;
    assert_eq!(
        live_out.ram_deltas.net_for(alice.as_u64()),
        expected_total as i64
    );
    assert_eq!(account_ram_usage(&state, alice), expected_total);
}

#[test]
fn inline_caches_eliminate_redundant_backend_probes_on_db_get_and_db_iget() {
    let mut state = ChainState::with_backend(CountingBackend::new(), ReversibleLimits::default());
    let alice = well_known_name("b.dbget");
    let scope = alice;
    let tbl = Name::from_raw(1);
    seed_account_ram(&mut state, alice);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("bench"),
        authorization: vec![],
        data: vec![],
    };

    // Seed 200 primary + idx64 rows and finalize into backend (matching bench_spring_vs_rust).
    let payload = [0x42u8; 100];
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            for id in 0u64..200 {
                let _ = host.db_store_i64(scope, tbl, alice, id, &payload).unwrap();
                let _ = host
                    .db_sec_store(scope, tbl, alice, id, DbSecondaryKey::Idx64(id * 5))
                    .unwrap();
            }
        }
        blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // 1. Measure exact backend probe counts for 50 × (db_find_i64 + db_get_i64) ("db-get").
    state.backend().reset_counts();
    {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        for i in 0u64..50 {
            let pk = (i * 3) % 200;
            let itr = host.db_find_i64(alice, scope, tbl, pk).unwrap();
            assert!(itr >= 0);
            let got = host.db_get_i64(itr).unwrap();
            assert_eq!(got.len(), 100);
            assert_eq!(got[0], 0x42);
        }
    }
    assert_eq!(
        state.backend().get_count(StorageSlot::TableId),
        0,
        "50 db_find_i64 hits MUST skip TableId backend lookups via probe-first fast path"
    );
    assert_eq!(
        state.backend().get_count(StorageSlot::KeyValue),
        50,
        "50 db_find_i64 + db_get_i64 pairs MUST hit KeyValue backend 50 times (not 100!)"
    );

    // 2. Measure exact backend probe counts for 20 × (db_idx64_lowerbound + 3 × db_idx64_next) ("db-iget").
    state.backend().reset_counts();
    {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        for i in 0u64..20 {
            let (mut itr, found) = host
                .db_sec_lowerbound(alice, scope, tbl, DbSecondaryKey::Idx64(i * 50))
                .unwrap();
            assert!(itr >= 0);
            assert_eq!(found, Some((i * 10, DbSecondaryKey::Idx64(i * 50))));
            for step in 1u64..=3 {
                let (next_itr, next_pk) = host.db_sec_next(DbSecondaryKind::Idx64, itr).unwrap();
                assert!(next_itr >= 0);
                assert_eq!(next_pk, Some(i * 10 + step));
                itr = next_itr;
            }
        }
    }
    assert_eq!(
        state.backend().get_count(StorageSlot::TableId),
        0,
        "20 db_idx64_lowerbound hits MUST skip TableId backend lookups via probe-first fast path"
    );
    assert_eq!(
        state.backend().get_count(StorageSlot::Index64),
        0,
        "60 db_idx64_next calls MUST resolve cur secondary key from InlineSecKeyCache (0 primary probes!)"
    );
    assert_eq!(
        state.backend().bound_count(StorageSlot::Index64BySecondary),
        80,
        "20 lowerbound + 60 next = exactly 80 secondary range probes"
    );
}

#[test]
fn timing_db_fastpath_find_get_store_and_idx64_throughput() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let alice = well_known_name("benchdb");
    let scope = alice;
    let tbl_read = Name::from_raw(1);
    let tbl_ins = Name::from_raw(2);
    seed_account_ram(&mut state, alice);

    let features = FeatureSet::all_savanna_active(1);
    let trx = dummy_trx();
    let act = Action {
        account: alice,
        name: well_known_name("bench"),
        authorization: vec![],
        data: vec![],
    };

    let payload = [0x5Au8; 100];
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut host =
                ApplyHostBackend::new(&mut blk, dummy_params(&features, &act, &trx, alice));
            for id in 0u64..200 {
                let _ = host
                    .db_store_i64(scope, tbl_read, alice, id, &payload)
                    .unwrap();
                let _ = host
                    .db_sec_store(scope, tbl_read, alice, id, DbSecondaryKey::Idx64(id * 5))
                    .unwrap();
            }
        }
        blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // 1. db-get: 200 actions × 50 (db_find_i64 + db_get_i64) = 10,000 lookup+read pairs.
    const GET_ITERS: usize = 200;
    let t_get = Instant::now();
    let mut checksum = 0usize;
    for _ in 0..GET_ITERS {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        for i in 0u64..50 {
            let pk = (i * 3) % 200;
            let itr = host.db_find_i64(alice, scope, tbl_read, pk).unwrap();
            let data = host.db_get_i64(itr).unwrap();
            checksum = checksum.wrapping_add(data.len());
        }
    }
    let get_us = t_get.elapsed().as_secs_f64() * 1e6 / (GET_ITERS as f64);
    assert_eq!(checksum, GET_ITERS * 50 * 100);

    // 2. db-ins: 100 actions × 20 db_store_i64 (100 B payload + RAM billing inside UndoSession).
    const INS_ITERS: usize = 100;
    let t_ins = Instant::now();
    {
        let mut blk = state.open_block_session().unwrap();
        for batch in 0..INS_ITERS {
            let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            {
                let mut host =
                    ApplyHostBackend::new(&mut tx, dummy_params(&features, &act, &trx, alice));
                let base = (batch as u64) * 20;
                for i in 0u64..20 {
                    let itr = host
                        .db_store_i64(scope, tbl_ins, alice, base + i, &payload)
                        .unwrap();
                    assert!(itr >= 0);
                }
            }
            tx.squash().unwrap();
        }
        blk.abort_block().unwrap();
    }
    let ins_us = t_ins.elapsed().as_secs_f64() * 1e6 / (INS_ITERS as f64);

    // 3. db-iget: 200 actions × 20 × (db_idx64_lowerbound + 3 × db_idx64_next) = 16,000 ops.
    const IGET_ITERS: usize = 200;
    let t_iget = Instant::now();
    let mut pk_sum = 0u64;
    for _ in 0..IGET_ITERS {
        let mut host =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        for i in 0u64..20 {
            let (mut itr, found) = host
                .db_sec_lowerbound(alice, scope, tbl_read, DbSecondaryKey::Idx64(i * 50))
                .unwrap();
            pk_sum = pk_sum.wrapping_add(found.expect("row found").0);
            for _ in 0..3 {
                let (next_itr, pk) = host.db_sec_next(DbSecondaryKind::Idx64, itr).unwrap();
                pk_sum = pk_sum.wrapping_add(pk.expect("next found"));
                itr = next_itr;
            }
        }
    }
    let iget_us = t_iget.elapsed().as_secs_f64() * 1e6 / (IGET_ITERS as f64);
    assert!(pk_sum > 0);

    eprintln!(
        "[perf_db_fastpath] db-get (50 find+get): {get_us:.2} us/act | db-ins (20 stores): {ins_us:.2} us/act | db-iget (80 idx64 ops): {iget_us:.2} us/act"
    );
}
