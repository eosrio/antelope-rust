//! Independent Audit #08 adversarial suite for `antelope-state` atomicity,
//! fault-injection retryability, and overlay RAM bounding:
//!
//! 1. **State Corruption #1 (Atomic `BlockSession::commit_block` / `commit_block_with_sink`):**
//!    - Triggers `StateError::ReversibleLimitExceeded` under both a tight block
//!      cap (`max_in_memory_blocks = 2`, no WAL) AND the default 256-block cap
//!      without WAL, plus sink failure inside `commit_block_with_sink`.
//!    - Asserts `live_overlay`, `live_overlay_bytes()`, `idx64` secondary index,
//!      `global_action_sequence`, `undo_depth() == 0`, and `reversible_head_block_num()`
//!      remain 100% identical to pre-block state (ZERO leaked writes from the
//!      rejected block!) and subsequent valid blocks execute cleanly matching a
//!      fault-free reference `ChainState` across all 34 `StorageSlot`s!
//! 2. **State Corruption #2 (Atomic & Retryable `commit_irreversible_with_hook`):**
//!    - Wraps `MemBackend` in a fault-injecting `FinalizedBackend` (`fail_apply_batch`)
//!      and attaches a fault-injecting `StateCommitmentHook` (`fail_on_block`)
//!      with tight WAL spillover enabled (so finalized blocks span both spilled
//!      WAL records AND hot RAM records!).
//!    - Proves a failing `apply_batch` AND a failing `StateCommitmentHook`
//!      leave `committed_lib_block_num()`, `reversible_block_count()`, hot/WAL
//!      records, and all state reads 100% intact, and retrying after clearing
//!      the fault commits cleanly to durable state matching a fault-free
//!      reference `ChainState` across all 34 `StorageSlot`s!
//! 3. **Safety #1 (`live_overlay_bytes` Tracking & Total Unfinalized RAM Bound):**
//!    - Verifies `ChainState::live_overlay_bytes()`, `peak_live_overlay_bytes()`,
//!      `total_unfinalized_ram_bytes()`, and `SpilloverStats::{live_overlay_bytes,
//!      peak_live_overlay_bytes}` grow on unfinalized writes, shrink when LIB
//!      compacts the overlay, and enforce `ReversibleLimits::max_resident_bytes`
//!      against total unfinalized RAM (`reversible + live_overlay`) without WAL
//!      AND hard-cap `live_overlay_bytes` under WAL spillover (returning
//!      `ReversibleLimitExceeded` atomically with zero leaked overlay writes!).
//! 4. **Audit #08 Follow-Up — Hook-Fail-Then-Pop PoC:**
//!    - Proves `StateCommitmentHook` runs strictly BEFORE `backend.apply_batch`,
//!      so failing the hook on block 1 and immediately calling `pop_reversible_block()`
//!      leaves `reversible_block_count() == 0` AND `get_slot(audit-key) == None`
//!      (zero leaked writes in backend!).
//! 5. **Audit #08 Follow-Up — Redb `Deferred` Durable LIB Commit:**
//!    - Opens `RedbBackend` with `DurabilityMode::Deferred`, finalizes block 1
//!      via `commit_irreversible(1)`, drops and reopens `RedbBackend`, proving
//!      finalized writes persisted durably AND `apply_batch` receives explicit
//!      `Some(DurabilityMode::Durable)` override on LIB commits.
//! 6. **Audit #08 Follow-Up — WAL Cleanup & Short-Write Recovery:**
//!    - Injects WAL read-only `reset_wal_file` failure, truncated/short-write WAL
//!      failure, and `spill_oldest` write failure; proves rollback/retry metadata
//!      is never dropped and recovery leaves zero corrupted or leaked state.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use antelope_primitives::Checksum256;
use antelope_state::backend::{
    DurabilityMode, FinalizedBackend, MemBackend, SlotVisitor, StorageWriteOp,
};
use antelope_state::store::KeyValuePair;
use antelope_state::tables::{NUM_STORAGE_SLOTS, StorageSlot};
use antelope_state::types::AccountRow;
use antelope_state::{
    BlockWriteSet, ChainState, DeltaSink, ReversibleLimits, StateCommitmentHook, StateError,
    StateStore,
};
use tempfile::TempDir;

fn block_id_for(num: u32) -> Checksum256 {
    let mut raw = [0u8; 32];
    raw[..4].copy_from_slice(&num.to_be_bytes());
    raw[31] = (num & 0xff) as u8;
    Checksum256::from_bytes(raw)
}

fn assert_all_34_slots_identical<B1: FinalizedBackend, B2: FinalizedBackend>(
    a: &ChainState<B1>,
    b: &ChainState<B2>,
    label: &str,
) {
    for raw in 0..NUM_STORAGE_SLOTS {
        let slot = StorageSlot::from_u8(raw as u8).expect("valid slot");
        let mut rows_a = Vec::new();
        let mut rows_b = Vec::new();
        a.for_each_merged_in_slot(slot, |k, v| {
            rows_a.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        b.for_each_merged_in_slot(slot, |k, v| {
            rows_b.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(rows_a, rows_b, "{label}: slot {slot:?} diverged");
    }
}

// =============================================================================
// Fault-Injecting Backend, Commitment Hook, and DeltaSink Wrappers
// =============================================================================

struct FaultyBackend {
    inner: MemBackend,
    fail_apply_batch: Arc<AtomicBool>,
}

impl FaultyBackend {
    fn new(fail_apply_batch: Arc<AtomicBool>) -> Self {
        Self {
            inner: MemBackend::new(),
            fail_apply_batch,
        }
    }
}

impl FinalizedBackend for FaultyBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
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
        if self.fail_apply_batch.load(Ordering::SeqCst) {
            return Err(StateError::Backend(
                "injected apply_batch I/O failure".into(),
            ));
        }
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

struct FaultyCommitmentHook {
    fail_on_block: Arc<AtomicU32>,
    seen_blocks: Vec<u32>,
}

impl StateCommitmentHook for FaultyCommitmentHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        let target = self.fail_on_block.load(Ordering::SeqCst);
        if target != 0 && write_set.block_num == target {
            return Err(StateError::Backend(format!(
                "injected hook failure at block {}",
                write_set.block_num
            )));
        }
        self.seen_blocks.push(write_set.block_num);
        Ok(Some(write_set.block_id))
    }
}

struct FailingDeltaSink {
    fail: bool,
    calls: usize,
}

impl DeltaSink for FailingDeltaSink {
    fn on_block_deltas(&mut self, _write_set: &BlockWriteSet) -> Result<(), StateError> {
        self.calls += 1;
        if self.fail {
            return Err(StateError::Backend("injected DeltaSink failure".into()));
        }
        Ok(())
    }
}

// =============================================================================
// Test 1: State Corruption #1 — Atomic `BlockSession::commit_block` Rollback
// =============================================================================

#[test]
fn audit08_state1_failed_commit_block_leaves_zero_leaked_writes_in_live_overlay() {
    let limits = ReversibleLimits {
        max_resident_bytes: 1024 * 1024,
        max_in_memory_blocks: 2,
        wal_spill_dir: None,
        shared_finality_refs: true,
    };
    let mut state = ChainState::new_in_memory(limits);
    let mut reference = ChainState::new_in_memory(ReversibleLimits::default());

    let (c, s, t, payer) = (10u64, 10u64, 100u64, 1u64);

    // Commit identical Blocks 1 and 2 into both `state` (now at cap 2/2) and `reference`.
    for is_ref in [false, true] {
        let target = if is_ref { &mut reference } else { &mut state };
        {
            let mut blk1 = target.open_block_session().unwrap();
            blk1.kv_store(c, s, t, payer, 1, b"block1_val").unwrap();
            blk1.kv_store(c, s, t, payer, 2, b"keep_me").unwrap();
            blk1.idx64_store(c, s, t, payer, 1, 100).unwrap();
            blk1.put_account(&AccountRow {
                name: 1,
                creation_date: 10,
                abi: b"abi1".to_vec(),
            })
            .unwrap();
            assert_eq!(blk1.next_global_action_sequence().unwrap(), 1);
            blk1.commit_block(1, block_id_for(1)).unwrap();
        }
        {
            let mut blk2 = target.open_block_session().unwrap();
            blk2.kv_update(c, s, t, 1, payer, b"block2_val").unwrap();
            blk2.idx64_update(c, s, t, 1, payer, 200).unwrap();
            assert_eq!(blk2.next_global_action_sequence().unwrap(), 2);
            blk2.commit_block(2, block_id_for(2)).unwrap();
        }
    }

    let pre_overlay_bytes = state.live_overlay_bytes();
    assert!(pre_overlay_bytes > 0);
    assert_eq!(state.reversible_block_count(), 2);

    // Attempt Block 3: performs inserts, updates, deletes, secondary index writes,
    // account update, and action sequence bump — MUST fail with `ReversibleLimitExceeded`
    // AND roll back EVERY SINGLE write!
    {
        let mut blk3 = state.open_block_session().unwrap();
        blk3.kv_update(c, s, t, 1, payer, b"LEAKED_OVERWRITE")
            .unwrap();
        blk3.kv_remove(c, s, t, 2).unwrap();
        blk3.kv_store(c, s, t, payer, 999, b"LEAKED_INSERT")
            .unwrap();
        blk3.idx64_update(c, s, t, 1, payer, 999_999).unwrap();
        blk3.idx64_store(c, s, t, payer, 999, 888_888).unwrap();
        blk3.put_account(&AccountRow {
            name: 99,
            creation_date: 99,
            abi: b"leaked".to_vec(),
        })
        .unwrap();
        assert_eq!(blk3.next_global_action_sequence().unwrap(), 3);

        let err = blk3
            .commit_block(3, block_id_for(3))
            .expect_err("Block 3 exceeding max_in_memory_blocks MUST return Err");
        assert!(
            matches!(err, StateError::ReversibleLimitExceeded { .. }),
            "expected ReversibleLimitExceeded, got {err:?}"
        );
    }

    // Verify ZERO leaked writes in live_overlay, exact pre-block overlay bytes, and clean undo state!
    assert_eq!(state.undo_depth(), 0);
    assert_eq!(state.reversible_block_count(), 2);
    assert_eq!(state.reversible_head_block_num(), Some(2));
    assert_eq!(
        state.live_overlay_bytes(),
        pre_overlay_bytes,
        "live_overlay_bytes MUST return to exact pre-failed-block value"
    );
    assert_eq!(
        state.kv_get(c, s, t, 1).unwrap().unwrap().value,
        b"block2_val"
    );
    assert_eq!(state.kv_get(c, s, t, 2).unwrap().unwrap().value, b"keep_me");
    assert!(state.kv_get(c, s, t, 999).unwrap().is_none());
    assert_eq!(
        state
            .idx64_find_primary(c, s, t, 1)
            .unwrap()
            .unwrap()
            .secondary_key,
        200
    );
    assert!(
        state
            .idx64_find_secondary(c, s, t, 999_999)
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .idx64_find_secondary(c, s, t, 888_888)
            .unwrap()
            .is_none()
    );
    assert!(state.get_account(99).unwrap().is_none());
    assert_eq!(
        state
            .get_dynamic_global_property()
            .unwrap()
            .unwrap()
            .global_action_sequence,
        2
    );
    assert_all_34_slots_identical(&state, &reference, "after_rejected_block_3");

    // Advance LIB to 1 so Block 3 has room, test failing `DeltaSink` ALSO rolls back atomically,
    // then commit valid Block 3 into both `state` and `reference` and prove 0 diffs!
    state.commit_irreversible(1).unwrap();
    reference.commit_irreversible(1).unwrap();

    let mut bad_sink = FailingDeltaSink {
        fail: true,
        calls: 0,
    };
    {
        let mut blk3_bad_sink = state.open_block_session().unwrap();
        blk3_bad_sink
            .kv_store(c, s, t, payer, 777, b"SINK_FAIL_LEAK")
            .unwrap();
        let err = blk3_bad_sink
            .commit_block_with_sink(3, block_id_for(3), &mut bad_sink)
            .expect_err("failing DeltaSink MUST fail commit_block_with_sink");
        assert!(matches!(err, StateError::Backend(_)));
    }
    assert!(
        state.kv_get(c, s, t, 777).unwrap().is_none(),
        "failing DeltaSink MUST roll back all writes in live_overlay"
    );
    assert_all_34_slots_identical(&state, &reference, "after_failing_sink");

    for is_ref in [false, true] {
        let target = if is_ref { &mut reference } else { &mut state };
        let mut blk3 = target.open_block_session().unwrap();
        blk3.kv_store(c, s, t, payer, 3, b"block3_clean").unwrap();
        blk3.commit_block(3, block_id_for(3)).unwrap();
    }
    assert_all_34_slots_identical(&state, &reference, "after_clean_block_3_recovery");

    // Default cap raised to Spring's 3600 reversible blocks (PRR-052); test explicit 256-block
    // tight cap atomicity here so the unit test stays fast while verifying the new default!
    let def_limits = ReversibleLimits::default();
    assert_eq!(
        def_limits.max_in_memory_blocks, 3_600,
        "default max_in_memory_blocks matches Spring's 3600 (PRR-052)"
    );
    let mut def_state = ChainState::new_in_memory(ReversibleLimits {
        max_in_memory_blocks: 256,
        ..def_limits
    });
    let cap = def_state.reversible_limits().max_in_memory_blocks;
    assert_eq!(cap, 256, "explicit tight cap is 256");
    for bn in 1..=cap {
        let mut blk = def_state.open_block_session().unwrap();
        blk.next_global_action_sequence().unwrap();
        blk.commit_block(bn, block_id_for(bn)).unwrap();
    }
    {
        let mut blk_over = def_state.open_block_session().unwrap();
        blk_over
            .kv_store(c, s, t, payer, 12345, b"CAP_256_LEAK")
            .unwrap();
        let err = blk_over
            .commit_block(cap + 1, block_id_for(cap + 1))
            .expect_err("block 257 without WAL MUST return ReversibleLimitExceeded");
        assert!(matches!(err, StateError::ReversibleLimitExceeded { .. }));
    }
    assert!(
        def_state.kv_get(c, s, t, 12345).unwrap().is_none(),
        "block 257 rejection at tight 256 cap MUST leave ZERO writes in live_overlay"
    );
    assert_eq!(def_state.reversible_head_block_num(), Some(cap));

    // PRR-052 recovery check: when block 257 carries a QC that advances LIB (`allow_over_cap = true`),
    // it MUST commit cleanly and allow `commit_irreversible(257)` to drain all 257 blocks!
    {
        let mut blk_recover = def_state.open_block_session().unwrap();
        blk_recover
            .kv_store(c, s, t, payer, 54321, b"LIB_RECOVERY")
            .unwrap();
        blk_recover
            .commit_block_with_options(cap + 1, block_id_for(cap + 1), None, false, true)
            .expect("finality-restoring block advancing LIB must commit even at cap");
    }
    def_state.commit_irreversible(cap + 1).unwrap();
    assert_eq!(def_state.reversible_block_count(), 0);
    assert_eq!(
        def_state.kv_get(c, s, t, 54321).unwrap().unwrap().value,
        b"LIB_RECOVERY"
    );
}

// =============================================================================
// Test 2: State Corruption #2 — Atomic & Retryable `commit_irreversible_with_hook`
// =============================================================================

fn push_finality_test_block<B: FinalizedBackend>(
    target: &mut ChainState<B>,
    c: u64,
    s: u64,
    t: u64,
    payer: u64,
    bn: u32,
    payload: &[u8],
) {
    let mut blk = target.open_block_session().unwrap();
    if bn == 1 {
        blk.kv_store(c, s, t, payer, 1, payload).unwrap();
    } else {
        blk.kv_update(c, s, t, 1, payer, payload).unwrap();
    }
    blk.kv_store(c, s, t, payer, 100 + u64::from(bn), payload)
        .unwrap();
    blk.idx64_store(c, s, t, payer, 100 + u64::from(bn), u64::from(bn) * 10)
        .unwrap();
    blk.commit_block(bn, block_id_for(bn)).unwrap();
}

#[test]
fn audit08_state2_failing_backend_or_hook_in_commit_irreversible_preserves_wal_and_retries() {
    let tmp = TempDir::new().unwrap();
    let wal_dir = tmp.path().join("wal_retry");

    let fail_batch = Arc::new(AtomicBool::new(false));
    let fail_hook_block = Arc::new(AtomicU32::new(0));

    let limits = ReversibleLimits {
        max_resident_bytes: 8 * 1024,
        max_in_memory_blocks: 2,
        wal_spill_dir: Some(wal_dir),
        shared_finality_refs: true,
    };

    let mut state = ChainState::with_backend(FaultyBackend::new(Arc::clone(&fail_batch)), limits);
    let mut reference = ChainState::new_in_memory(ReversibleLimits::default());

    let (c, s, t, payer) = (20u64, 20u64, 200u64, 1u64);

    // Push 10 reversible blocks into both `state` (forcing 8 blocks into WAL!) and `reference`.
    for bn in 1..=10u32 {
        let payload = format!("finality_block_{bn:02}_{}", "Z".repeat(256));
        push_finality_test_block(&mut state, c, s, t, payer, bn, payload.as_bytes());
        push_finality_test_block(&mut reference, c, s, t, payer, bn, payload.as_bytes());
    }

    let stats_before = state.spillover_stats();
    assert!(
        stats_before.blocks_spilled_to_wal >= 6,
        "expected spilled WAL blocks before fault injection, got {stats_before:?}"
    );
    assert_eq!(state.reversible_block_count(), 10);
    assert_eq!(state.committed_lib_block_num(), 0);

    // -------------------------------------------------------------------------
    // 2A. Inject `FinalizedBackend::apply_batch` failure when finalizing LIB=5!
    // -------------------------------------------------------------------------
    fail_batch.store(true, Ordering::SeqCst);
    let mut hook_a = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    let err_batch = state
        .commit_irreversible_with_hook(5, Some(&mut hook_a))
        .expect_err("failing apply_batch MUST return Err");
    assert!(matches!(err_batch, StateError::Backend(_)));

    // Verify ZERO drained/lost records and unchanged LIB watermark!
    assert_eq!(state.committed_lib_block_num(), 0);
    assert_eq!(
        state.reversible_block_count(),
        10,
        "failed apply_batch MUST NOT drop reversible or WAL records"
    );
    assert_all_34_slots_identical(&state, &reference, "after_failed_apply_batch");

    // Clear backend fault and RETRY LIB=5 -> MUST succeed cleanly!
    fail_batch.store(false, Ordering::SeqCst);
    let mut hook_retry_a = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    let res5 = state
        .commit_irreversible_with_hook(5, Some(&mut hook_retry_a))
        .expect("retry after clearing apply_batch fault MUST succeed");
    assert_eq!(res5.len(), 5);
    assert_eq!(hook_retry_a.seen_blocks, vec![1, 2, 3, 4, 5]);
    assert_eq!(state.committed_lib_block_num(), 5);
    assert_eq!(state.reversible_block_count(), 5); // blocks 6..=10 remain reversible
    reference.commit_irreversible(5).unwrap();
    assert_all_34_slots_identical(&state, &reference, "after_retry_lib_5");

    // -------------------------------------------------------------------------
    // 2B. Inject `StateCommitmentHook` failure mid-batch at block 8 while
    //     finalizing LIB=10!
    // -------------------------------------------------------------------------
    fail_hook_block.store(8, Ordering::SeqCst);
    let mut hook_b = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    let err_hook = state
        .commit_irreversible_with_hook(10, Some(&mut hook_b))
        .expect_err("failing StateCommitmentHook MUST return Err");
    assert!(matches!(err_hook, StateError::Backend(_)));

    // Remaining blocks MUST NOT be lost — disarm hook fault and retry LIB=10!
    fail_hook_block.store(0, Ordering::SeqCst);
    let mut hook_retry_b = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    let res10 = state
        .commit_irreversible_with_hook(10, Some(&mut hook_retry_b))
        .expect("retry after clearing hook fault MUST commit remaining blocks up to 10");
    assert!(
        !res10.is_empty(),
        "retry must commit the remaining unfinalized blocks up to 10"
    );
    assert_eq!(state.committed_lib_block_num(), 10);
    assert_eq!(state.reversible_block_count(), 0);
    assert_eq!(
        state.live_overlay_bytes(),
        0,
        "after finalizing all blocks up to head, live_overlay MUST be fully compacted to 0 bytes"
    );

    reference.commit_irreversible(10).unwrap();
    assert_all_34_slots_identical(&state, &reference, "after_retry_lib_10");
    // Verify durable backend actually holds block 10's writes!
    assert!(
        state
            .kv_get(c, s, t, 110)
            .unwrap()
            .expect("block 10 row must be persisted in backend")
            .value
            .starts_with(b"finality_block_10_")
    );
}

// =============================================================================
// Test 3: Safety #1 — `live_overlay_bytes` Tracking & Bounded Unfinalized RAM
// =============================================================================

#[test]
fn audit08_safety1_live_overlay_bytes_tracked_and_bounded_under_stalled_lib() {
    let (c, s, t, payer) = (30u64, 30u64, 300u64, 1u64);

    // 3A. Without WAL: `max_resident_bytes` MUST bound total unfinalized RAM
    //     (`reversible_ram_bytes + live_overlay_bytes`) even when `max_in_memory_blocks` is large!
    let no_wal_cap = 12 * 1024u64;
    let mut no_wal_state = ChainState::new_in_memory(ReversibleLimits {
        max_resident_bytes: no_wal_cap,
        max_in_memory_blocks: 10_000, // deliberately huge so byte cap triggers first!
        wal_spill_dir: None,
        shared_finality_refs: true,
    });
    assert_eq!(no_wal_state.live_overlay_bytes(), 0);
    assert_eq!(no_wal_state.spillover_stats().live_overlay_bytes, 0);

    let mut hit_limit_bn = None;
    let payload_2k = vec![0xABu8; 2_048];
    for bn in 1..=30u32 {
        let mut blk = no_wal_state.open_block_session().unwrap();
        blk.kv_store(c, s, t, payer, u64::from(bn), &payload_2k)
            .unwrap();
        match blk.commit_block(bn, block_id_for(bn)) {
            Ok(_) => {
                let stats = no_wal_state.spillover_stats();
                assert_eq!(stats.live_overlay_bytes, no_wal_state.live_overlay_bytes());
                assert!(stats.live_overlay_bytes > 0);
                assert!(stats.peak_live_overlay_bytes >= stats.live_overlay_bytes);
                assert!(
                    no_wal_state.total_unfinalized_ram_bytes() <= no_wal_cap as usize,
                    "total unfinalized RAM {} must stay <= cap {no_wal_cap}",
                    no_wal_state.total_unfinalized_ram_bytes()
                );
            }
            Err(StateError::ReversibleLimitExceeded { .. }) => {
                hit_limit_bn = Some(bn);
                // Atomicity check: rejected block's key MUST NOT remain in live_overlay!
                assert!(
                    no_wal_state
                        .kv_get(c, s, t, u64::from(bn))
                        .unwrap()
                        .is_none()
                );
                break;
            }
            Err(other) => panic!("unexpected error at block {bn}: {other:?}"),
        }
    }
    let failed_bn = hit_limit_bn
        .expect("stalled LIB unique writes without WAL MUST hit ReversibleLimitExceeded");
    assert!(
        failed_bn <= 10,
        "expected tight 12 KiB total RAM cap to trip quickly, tripped at block {failed_bn}"
    );

    // Advancing LIB compacts `live_overlay_bytes` back to 0 while keeping `peak_live_overlay_bytes`!
    let peak_before = no_wal_state.peak_live_overlay_bytes();
    assert!(peak_before > 0);
    no_wal_state.commit_irreversible(failed_bn - 1).unwrap();
    assert_eq!(no_wal_state.live_overlay_bytes(), 0);
    assert_eq!(no_wal_state.spillover_stats().live_overlay_bytes, 0);
    assert_eq!(no_wal_state.peak_live_overlay_bytes(), peak_before);

    // 3B. With WAL enabled: `live_overlay_bytes` is STILL hard-capped (at 4 * max_resident_bytes)
    //     so unique writes under prolonged stalled LIB cannot cause unbounded overlay OOM!
    let tmp = TempDir::new().unwrap();
    let wal_cap = 8 * 1024u64;
    let mut wal_state = ChainState::new_in_memory(ReversibleLimits {
        max_resident_bytes: wal_cap,
        max_in_memory_blocks: 2,
        wal_spill_dir: Some(tmp.path().join("wal_cap")),
        shared_finality_refs: true,
    });
    let payload_4k = vec![0xCDu8; 4_096];
    let mut wal_overlay_capped = false;
    for bn in 1..=40u32 {
        let mut blk = wal_state.open_block_session().unwrap();
        blk.kv_store(c, s, t, payer, u64::from(bn), &payload_4k)
            .unwrap();
        match blk.commit_block(bn, block_id_for(bn)) {
            Ok(_) => {}
            Err(StateError::ReversibleLimitExceeded { .. }) => {
                wal_overlay_capped = true;
                assert!(
                    wal_state.kv_get(c, s, t, u64::from(bn)).unwrap().is_none(),
                    "overlay cap rejection under WAL must also roll back atomically"
                );
                break;
            }
            Err(other) => panic!("unexpected WAL error at block {bn}: {other:?}"),
        }
    }
    assert!(
        wal_overlay_capped,
        "even with WAL spillover enabled, unbounded live_overlay growth under stalled LIB MUST be hard-capped"
    );
}

// =============================================================================
// Test 4: Audit #08 Follow-Up — Exact Hook-Fail-Then-Pop PoC
// =============================================================================

#[test]
fn audit08_followup_hook_fail_then_pop_leaves_zero_backend_pollution() {
    let fail_hook_block = Arc::new(AtomicU32::new(1));
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let (c, s, t, payer) = (40u64, 40u64, 400u64, 1u64);

    // Commit `audit-key = block-one` (plus a typed KV row) in Block 1.
    {
        let mut blk1 = state.open_block_session().unwrap();
        blk1.put_slot(
            StorageSlot::KeyValue,
            b"audit-key".to_vec(),
            b"block-one".to_vec(),
        )
        .unwrap();
        blk1.kv_store(c, s, t, payer, 1, b"block-one").unwrap();
        blk1.commit_block(1, block_id_for(1)).unwrap();
    }
    assert_eq!(state.reversible_block_count(), 1);
    assert_eq!(
        state
            .get_slot(StorageSlot::KeyValue, b"audit-key")
            .unwrap()
            .as_deref(),
        Some(b"block-one".as_slice())
    );

    // Fail `StateCommitmentHook` during `commit_irreversible_with_hook(1)`.
    let mut hook = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    let err = state
        .commit_irreversible_with_hook(1, Some(&mut hook))
        .expect_err("failing StateCommitmentHook MUST return Err");
    assert!(matches!(err, StateError::Backend(_)));

    // Backend MUST NOT have been written before the hook succeeded!
    assert_eq!(state.committed_lib_block_num(), 0);
    assert_eq!(state.reversible_block_count(), 1);
    assert!(
        state
            .backend()
            .get(StorageSlot::KeyValue, b"audit-key")
            .unwrap()
            .is_none(),
        "hook failure MUST NOT have written audit-key into finalized backend"
    );

    // Immediately pop reversible Block 1 -> `reversible_block_count() == 0` AND
    // `get_slot(audit-key)` MUST be `None` (zero backend pollution)!
    let popped = state
        .pop_reversible_block()
        .expect("pop_reversible_block after failed hook MUST succeed");
    assert_eq!(popped, Some((1, block_id_for(1))));
    assert_eq!(state.reversible_block_count(), 0);
    assert_eq!(state.live_overlay_bytes(), 0);
    assert!(
        state
            .get_slot(StorageSlot::KeyValue, b"audit-key")
            .unwrap()
            .is_none(),
        "audit-key MUST be None after popping Block 1 following hook failure"
    );
    assert!(
        state
            .backend()
            .get(StorageSlot::KeyValue, b"audit-key")
            .unwrap()
            .is_none(),
        "finalized backend MUST remain completely clean after pop"
    );
    assert!(state.kv_get(c, s, t, 1).unwrap().is_none());

    // Multi-block batch variant: commit Blocks 1 & 2, fail hook on Block 2 during
    // `commit_irreversible_with_hook(2)` -> NEITHER Block 1 NOR Block 2 leaks into backend!
    for bn in 1..=2u32 {
        let mut blk = state.open_block_session().unwrap();
        let key = format!("audit-key-{bn}").into_bytes();
        let val = format!("block-{bn}").into_bytes();
        blk.put_slot(StorageSlot::KeyValue, key, val).unwrap();
        blk.commit_block(bn, block_id_for(bn)).unwrap();
    }
    fail_hook_block.store(2, Ordering::SeqCst);
    let mut hook2 = FaultyCommitmentHook {
        fail_on_block: Arc::clone(&fail_hook_block),
        seen_blocks: Vec::new(),
    };
    assert!(
        state
            .commit_irreversible_with_hook(2, Some(&mut hook2))
            .is_err()
    );
    assert!(
        state
            .backend()
            .get(StorageSlot::KeyValue, b"audit-key-1")
            .unwrap()
            .is_none(),
        "failing hook on block 2 MUST NOT leak block 1 into backend"
    );
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((2, block_id_for(2)))
    );
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((1, block_id_for(1)))
    );
    assert_eq!(state.reversible_block_count(), 0);
    assert!(
        state
            .get_slot(StorageSlot::KeyValue, b"audit-key-1")
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .get_slot(StorageSlot::KeyValue, b"audit-key-2")
            .unwrap()
            .is_none()
    );
}

// =============================================================================
// Test 5: Audit #08 Follow-Up — Redb `Deferred` -> Durable LIB Commit & Reopen
// =============================================================================

struct DurabilityRecordingBackend {
    inner: MemBackend,
    overrides: Arc<Mutex<Vec<Option<DurabilityMode>>>>,
}

impl FinalizedBackend for DurabilityRecordingBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(slot, key)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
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
        self.overrides.lock().unwrap().push(durability_override);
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
fn audit08_followup_redb_deferred_forces_durable_lib_commit_surviving_reopen() {
    let (c, s, t, payer) = (50u64, 50u64, 500u64, 1u64);

    // 5A. Trait-boundary proof: `commit_irreversible` MUST pass `Some(DurabilityMode::Durable)`
    //     to `FinalizedBackend::apply_batch` before pruning reversible/WAL records!
    let overrides = Arc::new(Mutex::new(Vec::new()));
    let mut tracked = ChainState::with_backend(
        DurabilityRecordingBackend {
            inner: MemBackend::new(),
            overrides: Arc::clone(&overrides),
        },
        ReversibleLimits::default(),
    );
    {
        let mut blk1 = tracked.open_block_session().unwrap();
        blk1.kv_store(c, s, t, payer, 1, b"durable_lib_payload")
            .unwrap();
        blk1.commit_block(1, block_id_for(1)).unwrap();
    }
    tracked.commit_irreversible(1).unwrap();
    assert_eq!(
        *overrides.lock().unwrap(),
        vec![Some(DurabilityMode::Durable)],
        "commit_irreversible MUST force Some(DurabilityMode::Durable) on backend.apply_batch"
    );

    // 5B. End-to-end `RedbBackend` opened with `DurabilityMode::Deferred`:
    //     commit & finalize Block 1 via `commit_irreversible(1)` WITHOUT calling `backend().sync()`,
    //     drop and reopen `RedbBackend` -> finalized writes MUST persist durably, while unfinalized
    //     Block 2 MUST NOT leak!
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("deferred_lib_durable.redb");
    {
        let mut state = ChainState::open_redb(
            &db_path,
            DurabilityMode::Deferred,
            ReversibleLimits::default(),
        )
        .expect("open redb in Deferred mode");

        {
            let mut blk1 = state.open_block_session().unwrap();
            blk1.kv_store(c, s, t, payer, 1, b"finalized_block_1")
                .unwrap();
            blk1.idx64_store(c, s, t, payer, 1, 777_777).unwrap();
            blk1.put_account(&AccountRow {
                name: 42,
                creation_date: 1234,
                abi: b"durable-abi".to_vec(),
            })
            .unwrap();
            blk1.commit_block(1, block_id_for(1)).unwrap();
        }
        {
            let mut blk2 = state.open_block_session().unwrap();
            blk2.kv_store(c, s, t, payer, 2, b"unfinalized_block_2")
                .unwrap();
            blk2.commit_block(2, block_id_for(2)).unwrap();
        }

        // Finalize ONLY Block 1 (do NOT call `state.backend().sync()`!).
        state
            .commit_irreversible(1)
            .expect("commit_irreversible(1) on Deferred RedbBackend MUST succeed");
        assert_eq!(state.committed_lib_block_num(), 1);
        assert_eq!(state.reversible_block_count(), 1);
    } // drop simulating immediate shutdown/crash

    let reopened = ChainState::open_redb(
        &db_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .expect("reopen redb after drop");
    assert_eq!(
        reopened
            .kv_get(c, s, t, 1)
            .unwrap()
            .expect("finalized Block 1 KV row MUST persist after reopen")
            .value,
        b"finalized_block_1"
    );
    assert_eq!(
        reopened
            .idx64_find_primary(c, s, t, 1)
            .unwrap()
            .expect("finalized Block 1 idx64 row MUST persist after reopen")
            .secondary_key,
        777_777
    );
    assert_eq!(
        reopened
            .get_account(42)
            .unwrap()
            .expect("finalized Block 1 account MUST persist after reopen")
            .abi,
        b"durable-abi"
    );
    assert!(
        reopened.kv_get(c, s, t, 2).unwrap().is_none(),
        "unfinalized Block 2 MUST NOT appear in reopened durable Redb state"
    );
}

// =============================================================================
// Test 6: Audit #08 Follow-Up — WAL Cleanup & Short-Write Recovery Integrity
// =============================================================================

/// RAII guard that saves original permissions and restores them on drop so
/// `TempDir` cleanup always succeeds on Windows and Unix permissions stay intact.
struct ReadOnlyGuard {
    path: PathBuf,
    original_perms: fs::Permissions,
    armed: bool,
}

impl ReadOnlyGuard {
    fn arm(path: PathBuf) -> Self {
        let original_perms = fs::metadata(&path).expect("stat wal").permissions();
        let mut ro_perms = original_perms.clone();
        ro_perms.set_readonly(true);
        fs::set_permissions(&path, ro_perms).expect("set wal readonly");
        Self {
            path,
            original_perms,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        if self.armed {
            let _ = fs::set_permissions(&self.path, self.original_perms.clone());
            self.armed = false;
        }
    }
}

impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        self.disarm();
    }
}

#[test]
fn audit08_followup_wal_cleanup_and_short_write_recovery_preserves_rollback_integrity() {
    let tmp = TempDir::new().unwrap();
    let wal_dir = tmp.path().join("wal_faults");
    let (c, s, t, payer) = (60u64, 60u64, 600u64, 1u64);

    let limits = ReversibleLimits {
        max_resident_bytes: 1024 * 1024,
        max_in_memory_blocks: 1,
        wal_spill_dir: Some(wal_dir),
        shared_finality_refs: true,
    };
    let mut state = ChainState::new_in_memory(limits);

    let push_simple_block = |st: &mut ChainState<MemBackend>, bn: u32| {
        let mut blk = st.open_block_session().unwrap();
        let val = format!("wal_block_{bn:02}").into_bytes();
        blk.kv_store(c, s, t, payer, u64::from(bn), &val).unwrap();
        blk.commit_block(bn, block_id_for(bn))
    };

    // -------------------------------------------------------------------------
    // 6A. `pop_reversible_block` WAL reset failure MUST NOT drop spilled metadata!
    // -------------------------------------------------------------------------
    push_simple_block(&mut state, 1).unwrap();
    push_simple_block(&mut state, 2).unwrap();
    push_simple_block(&mut state, 3).unwrap();
    // Blocks 1 & 2 spilled to WAL; Block 3 is in hot RAM.
    assert_eq!(state.reversible_block_count(), 3);
    let wal_file = state
        .wal_path()
        .expect("WAL path must be exposed when wal_spill_dir is Some")
        .to_path_buf();
    assert!(wal_file.exists());
    assert!(fs::metadata(&wal_file).unwrap().len() > 0);

    // Pop Block 3 (RAM) and Block 2 (WAL) -> only Block 1 remains spilled in WAL.
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((3, block_id_for(3)))
    );
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((2, block_id_for(2)))
    );
    assert_eq!(state.reversible_block_count(), 1);

    // Make WAL read-only so `reset_wal_file()` fails when popping the last spilled block (Block 1).
    {
        let mut ro = ReadOnlyGuard::arm(wal_file.clone());
        let pop_res = state.pop_reversible_block();
        ro.disarm();

        // Confirm read-only WAL actually blocked `reset_wal_file()` and preserved Block 1's metadata!
        assert!(
            pop_res.is_err(),
            "popping last spilled block with read-only WAL MUST fail reset_wal_file()"
        );
        assert_eq!(
            state.reversible_block_count(),
            1,
            "failed reset_wal_file() in pop_reversible_block MUST NOT drop spilled block metadata"
        );
        assert_eq!(
            state.kv_get(c, s, t, 1).unwrap().unwrap().value,
            b"wal_block_01",
            "Block 1 state must remain intact until retry succeeds"
        );
        // Retry now that WAL is writable again -> MUST pop cleanly!
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((1, block_id_for(1)))
        );
    }
    assert_eq!(state.reversible_block_count(), 0);
    assert_eq!(state.live_overlay_bytes(), 0);
    assert!(state.kv_get(c, s, t, 1).unwrap().is_none());

    // -------------------------------------------------------------------------
    // 6B. Truncated / short-write WAL record MUST fail cleanly WITHOUT dropping
    //     rollback metadata, and restoring the WAL bytes MUST allow full rollback!
    // -------------------------------------------------------------------------
    push_simple_block(&mut state, 1).unwrap();
    push_simple_block(&mut state, 2).unwrap();
    push_simple_block(&mut state, 3).unwrap();
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((3, block_id_for(3)))
    );
    assert_eq!(state.reversible_block_count(), 2);

    let wal_backup = fs::read(&wal_file).expect("read valid wal bytes");
    assert!(wal_backup.len() > 16);
    // Truncate the tail of Block 2's WAL record (simulating a short write / torn tail).
    fs::write(&wal_file, &wal_backup[..wal_backup.len() - 5]).expect("truncate wal");

    let trunc_err = state
        .pop_reversible_block()
        .expect_err("truncated WAL record MUST fail pop_reversible_block");
    assert!(
        matches!(
            trunc_err,
            StateError::Backend(_) | StateError::InvalidOperation(_)
        ),
        "expected storage/decode error on truncated WAL record, got {trunc_err:?}"
    );
    assert_eq!(
        state.reversible_block_count(),
        2,
        "truncated WAL read failure MUST preserve spilled block metadata"
    );
    assert_eq!(
        state.kv_get(c, s, t, 2).unwrap().unwrap().value,
        b"wal_block_02"
    );

    // Restore valid WAL bytes and verify BOTH Block 2 and Block 1 pop cleanly!
    fs::write(&wal_file, &wal_backup).expect("restore valid wal");
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((2, block_id_for(2)))
    );
    assert_eq!(
        state.pop_reversible_block().unwrap(),
        Some((1, block_id_for(1)))
    );
    assert_eq!(state.reversible_block_count(), 0);
    assert!(state.kv_get(c, s, t, 1).unwrap().is_none());
    assert!(state.kv_get(c, s, t, 2).unwrap().is_none());

    // -------------------------------------------------------------------------
    // 6C. `spill_oldest` WAL open/write failure MUST roll back the incoming
    //     block atomically without losing existing reversible blocks, and allow
    //     clean retry once the WAL directory is writable!
    // -------------------------------------------------------------------------
    {
        let blocked_wal_dir = tmp.path().join("wal_blocked_by_file");
        // Place a regular file at `wal_spill_dir` so WAL creation in `spill_oldest` MUST fail
        // deterministically on every OS (including root on Linux and Windows).
        fs::write(&blocked_wal_dir, b"not-a-directory").unwrap();
        let mut spill_state = ChainState::new_in_memory(ReversibleLimits {
            max_resident_bytes: 1024 * 1024,
            max_in_memory_blocks: 1,
            wal_spill_dir: Some(blocked_wal_dir.clone()),
            shared_finality_refs: true,
        });
        push_simple_block(&mut spill_state, 1).expect("Block 1 fits in hot RAM");
        assert_eq!(spill_state.reversible_block_count(), 1);

        let err = push_simple_block(&mut spill_state, 2)
            .expect_err("Block 2 triggering spill_oldest against blocked WAL dir MUST fail");
        assert!(
            matches!(
                err,
                StateError::Backend(_) | StateError::ReversibleLimitExceeded { .. }
            ),
            "expected storage/limit error on failed spill_oldest, got {err:?}"
        );
        assert_eq!(
            spill_state.reversible_block_count(),
            1,
            "failed spill_oldest MUST preserve existing Block 1 and not count Block 2"
        );
        assert_eq!(
            spill_state.kv_get(c, s, t, 1).unwrap().unwrap().value,
            b"wal_block_01"
        );
        assert!(
            spill_state.kv_get(c, s, t, 2).unwrap().is_none(),
            "failed spill_oldest MUST roll back Block 2 atomically from live_overlay"
        );

        // Remove the blocking file and retry Block 2 -> MUST spill Block 1 & commit Block 2 cleanly!
        fs::remove_file(&blocked_wal_dir).unwrap();
        push_simple_block(&mut spill_state, 2)
            .expect("retry Block 2 after removing WAL blocker MUST succeed");
        assert_eq!(spill_state.reversible_block_count(), 2);
        assert_eq!(
            spill_state.kv_get(c, s, t, 2).unwrap().unwrap().value,
            b"wal_block_02"
        );
        assert_eq!(
            spill_state.pop_reversible_block().unwrap(),
            Some((2, block_id_for(2)))
        );
        assert_eq!(
            spill_state.pop_reversible_block().unwrap(),
            Some((1, block_id_for(1)))
        );
        assert_eq!(spill_state.reversible_block_count(), 0);
        assert_eq!(spill_state.live_overlay_bytes(), 0);
    }

    // -------------------------------------------------------------------------
    // 6D. Finalization `reset_wal_file()` failure MUST preserve retryability!
    // -------------------------------------------------------------------------
    push_simple_block(&mut state, 1).unwrap();
    push_simple_block(&mut state, 2).unwrap();
    push_simple_block(&mut state, 3).unwrap();
    assert_eq!(state.reversible_block_count(), 3);
    assert_eq!(
        state.kv_get(c, s, t, 3).unwrap().unwrap().value,
        b"wal_block_03"
    );

    {
        let mut ro = ReadOnlyGuard::arm(wal_file.clone());
        let fin_res = state.commit_irreversible(3);
        ro.disarm();

        assert!(
            fin_res.is_err(),
            "finalizing all spilled blocks with read-only WAL MUST fail reset_wal_file()"
        );
        assert_eq!(
            state.committed_lib_block_num(),
            0,
            "failed finalization WAL cleanup MUST NOT advance committed_lib prematurely"
        );
        assert_eq!(
            state.reversible_block_count(),
            3,
            "failed finalization WAL cleanup MUST preserve spilled metadata for retry"
        );
        state
            .commit_irreversible(3)
            .expect("retry commit_irreversible(3) after WAL writable MUST succeed");
    }
    assert_eq!(state.committed_lib_block_num(), 3);
    assert_eq!(state.reversible_block_count(), 0);
    assert_eq!(state.live_overlay_bytes(), 0);
    for bn in 1..=3u32 {
        assert_eq!(
            state.kv_get(c, s, t, u64::from(bn)).unwrap().unwrap().value,
            format!("wal_block_{bn:02}").into_bytes()
        );
    }
}
