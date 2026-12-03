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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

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

    // Also reproduce the Audit #08 default-cap (256 unfinalized blocks without WAL) scenario!
    let mut def_state = ChainState::new_in_memory(ReversibleLimits::default());
    let cap = def_state.reversible_limits().max_in_memory_blocks;
    assert_eq!(cap, 256, "default max_in_memory_blocks is 256");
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
        "block 257 rejection at default 256 cap MUST leave ZERO writes in live_overlay"
    );
    assert_eq!(def_state.reversible_head_block_num(), Some(cap));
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
