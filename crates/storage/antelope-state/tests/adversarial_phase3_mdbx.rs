//! Independent Phase 3 Stage 1 adversarial tests for `antelope-state` (`MdbxBackend`):
//!
//! 1. **3-Way Lockstep Parity (`MemBackend == RedbBackend == MdbxBackend`):**
//!    - Executes 1,200+ deterministic seeded operations across 30 blocks with
//!      3-level nested undo (`Block` / `ScheduledTx` / `Transaction`), `squash`,
//!      `undo`, `pop_reversible_block`, and progressive `commit_irreversible`
//!      advances across KV, `idx64`, `idx128`, `idx256`, `idx_double`,
//!      `idx_long_double`, accounts, permissions, and block summaries.
//!    - Asserts every read/cursor matches across all 3 backends at every step,
//!      ALL 34 `StorageSlot`s are byte-for-byte identical, and
//!      `MdbxBackend::ro_pool_stats()` proves pooled `RO` transaction reuse.
//! 2. **IEEE-754 Signed-Zero (`-0.0` / `+0.0`) & NaN Secondary Index Parity:**
//!    - Verifies `db_idx_double_*` (`Float64Key`) and `db_idx_long_double_*`
//!      (`Float128Key`) ordering, `lowerbound`/`upperbound`/`next`/`previous`,
//!      raw IEEE-754 sign-bit preservation across LIB commit + MDBX drop/reopen,
//!      and NaN rejection across `Mem == Redb == Mdbx`.
//! 3. **Atomic `commit_block` Cap Rollback & Hook-Fail-Then-Pop on `MdbxBackend`:**
//!    - Proves `ReversibleLimitExceeded` leaves ZERO leaked overlay/MDBX writes,
//!      and a failing `StateCommitmentHook` runs strictly before `apply_batch`,
//!      so `pop_reversible_block()` leaves ZERO phantom keys in `MdbxBackend`.
//! 4. **Drop/Reopen Crash Durability Across `NoMetaSync`, `Deferred`, & `Durable`:**
//!    - Finalizes Block 1 via `commit_irreversible(1)` WITHOUT manual `sync()`
//!      while Block 2 remains reversible in RAM, drops `ChainState<MdbxBackend>`,
//!      reopens from disk, and proves Block 1 survived verbatim while Block 2 is
//!      absent, plus concurrent multi-thread RO reads on `Arc<MdbxBackend>`.
//! 5. **Real Telos Testnet v8 Snapshot Round-Trip Parity (`Mem == Redb == Mdbx`):**
//!    - Loads `telos_testnet_458494128_minimal.bin.gz` into all 3 backends,
//!      drops & reopens `MdbxBackend`, exports all 3 to v8 snapshots, and proves
//!      bit-exact `uncompressed_sha256` equality + zero diffs via
//!      `antelope_snapshot::compare_snapshots`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use antelope_primitives::Checksum256;
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::backend::{DurabilityMode, FinalizedBackend};
use antelope_state::keys::{Float64Key, Float128Key, Key256};
use antelope_state::tables::{NUM_STORAGE_SLOTS, StorageSlot};
use antelope_state::types::AccountRow;
use antelope_state::{
    ActionDbContext, ActionIteratorCaches, BlockWriteSet, ChainState, MdbxBackend, MdbxOptions,
    ReversibleLimits, SnapshotInput, StateCommitmentHook, StateError, StateStore, UndoSession,
};
use tempfile::TempDir;

// =============================================================================
// Helpers
// =============================================================================

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, upper: u64) -> u64 {
        self.next_u64() % upper
    }
}

fn block_id_for(num: u32, tag: u8) -> Checksum256 {
    let mut raw = [tag; 32];
    raw[..4].copy_from_slice(&num.to_be_bytes());
    raw[31] = (num & 0xff) as u8;
    Checksum256::from_bytes(raw)
}

type SlotRow = (Vec<u8>, Vec<u8>);
type SlotDump = Vec<(StorageSlot, Vec<SlotRow>)>;

fn dump_all_34_slots<B: FinalizedBackend>(state: &ChainState<B>) -> SlotDump {
    let mut out = Vec::with_capacity(NUM_STORAGE_SLOTS);
    for raw in 0..NUM_STORAGE_SLOTS {
        let slot = StorageSlot::from_u8(raw as u8).expect("valid storage slot");
        let mut rows = Vec::new();
        state
            .for_each_merged_in_slot(slot, |k, v| {
                rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .expect("for_each_merged_in_slot must succeed");
        out.push((slot, rows));
    }
    out
}

fn assert_all_34_slots_identical<B1: FinalizedBackend, B2: FinalizedBackend>(
    a: &ChainState<B1>,
    b: &ChainState<B2>,
    label: &str,
) {
    let dump_a = dump_all_34_slots(a);
    let dump_b = dump_all_34_slots(b);
    for ((slot_a, rows_a), (slot_b, rows_b)) in dump_a.iter().zip(dump_b.iter()) {
        assert_eq!(slot_a, slot_b);
        assert_eq!(
            rows_a,
            rows_b,
            "{label}: storage slot {slot_a:?} diverged (len {} vs {})",
            rows_a.len(),
            rows_b.len()
        );
    }
}

fn telos_minimal_snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("core")
        .join("antelope-chain")
        .join("tests")
        .join("fixtures")
        .join("telos_testnet_458494128_minimal.bin.gz")
}

fn f128_from_sign_exp(neg: bool, exp: u16, frac_lo: u64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&frac_lo.to_le_bytes());
    let hi16 = ((neg as u16) << 15) | (exp & 0x7FFF);
    bytes[14..16].copy_from_slice(&hi16.to_le_bytes());
    bytes
}

struct FailingHook {
    fail_on_block: Arc<AtomicU32>,
    committed: Vec<u32>,
}

impl StateCommitmentHook for FailingHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        let target = self.fail_on_block.load(Ordering::SeqCst);
        if target != 0 && write_set.block_num == target {
            return Err(StateError::Backend(format!(
                "injected hook failure on block {}",
                write_set.block_num
            )));
        }
        self.committed.push(write_set.block_num);
        Ok(Some(write_set.block_id))
    }
}

// =============================================================================
// 1. 3-Way Lockstep Parity: Mem == Redb == Mdbx (1,200+ Nested Undo Ops + RO Pool)
// =============================================================================

#[derive(Clone, Debug)]
enum LockstepOp {
    KvStore { pk: u64, val: Vec<u8> },
    KvUpdate { pk: u64, val: Vec<u8> },
    KvRemove { pk: u64 },
    KvProbe { pk: u64 },
    Idx64Upsert { pk: u64, sec: u64 },
    Idx64Remove { pk: u64 },
    Idx64Probe { sec: u64 },
    Idx128Upsert { pk: u64, sec: u128 },
    Idx128Probe { sec: u128 },
    Idx256Upsert { pk: u64, sec: [u128; 2] },
    Idx256Probe { sec: [u128; 2] },
    IdxDoubleUpsert { pk: u64, bits: u64 },
    IdxDoubleProbe { bits: u64 },
    IdxLongDoubleUpsert { pk: u64, bytes: [u8; 16] },
    IdxLongDoubleProbe { bytes: [u8; 16] },
    PutAccount { name: u64, abi: Vec<u8> },
    PutPermission { owner: u64, perm: u64, raw: Vec<u8> },
    DelPermission { owner: u64, perm: u64 },
}

fn generate_op(rng: &mut SplitMix64) -> LockstepOp {
    let pk = rng.next_range(24) + 1;
    let payload_len = (rng.next_range(40) + 1) as usize;
    let mut payload = vec![0u8; payload_len];
    for b in &mut payload {
        *b = (rng.next_u64() & 0xff) as u8;
    }
    match rng.next_range(18) {
        0 | 1 => LockstepOp::KvStore { pk, val: payload },
        2 => LockstepOp::KvUpdate { pk, val: payload },
        3 => LockstepOp::KvRemove { pk },
        4 => LockstepOp::KvProbe { pk },
        5 => LockstepOp::Idx64Upsert {
            pk,
            sec: rng.next_range(12) * 10,
        },
        6 => LockstepOp::Idx64Remove { pk },
        7 => LockstepOp::Idx64Probe {
            sec: rng.next_range(12) * 10,
        },
        8 => LockstepOp::Idx128Upsert {
            pk,
            sec: ((rng.next_range(4) as u128) << 64) | (rng.next_range(16) as u128),
        },
        9 => LockstepOp::Idx128Probe {
            sec: ((rng.next_range(4) as u128) << 64) | (rng.next_range(16) as u128),
        },
        10 => LockstepOp::Idx256Upsert {
            pk,
            sec: [rng.next_range(8) as u128, rng.next_range(8) as u128],
        },
        11 => LockstepOp::Idx256Probe {
            sec: [rng.next_range(8) as u128, rng.next_range(8) as u128],
        },
        12 => {
            let candidates: [u64; 7] = [
                f64::NEG_INFINITY.to_bits(),
                (-3.5f64).to_bits(),
                (-0.0f64).to_bits(),
                (0.0f64).to_bits(),
                (0.5f64).to_bits(),
                (3.5f64).to_bits(),
                f64::INFINITY.to_bits(),
            ];
            let bits = candidates[rng.next_range(candidates.len() as u64) as usize];
            LockstepOp::IdxDoubleUpsert { pk, bits }
        }
        13 => {
            let candidates: [u64; 5] = [
                (-3.5f64).to_bits(),
                (-0.0f64).to_bits(),
                (0.0f64).to_bits(),
                (0.5f64).to_bits(),
                f64::INFINITY.to_bits(),
            ];
            let bits = candidates[rng.next_range(candidates.len() as u64) as usize];
            LockstepOp::IdxDoubleProbe { bits }
        }
        14 => {
            let candidates = [
                f128_from_sign_exp(true, 0x3FFF, 1),  // -1.0..
                f128_from_sign_exp(true, 0, 0),       // -0.0
                f128_from_sign_exp(false, 0, 0),      // +0.0
                f128_from_sign_exp(false, 0x3FFF, 0), // +1.0
                f128_from_sign_exp(false, 0x4001, 5), // +4.0..
            ];
            let bytes = candidates[rng.next_range(candidates.len() as u64) as usize];
            LockstepOp::IdxLongDoubleUpsert { pk, bytes }
        }
        15 => {
            let candidates = [
                f128_from_sign_exp(true, 0, 0),
                f128_from_sign_exp(false, 0, 0),
                f128_from_sign_exp(false, 0x3FFF, 0),
            ];
            let bytes = candidates[rng.next_range(candidates.len() as u64) as usize];
            LockstepOp::IdxLongDoubleProbe { bytes }
        }
        16 => LockstepOp::PutAccount {
            name: rng.next_range(8) + 100,
            abi: payload,
        },
        _ => {
            let owner = rng.next_range(6) + 100;
            let perm = rng.next_range(4) + 1;
            if rng.next_range(3) == 0 {
                LockstepOp::DelPermission { owner, perm }
            } else {
                // Valid `permission_object` binary layout is >= 40 bytes.
                let mut raw = vec![0u8; 48];
                raw[0..8].copy_from_slice(&owner.to_le_bytes());
                raw[8..16].copy_from_slice(&perm.to_le_bytes());
                raw[40..48].copy_from_slice(&rng.next_u64().to_le_bytes());
                LockstepOp::PutPermission { owner, perm, raw }
            }
        }
    }
}

/// Applies one deterministic op to a `ChainState<B>` and returns a canonical
/// string fingerprint of the observable result (so Mem == Redb == Mdbx can be
/// checked at every single operation!).
fn apply_op<B: FinalizedBackend>(state: &mut ChainState<B>, op: &LockstepOp) -> String {
    const CODE: u64 = 0x5530_EA00_0000_0000;
    const SCOPE: u64 = 1;
    const TABLE: u64 = 42;
    const PAYER: u64 = 100;

    match op {
        LockstepOp::KvStore { pk, val } => {
            if state.kv_get(CODE, SCOPE, TABLE, *pk).unwrap().is_some() {
                let d = state
                    .kv_update(CODE, SCOPE, TABLE, *pk, PAYER, val)
                    .unwrap();
                format!("kv_upd:{:?}", d.as_slice().len())
            } else {
                let d = state.kv_store(CODE, SCOPE, TABLE, PAYER, *pk, val).unwrap();
                format!("kv_ins:{:?}", d.as_slice().len())
            }
        }
        LockstepOp::KvUpdate { pk, val } => {
            match state.kv_update(CODE, SCOPE, TABLE, *pk, PAYER, val) {
                Ok(d) => format!("kv_upd_ok:{}", d.as_slice().len()),
                Err(_) => "kv_upd_err".into(),
            }
        }
        LockstepOp::KvRemove { pk } => match state.kv_remove(CODE, SCOPE, TABLE, *pk) {
            Ok(d) => format!("kv_rm_ok:{}", d.as_slice().len()),
            Err(_) => "kv_rm_err".into(),
        },
        LockstepOp::KvProbe { pk } => {
            let g = state
                .kv_get(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .map(|r| (r.primary_key, r.value));
            let lb = state
                .kv_lowerbound(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .map(|r| (r.primary_key, r.value));
            let ub = state
                .kv_upperbound(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .map(|r| (r.primary_key, r.value));
            let prev = state
                .kv_previous(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .map(|r| (r.primary_key, r.value));
            let last = state
                .kv_last(CODE, SCOPE, TABLE)
                .unwrap()
                .map(|r| (r.primary_key, r.value));
            format!("kv_probe:{g:?}|{lb:?}|{ub:?}|{prev:?}|{last:?}")
        }
        LockstepOp::Idx64Upsert { pk, sec } => {
            if state
                .idx64_find_primary(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx64_update(CODE, SCOPE, TABLE, *pk, PAYER, *sec)
                    .unwrap();
                "idx64_upd".into()
            } else {
                state
                    .idx64_store(CODE, SCOPE, TABLE, PAYER, *pk, *sec)
                    .unwrap();
                "idx64_ins".into()
            }
        }
        LockstepOp::Idx64Remove { pk } => match state.idx64_remove(CODE, SCOPE, TABLE, *pk) {
            Ok(_) => "idx64_rm_ok".into(),
            Err(_) => "idx64_rm_err".into(),
        },
        LockstepOp::Idx64Probe { sec } => {
            let fs = state
                .idx64_find_secondary(CODE, SCOPE, TABLE, *sec)
                .unwrap();
            let lb = state.idx64_lowerbound(CODE, SCOPE, TABLE, *sec).unwrap();
            let ub = state.idx64_upperbound(CODE, SCOPE, TABLE, *sec).unwrap();
            let nxt = lb.and_then(|(p, s)| state.idx64_next(CODE, SCOPE, TABLE, s, p).unwrap());
            let prv = lb.and_then(|(p, s)| state.idx64_previous(CODE, SCOPE, TABLE, s, p).unwrap());
            let lst = state.idx64_last(CODE, SCOPE, TABLE).unwrap();
            format!("idx64:{fs:?}|{lb:?}|{ub:?}|{nxt:?}|{prv:?}|{lst:?}")
        }
        LockstepOp::Idx128Upsert { pk, sec } => {
            if state
                .idx128_find_primary(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx128_update(CODE, SCOPE, TABLE, *pk, PAYER, *sec)
                    .unwrap();
                "idx128_upd".into()
            } else {
                state
                    .idx128_store(CODE, SCOPE, TABLE, PAYER, *pk, *sec)
                    .unwrap();
                "idx128_ins".into()
            }
        }
        LockstepOp::Idx128Probe { sec } => {
            let lb = state.idx128_lowerbound(CODE, SCOPE, TABLE, *sec).unwrap();
            let ub = state.idx128_upperbound(CODE, SCOPE, TABLE, *sec).unwrap();
            let lst = state.idx128_last(CODE, SCOPE, TABLE).unwrap();
            format!("idx128:{lb:?}|{ub:?}|{lst:?}")
        }
        LockstepOp::Idx256Upsert { pk, sec } => {
            let k = Key256(*sec);
            if state
                .idx256_find_primary(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx256_update(CODE, SCOPE, TABLE, *pk, PAYER, k)
                    .unwrap();
                "idx256_upd".into()
            } else {
                state
                    .idx256_store(CODE, SCOPE, TABLE, PAYER, *pk, k)
                    .unwrap();
                "idx256_ins".into()
            }
        }
        LockstepOp::Idx256Probe { sec } => {
            let k = Key256(*sec);
            let lb = state.idx256_lowerbound(CODE, SCOPE, TABLE, k).unwrap();
            let ub = state.idx256_upperbound(CODE, SCOPE, TABLE, k).unwrap();
            format!("idx256:{lb:?}|{ub:?}")
        }
        LockstepOp::IdxDoubleUpsert { pk, bits } => {
            let key = Float64Key::from_bits(*bits).unwrap();
            if state
                .idx_double_find_primary(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx_double_update(CODE, SCOPE, TABLE, *pk, PAYER, key)
                    .unwrap();
                "idxd_upd".into()
            } else {
                state
                    .idx_double_store(CODE, SCOPE, TABLE, PAYER, *pk, key)
                    .unwrap();
                "idxd_ins".into()
            }
        }
        LockstepOp::IdxDoubleProbe { bits } => {
            let key = Float64Key::from_bits(*bits).unwrap();
            let lb = state
                .idx_double_lowerbound(CODE, SCOPE, TABLE, key)
                .unwrap()
                .map(|(p, k)| (p, k.to_bits()));
            let ub = state
                .idx_double_upperbound(CODE, SCOPE, TABLE, key)
                .unwrap()
                .map(|(p, k)| (p, k.to_bits()));
            format!("idxd:{lb:?}|{ub:?}")
        }
        LockstepOp::IdxLongDoubleUpsert { pk, bytes } => {
            let key = Float128Key::from_bytes(*bytes).unwrap();
            if state
                .idx_long_double_find_primary(CODE, SCOPE, TABLE, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx_long_double_update(CODE, SCOPE, TABLE, *pk, PAYER, key)
                    .unwrap();
                "idxld_upd".into()
            } else {
                state
                    .idx_long_double_store(CODE, SCOPE, TABLE, PAYER, *pk, key)
                    .unwrap();
                "idxld_ins".into()
            }
        }
        LockstepOp::IdxLongDoubleProbe { bytes } => {
            let key = Float128Key::from_bytes(*bytes).unwrap();
            let lb = state
                .idx_long_double_lowerbound(CODE, SCOPE, TABLE, key)
                .unwrap()
                .map(|(p, k)| (p, k.to_bytes()));
            let ub = state
                .idx_long_double_upperbound(CODE, SCOPE, TABLE, key)
                .unwrap()
                .map(|(p, k)| (p, k.to_bytes()));
            format!("idxld:{lb:?}|{ub:?}")
        }
        LockstepOp::PutAccount { name, abi } => {
            state
                .put_account(&AccountRow {
                    name: *name,
                    creation_date: 42,
                    abi: abi.clone(),
                })
                .unwrap();
            let got = state.get_account(*name).unwrap().map(|a| a.abi.len());
            format!("acct:{got:?}")
        }
        LockstepOp::PutPermission { owner, perm, raw } => {
            state
                .put_permission_raw(*owner, *perm, 1_000, raw.clone())
                .unwrap();
            let has = state.has_permission(*owner, *perm).unwrap();
            format!("perm_put:{has}")
        }
        LockstepOp::DelPermission { owner, perm } => {
            let del = state.delete_permission(*owner, *perm).unwrap();
            format!("perm_del:{del}")
        }
    }
}

#[test]
fn mdbx_lockstep_parity_mem_redb_mdbx_across_1000_nested_undo_ops_and_ro_pool() {
    let tmp = TempDir::new().unwrap();
    let limits = ReversibleLimits::default();

    let mut mem = ChainState::new_in_memory(limits.clone());
    let mut redb = ChainState::open_redb(
        tmp.path().join("lockstep.redb"),
        DurabilityMode::Deferred,
        limits.clone(),
    )
    .unwrap();
    let mut mdbx = ChainState::open_mdbx(
        tmp.path().join("lockstep_mdbx"),
        DurabilityMode::NoMetaSync,
        limits,
    )
    .unwrap();

    let mut rng = SplitMix64::new(0xAD03_2026_0000_BEEF);
    let mut next_block_num = 1u32;
    let mut total_ops = 0usize;

    // 32 rounds: each round executes 40+ operations across 3-level nested undo sessions
    // (Block -> ScheduledTx -> Transaction, mixing squash and undo), records block summaries,
    // periodically rolls back a reversible fork block (`pop_reversible_block`), and advances LIB.
    for round in 0..32u32 {
        let mut blk_mem = mem.open_block_session().unwrap();
        let mut blk_redb = redb.open_block_session().unwrap();
        let mut blk_mdbx = mdbx.open_block_session().unwrap();

        // 4 scheduled transactions per block, each with 2 inner transactions (~1,280 total ops!).
        for sched_idx in 0..4u32 {
            let mut sch_mem = blk_mem.begin_scheduled_tx().unwrap();
            let mut sch_redb = blk_redb.begin_scheduled_tx().unwrap();
            let mut sch_mdbx = blk_mdbx.begin_scheduled_tx().unwrap();

            // Pre-tx scheduled mutation (e.g. GTO removal / billing)
            let pre_op = generate_op(&mut rng);
            let r1 = apply_op(&mut sch_mem, &pre_op);
            let r2 = apply_op(&mut sch_redb, &pre_op);
            let r3 = apply_op(&mut sch_mdbx, &pre_op);
            assert_eq!(r1, r2, "round {round} sched {sched_idx} pre_op Mem vs Redb");
            assert_eq!(r1, r3, "round {round} sched {sched_idx} pre_op Mem vs Mdbx");
            total_ops += 1;

            // Inner Transaction level (3rd level of nesting!)
            for tx_idx in 0..2u32 {
                let mut tx_mem = sch_mem
                    .begin_undo_session(antelope_state::UndoLevel::Transaction)
                    .unwrap();
                let mut tx_redb = sch_redb
                    .begin_undo_session(antelope_state::UndoLevel::Transaction)
                    .unwrap();
                let mut tx_mdbx = sch_mdbx
                    .begin_undo_session(antelope_state::UndoLevel::Transaction)
                    .unwrap();

                for _ in 0..5 {
                    let op = generate_op(&mut rng);
                    let o1 = apply_op(&mut tx_mem, &op);
                    let o2 = apply_op(&mut tx_redb, &op);
                    let o3 = apply_op(&mut tx_mdbx, &op);
                    assert_eq!(o1, o2, "round {round} tx {tx_idx} Mem vs Redb");
                    assert_eq!(o1, o3, "round {round} tx {tx_idx} Mem vs Mdbx");
                    total_ops += 1;
                }

                // Deterministically undo ~35% of inner transactions, squash the rest!
                if rng.next_range(100) < 35 {
                    tx_mem.undo().unwrap();
                    tx_redb.undo().unwrap();
                    tx_mdbx.undo().unwrap();
                } else {
                    tx_mem.squash().unwrap();
                    tx_redb.squash().unwrap();
                    tx_mdbx.squash().unwrap();
                }
            }

            // Deterministically undo ~20% of scheduled sessions, squash the rest!
            if rng.next_range(100) < 20 {
                sch_mem.undo().unwrap();
                sch_redb.undo().unwrap();
                sch_mdbx.undo().unwrap();
            } else {
                sch_mem.squash().unwrap();
                sch_redb.squash().unwrap();
                sch_mdbx.squash().unwrap();
            }
        }

        let bid = block_id_for(next_block_num, (round & 0xff) as u8);
        blk_mem
            .record_block_summary(next_block_num, *bid.as_bytes())
            .unwrap();
        blk_redb
            .record_block_summary(next_block_num, *bid.as_bytes())
            .unwrap();
        blk_mdbx
            .record_block_summary(next_block_num, *bid.as_bytes())
            .unwrap();

        // Periodically abort an entire block (~10% of rounds) to exercise block-level rollback!
        if round % 11 == 5 {
            blk_mem.abort_block().unwrap();
            blk_redb.abort_block().unwrap();
            blk_mdbx.abort_block().unwrap();
        } else {
            let ws_mem = blk_mem.commit_block(next_block_num, bid).unwrap();
            let ws_redb = blk_redb.commit_block(next_block_num, bid).unwrap();
            let ws_mdbx = blk_mdbx.commit_block(next_block_num, bid).unwrap();
            assert_eq!(ws_mem.mutations.len(), ws_redb.mutations.len());
            assert_eq!(ws_mem.mutations.len(), ws_mdbx.mutations.len());
            next_block_num += 1;
        }

        // Periodically simulate a fork rollback (`pop_reversible_block`) when unfinalized blocks exist!
        if round % 7 == 3 && mem.reversible_block_count() >= 2 {
            let p1 = mem.pop_reversible_block().unwrap();
            let p2 = redb.pop_reversible_block().unwrap();
            let p3 = mdbx.pop_reversible_block().unwrap();
            assert_eq!(p1, p2);
            assert_eq!(p1, p3);
            if let Some((popped_num, _)) = p1 {
                next_block_num = popped_num;
            }
        }

        // Advance LIB progressively so finalized MDBX rows and live/reversible overlays interact!
        if round % 4 == 3
            && let Some(head) = mem.reversible_head_block_num()
            && head > mem.committed_lib_block_num() + 1
        {
            let new_lib = head - 1;
            mem.commit_irreversible(new_lib).unwrap();
            redb.commit_irreversible(new_lib).unwrap();
            mdbx.commit_irreversible(new_lib).unwrap();
        }
    }

    assert!(
        total_ops >= 1_200,
        "must execute >1,000 lockstep operations (executed {total_ops})"
    );

    // Check full 34-slot parity BEFORE finalizing remaining tail blocks (live + reversible + finalized).
    assert_all_34_slots_identical(&mem, &redb, "pre-final-LIB Mem vs Redb");
    assert_all_34_slots_identical(&mem, &mdbx, "pre-final-LIB Mem vs Mdbx");

    // Finalize all remaining reversible blocks and verify full 34-slot parity in finalized backends!
    if let Some(head) = mem.reversible_head_block_num() {
        mem.commit_irreversible(head).unwrap();
        redb.commit_irreversible(head).unwrap();
        mdbx.commit_irreversible(head).unwrap();
    }
    assert_eq!(mem.reversible_block_count(), 0);
    assert_eq!(redb.reversible_block_count(), 0);
    assert_eq!(mdbx.reversible_block_count(), 0);
    assert_all_34_slots_identical(&mem, &redb, "post-final-LIB Mem vs Redb");
    assert_all_34_slots_identical(&mem, &mdbx, "post-final-LIB Mem vs Mdbx");

    // Exercise direct FinalizedBackend cursor methods across Mem == Redb == Mdbx!
    for raw in 0..NUM_STORAGE_SLOTS {
        let slot = StorageSlot::from_u8(raw as u8).unwrap();
        assert_eq!(
            mem.backend().slot_len(slot).unwrap(),
            mdbx.backend().slot_len(slot).unwrap(),
            "slot_len mismatch on {slot:?}"
        );
        assert_eq!(
            redb.backend().slot_len(slot).unwrap(),
            mdbx.backend().slot_len(slot).unwrap(),
            "slot_len Redb vs Mdbx mismatch on {slot:?}"
        );
        let probe_key = vec![0x00, 0x00, 0x00, 0x05];
        assert_eq!(
            mem.backend().lower_bound(slot, &probe_key).unwrap(),
            mdbx.backend().lower_bound(slot, &probe_key).unwrap(),
            "lower_bound mismatch on {slot:?}"
        );
        assert_eq!(
            mem.backend().upper_bound(slot, &probe_key).unwrap(),
            mdbx.backend().upper_bound(slot, &probe_key).unwrap(),
            "upper_bound mismatch on {slot:?}"
        );
        assert_eq!(
            mem.backend().prev_before(slot, &probe_key).unwrap(),
            mdbx.backend().prev_before(slot, &probe_key).unwrap(),
            "prev_before mismatch on {slot:?}"
        );
        assert_eq!(
            mem.backend().prev_le(slot, &probe_key).unwrap(),
            mdbx.backend().prev_le(slot, &probe_key).unwrap(),
            "prev_le mismatch on {slot:?}"
        );
    }

    // Prove MdbxBackend's thread-local RO transaction pool actually renewed & reset RO txns!
    let pool = mdbx.backend().ro_pool_stats();
    assert!(
        pool.txns_created >= 1,
        "expected >= 1 created RO txn, got {pool:?}"
    );
    assert!(
        pool.txns_renewed > 50,
        "expected heavy RO txn reuse via mdbx_txn_renew, got {pool:?}"
    );
    assert!(
        pool.txns_reset > 50,
        "expected RO txns cleanly parked via mdbx_txn_reset, got {pool:?}"
    );
    assert!(
        pool.txns_renewed > pool.txns_created * 10,
        "RO pool must reuse far more txns than it creates: {pool:?}"
    );
}

// =============================================================================
// 2. IEEE-754 Signed Zero (`-0.0` / `+0.0`) & NaN Secondary Index Parity
// =============================================================================

#[test]
fn mdbx_ieee754_signed_zero_and_nan_secondary_index_parity() {
    let tmp = TempDir::new().unwrap();
    let mdbx_dir = tmp.path().join("floats_mdbx");
    let limits = ReversibleLimits::default();

    let mut mem = ChainState::new_in_memory(limits.clone());
    let mut redb = ChainState::open_redb(
        tmp.path().join("floats.redb"),
        DurabilityMode::Deferred,
        limits.clone(),
    )
    .unwrap();
    let mut mdbx =
        ChainState::open_mdbx(&mdbx_dir, DurabilityMode::NoMetaSync, limits.clone()).unwrap();

    const CODE: u64 = 77;
    const SCOPE: u64 = 1;
    const TABLE: u64 = 2;
    const PAYER: u64 = 77;

    let neg_zero_f64: u64 = (-0.0f64).to_bits(); // 0x8000_0000_0000_0000
    let pos_zero_f64: u64 = (0.0f64).to_bits(); // 0x0000_0000_0000_0000
    let neg_sub_f64: u64 = 0x8000_0000_0000_0001;
    let pos_sub_f64: u64 = 0x0000_0000_0000_0001;

    // Insert distinct primary keys covering -inf, -1.5, -subnormal, +0.0 (pk=10), -0.0 (pk=20),
    // -0.0 (pk=5), +subnormal, +1.5, +inf!
    let f64_rows: [(u64, u64); 9] = [
        (1, f64::NEG_INFINITY.to_bits()),
        (2, (-1.5f64).to_bits()),
        (3, neg_sub_f64),
        (10, pos_zero_f64),
        (20, neg_zero_f64),
        (5, neg_zero_f64), // smaller pk than pk=10 (+0.0) -> MUST sort BEFORE pk=10!
        (30, pos_sub_f64),
        (40, (1.5f64).to_bits()),
        (50, f64::INFINITY.to_bits()),
    ];

    let neg_zero_f128 = f128_from_sign_exp(true, 0, 0);
    let pos_zero_f128 = f128_from_sign_exp(false, 0, 0);
    let neg_sub_f128 = f128_from_sign_exp(true, 0, 1);
    let pos_sub_f128 = f128_from_sign_exp(false, 0, 1);
    let neg_inf_f128 = f128_from_sign_exp(true, 0x7FFF, 0);
    let pos_inf_f128 = f128_from_sign_exp(false, 0x7FFF, 0);

    let f128_rows: [(u64, [u8; 16]); 7] = [
        (1, neg_inf_f128),
        (2, neg_sub_f128),
        (10, pos_zero_f128),
        (5, neg_zero_f128), // pk=5 (-0.0) MUST sort BEFORE pk=10 (+0.0)!
        (20, neg_zero_f128),
        (30, pos_sub_f128),
        (40, pos_inf_f128),
    ];

    fn populate_and_check_floats<B: FinalizedBackend>(
        state: &mut ChainState<B>,
        f64_rows: &[(u64, u64)],
        f128_rows: &[(u64, [u8; 16])],
    ) {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut caches = ActionIteratorCaches::new();
            let mut ctx = ActionDbContext::new(&mut blk, &mut caches, CODE);
            for &(pk, bits) in f64_rows {
                ctx.db_idx_double_store(SCOPE, TABLE, PAYER, pk, bits)
                    .unwrap();
            }
            for &(pk, bytes) in f128_rows {
                ctx.db_idx_long_double_store(SCOPE, TABLE, PAYER, pk, bytes)
                    .unwrap();
            }

            // Quiet & signaling NaNs MUST be rejected on BOTH f64 and f128!
            for bad_f64 in [
                0x7FF8_0000_0000_0000u64,
                0xFFF8_0000_0000_0001u64,
                0x7FF0_0000_0000_0001u64,
            ] {
                assert!(matches!(
                    ctx.db_idx_double_store(SCOPE, TABLE, PAYER, 999, bad_f64),
                    Err(StateError::SecondaryKey(_))
                ));
                assert!(matches!(
                    ctx.db_idx_double_lowerbound(CODE, SCOPE, TABLE, bad_f64),
                    Err(StateError::SecondaryKey(_))
                ));
                assert!(matches!(
                    ctx.db_idx_double_upperbound(CODE, SCOPE, TABLE, bad_f64),
                    Err(StateError::SecondaryKey(_))
                ));
            }
            for bad_f128 in [
                f128_from_sign_exp(false, 0x7FFF, 1),
                f128_from_sign_exp(true, 0x7FFF, 0xDEAD_BEEF),
            ] {
                assert!(matches!(
                    ctx.db_idx_long_double_store(SCOPE, TABLE, PAYER, 999, bad_f128),
                    Err(StateError::SecondaryKey(_))
                ));
                assert!(matches!(
                    ctx.db_idx_long_double_lowerbound(CODE, SCOPE, TABLE, bad_f128),
                    Err(StateError::SecondaryKey(_))
                ));
                assert!(matches!(
                    ctx.db_idx_long_double_upperbound(CODE, SCOPE, TABLE, bad_f128),
                    Err(StateError::SecondaryKey(_))
                ));
            }
        }
        blk.commit_block(1, block_id_for(1, 0xF1)).unwrap();
        state.commit_irreversible(1).unwrap();
    }

    populate_and_check_floats(&mut mem, &f64_rows, &f128_rows);
    populate_and_check_floats(&mut redb, &f64_rows, &f128_rows);
    populate_and_check_floats(&mut mdbx, &f64_rows, &f128_rows);

    assert_all_34_slots_identical(&mem, &redb, "float parity Mem vs Redb");
    assert_all_34_slots_identical(&mem, &mdbx, "float parity Mem vs Mdbx");

    // Drop and reopen MdbxBackend from disk to prove raw IEEE-754 bits survive MDBX persistence!
    drop(mdbx);
    let mut mdbx = ChainState::open_mdbx(&mdbx_dir, DurabilityMode::NoMetaSync, limits).unwrap();
    assert_all_34_slots_identical(&mem, &mdbx, "post-reopen float parity Mem vs Mdbx");

    // Verify exact ordering, -0.0/+0.0 equivalence in lowerbound/upperbound, and raw sign-bit preservation!
    fn verify_float_queries<B: FinalizedBackend>(
        state: &mut ChainState<B>,
        neg_zero_f64: u64,
        pos_zero_f64: u64,
        pos_sub_f64: u64,
        neg_zero_f128: [u8; 16],
        pos_zero_f128: [u8; 16],
        pos_sub_f128: [u8; 16],
    ) {
        let mut caches = ActionIteratorCaches::new();
        let mut ctx = ActionDbContext::new(state, &mut caches, CODE);

        // lowerbound(-0.0) == lowerbound(+0.0) == pk=5 (which has raw -0.0 bits!)
        let (_, lb_neg) = ctx
            .db_idx_double_lowerbound(CODE, SCOPE, TABLE, neg_zero_f64)
            .unwrap();
        let (_, lb_pos) = ctx
            .db_idx_double_lowerbound(CODE, SCOPE, TABLE, pos_zero_f64)
            .unwrap();
        assert_eq!(lb_neg, Some((5, neg_zero_f64)));
        assert_eq!(
            lb_pos, lb_neg,
            "lowerbound(+0.0) MUST equal lowerbound(-0.0)"
        );

        // upperbound(-0.0) == upperbound(+0.0) == pk=30 (+subnormal, skipping ALL zeros!)
        let (_, ub_neg) = ctx
            .db_idx_double_upperbound(CODE, SCOPE, TABLE, neg_zero_f64)
            .unwrap();
        let (_, ub_pos) = ctx
            .db_idx_double_upperbound(CODE, SCOPE, TABLE, pos_zero_f64)
            .unwrap();
        assert_eq!(ub_neg, Some((30, pos_sub_f64)));
        assert_eq!(
            ub_pos, ub_neg,
            "upperbound(+0.0) MUST skip both -0.0 and +0.0"
        );

        // Full ascending walk via next() MUST visit: 1, 2, 3, 5(-0.0), 10(+0.0), 20(-0.0), 30, 40, 50
        let (mut itr, first) = ctx
            .db_idx_double_lowerbound(CODE, SCOPE, TABLE, f64::NEG_INFINITY.to_bits())
            .unwrap();
        let mut visited_pks = vec![first.unwrap().0];
        loop {
            let (next_itr, pk_opt) = ctx.db_idx_double_next(itr).unwrap();
            match pk_opt {
                Some(pk) => {
                    visited_pks.push(pk);
                    itr = next_itr;
                }
                None => break,
            }
        }
        assert_eq!(visited_pks, vec![1, 2, 3, 5, 10, 20, 30, 40, 50]);

        // Exact raw sign bit preservation via find_primary!
        assert_eq!(
            ctx.db_idx_double_find_primary(CODE, SCOPE, TABLE, 5)
                .unwrap()
                .1,
            Some(neg_zero_f64)
        );
        assert_eq!(
            ctx.db_idx_double_find_primary(CODE, SCOPE, TABLE, 10)
                .unwrap()
                .1,
            Some(pos_zero_f64)
        );
        assert_eq!(
            ctx.db_idx_double_find_primary(CODE, SCOPE, TABLE, 20)
                .unwrap()
                .1,
            Some(neg_zero_f64)
        );

        // Same proof for IEEE-754 binary128 (`db_idx_long_double_*`)!
        let (_, lb128_neg) = ctx
            .db_idx_long_double_lowerbound(CODE, SCOPE, TABLE, neg_zero_f128)
            .unwrap();
        let (_, lb128_pos) = ctx
            .db_idx_long_double_lowerbound(CODE, SCOPE, TABLE, pos_zero_f128)
            .unwrap();
        assert_eq!(lb128_neg, Some((5, neg_zero_f128)));
        assert_eq!(lb128_pos, lb128_neg);

        let (_, ub128_neg) = ctx
            .db_idx_long_double_upperbound(CODE, SCOPE, TABLE, neg_zero_f128)
            .unwrap();
        let (_, ub128_pos) = ctx
            .db_idx_long_double_upperbound(CODE, SCOPE, TABLE, pos_zero_f128)
            .unwrap();
        assert_eq!(ub128_neg, Some((30, pos_sub_f128)));
        assert_eq!(ub128_pos, ub128_neg);

        assert_eq!(
            ctx.db_idx_long_double_find_primary(CODE, SCOPE, TABLE, 5)
                .unwrap()
                .1,
            Some(neg_zero_f128)
        );
        assert_eq!(
            ctx.db_idx_long_double_find_primary(CODE, SCOPE, TABLE, 10)
                .unwrap()
                .1,
            Some(pos_zero_f128)
        );
    }

    verify_float_queries(
        &mut mem,
        neg_zero_f64,
        pos_zero_f64,
        pos_sub_f64,
        neg_zero_f128,
        pos_zero_f128,
        pos_sub_f128,
    );
    verify_float_queries(
        &mut redb,
        neg_zero_f64,
        pos_zero_f64,
        pos_sub_f64,
        neg_zero_f128,
        pos_zero_f128,
        pos_sub_f128,
    );
    verify_float_queries(
        &mut mdbx,
        neg_zero_f64,
        pos_zero_f64,
        pos_sub_f64,
        neg_zero_f128,
        pos_zero_f128,
        pos_sub_f128,
    );
}

// =============================================================================
// 3. Atomic `commit_block` Cap Rollback & Hook-Fail-Then-Pop on `MdbxBackend`
// =============================================================================

#[test]
fn mdbx_atomic_commit_block_cap_rollback_and_hook_fail_then_pop() {
    let tmp = TempDir::new().unwrap();

    // Part A: `ReversibleLimitExceeded` inside `commit_block` MUST roll back atomically on MdbxBackend!
    let tight_limits = ReversibleLimits {
        max_resident_bytes: 1024 * 1024,
        max_in_memory_blocks: 1,
        wal_spill_dir: None,
        shared_finality_refs: true,
    };
    let mut mdbx = ChainState::open_mdbx(
        tmp.path().join("cap_mdbx"),
        DurabilityMode::NoMetaSync,
        tight_limits,
    )
    .unwrap();
    let mut reference = ChainState::new_in_memory(ReversibleLimits::default());

    {
        let mut blk1 = mdbx.open_block_session().unwrap();
        blk1.kv_store(10, 1, 1, 1, 100, b"block1_keep").unwrap();
        blk1.commit_block(1, block_id_for(1, 0x11)).unwrap();
    }
    {
        let mut blk1 = reference.open_block_session().unwrap();
        blk1.kv_store(10, 1, 1, 1, 100, b"block1_keep").unwrap();
        blk1.commit_block(1, block_id_for(1, 0x11)).unwrap();
    }

    // Block 2 exceeds `max_in_memory_blocks = 1` (no WAL) -> MUST fail cleanly with ZERO leaks!
    {
        let mut blk2 = mdbx.open_block_session().unwrap();
        blk2.kv_update(10, 1, 1, 100, 1, b"leaked_overwrite")
            .unwrap();
        blk2.kv_store(10, 1, 1, 1, 200, b"leaked_new_row").unwrap();
        blk2.idx64_store(10, 1, 1, 1, 200, 999).unwrap();
        let err = blk2.commit_block(2, block_id_for(2, 0x22)).unwrap_err();
        assert!(
            matches!(err, StateError::ReversibleLimitExceeded { .. }),
            "expected ReversibleLimitExceeded, got {err:?}"
        );
    }
    assert_eq!(mdbx.undo_depth(), 0);
    assert_eq!(mdbx.reversible_block_count(), 1);
    assert_eq!(
        mdbx.kv_get(10, 1, 1, 100).unwrap().unwrap().value,
        b"block1_keep"
    );
    assert!(
        mdbx.kv_get(10, 1, 1, 200).unwrap().is_none(),
        "rejected block MUST NOT leak kv rows into live_overlay"
    );
    assert!(
        mdbx.idx64_find_primary(10, 1, 1, 200).unwrap().is_none(),
        "rejected block MUST NOT leak idx64 rows into live_overlay"
    );
    assert_all_34_slots_identical(&reference, &mdbx, "post-cap-rejection Reference vs Mdbx");

    // Part B: Hook-fail-then-pop on MdbxBackend (Audit #08 invariant on MDBX!)
    let mut mdbx_hook = ChainState::open_mdbx(
        tmp.path().join("hook_mdbx"),
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .unwrap();
    {
        let mut blk1 = mdbx_hook.open_block_session().unwrap();
        blk1.put_slot(
            StorageSlot::KeyValue,
            b"audit_key_1".to_vec(),
            b"v1".to_vec(),
        )
        .unwrap();
        blk1.commit_block(1, block_id_for(1, 0xA1)).unwrap();
    }
    {
        let mut blk2 = mdbx_hook.open_block_session().unwrap();
        blk2.put_slot(
            StorageSlot::KeyValue,
            b"audit_key_2".to_vec(),
            b"v2".to_vec(),
        )
        .unwrap();
        blk2.commit_block(2, block_id_for(2, 0xA2)).unwrap();
    }

    let fail_block = Arc::new(AtomicU32::new(1));
    let mut hook = FailingHook {
        fail_on_block: Arc::clone(&fail_block),
        committed: Vec::new(),
    };
    let hook_err = mdbx_hook
        .commit_irreversible_with_hook(2, Some(&mut hook))
        .unwrap_err();
    assert!(
        matches!(hook_err, StateError::Backend(_)),
        "failing hook must surface Backend error, got {hook_err:?}"
    );
    assert_eq!(mdbx_hook.committed_lib_block_num(), 0);
    assert_eq!(mdbx_hook.reversible_block_count(), 2);
    assert!(
        mdbx_hook
            .backend()
            .get(StorageSlot::KeyValue, b"audit_key_1")
            .unwrap()
            .is_none(),
        "failing hook MUST NOT leak block 1 writes into MdbxBackend!"
    );

    // Immediately pop BOTH reversible blocks after hook failure -> ZERO phantom keys anywhere!
    assert_eq!(
        mdbx_hook.pop_reversible_block().unwrap().map(|(n, _)| n),
        Some(2)
    );
    assert_eq!(
        mdbx_hook.pop_reversible_block().unwrap().map(|(n, _)| n),
        Some(1)
    );
    assert_eq!(mdbx_hook.reversible_block_count(), 0);
    assert!(
        mdbx_hook
            .get_slot(StorageSlot::KeyValue, b"audit_key_1")
            .unwrap()
            .is_none(),
        "hook-fail-then-pop MUST leave audit_key_1 completely absent"
    );
    assert!(
        mdbx_hook
            .get_slot(StorageSlot::KeyValue, b"audit_key_2")
            .unwrap()
            .is_none(),
        "hook-fail-then-pop MUST leave audit_key_2 completely absent"
    );

    // Now re-commit Block 1 & Block 2, fail hook on Block 2, clear fault, retry -> exact match!
    let mut clean_ref = ChainState::new_in_memory(ReversibleLimits::default());
    for (num, k, v) in [
        (1u32, b"retry_k1".as_slice(), b"val1".as_slice()),
        (2u32, b"retry_k2".as_slice(), b"val2".as_slice()),
    ] {
        let mut b_m = mdbx_hook.open_block_session().unwrap();
        b_m.put_slot(StorageSlot::KeyValue, k.to_vec(), v.to_vec())
            .unwrap();
        b_m.commit_block(num, block_id_for(num, 0xC0)).unwrap();

        let mut b_r = clean_ref.open_block_session().unwrap();
        b_r.put_slot(StorageSlot::KeyValue, k.to_vec(), v.to_vec())
            .unwrap();
        b_r.commit_block(num, block_id_for(num, 0xC0)).unwrap();
    }
    fail_block.store(2, Ordering::SeqCst);
    assert!(
        mdbx_hook
            .commit_irreversible_with_hook(2, Some(&mut hook))
            .is_err()
    );
    // Clear fault and retry `commit_irreversible_with_hook(2)`!
    fail_block.store(0, Ordering::SeqCst);
    let roots = mdbx_hook
        .commit_irreversible_with_hook(2, Some(&mut hook))
        .unwrap();
    assert!(!roots.is_empty());
    clean_ref.commit_irreversible(2).unwrap();
    assert_eq!(mdbx_hook.committed_lib_block_num(), 2);
    assert_all_34_slots_identical(&clean_ref, &mdbx_hook, "post-hook-retry Ref vs Mdbx");
}

// =============================================================================
// 4. Drop/Reopen Crash Durability Across NoMetaSync, Deferred, and Durable
// =============================================================================

#[test]
fn mdbx_drop_reopen_crash_durability_across_all_durability_modes() {
    let tmp = TempDir::new().unwrap();
    let limits = ReversibleLimits::default();
    let neg_zero = Float64Key::from_bits((-0.0f64).to_bits()).unwrap();

    for (idx, mode) in [
        DurabilityMode::NoMetaSync,
        DurabilityMode::Deferred,
        DurabilityMode::Durable,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp.path().join(format!("crash_mode_{idx}"));
        let opts = MdbxOptions {
            min_size_bytes: 512 * 1024,
            max_size_bytes: 64 * 1024 * 1024,
            growth_step_bytes: 512 * 1024,
            max_readers: 64,
            max_tables: 64,
        };

        {
            let mut state =
                ChainState::open_mdbx_with_options(&dir, mode, opts, limits.clone()).unwrap();
            assert_eq!(state.backend().durability(), mode);
            assert_eq!(state.backend().path(), dir.as_path());

            // Block 1: finalized LIB block!
            {
                let mut blk1 = state.open_block_session().unwrap();
                blk1.kv_store(10, 1, 1, 1, 100, b"finalized_block1_row")
                    .unwrap();
                blk1.idx64_store(10, 1, 1, 1, 100, 777).unwrap();
                blk1.idx_double_store(10, 1, 1, 1, 100, neg_zero).unwrap();
                blk1.put_account(&AccountRow {
                    name: 100,
                    creation_date: 123,
                    abi: b"abi_v1".to_vec(),
                })
                .unwrap();
                blk1.record_block_summary(1, *block_id_for(1, 0xD1).as_bytes())
                    .unwrap();
                blk1.commit_block(1, block_id_for(1, 0xD1)).unwrap();
            }

            // Block 2: unfinalized reversible block mutating Block 1's key + adding new keys!
            {
                let mut blk2 = state.open_block_session().unwrap();
                blk2.kv_update(10, 1, 1, 100, 1, b"unfinalized_block2_overwrite")
                    .unwrap();
                blk2.kv_store(10, 1, 1, 1, 200, b"unfinalized_block2_only")
                    .unwrap();
                blk2.put_account(&AccountRow {
                    name: 100,
                    creation_date: 123,
                    abi: b"abi_v2_unfinalized".to_vec(),
                })
                .unwrap();
                blk2.commit_block(2, block_id_for(2, 0xD2)).unwrap();
            }

            // Finalize ONLY Block 1 — intentionally DO NOT call `state.backend().sync()`!
            state.commit_irreversible(1).unwrap();
            assert_eq!(state.committed_lib_block_num(), 1);
            assert_eq!(state.reversible_block_count(), 1);
            assert!(
                state.backend().disk_bytes() > 0,
                "MdbxBackend::disk_bytes() must report >0 bytes on disk"
            );
            // Drop `state` abruptly here while Block 2 is still uncommitted in RAM!
        }

        // Reopen MDBX directory cold and verify Block 1 survived durably while Block 2 vanished!
        let reopened =
            ChainState::open_mdbx_with_options(&dir, mode, opts, limits.clone()).unwrap();
        assert_eq!(
            reopened.kv_get(10, 1, 1, 100).unwrap().unwrap().value,
            b"finalized_block1_row",
            "mode {mode:?}: Block 1 finalized row MUST survive drop/reopen without manual sync()"
        );
        assert!(
            reopened.kv_get(10, 1, 1, 200).unwrap().is_none(),
            "mode {mode:?}: unfinalized Block 2 row MUST NOT appear after drop/reopen"
        );
        assert_eq!(
            reopened
                .idx64_find_primary(10, 1, 1, 100)
                .unwrap()
                .unwrap()
                .secondary_key,
            777
        );
        assert_eq!(
            reopened
                .idx_double_find_primary(10, 1, 1, 100)
                .unwrap()
                .unwrap()
                .secondary_key
                .to_bits(),
            neg_zero.to_bits(),
            "mode {mode:?}: exact -0.0 IEEE-754 bits MUST survive MDBX reopen"
        );
        assert_eq!(
            reopened.get_account(100).unwrap().unwrap().abi,
            b"abi_v1",
            "mode {mode:?}: Block 1 account MUST survive without Block 2 overwrite"
        );
        assert!(reopened.get_block_summary(1).unwrap().is_some());
    }

    // Concurrent multi-thread RO reads on a shared `Arc<MdbxBackend>` (exercising per-thread RO pools).
    let mt_dir = tmp.path().join("concurrent_ro_mdbx");
    {
        let mut state = ChainState::open_mdbx(&mt_dir, DurabilityMode::NoMetaSync, limits).unwrap();
        let mut blk = state.open_block_session().unwrap();
        for i in 0..64u32 {
            blk.put_slot(
                StorageSlot::KeyValue,
                i.to_be_bytes().to_vec(),
                format!("payload-{i}").into_bytes(),
            )
            .unwrap();
        }
        blk.commit_block(1, block_id_for(1, 0xEE)).unwrap();
        state.commit_irreversible(1).unwrap();
    }
    let backend =
        Arc::new(MdbxBackend::open_or_create(&mt_dir, DurabilityMode::NoMetaSync).unwrap());
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let b = Arc::clone(&backend);
        handles.push(thread::spawn(move || {
            for round in 0..25u32 {
                let k = ((tid as u32 * 13 + round) % 64).to_be_bytes();
                let got = b.get(StorageSlot::KeyValue, &k).unwrap().unwrap();
                let expected = format!("payload-{}", (tid as u32 * 13 + round) % 64);
                assert_eq!(got, expected.as_bytes());
                assert!(b.lower_bound(StorageSlot::KeyValue, &k).unwrap().is_some());
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread must not panic");
    }
    let stats = backend.ro_pool_stats();
    assert!(
        stats.txns_renewed > 50,
        "concurrent RO readers must reuse pooled RO txns: {stats:?}"
    );
}

// =============================================================================
// 5. Real Telos Testnet v8 Snapshot Load -> Reopen -> Export Parity (Mem == Redb == Mdbx)
// =============================================================================

#[test]
fn mdbx_real_v8_snapshot_load_reopen_export_parity_mem_redb_mdbx() {
    let snap_path = telos_minimal_snapshot_path();
    assert!(
        snap_path.exists(),
        "real Telos Testnet v8 snapshot fixture must exist at {}",
        snap_path.display()
    );

    let tmp = TempDir::new().unwrap();
    let limits = ReversibleLimits::default();

    // 1. MemBackend
    let mut mem = ChainState::new_in_memory(limits.clone());
    let load_mem = mem
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .unwrap();
    assert_eq!(load_mem.version, 8);
    assert_eq!(load_mem.head_block_num, Some(458_494_128));
    assert!(load_mem.total_rows_loaded > 0);

    let mut mem_buf = Vec::new();
    let exp_mem = mem.export_to_v8_snapshot_writer(&mut mem_buf).unwrap();

    // 2. RedbBackend
    let mut redb = ChainState::open_redb(
        tmp.path().join("telos.redb"),
        DurabilityMode::Deferred,
        limits.clone(),
    )
    .unwrap();
    let load_redb = redb
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .unwrap();
    assert_eq!(load_redb.total_rows_loaded, load_mem.total_rows_loaded);
    assert_eq!(
        load_redb.standard_sections_loaded,
        load_mem.standard_sections_loaded
    );

    let mut redb_buf = Vec::new();
    let exp_redb = redb.export_to_v8_snapshot_writer(&mut redb_buf).unwrap();
    assert_eq!(exp_redb.uncompressed_sha256, exp_mem.uncompressed_sha256);

    // 3. MdbxBackend: load, drop WITHOUT manual sync(), reopen cold, then export!
    let mdbx_dir = tmp.path().join("telos_mdbx");
    {
        let mut mdbx =
            ChainState::open_mdbx(&mdbx_dir, DurabilityMode::NoMetaSync, limits.clone()).unwrap();
        let load_mdbx = mdbx
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
            .unwrap();
        assert_eq!(load_mdbx.version, load_mem.version);
        assert_eq!(load_mdbx.head_block_num, load_mem.head_block_num);
        assert_eq!(load_mdbx.total_rows_loaded, load_mem.total_rows_loaded);
        assert_eq!(
            load_mdbx.standard_sections_loaded,
            load_mem.standard_sections_loaded
        );
        assert_eq!(
            load_mdbx.unknown_sections_preserved,
            load_mem.unknown_sections_preserved
        );
    }

    let mdbx_reopened =
        ChainState::open_mdbx(&mdbx_dir, DurabilityMode::NoMetaSync, limits).unwrap();
    assert_all_34_slots_identical(
        &mem,
        &mdbx_reopened,
        "reopened real Telos snapshot Mem vs Mdbx",
    );

    let mut mdbx_buf = Vec::new();
    let exp_mdbx = mdbx_reopened
        .export_to_v8_snapshot_writer(&mut mdbx_buf)
        .unwrap();
    assert_eq!(
        exp_mdbx.uncompressed_sha256, exp_mem.uncompressed_sha256,
        "reopened MdbxBackend v8 snapshot export SHA-256 MUST equal MemBackend byte-for-byte!"
    );
    assert_eq!(exp_mdbx.uncompressed_bytes, exp_mem.uncompressed_bytes);
    assert_eq!(exp_mdbx.total_rows_written, exp_mem.total_rows_written);

    // Cross-verify via `antelope_snapshot::compare_snapshots` against original AND Mem export!
    let diff_vs_orig = compare_snapshots(
        SnapshotSource::Path(&snap_path),
        SnapshotSource::Bytes(&mdbx_buf),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff_vs_orig.is_equivalent(),
        "MdbxBackend export differed from original Telos v8 snapshot: {diff_vs_orig:#?}"
    );

    let diff_vs_mem = compare_snapshots(
        SnapshotSource::Bytes(&mem_buf),
        SnapshotSource::Bytes(&mdbx_buf),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff_vs_mem.is_equivalent(),
        "MdbxBackend export differed from MemBackend export: {diff_vs_mem:#?}"
    );

    let stats = mdbx_reopened.backend().ro_pool_stats();
    assert!(
        stats.txns_renewed > 0 && stats.txns_reset > 0,
        "snapshot export must reuse pooled MDBX RO transactions: {stats:?}"
    );
}
