//! The 5 Spike 4 Antelope storage benchmarks comparing `mem`, `redb 5.0`, and `libmdbx 0.9`:
//! 1. Multi-Index Read/Scan Latency (`db_find`, `lower_bound`, `upper_bound`, `db_next`, `db_previous`)
//! 2. 3-Level Nested Undo & Rollback Storm (`25%` aborts, bit-exact `state_hash` parity)
//! 3. Block Commit Latency (`500`, `2,000`, `5,000` ops/block in `durable` & `deferred` modes vs. 200ms/500ms)
//! 4. Concurrent MVCC Read-Only RPC Pressure (`8` concurrent reader threads + continuous writer)
//! 5. Stalled-Finality Reversible Overlay Memory Bound & Disk WAL Spillover (`1,000` blocks, bounded RAM)

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use antelope_state::{Float64Key, Key256, UndoLevel};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::backend::{
    DurabilityMode, MdbxBackend, MemBackend, RedbBackend, StorageBackend, TableId, TempDbDir,
    WriteOp,
};
use crate::encoding::{
    ContractRow, SplitMix64, encode_double_index_key, encode_double_upper_seek,
    encode_i64_index_key, encode_key256_index_key, encode_primary_key,
};
use crate::overlay::{BlockSession, ReversibleOverlay};

/// Backend selector shared between CLI and benchmark runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Mem,
    Redb,
    Mdbx,
}

impl EngineKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mem => "mem",
            Self::Redb => "redb",
            Self::Mdbx => "mdbx",
        }
    }
}

/// Summary percentile distribution in either microseconds or milliseconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    pub mean: f64,
}

impl LatencyStats {
    #[must_use]
    pub fn from_samples(mut values: Vec<f64>) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        values.sort_by(f64::total_cmp);
        let sum: f64 = values.iter().sum();
        let n = values.len();
        Self {
            samples: n,
            p50: pct(&values, 50),
            p95: pct(&values, 95),
            p99: pct(&values, 99),
            max: *values.last().unwrap_or(&0.0),
            mean: sum / (n as f64),
        }
    }
}

fn pct(sorted: &[f64], p: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len().saturating_sub(1)) * p) / 100;
    sorted[idx]
}

/// Opens a fresh backend instance of `engine` in the given `durability` mode.
pub fn open_backend(
    engine: EngineKind,
    label: &str,
    durability: DurabilityMode,
) -> Result<Arc<dyn StorageBackend>> {
    match engine {
        EngineKind::Mem => Ok(MemBackend::new(durability)),
        EngineKind::Redb => Ok(RedbBackend::open(label, durability)?),
        EngineKind::Mdbx => Ok(MdbxBackend::open(label, durability)?),
    }
}

/// Seeds `seed_rows` realistic 128-byte rows across all 4 tables in 10k-row batches.
pub fn seed_backend(backend: &dyn StorageBackend, seed_rows: u64) -> Result<(f64, u64)> {
    let start = Instant::now();
    const CHUNK: u64 = 10_000;
    let mut pk = 1u64;
    while pk <= seed_rows {
        let end = (pk + CHUNK - 1).min(seed_rows);
        let mut ops = Vec::with_capacity(((end - pk + 1) as usize) * 4);
        for cur in pk..=end {
            let row = ContractRow::synthetic(cur, 0);
            ops.push(WriteOp::Put {
                table: TableId::Primary,
                key: encode_primary_key(row.pk).to_vec(),
                value: row.to_bytes(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxI64,
                key: encode_i64_index_key(row.sec_i64, row.pk).to_vec(),
                value: Vec::new(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxDouble,
                key: encode_double_index_key(row.sec_double, row.pk).to_vec(),
                value: row.sec_double.to_bits().to_le_bytes().to_vec(),
            });
            ops.push(WriteOp::Put {
                table: TableId::Idx256,
                key: encode_key256_index_key(row.sec_256, row.pk).to_vec(),
                value: Vec::new(),
            });
        }
        backend.apply_batch(&ops)?;
        pk = end + 1;
    }
    backend.sync()?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
    Ok((elapsed_ms, backend.disk_bytes()))
}

// ============================================================================
// Bench 1: Multi-Index Read / Scan Latency
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench1ReadResult {
    pub backend: String,
    pub seed_rows: u64,
    pub seed_elapsed_ms: f64,
    pub seeded_disk_bytes: u64,
    pub primary_point_us: LatencyStats,
    pub primary_lower_bound_us: LatencyStats,
    pub double_lower_bound_us: LatencyStats,
    pub double_upper_bound_us: LatencyStats,
    pub key256_lower_bound_us: LatencyStats,
    pub scan_forward_16_us: LatencyStats,
    pub scan_reverse_16_us: LatencyStats,
    pub signed_zero_tie_break_verified: bool,
    pub state_hash: String,
}

pub fn run_bench1_reads(
    engine: EngineKind,
    seed_rows: u64,
    point_iters: usize,
    bound_iters: usize,
    scan_iters: usize,
) -> Result<Bench1ReadResult> {
    let backend = open_backend(engine, "b1", DurabilityMode::Deferred)?;
    let (seed_elapsed_ms, seeded_disk_bytes) = seed_backend(backend.as_ref(), seed_rows)?;

    let reader = backend.begin_reader()?;
    let mut rng = SplitMix64::new(0xB1_0001);

    // Explicitly verify `-0.0 == +0.0` primary-key tie-breaking & sign-bit preservation!
    let neg_zero = Float64Key::from_bits(Float64Key::NEG_ZERO_BITS)?;
    let pos_zero = Float64Key::from_bits(Float64Key::POS_ZERO_BITS)?;
    let zero_seek = encode_double_index_key(pos_zero, 0);
    let zero_entries = reader.scan_forward(TableId::IdxDouble, &zero_seek, 32)?;
    let mut prev_pk = 0u64;
    let mut saw_neg_zero = false;
    let mut saw_pos_zero = false;
    let mut tie_break_ok = !zero_entries.is_empty();
    for (k, v) in &zero_entries {
        if k[..8] != zero_seek[..8] {
            break;
        }
        let pk = u64::from_be_bytes(k[8..16].try_into().expect("8 bytes"));
        let raw_bits = u64::from_le_bytes(v[..8].try_into().expect("8 bytes"));
        if pk <= prev_pk {
            tie_break_ok = false;
        }
        prev_pk = pk;
        if raw_bits == Float64Key::NEG_ZERO_BITS {
            saw_neg_zero = true;
        } else if raw_bits == Float64Key::POS_ZERO_BITS {
            saw_pos_zero = true;
        } else {
            tie_break_ok = false;
        }
    }
    let signed_zero_tie_break_verified =
        tie_break_ok && saw_neg_zero && saw_pos_zero && (seed_rows >= 32);

    // 1. Primary point lookups (`db_find`)
    let mut point_us = Vec::with_capacity(point_iters);
    for _ in 0..point_iters {
        let pk = 1 + rng.range_u64(seed_rows);
        let k = encode_primary_key(pk);
        let t0 = Instant::now();
        let val = reader.get(TableId::Primary, &k)?;
        let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if val.is_none() {
            bail!("missing seeded primary key {pk}");
        }
        point_us.push(us);
    }

    // 2. Primary lower_bound
    let mut pri_lb_us = Vec::with_capacity(bound_iters);
    for _ in 0..bound_iters {
        let pk = 1 + rng.range_u64(seed_rows);
        let k = encode_primary_key(pk);
        let t0 = Instant::now();
        let res = reader.lower_bound(TableId::Primary, &k)?;
        let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if res.is_none() {
            bail!("missing lower_bound for pk {pk}");
        }
        pri_lb_us.push(us);
    }

    // 3. Float64 lower_bound & upper_bound
    let mut f64_lb_us = Vec::with_capacity(bound_iters);
    let mut f64_ub_us = Vec::with_capacity(bound_iters);
    for i in 0..bound_iters {
        let key = if i % 8 == 0 {
            neg_zero
        } else {
            let v = ((rng.next_u64() % 1_800_000) as f64 - 900_000.0) * 0.00125;
            Float64Key::new(v)?
        };
        let lb_k = encode_double_index_key(key, 0);
        let t0 = Instant::now();
        let _ = reader.lower_bound(TableId::IdxDouble, &lb_k)?;
        f64_lb_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);

        let ub_k = encode_double_upper_seek(key);
        let t1 = Instant::now();
        let _ = reader.upper_bound(TableId::IdxDouble, &ub_k)?;
        f64_ub_us.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
    }

    // 4. Key256 lower_bound
    let mut k256_lb_us = Vec::with_capacity(bound_iters);
    for _ in 0..bound_iters {
        let lo = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
        let hi = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
        let seek = encode_key256_index_key(Key256([lo, hi]), 0);
        let t0 = Instant::now();
        let _ = reader.lower_bound(TableId::Idx256, &seek)?;
        k256_lb_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }

    // 5. Forward (db_next) and Reverse (db_previous) 16-row scans across primary, idx_double, idx_256
    let mut fwd_us = Vec::with_capacity(scan_iters);
    let mut rev_us = Vec::with_capacity(scan_iters);
    for i in 0..scan_iters {
        match i % 3 {
            0 => {
                let pk = 1 + rng.range_u64(seed_rows.saturating_sub(32).max(1));
                let k = encode_primary_key(pk);
                let t0 = Instant::now();
                let rows = reader.scan_forward(TableId::Primary, &k, 16)?;
                fwd_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                debug_assert!(!rows.is_empty());

                let pk_hi = 32 + rng.range_u64(seed_rows.saturating_sub(32).max(1));
                let kr = encode_primary_key(pk_hi.min(seed_rows));
                let t1 = Instant::now();
                let rrows = reader.scan_reverse(TableId::Primary, &kr, 16)?;
                rev_us.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
                debug_assert!(!rrows.is_empty());
            }
            1 => {
                let v = ((rng.next_u64() % 1_600_000) as f64 - 800_000.0) * 0.00125;
                let k = encode_double_index_key(Float64Key::new(v)?, 0);
                let t0 = Instant::now();
                let _ = reader.scan_forward(TableId::IdxDouble, &k, 16)?;
                fwd_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);

                let t1 = Instant::now();
                let _ = reader.scan_reverse(TableId::IdxDouble, &k, 16)?;
                rev_us.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
            }
            _ => {
                let lo = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
                let hi = u128::from(rng.next_u64()) | (u128::from(rng.next_u64()) << 64);
                let k = encode_key256_index_key(Key256([lo, hi]), 0);
                let t0 = Instant::now();
                let _ = reader.scan_forward(TableId::Idx256, &k, 16)?;
                fwd_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);

                let t1 = Instant::now();
                let _ = reader.scan_reverse(TableId::Idx256, &k, 16)?;
                rev_us.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
            }
        }
    }

    let state_hash = hex::encode(reader.state_hash()?);
    Ok(Bench1ReadResult {
        backend: engine.as_str().to_owned(),
        seed_rows,
        seed_elapsed_ms,
        seeded_disk_bytes,
        primary_point_us: LatencyStats::from_samples(point_us),
        primary_lower_bound_us: LatencyStats::from_samples(pri_lb_us),
        double_lower_bound_us: LatencyStats::from_samples(f64_lb_us),
        double_upper_bound_us: LatencyStats::from_samples(f64_ub_us),
        key256_lower_bound_us: LatencyStats::from_samples(k256_lb_us),
        scan_forward_16_us: LatencyStats::from_samples(fwd_us),
        scan_reverse_16_us: LatencyStats::from_samples(rev_us),
        signed_zero_tie_break_verified,
        state_hash,
    })
}

// ============================================================================
// Bench 2: 3-Level Nested Undo & Rollback Storm (25% Aborts)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench2UndoResult {
    pub backend: String,
    pub seed_rows: u64,
    pub blocks: usize,
    pub txs_per_block: usize,
    pub committed_txs: usize,
    pub inner_aborted_txs: usize,
    pub full_aborted_txs: usize,
    pub block_latency_ms: LatencyStats,
    pub final_primary_rows: u64,
    pub final_double_rows: u64,
    pub state_hash: String,
}

pub fn run_bench2_undo_storm(
    engine: EngineKind,
    seed_rows: u64,
    blocks: usize,
    txs_per_block: usize,
) -> Result<Bench2UndoResult> {
    let backend = open_backend(engine, "b2", DurabilityMode::Deferred)?;
    let _ = seed_backend(backend.as_ref(), seed_rows)?;

    let mut rng = SplitMix64::new(0xB2_0002);
    let mut next_pk = seed_rows + 1;
    let mut block_ms = Vec::with_capacity(blocks);
    let mut committed_txs = 0usize;
    let mut inner_aborted_txs = 0usize;
    let mut full_aborted_txs = 0usize;

    for blk in 0..blocks {
        let t0 = Instant::now();
        let ops = {
            let mut sess = BlockSession::open(backend.as_ref())?;
            sess.begin_session(UndoLevel::Block);

            for tx in 0..txs_per_block {
                sess.begin_session(UndoLevel::ScheduledTx);

                // Outer ScheduledTx writes 1 update + 1 insert
                let upd_pk = 1 + rng.range_u64(seed_rows);
                let upd_row = ContractRow::synthetic(upd_pk, (blk as u64) * 10_000 + (tx as u64));
                sess.upsert_row(&upd_row)?;

                let ins_pk = next_pk;
                next_pk += 1;
                let ins_row = ContractRow::synthetic(ins_pk, 1);
                sess.upsert_row(&ins_row)?;

                // Inner Transaction / Inline Action mutates overlapping key + deletes another key
                sess.begin_session(UndoLevel::Transaction);
                let inner_row = ContractRow::synthetic(upd_pk, 9_000_000 + (tx as u64));
                sess.upsert_row(&inner_row)?;
                let del_pk = 1 + rng.range_u64(seed_rows);
                if del_pk != upd_pk {
                    let _ = sess.delete_row(del_pk)?;
                }

                // Exactly 25% of transactions experience aborts:
                // - 12.5%: inner Transaction/inline fails while outer ScheduledTx succeeds
                // - 12.5%: inner Transaction fails AND outer ScheduledTx aborts completely
                match tx % 8 {
                    0 => {
                        sess.undo()?; // revert Transaction
                        sess.squash()?; // keep ScheduledTx
                        inner_aborted_txs += 1;
                    }
                    4 => {
                        sess.undo()?; // revert Transaction
                        sess.undo()?; // revert ScheduledTx
                        full_aborted_txs += 1;
                    }
                    _ => {
                        sess.squash()?; // Transaction -> ScheduledTx
                        sess.squash()?; // ScheduledTx -> Block
                        committed_txs += 1;
                    }
                }
            }

            sess.squash()?; // commit Block session
            sess.into_write_ops()?
        };

        backend.apply_batch(&ops)?;
        block_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }

    backend.sync()?;
    let reader = backend.begin_reader()?;
    let final_primary_rows = reader.table_len(TableId::Primary)?;
    let final_double_rows = reader.table_len(TableId::IdxDouble)?;
    if final_primary_rows != final_double_rows {
        bail!(
            "secondary index drift in {}: primary={final_primary_rows} != idx_double={final_double_rows}",
            engine.as_str()
        );
    }
    let state_hash = hex::encode(reader.state_hash()?);

    Ok(Bench2UndoResult {
        backend: engine.as_str().to_owned(),
        seed_rows,
        blocks,
        txs_per_block,
        committed_txs,
        inner_aborted_txs,
        full_aborted_txs,
        block_latency_ms: LatencyStats::from_samples(block_ms),
        final_primary_rows,
        final_double_rows,
        state_hash,
    })
}

// ============================================================================
// Bench 3: Block Commit Latency (500 / 2,000 / 5,000 ops/block)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench3CommitEntry {
    pub backend: String,
    pub durability: DurabilityMode,
    pub seed_rows: u64,
    pub ops_per_block: usize,
    pub blocks: usize,
    pub total_kv_ops_per_block_avg: f64,
    pub commit_ms: LatencyStats,
    pub final_sync_ms: f64,
    pub wal_fsync_ms: Option<LatencyStats>,
    pub disk_bytes_before: u64,
    pub disk_bytes_after: u64,
    pub within_200ms_p99: bool,
    pub within_200ms_max: bool,
    pub within_500ms_p99: bool,
    pub within_500ms_max: bool,
    pub state_hash: String,
}

/// Generates one deterministic block's net `WriteOp`s: 40% inserts, 40% updates, 20% deletes
/// (updating primary + all 3 secondary indexes).
fn build_block_mutations(
    backend: &dyn StorageBackend,
    seed_rows: u64,
    ops_per_block: usize,
    blk_idx: usize,
    rng: &mut SplitMix64,
    next_pk: &mut u64,
) -> Result<Vec<WriteOp>> {
    let mut sess = BlockSession::open(backend)?;
    sess.begin_session(UndoLevel::Block);
    for op in 0..ops_per_block {
        let bucket = op % 10;
        if bucket < 4 {
            // 40% insert
            let pk = *next_pk;
            *next_pk += 1;
            let row = ContractRow::synthetic(pk, (blk_idx as u64) + 1);
            sess.upsert_row(&row)?;
        } else if bucket < 8 {
            // 40% update existing row (maintains all 3 secondary indexes)
            let pk = 1 + rng.range_u64(seed_rows);
            let row = ContractRow::synthetic(pk, (blk_idx as u64) * 100_000 + (op as u64) + 1);
            sess.upsert_row(&row)?;
        } else {
            // 20% delete existing row (cleans up all 3 secondary indexes)
            let pk = 1 + rng.range_u64(seed_rows);
            let _ = sess.delete_row(pk)?;
        }
    }
    sess.squash()?;
    sess.into_write_ops()
}

pub fn run_bench3_commit(
    engine: EngineKind,
    durability: DurabilityMode,
    seed_rows: u64,
    ops_per_block: usize,
    blocks: usize,
) -> Result<Bench3CommitEntry> {
    let label = format!(
        "b3-{}-{}-{}",
        engine.as_str(),
        durability.as_str(),
        ops_per_block
    );
    let backend = open_backend(engine, &label, durability)?;
    let (_, disk_bytes_before) = seed_backend(backend.as_ref(), seed_rows)?;

    // In deferred mode, also measure sequential append-only WAL fsync latency per block
    // to compare `B-tree fsync` vs `deferred B-tree + sequential WAL fsync`!
    let wal_dir = if durability == DurabilityMode::Deferred && engine != EngineKind::Mem {
        Some(TempDbDir::new(&format!("wal-{label}"))?)
    } else {
        None
    };
    let mut wal_file = if let Some(ref dir) = wal_dir {
        let f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(dir.path().join("block.wal"))?;
        Some(BufWriter::with_capacity(256 * 1024, f))
    } else {
        None
    };

    let mut rng = SplitMix64::new(0xB3_0003 ^ (ops_per_block as u64));
    let mut next_pk = seed_rows + 1;
    let mut commit_ms = Vec::with_capacity(blocks);
    let mut wal_ms = Vec::with_capacity(blocks);
    let mut total_kv_ops = 0usize;

    for blk in 0..blocks {
        let ops = build_block_mutations(
            backend.as_ref(),
            seed_rows,
            ops_per_block,
            blk,
            &mut rng,
            &mut next_pk,
        )?;
        total_kv_ops += ops.len();

        // Measure pure storage commit time for the block write-set.
        let t0 = Instant::now();
        backend.apply_batch(&ops)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        commit_ms.push(elapsed_ms);

        // If deferred mode on a disk engine, also measure sequential WAL append + sync_data.
        if let Some(ref mut wf) = wal_file {
            let tw = Instant::now();
            // Write compact block WAL record (header + payload lengths & bytes).
            wf.write_all(&(blk as u64).to_le_bytes())?;
            wf.write_all(&(ops.len() as u32).to_le_bytes())?;
            for op in &ops {
                match op {
                    WriteOp::Put { table, key, value } => {
                        wf.write_all(&[0, *table as u8])?;
                        wf.write_all(&(key.len() as u32).to_le_bytes())?;
                        wf.write_all(key)?;
                        wf.write_all(&(value.len() as u32).to_le_bytes())?;
                        wf.write_all(value)?;
                    }
                    WriteOp::Del { table, key } => {
                        wf.write_all(&[1, *table as u8])?;
                        wf.write_all(&(key.len() as u32).to_le_bytes())?;
                        wf.write_all(key)?;
                    }
                }
            }
            wf.flush()?;
            wf.get_ref().sync_data()?;
            wal_ms.push(tw.elapsed().as_secs_f64() * 1_000.0);
        }
    }

    let t_sync = Instant::now();
    backend.sync()?;
    let final_sync_ms = t_sync.elapsed().as_secs_f64() * 1_000.0;

    let disk_bytes_after = backend.disk_bytes();
    let state_hash = hex::encode(backend.begin_reader()?.state_hash()?);
    let stats = LatencyStats::from_samples(commit_ms);

    Ok(Bench3CommitEntry {
        backend: engine.as_str().to_owned(),
        durability,
        seed_rows,
        ops_per_block,
        blocks,
        total_kv_ops_per_block_avg: (total_kv_ops as f64) / (blocks.max(1) as f64),
        within_200ms_p99: stats.p99 <= 200.0,
        within_200ms_max: stats.max <= 200.0,
        within_500ms_p99: stats.p99 <= 500.0,
        within_500ms_max: stats.max <= 500.0,
        commit_ms: stats,
        final_sync_ms,
        wal_fsync_ms: if wal_ms.is_empty() {
            None
        } else {
            Some(LatencyStats::from_samples(wal_ms))
        },
        disk_bytes_before,
        disk_bytes_after,
        state_hash,
    })
}

// ============================================================================
// Bench 4: Concurrent MVCC Read-Only RPC Pressure (8 Reader Threads + Writer)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench4MvccResult {
    pub backend: String,
    pub durability: DurabilityMode,
    pub seed_rows: u64,
    pub reader_threads: usize,
    pub writer_blocks: usize,
    pub ops_per_block: usize,
    pub writer_commit_ms: LatencyStats,
    pub reader_scan_50_ms: LatencyStats,
    pub total_rpc_scans: u64,
    pub aggregate_scans_per_sec: f64,
    pub disk_bytes_after: u64,
}

pub fn run_bench4_mvcc_rpc(
    engine: EngineKind,
    durability: DurabilityMode,
    seed_rows: u64,
    reader_threads: usize,
    writer_blocks: usize,
    ops_per_block: usize,
) -> Result<Bench4MvccResult> {
    let label = format!("b4-{}-{}", engine.as_str(), durability.as_str());
    let backend = open_backend(engine, &label, durability)?;
    let _ = seed_backend(backend.as_ref(), seed_rows)?;

    // Pre-generate deterministic write batches up front so writer thread purely stresses
    // concurrent MVCC commit vs. 8 reader threads without CPU-side overlay noise!
    let mut rng = SplitMix64::new(0xB4_0004);
    let mut next_pk = seed_rows + 1;
    let mut batches: Vec<Vec<WriteOp>> = Vec::with_capacity(writer_blocks);
    for blk in 0..writer_blocks {
        let mut ops = Vec::with_capacity(ops_per_block * 4);
        for op in 0..ops_per_block {
            let pk = if op % 2 == 0 {
                let p = next_pk;
                next_pk += 1;
                p
            } else {
                1 + rng.range_u64(seed_rows)
            };
            let row = ContractRow::synthetic(pk, (blk as u64) * 50_000 + (op as u64) + 1);
            ops.push(WriteOp::Put {
                table: TableId::Primary,
                key: encode_primary_key(row.pk).to_vec(),
                value: row.to_bytes(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxI64,
                key: encode_i64_index_key(row.sec_i64, row.pk).to_vec(),
                value: Vec::new(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxDouble,
                key: encode_double_index_key(row.sec_double, row.pk).to_vec(),
                value: row.sec_double.to_bits().to_le_bytes().to_vec(),
            });
            ops.push(WriteOp::Put {
                table: TableId::Idx256,
                key: encode_key256_index_key(row.sec_256, row.pk).to_vec(),
                value: Vec::new(),
            });
        }
        batches.push(ops);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_scans = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(reader_threads);

    for tid in 0..reader_threads {
        let db = Arc::clone(&backend);
        let stop_flag = Arc::clone(&stop);
        let counter = Arc::clone(&total_scans);
        handles.push(thread::spawn(move || -> Result<Vec<f64>> {
            let mut r_rng = SplitMix64::new(0xC0DE_0000 ^ (tid as u64));
            let mut samples = Vec::with_capacity(2048);
            let mut iter_idx = 0u64;
            while !stop_flag.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let view = db.begin_reader()?;
                match iter_idx % 3 {
                    0 => {
                        let start_pk = 1 + r_rng.range_u64(seed_rows.saturating_sub(64).max(1));
                        let _ =
                            view.scan_forward(TableId::Primary, &encode_primary_key(start_pk), 50)?;
                    }
                    1 => {
                        let v = ((r_rng.next_u64() % 1_600_000) as f64 - 800_000.0) * 0.00125;
                        let key = Float64Key::new(v)?;
                        let _ = view.scan_forward(
                            TableId::IdxDouble,
                            &encode_double_index_key(key, 0),
                            50,
                        )?;
                    }
                    _ => {
                        let lo =
                            u128::from(r_rng.next_u64()) | (u128::from(r_rng.next_u64()) << 64);
                        let hi =
                            u128::from(r_rng.next_u64()) | (u128::from(r_rng.next_u64()) << 64);
                        let _ = view.scan_forward(
                            TableId::Idx256,
                            &encode_key256_index_key(Key256([lo, hi]), 0),
                            50,
                        )?;
                    }
                }
                let ms = t0.elapsed().as_secs_f64() * 1_000.0;
                counter.fetch_add(1, Ordering::Relaxed);
                // Reservoir-cap per thread to keep memory bounded on ultra-fast mem backend.
                if samples.len() < 4096 {
                    samples.push(ms);
                } else {
                    let slot = (r_rng.next_u64() as usize) % samples.len();
                    samples[slot] = ms;
                }
                iter_idx += 1;
            }
            Ok(samples)
        }));
    }

    // Give readers a brief 10ms head start so they are actively scanning during block 0.
    thread::sleep(std::time::Duration::from_millis(10));

    let wall_start = Instant::now();
    let mut writer_ms = Vec::with_capacity(writer_blocks);
    for batch in &batches {
        let t0 = Instant::now();
        backend.apply_batch(batch)?;
        writer_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }
    backend.sync()?;
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-6);

    stop.store(true, Ordering::Relaxed);
    let mut all_reader_samples = Vec::new();
    for handle in handles {
        let samples = handle
            .join()
            .map_err(|_| anyhow::anyhow!("MVCC reader thread panicked"))??;
        all_reader_samples.extend(samples);
    }

    let scans = total_scans.load(Ordering::Relaxed);
    Ok(Bench4MvccResult {
        backend: engine.as_str().to_owned(),
        durability,
        seed_rows,
        reader_threads,
        writer_blocks,
        ops_per_block,
        writer_commit_ms: LatencyStats::from_samples(writer_ms),
        reader_scan_50_ms: LatencyStats::from_samples(all_reader_samples),
        total_rpc_scans: scans,
        aggregate_scans_per_sec: (scans as f64) / wall_secs,
        disk_bytes_after: backend.disk_bytes(),
    })
}

// ============================================================================
// Bench 5: Stalled-Finality Reversible Overlay Memory Bound & Disk WAL Spillover
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench5StallResult {
    pub backend: String,
    pub stall_blocks: usize,
    pub ops_per_block: usize,
    pub max_ram_blocks: usize,
    pub max_ram_bytes: usize,
    pub blocks_spilled_to_wal: usize,
    pub blocks_kept_in_ram: usize,
    pub peak_ram_bytes: usize,
    pub ram_stayed_within_cap: bool,
    pub wal_bytes_on_disk: u64,
    pub stall_push_ms: LatencyStats,
    pub stall_ingest_total_ms: f64,
    pub finalization_replay_ms: f64,
    pub replayed_blocks: usize,
    pub state_hash: String,
    pub reference_state_hash: String,
    pub bit_exact_match: bool,
}

pub fn run_bench5_finality_stall(
    engine: EngineKind,
    stall_blocks: usize,
    ops_per_block: usize,
    max_ram_blocks: usize,
    max_ram_bytes: usize,
) -> Result<Bench5StallResult> {
    let target = open_backend(
        engine,
        &format!("b5-{}", engine.as_str()),
        DurabilityMode::Deferred,
    )?;
    let reference = MemBackend::new(DurabilityMode::Deferred);

    let mut overlay = ReversibleOverlay::new(
        &format!("b5-wal-{}", engine.as_str()),
        max_ram_blocks,
        max_ram_bytes,
    )?;

    let mut rng = SplitMix64::new(0xB5_0005);
    let mut push_ms = Vec::with_capacity(stall_blocks);
    let ingest_start = Instant::now();

    for blk in 1..=(stall_blocks as u64) {
        let mut ops = Vec::with_capacity(ops_per_block * 4);
        for op in 0..ops_per_block {
            // Mix new keys and updates to existing keys across the 1,000-block stall.
            let pk = if op % 2 == 0 {
                blk * 1_000 + (op as u64)
            } else {
                1 + rng.range_u64((blk * 500).max(1))
            };
            let row = ContractRow::synthetic(pk, blk);
            ops.push(WriteOp::Put {
                table: TableId::Primary,
                key: encode_primary_key(row.pk).to_vec(),
                value: row.to_bytes(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxI64,
                key: encode_i64_index_key(row.sec_i64, row.pk).to_vec(),
                value: Vec::new(),
            });
            ops.push(WriteOp::Put {
                table: TableId::IdxDouble,
                key: encode_double_index_key(row.sec_double, row.pk).to_vec(),
                value: row.sec_double.to_bits().to_le_bytes().to_vec(),
            });
            ops.push(WriteOp::Put {
                table: TableId::Idx256,
                key: encode_key256_index_key(row.sec_256, row.pk).to_vec(),
                value: Vec::new(),
            });
        }

        // Apply to direct un-stalled reference store for ground-truth hash comparison.
        reference.apply_batch(&ops)?;

        // Buffer in bounded-RAM reversible overlay (spilling oldest blocks to disk WAL).
        let t0 = Instant::now();
        overlay.push_block(blk, ops)?;
        push_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }

    let stall_ingest_total_ms = ingest_start.elapsed().as_secs_f64() * 1_000.0;
    let stats = overlay.stats()?;

    // Finality recovers: replay all spilled WAL blocks + hot RAM blocks into `target`.
    let replay_start = Instant::now();
    let replayed_blocks = overlay.finalize_all(target.as_ref())?;
    let finalization_replay_ms = replay_start.elapsed().as_secs_f64() * 1_000.0;

    let state_hash = hex::encode(target.begin_reader()?.state_hash()?);
    let reference_state_hash = hex::encode(reference.begin_reader()?.state_hash()?);
    let bit_exact_match = state_hash == reference_state_hash;
    if !bit_exact_match {
        bail!(
            "Bench 5 state hash mismatch on {}: got {state_hash}, reference {reference_state_hash}",
            engine.as_str()
        );
    }

    Ok(Bench5StallResult {
        backend: engine.as_str().to_owned(),
        stall_blocks,
        ops_per_block,
        max_ram_blocks,
        max_ram_bytes,
        blocks_spilled_to_wal: stats.blocks_spilled_to_wal,
        blocks_kept_in_ram: stats.blocks_kept_in_ram,
        peak_ram_bytes: stats.peak_ram_bytes,
        ram_stayed_within_cap: stats.peak_ram_bytes <= max_ram_bytes
            && stats.blocks_kept_in_ram <= max_ram_blocks,
        wal_bytes_on_disk: stats.wal_bytes_on_disk,
        stall_push_ms: LatencyStats::from_samples(push_ms),
        stall_ingest_total_ms,
        finalization_replay_ms,
        replayed_blocks,
        state_hash,
        reference_state_hash,
        bit_exact_match,
    })
}

/// Complete Spike 4 suite report combining all 5 benchmarks + cross-backend parity assertions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteReport {
    pub platform: String,
    pub seed_rows: u64,
    pub quick_mode: bool,
    pub bench1_reads: Vec<Bench1ReadResult>,
    pub bench2_undo_storm: Vec<Bench2UndoResult>,
    pub bench2_all_backends_bit_exact: bool,
    pub bench3_commits: Vec<Bench3CommitEntry>,
    pub bench3_all_backends_bit_exact: bool,
    pub bench4_mvcc_rpc: Vec<Bench4MvccResult>,
    pub bench5_finality_stall: Vec<Bench5StallResult>,
    pub bench5_all_bit_exact: bool,
    pub all_passed: bool,
}

/// Verifies every result in `hashes` matches the first hash (when `>= 2` entries exist).
pub fn verify_hash_parity(hashes: &[&str]) -> bool {
    let Some((first, rest)) = hashes.split_first() else {
        return true;
    };
    rest.iter().all(|h| h == first)
}

/// Helper verifying `Bench3CommitEntry` parity across engines for each `(durability, ops_per_block)`.
pub fn verify_bench3_parity(entries: &[Bench3CommitEntry]) -> bool {
    let mut grouped: std::collections::BTreeMap<usize, Vec<&str>> =
        std::collections::BTreeMap::new();
    for e in entries {
        grouped
            .entry(e.ops_per_block)
            .or_default()
            .push(e.state_hash.as_str());
    }
    grouped.values().all(|v| verify_hash_parity(v))
}

/// Quick helper to validate 3-level nested undo parity on a small dataset (used in unit tests).
#[cfg(test)]
pub fn assert_three_backend_parity() -> Result<()> {
    let r_mem = run_bench2_undo_storm(EngineKind::Mem, 500, 3, 40)?;
    let r_redb = run_bench2_undo_storm(EngineKind::Redb, 500, 3, 40)?;
    let r_mdbx = run_bench2_undo_storm(EngineKind::Mdbx, 500, 3, 40)?;
    if r_mem.state_hash != r_redb.state_hash || r_mem.state_hash != r_mdbx.state_hash {
        bail!(
            "state hash divergence: mem={} redb={} mdbx={}",
            r_mem.state_hash,
            r_redb.state_hash,
            r_mdbx.state_hash
        );
    }
    Ok(())
}

/// Validates Bench 1 signed-zero tie-break + hash parity across all 3 engines.
#[cfg(test)]
pub fn assert_bench1_parity() -> Result<()> {
    let r_mem = run_bench1_reads(EngineKind::Mem, 200, 50, 20, 15)?;
    let r_redb = run_bench1_reads(EngineKind::Redb, 200, 50, 20, 15)?;
    let r_mdbx = run_bench1_reads(EngineKind::Mdbx, 200, 50, 20, 15)?;
    if !r_mem.signed_zero_tie_break_verified
        || !r_redb.signed_zero_tie_break_verified
        || !r_mdbx.signed_zero_tie_break_verified
    {
        bail!("signed-zero tie-break failed on one or more backends");
    }
    if r_mem.state_hash != r_redb.state_hash || r_mem.state_hash != r_mdbx.state_hash {
        bail!("Bench 1 state hash mismatch across mem/redb/mdbx");
    }
    Ok(())
}

/// Helper verifying Bench 5 WAL spillover parity across all 3 engines.
#[cfg(test)]
pub fn assert_bench5_parity() -> Result<()> {
    for engine in [EngineKind::Mem, EngineKind::Redb, EngineKind::Mdbx] {
        let res = run_bench5_finality_stall(engine, 40, 25, 8, 256 * 1024)?;
        if !res.bit_exact_match
            || !res.ram_stayed_within_cap
            || res.blocks_spilled_to_wal == 0
            || res.replayed_blocks != 40
        {
            bail!(
                "Bench 5 check failed on {}: match={} cap={} spilled={} replayed={}",
                engine.as_str(),
                res.bit_exact_match,
                res.ram_stayed_within_cap,
                res.blocks_spilled_to_wal,
                res.replayed_blocks
            );
        }
    }
    Ok(())
}

/// Helper verifying Bench 4 concurrent MVCC readers + writer across all 3 engines.
#[cfg(test)]
pub fn assert_bench4_mvcc() -> Result<()> {
    for engine in [EngineKind::Mem, EngineKind::Redb, EngineKind::Mdbx] {
        let res = run_bench4_mvcc_rpc(engine, DurabilityMode::Deferred, 500, 4, 5, 100)?;
        if res.total_rpc_scans == 0 || res.writer_commit_ms.samples != 5 {
            bail!(
                "Bench 4 check failed on {}: scans={} commits={}",
                engine.as_str(),
                res.total_rpc_scans,
                res.writer_commit_ms.samples
            );
        }
    }
    Ok(())
}

/// Convenience helper for CLI summary formatting.
#[must_use]
pub fn detect_platform_label() -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let is_wsl = cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/version")
            .map(|v| v.to_ascii_lowercase().contains("microsoft"))
            .unwrap_or(false);
    if is_wsl {
        format!("Linux {arch} (WSL2)")
    } else if os == "windows" {
        format!("Windows {arch}")
    } else {
        format!("{os} {arch}")
    }
}

/// Helper to flush JSON report cleanly to stdout or `--output <PATH>`.
pub fn emit_json_report(report: &SuiteReport, output: Option<&std::path::Path>) -> Result<()> {
    let json = serde_json::to_string_pretty(report).context("failed to serialize SuiteReport")?;
    if let Some(path) = output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &json)
            .with_context(|| format!("failed writing report to {}", path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}
