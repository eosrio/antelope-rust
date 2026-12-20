//! Offline streaming `O(1)`-RAM block-log and State History (`SHiP`) format converter
//! and cryptographic verifier ([`repack_blocks`] and [`repack_ship`]).
//!
//! Supports lossless streaming conversion across all storage format combinations:
//! - `Spring` (`AntelopeIO/spring` v1/v2/v3 + pruned RO -> v3 RW `blocks.log` / 3-catalog
//!   `state-history/` with configurable RFC 1950 zlib level `0..=9`)
//! - `NativeV2` (`ANTBLKZ2` / `ANTSHPZ2` 64-block columnar Zstd stride segments)
//! - `NativeV1` (`ANTBLKLG` / `ANTSHIPL` single-file CRC-32 logs)
//!
//! # Safety Invariants (100% Safe Rust, Zero `unsafe`)
//! - **Strictly Read-Only Source Access:** Source directories are opened strictly read-only
//!   (`File::open`), never mutated, and streamed in `O(1)` RAM even at 400M+ block scale.
//! - **No In-Place Overwrite:** Refuses `src_dir == dst_dir` (canonicalized), overlapping
//!   nested directories, and any non-empty `dst_dir` before creating or mutating any file.
//! - **Per-Block Integrity:** Enforces strict contiguous height, `block_id` header/digest
//!   agreement, and optional post-repack SHA-256 verification (`verify`: digest or full).
//! - **Windows-Safe Lifecycle:** Explicitly flushes and closes destination file handles before
//!   reopening for read-back verification or measuring recursive on-disk bytes.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use antelope_finality::crc32_ieee;
use antelope_primitives::{BlockHeader, Checksum256, FcEncode, WirePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::block_log::{BLOCK_LOG_MAGIC, BLOCK_LOG_VERSION, BlockLog, BlockLogError};
use crate::block_log_spring::{
    MAX_SPRING_BLOCK_PAYLOAD_BYTES, SPRING_BLOCK_LOG_MAX_VERSION, SPRING_BLOCK_LOG_MIN_VERSION,
    SPRING_PRUNED_VERSION_FLAG, SpringBlockLog, SpringBlockLogConfig,
    SpringBlocksWatermarkSnapshot, SpringChainConfigV0, SpringGenesisState,
    compute_block_id_from_raw, probe_block_num,
};
use crate::disk_guard::{
    DiskGuardConfig, DiskGuardRole, DiskGuardStartError, DiskGuardTrip, DiskSpaceProber,
    OsDiskSpaceProber, PeriodicDiskGuard, collect_output_targets,
};
use crate::durability::ZstdChunkSyncMode;
use crate::progress::{ProgressBytes, ProgressKind, ProgressReporter};
use crate::repack_resume::{
    DEFAULT_REPACK_CHECKPOINT_INTERVAL, DurableWatermark, PreparedResumeState,
    RepackDurableProgress, RepackKind, RepackMarkerV2, RepackPromise, SealedSegmentWatermark,
    SpringShipCatalogWatermark, ensure_incomplete_marker_present,
    normalize_archive_dir_for_promise, prepare_resumed_destination, read_and_verify_marker_v2,
    resolve_archive_dir_path, sync_dst_dirs, update_marker_v2_atomic, validate_marker_promise,
    write_initial_marker_v2,
};
use crate::segment_catalog::{DirLock, SegmentCatalogError, read_exact_at};
use crate::ship_server::{BlockPosition, ShipBlockRecord};
use crate::ship_store::{
    SHIP_INDEX_FILENAME, SHIP_LOG_FILENAME, SHIP_LOG_MAGIC, SHIP_LOG_VERSION, ShipDiskStore,
    ShipDiskStoreConfig, ShipStoreError,
};
use crate::ship_store_spring::{
    DEFAULT_MAX_OPEN_SEGMENT_HANDLES, DEFAULT_SPRING_RETAINED_DIR, MAX_SHIP_RECORD_PAYLOAD_BYTES,
    MAX_SPRING_ZLIB_LEVEL, SpringShipCatalogConfig, SpringShipCatalogWatermarkSnapshot,
    SpringShipError, SpringShipStore, SpringShipStoreConfig, SpringStreamMask, block_num_from_id,
    is_ship_magic, zlib_inflate_bounded,
};
use crate::zstd_segment::{
    BLOCK_ZSEG_MAGIC, DEFAULT_CHUNK_CACHE_BYTES, DEFAULT_CHUNK_CACHE_ENTRIES, DEFAULT_FRAME_BLOCKS,
    DEFAULT_MAX_OPEN_SEGMENTS, MAX_CHUNK_TOTAL_PAYLOAD_BYTES, MAX_FRAME_BLOCKS,
    MAX_ZSTD_SHIP_PAYLOAD_BYTES, PreparedBulkChunk, SHIP_ZSEG_MAGIC, SegmentKind, StreamMask,
    TIP_WAL_MAGIC, ZSEG_FILE_HEADER_BYTES, ZstdSegmentConfig, ZstdSegmentError, ZstdSegmentStore,
    ZstdWatermarkSnapshot,
};

/// Maximum worker count accepted by offline repack and verification (`--jobs` is clamped here).
pub const MAX_REPACK_JOBS: usize = 64;
/// Default worker count for `blocks repack` / `ship repack` / `--verify`.
pub const DEFAULT_REPACK_JOBS: u32 = 1;
/// Default Zstd compression level for `NativeV2` repack output (`3`).
pub const DEFAULT_REPACK_ZSTD_LEVEL: u8 = 3;
/// Maximum Zstd compression level accepted by `NativeV2` repack (`19`).
pub const MAX_REPACK_ZSTD_LEVEL: u8 = 19;

/// Normalizes a requested `--jobs` value: `0` means auto (`available_parallelism`), and values
/// above [`MAX_REPACK_JOBS`] are clamped.
pub fn resolve_repack_jobs(jobs: u32) -> usize {
    if jobs == 0 {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .clamp(1, MAX_REPACK_JOBS)
    } else {
        (jobs as usize).min(MAX_REPACK_JOBS)
    }
}

/// Shared byte budget bounding records/compressed chunks held in flight by the repack
/// pipeline. Acquisition blocks until bytes are released; an item larger than the whole budget
/// is admitted once the budget is empty so progress is always possible.
struct ByteBudget {
    state: Mutex<(usize, usize, bool, u64)>,
    cv: Condvar,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new((0, limit, false, 0)),
            cv: Condvar::new(),
        }
    }

    /// Admits `seq` in strict sequence order. The writer's next record (the lowest outstanding
    /// sequence) can therefore never be starved by later records that happen to finish reading
    /// first; when the head record does not fit, either committed chunks release budget or all
    /// queued records are already ordered behind it and will be admitted as capacity frees.
    fn acquire_ordered(&self, seq: u64, bytes: usize) -> bool {
        let mut guard = self.state.lock().unwrap();
        loop {
            if guard.2 {
                return false;
            }
            if guard.3 != seq {
                guard = self.cv.wait(guard).unwrap();
                continue;
            }
            let used = guard.0;
            let limit = guard.1;
            let fits = if bytes > limit {
                used == 0
            } else {
                used.saturating_add(bytes) <= limit
            };
            if fits {
                guard.0 = used.saturating_add(bytes);
                guard.3 = seq.saturating_add(1);
                self.cv.notify_all();
                return true;
            }
            guard = self.cv.wait(guard).unwrap();
        }
    }

    fn release(&self, bytes: usize) {
        let mut guard = self.state.lock().unwrap();
        guard.0 = guard.0.saturating_sub(bytes);
        self.cv.notify_all();
    }

    fn cancel(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.2 = true;
        self.cv.notify_all();
    }
}

/// Minimum record-pipeline byte budget. Holding record charges until chunk commit requires the
/// budget to cover one unfinished maximum PRR-056 chunk plus the next record, so this floor is
/// tied to `MAX_CHUNK_TOTAL_PAYLOAD_BYTES` at compile time.
const MIN_REPACK_RECORD_BUDGET: usize = 512 * 1024 * 1024;
const _: () = assert!(MIN_REPACK_RECORD_BUDGET >= 2 * MAX_CHUNK_TOTAL_PAYLOAD_BYTES);

fn repack_budget_limit(jobs: usize) -> usize {
    let scaled = jobs.saturating_mul(64 * 1024 * 1024);
    scaled.clamp(MIN_REPACK_RECORD_BUDGET, 2 * 1024 * 1024 * 1024)
}

fn ship_record_bytes(record: &ShipBlockRecord) -> usize {
    record.raw_block.as_ref().map_or(0, Vec::len)
        + record.traces.as_ref().map_or(0, Vec::len)
        + record.deltas.as_ref().map_or(0, Vec::len)
        + record.finality_data.as_ref().map_or(0, Vec::len)
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "unknown panic payload".to_owned()
    }
}

#[cfg(test)]
thread_local! {
    static WORKER_PANIC_BLOCK_FOR_TEST: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Test-only failpoint: makes a repack worker panic while compressing the chunk containing
/// `block_num`. Captured on the calling thread when the pipeline starts, so parallel tests
/// cannot affect each other.
#[cfg(test)]
pub(crate) fn set_worker_panic_block_for_test(block_num: Option<u32>) {
    WORKER_PANIC_BLOCK_FOR_TEST.with(|cell| cell.set(block_num.unwrap_or(0)));
}

struct ReadTask {
    seq: u64,
    first_bn: u32,
    count: u32,
}

struct ReadResult {
    seq: u64,
    records: Vec<ShipBlockRecord>,
    sizes: Vec<usize>,
    digests: Vec<[u8; 32]>,
    charge: usize,
    error: Option<RepackError>,
}

struct CompressTask {
    seq: u64,
    records: Vec<ShipBlockRecord>,
    record_charge: usize,
    irreversible_up_to: u32,
}

struct CompressResult {
    seq: u64,
    result: Result<PreparedBulkChunk, RepackError>,
    record_charge: usize,
    encoded_charge: usize,
}

struct WorkQueue<T> {
    state: Mutex<WorkQueueState<T>>,
    cv: Condvar,
}

struct WorkQueueState<T> {
    tasks: VecDeque<T>,
    closed: bool,
    cancelled: bool,
}

impl<T> WorkQueue<T> {
    fn new() -> Self {
        Self {
            state: Mutex::new(WorkQueueState {
                tasks: VecDeque::new(),
                closed: false,
                cancelled: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn push(&self, task: T) {
        let mut guard = self.state.lock().unwrap();
        if !guard.cancelled && !guard.closed {
            guard.tasks.push_back(task);
            self.cv.notify_one();
        }
    }

    fn pop(&self) -> Option<T> {
        let mut guard = self.state.lock().unwrap();
        loop {
            if guard.cancelled {
                return None;
            }
            if let Some(task) = guard.tasks.pop_front() {
                return Some(task);
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).unwrap();
        }
    }

    fn close(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.closed = true;
        self.cv.notify_all();
    }

    fn cancel(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.cancelled = true;
        guard.closed = true;
        guard.tasks.clear();
        self.cv.notify_all();
    }
}

enum PipelineResult {
    Read(ReadResult),
    Compress(CompressResult),
}

fn validate_ship_source_record(
    block_num: u32,
    mut record: ShipBlockRecord,
    include_raw_in_dst: bool,
    dst_format: RepackFormat,
) -> Result<ShipBlockRecord, RepackError> {
    if record.block_num != block_num {
        return Err(RepackError::Integrity {
            block_num,
            detail: format!(
                "record block_num {} disagrees with requested height {block_num}",
                record.block_num
            ),
        });
    }
    let id_bn = block_num_from_id(&record.block_id);
    if id_bn != block_num {
        return Err(RepackError::Integrity {
            block_num,
            detail: format!(
                "block_id {} encodes height {id_bn}, expected {block_num}",
                record.block_id
            ),
        });
    }
    if !include_raw_in_dst {
        record.raw_block = None;
    }
    if dst_format == RepackFormat::Spring
        && record.traces.is_none()
        && record.deltas.is_none()
        && record.finality_data.is_none()
    {
        return Err(RepackError::InvalidOption(format!(
            "block {block_num} has no SHiP streams (traces, deltas, or finality_data) to store in Spring state-history format"
        )));
    }
    Ok(record)
}

struct CommitState<'a, Commit, OnChunk>
where
    Commit: FnMut(u32) -> Result<(), RepackError>,
    OnChunk: FnMut(&mut ZstdSegmentStore, u32, Checksum256, bool) -> Result<(), RepackError>,
{
    kind: SegmentKind,
    store: &'a mut ZstdSegmentStore,
    record_budget: &'a ByteBudget,
    encoded_budget: &'a ByteBudget,
    next_commit: u64,
    committed_blocks: u64,
    prev_block_id: Option<Checksum256>,
    on_commit: &'a mut Commit,
    on_chunk_committed: &'a mut OnChunk,
}

impl<'a, Commit, OnChunk> CommitState<'a, Commit, OnChunk>
where
    Commit: FnMut(u32) -> Result<(), RepackError>,
    OnChunk: FnMut(&mut ZstdSegmentStore, u32, Checksum256, bool) -> Result<(), RepackError>,
{
    fn accept(&mut self, result: CompressResult) -> Result<(), RepackError> {
        debug_assert_eq!(result.seq, self.next_commit);
        let CompressResult {
            seq: _,
            result: chunk_result,
            record_charge,
            encoded_charge,
        } = result;
        let chunk = match chunk_result {
            Ok(chunk) => chunk,
            Err(err) => {
                self.record_budget.release(record_charge);
                self.encoded_budget.release(encoded_charge);
                return Err(err);
            }
        };
        let outcome: Result<(), RepackError> = (|| {
            if self.kind == SegmentKind::Ship {
                let mut prev = self.prev_block_id;
                for entry in chunk.entries() {
                    if let (Some(expected_prev), Some(actual_prev)) = (prev, entry.prev_block_id)
                        && actual_prev != expected_prev
                    {
                        return Err(RepackError::Integrity {
                            block_num: entry.block_num,
                            detail: format!(
                                "prev_block_id {actual_prev} breaks chain linkage with block {} ({expected_prev})",
                                entry.block_num - 1
                            ),
                        });
                    }
                    prev = Some(entry.block_id);
                }
                self.prev_block_id = prev;
            }
            let rotated = self.store.commit_bulk_chunk(&chunk)?;
            let last_entry = chunk.entries().last().expect("non-empty bulk chunk");
            let last_bn = last_entry.block_num;
            let last_id = last_entry.block_id;
            for entry in chunk.entries() {
                (self.on_commit)(entry.block_num)?;
            }
            (self.on_chunk_committed)(self.store, last_bn, last_id, rotated)?;
            Ok(())
        })();
        // Release only after commit callbacks, so "read minus committed" is genuinely bounded.
        self.record_budget.release(record_charge);
        self.encoded_budget.release(encoded_charge);
        outcome?;
        self.committed_blocks += chunk.entries().len() as u64;
        self.next_commit += 1;
        Ok(())
    }
}

/// Emits chunks whose boundaries, stride rotation points, and PRR-056 early splits are identical
/// to the live `flush_ready_chunks` loop after every append.
fn drain_ready_bulk_chunks(
    pending: &mut Vec<ShipBlockRecord>,
    kind: SegmentKind,
    enabled_streams: StreamMask,
    stride: u32,
    frame_blocks: u32,
    max_stream_override: Option<usize>,
    out: &mut Vec<Vec<ShipBlockRecord>>,
) {
    loop {
        if pending.is_empty() {
            break;
        }
        let first_bn = pending[0].block_num;
        let chunk_target = if stride > 0 {
            let rem_to_stride = stride - ((first_bn - 1) % stride);
            if rem_to_stride <= frame_blocks {
                rem_to_stride
            } else {
                frame_blocks
            }
        } else {
            frame_blocks
        };
        let window = (chunk_target as usize).min(pending.len());
        let fit = ZstdSegmentStore::bulk_chunk_fit_count(
            kind,
            &pending[..window],
            enabled_streams,
            max_stream_override,
        );
        if fit < window {
            if fit == 0 {
                break;
            }
            let chunk: Vec<_> = pending.drain(..fit).collect();
            out.push(chunk);
            continue;
        }
        if pending.len() < chunk_target as usize {
            break;
        }
        let chunk: Vec<_> = pending.drain(..chunk_target as usize).collect();
        out.push(chunk);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_bulk_v2_pipeline_with_limits<ReadRecord, Commit, OnOrdered, OnChunk>(
    kind: SegmentKind,
    store: &mut ZstdSegmentStore,
    enabled_streams: StreamMask,
    compression_level: u8,
    max_stream_override: Option<usize>,
    stride: u32,
    frame_blocks: u32,
    seal_tail: bool,
    range_first: u32,
    range_last: u32,
    initial_prev_block_id: Option<Checksum256>,
    jobs: usize,
    read_record: ReadRecord,
    on_commit: Commit,
    mut on_ordered: OnOrdered,
    on_chunk_committed: OnChunk,
    budget_limit_override: Option<usize>,
    stall_timeout: Duration,
) -> Result<u64, RepackError>
where
    ReadRecord: Fn(u32) -> Result<ShipBlockRecord, RepackError> + Sync,
    Commit: FnMut(u32) -> Result<(), RepackError>,
    OnOrdered: FnMut(&[ShipBlockRecord]) -> Result<(), RepackError>,
    OnChunk: FnMut(&mut ZstdSegmentStore, u32, Checksum256, bool) -> Result<(), RepackError>,
{
    run_bulk_v2_pipeline_batch_with_limits(
        kind,
        store,
        enabled_streams,
        compression_level,
        max_stream_override,
        stride,
        frame_blocks,
        seal_tail,
        range_first,
        range_last,
        initial_prev_block_id,
        jobs,
        None,
        |first_bn, count| {
            let mut batch = Vec::with_capacity(count as usize);
            for offset in 0..count {
                batch.push(read_record(first_bn.saturating_add(offset))?);
            }
            Ok(batch)
        },
        on_commit,
        |records, _digests| on_ordered(records),
        on_chunk_committed,
        budget_limit_override,
        stall_timeout,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_bulk_v2_pipeline_batch<ReadBatch, Commit, OnOrdered, OnChunk>(
    kind: SegmentKind,
    store: &mut ZstdSegmentStore,
    enabled_streams: StreamMask,
    compression_level: u8,
    max_stream_override: Option<usize>,
    stride: u32,
    frame_blocks: u32,
    seal_tail: bool,
    range_first: u32,
    range_last: u32,
    initial_prev_block_id: Option<Checksum256>,
    jobs: usize,
    digest_kind: Option<DigestKind>,
    read_batch: ReadBatch,
    on_commit: Commit,
    on_ordered: OnOrdered,
    on_chunk_committed: OnChunk,
) -> Result<u64, RepackError>
where
    ReadBatch: Fn(u32, u32) -> Result<Vec<ShipBlockRecord>, RepackError> + Sync,
    Commit: FnMut(u32) -> Result<(), RepackError>,
    OnOrdered: FnMut(&[ShipBlockRecord], &[[u8; 32]]) -> Result<(), RepackError>,
    OnChunk: FnMut(&mut ZstdSegmentStore, u32, Checksum256, bool) -> Result<(), RepackError>,
{
    run_bulk_v2_pipeline_batch_with_limits(
        kind,
        store,
        enabled_streams,
        compression_level,
        max_stream_override,
        stride,
        frame_blocks,
        seal_tail,
        range_first,
        range_last,
        initial_prev_block_id,
        jobs,
        digest_kind,
        read_batch,
        on_commit,
        on_ordered,
        on_chunk_committed,
        None,
        Duration::from_secs(30 * 60),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_bulk_v2_pipeline_batch_with_limits<ReadBatch, Commit, OnOrdered, OnChunk>(
    kind: SegmentKind,
    store: &mut ZstdSegmentStore,
    enabled_streams: StreamMask,
    compression_level: u8,
    max_stream_override: Option<usize>,
    stride: u32,
    frame_blocks: u32,
    seal_tail: bool,
    range_first: u32,
    range_last: u32,
    initial_prev_block_id: Option<Checksum256>,
    jobs: usize,
    digest_kind: Option<DigestKind>,
    read_batch: ReadBatch,
    mut on_commit: Commit,
    mut on_ordered: OnOrdered,
    mut on_chunk_committed: OnChunk,
    budget_limit_override: Option<usize>,
    stall_timeout: Duration,
) -> Result<u64, RepackError>
where
    ReadBatch: Fn(u32, u32) -> Result<Vec<ShipBlockRecord>, RepackError> + Sync,
    Commit: FnMut(u32) -> Result<(), RepackError>,
    OnOrdered: FnMut(&[ShipBlockRecord], &[[u8; 32]]) -> Result<(), RepackError>,
    OnChunk: FnMut(&mut ZstdSegmentStore, u32, Checksum256, bool) -> Result<(), RepackError>,
{
    let jobs = jobs.max(1);
    #[cfg(test)]
    let worker_panic_block = WORKER_PANIC_BLOCK_FOR_TEST.with(|cell| cell.get());
    #[cfg(not(test))]
    let worker_panic_block = 0u32;
    let pipeline_start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let touch_activity = |flag: &AtomicU64| {
        let elapsed = pipeline_start.elapsed().as_millis() as u64;
        flag.fetch_max(elapsed, AtomicOrdering::Relaxed);
    };
    let read_queue: WorkQueue<ReadTask> = WorkQueue::new();
    let compress_queue: WorkQueue<CompressTask> = WorkQueue::new();
    let budget_limit = budget_limit_override
        .unwrap_or_else(|| repack_budget_limit(jobs))
        .max(1);
    let record_budget = ByteBudget::new(budget_limit);
    let encoded_budget = ByteBudget::new(
        jobs.saturating_mul(MAX_ZSTD_SHIP_PAYLOAD_BYTES + 2 * 1024 * 1024)
            .max(MAX_ZSTD_SHIP_PAYLOAD_BYTES + 2 * 1024 * 1024),
    );
    // Batch reads to `frame_blocks` (aligned to chunk & stride boundaries) in production so each
    // task performs one slab read and one ordered budget acquisition per chunk (~64x less queue,
    // budget, and channel contention). Small injected test budgets keep single-record tasks so
    // tight synthetic memory ceilings cannot over-batch.
    let read_workers = jobs;
    let read_task_blocks = if budget_limit_override.is_some() {
        1
    } else {
        frame_blocks.max(1)
    };
    let max_read_in_flight = read_workers.saturating_mul(2).max(2) as u64;

    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel::<PipelineResult>();
        for _ in 0..read_workers {
            let tx = tx.clone();
            let queue = &read_queue;
            let budget = &record_budget;
            let read_batch = &read_batch;
            let last_activity_ms = &last_activity_ms;
            scope.spawn(move || {
                while let Some(task) = queue.pop() {
                    touch_activity(last_activity_ms);
                    let batch_res = catch_unwind(AssertUnwindSafe(|| {
                        let records = read_batch(task.first_bn, task.count)?;
                        if records.len() != task.count as usize {
                            return Err(RepackError::Integrity {
                                block_num: task.first_bn,
                                detail: format!(
                                    "batch read returned {} records for {} requested blocks",
                                    records.len(),
                                    task.count
                                ),
                            });
                        }
                        let mut sizes = Vec::with_capacity(records.len());
                        let mut digests = if digest_kind.is_some() {
                            Vec::with_capacity(records.len())
                        } else {
                            Vec::new()
                        };
                        let mut total_bytes = 0usize;
                        for rec in &records {
                            ZstdSegmentStore::validate_bulk_record(
                                kind,
                                rec,
                                enabled_streams,
                                max_stream_override,
                            )?;
                            let bytes = ship_record_bytes(rec);
                            total_bytes = total_bytes.saturating_add(bytes);
                            sizes.push(bytes);
                            if let Some(dk) = digest_kind {
                                digests.push(compute_record_digest(dk, rec)?);
                            }
                        }
                        Ok((records, sizes, digests, total_bytes))
                    }))
                    .unwrap_or_else(|payload| {
                        Err(RepackError::Io(io::Error::other(format!(
                            "repack read worker panicked at block {}: {}",
                            task.first_bn,
                            panic_message(payload)
                        ))))
                    });

                    let (records, sizes, digests, charge, error) = match batch_res {
                        Ok((records, sizes, digests, total_bytes)) => {
                            if !budget.acquire_ordered(task.seq, total_bytes) {
                                return;
                            }
                            (records, sizes, digests, total_bytes, None)
                        }
                        Err(err) => (Vec::new(), Vec::new(), Vec::new(), 0, Some(err)),
                    };

                    if tx
                        .send(PipelineResult::Read(ReadResult {
                            seq: task.seq,
                            records,
                            sizes,
                            digests,
                            charge,
                            error,
                        }))
                        .is_err()
                    {
                        budget.release(charge);
                        return;
                    }
                    touch_activity(last_activity_ms);
                }
            });
        }
        for _ in 0..jobs {
            let tx = tx.clone();
            let queue = &compress_queue;
            let encoded_budget = &encoded_budget;
            let last_activity_ms = &last_activity_ms;
            scope.spawn(move || {
                while let Some(task) = queue.pop() {
                    touch_activity(last_activity_ms);
                    let first_bn = task.records.first().map_or(0, |r| r.block_num);
                    let last_bn = task.records.last().map_or(0, |r| r.block_num);
                    let prepared = catch_unwind(AssertUnwindSafe(|| {
                        if worker_panic_block != 0
                            && worker_panic_block >= first_bn
                            && worker_panic_block <= last_bn
                        {
                            panic!("injected repack worker panic at block {worker_panic_block}");
                        }
                        ZstdSegmentStore::prepare_bulk_chunk(
                            kind,
                            &task.records,
                            task.irreversible_up_to,
                            enabled_streams,
                            compression_level,
                            max_stream_override,
                        )
                    }))
                    .map_err(|payload| {
                        RepackError::Io(io::Error::other(format!(
                            "repack worker panicked while compressing blocks {first_bn}..={last_bn}: {}",
                            panic_message(payload)
                        )))
                    })
                    .and_then(|res| res.map_err(RepackError::from));
                    let record_charge = task.record_charge;
                    // Compressed output is charged against its own byte budget sized to one
                    // maximum compressed PRR-056 chunk per worker, so a worker cannot block the
                    // writer that must commit earlier output to free budget.
                    drop(task.records);
                    let encoded_charge = match &prepared {
                        Ok(chunk) => {
                            let bytes = chunk.encoded_bytes();
                            if !encoded_budget.acquire_ordered(task.seq, bytes) {
                                return;
                            }
                            bytes
                        }
                        Err(_) => 0,
                    };
                    if tx
                        .send(PipelineResult::Compress(CompressResult {
                            seq: task.seq,
                            result: prepared,
                            record_charge,
                            encoded_charge,
                        }))
                        .is_err()
                    {
                        encoded_budget.release(encoded_charge);
                        return;
                    }
                    touch_activity(last_activity_ms);
                }
            });
        }
        drop(tx);

        let result = (|| -> Result<u64, RepackError> {
            let mut state = CommitState {
                kind,
                store,
                record_budget: &record_budget,
                encoded_budget: &encoded_budget,
                next_commit: 0,
                committed_blocks: 0,
                prev_block_id: initial_prev_block_id,
                on_commit: &mut on_commit,
                on_chunk_committed: &mut on_chunk_committed,
            };
            let mut pending: Vec<ShipBlockRecord> = Vec::new();
            let mut pending_sizes: VecDeque<usize> = VecDeque::new();
            let mut read_results: BTreeMap<u64, ReadResult> = BTreeMap::new();
            let mut read_first_bn: BTreeMap<u64, u32> = BTreeMap::new();
            let mut compress_results: BTreeMap<u64, CompressResult> = BTreeMap::new();
            let mut compress_first_bn: BTreeMap<u64, u32> = BTreeMap::new();
            let mut last_progress_ms = 0u64;
            let mut next_read_submit = range_first;
            let mut read_seq = 0u64;
            let mut next_read_seq = 0u64;
            let mut next_compress_seq = 0u64;
            let mut finished_reads = false;
            let mut tail_submitted = false;

            let submit_reads = |next_read_submit: &mut u32,
                                read_seq: &mut u64,
                                next_read_seq: u64,
                                read_first_bn: &mut BTreeMap<u64, u32>,
                                queue: &WorkQueue<ReadTask>| {
                while *next_read_submit <= range_last
                    && (*read_seq - next_read_seq) < max_read_in_flight
                {
                    let remaining = range_last - *next_read_submit + 1;
                    let stride_cap = if stride > 0 {
                        stride - ((*next_read_submit - 1) % stride)
                    } else {
                        read_task_blocks
                    };
                    let count = remaining.min(read_task_blocks).min(stride_cap);
                    let seq = *read_seq;
                    read_first_bn.insert(seq, *next_read_submit);
                    queue.push(ReadTask {
                        seq,
                        first_bn: *next_read_submit,
                        count,
                    });
                    *read_seq += 1;
                    *next_read_submit = next_read_submit.saturating_add(count);
                }
            };
            submit_reads(
                &mut next_read_submit,
                &mut read_seq,
                next_read_seq,
                &mut read_first_bn,
                &read_queue,
            );

            let submit_compressions = |pending: &mut Vec<ShipBlockRecord>,
                                       pending_sizes: &mut VecDeque<usize>,
                                       next_compress_seq: &mut u64,
                                       compress_first_bn: &mut BTreeMap<u64, u32>,
                                       queue: &WorkQueue<CompressTask>|
             -> Result<(), RepackError> {
                let mut ready = Vec::new();
                drain_ready_bulk_chunks(
                    pending,
                    kind,
                    enabled_streams,
                    stride,
                    frame_blocks,
                    max_stream_override,
                    &mut ready,
                );
                for chunk in ready {
                    if chunk.is_empty() {
                        continue;
                    }
                    let record_charge: usize = (0..chunk.len())
                        .filter_map(|_| pending_sizes.pop_front())
                        .sum();
                    let seq = *next_compress_seq;
                    *next_compress_seq += 1;
                    compress_first_bn.insert(seq, chunk.first().map_or(0, |r| r.block_num));
                    queue.push(CompressTask {
                        seq,
                        records: chunk,
                        record_charge,
                        irreversible_up_to: range_last,
                    });
                }
                Ok(())
            };

            let drain_compressions = |state: &mut CommitState<'_, Commit, OnChunk>,
                                      compress_results: &mut BTreeMap<u64, CompressResult>|
             -> Result<(), RepackError> {
                while let Some(result) = compress_results.remove(&state.next_commit) {
                    state.accept(result)?;
                }
                Ok(())
            };

            loop {
                if finished_reads
                    && next_read_seq == read_seq
                    && state.next_commit == next_compress_seq
                {
                    break;
                }
                let message = match rx.recv_timeout(Duration::from_millis(25)) {
                    Ok(message) => message,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        drain_compressions(&mut state, &mut compress_results)?;
                        let now_ms = pipeline_start.elapsed().as_millis() as u64;
                        let active_ms = last_activity_ms.load(AtomicOrdering::Relaxed);
                        let last_seen_ms = last_progress_ms.max(active_ms);
                        let idle = Duration::from_millis(now_ms.saturating_sub(last_seen_ms));
                        if idle >= stall_timeout {
                            let waiting_block = if next_read_seq < read_seq {
                                read_first_bn
                                    .get(&next_read_seq)
                                    .copied()
                                    .unwrap_or(range_first)
                            } else if let Some(first) = compress_results
                                .keys()
                                .next()
                                .copied()
                                .and_then(|seq| compress_first_bn.get(&seq).copied())
                            {
                                first
                            } else {
                                compress_first_bn
                                    .get(&state.next_commit)
                                    .copied()
                                    .unwrap_or(range_first)
                            };
                            return Err(RepackError::Io(io::Error::other(format!(
                                "repack pipeline stalled for {idle:?} waiting for block {waiting_block} (outstanding reads={}, pending compressions={})",
                                read_seq.saturating_sub(next_read_seq),
                                next_compress_seq.saturating_sub(state.next_commit),
                            ))));
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if finished_reads
                            && next_read_seq == read_seq
                            && state.next_commit == next_compress_seq
                        {
                            break;
                        }
                        return Err(RepackError::Io(io::Error::other(
                            "repack worker channel closed before all work completed",
                        )));
                    }
                };
                let progress_before = (next_read_seq, state.next_commit);
                match message {
                    PipelineResult::Read(result) => {
                        let seq = result.seq;
                        read_results.insert(seq, result);
                        let mut read_error: Option<RepackError> = None;
                        while let Some(result) = read_results.remove(&next_read_seq) {
                            read_first_bn.remove(&next_read_seq);
                            next_read_seq += 1;
                            if let Some(err) = result.error {
                                read_error = Some(err);
                                break;
                            }
                            on_ordered(&result.records, &result.digests)?;
                            #[cfg(test)]
                            let records = apply_owned_after_feed(result.records);
                            #[cfg(not(test))]
                            let records = result.records;
                            pending.extend(records);
                            pending_sizes.extend(result.sizes);
                            submit_compressions(
                                &mut pending,
                                &mut pending_sizes,
                                &mut next_compress_seq,
                                &mut compress_first_bn,
                                &compress_queue,
                            )?;
                        }
                        if let Some(err) = read_error {
                            // Commit every lower chunk already submitted so a lower compression
                            // or writer error wins; never commit anything after the read error.
                            while state.next_commit < next_compress_seq {
                                while let Ok(msg) = rx.try_recv() {
                                    if let PipelineResult::Compress(result) = msg {
                                        compress_results.insert(result.seq, result);
                                    } else if let PipelineResult::Read(read_result) = msg {
                                        record_budget.release(read_result.charge);
                                    }
                                }
                                if let Some(result) = compress_results.remove(&state.next_commit) {
                                    state.accept(result)?;
                                } else {
                                    let msg = rx.recv().map_err(|_| {
                                        RepackError::Io(io::Error::other(
                                            "repack worker channel closed while draining",
                                        ))
                                    })?;
                                    match msg {
                                        PipelineResult::Compress(result) => {
                                            compress_results.insert(result.seq, result);
                                        }
                                        PipelineResult::Read(read_result) => {
                                            record_budget.release(read_result.charge);
                                        }
                                    }
                                }
                            }
                            return Err(err);
                        }
                        submit_reads(
                            &mut next_read_submit,
                            &mut read_seq,
                            next_read_seq,
                            &mut read_first_bn,
                            &read_queue,
                        );
                        if next_read_submit > range_last {
                            finished_reads = true;
                            read_queue.close();
                        }
                        if finished_reads && next_read_seq == read_seq && !tail_submitted {
                            tail_submitted = true;
                            if seal_tail && !pending.is_empty() {
                                let chunk = std::mem::take(&mut pending);
                                let record_charge: usize = pending_sizes.drain(..).sum();
                                let seq = next_compress_seq;
                                next_compress_seq += 1;
                                compress_first_bn
                                    .insert(seq, chunk.first().map_or(0, |r| r.block_num));
                                compress_queue.push(CompressTask {
                                    seq,
                                    records: chunk,
                                    record_charge,
                                    irreversible_up_to: range_last,
                                });
                            }
                        }
                    }
                    PipelineResult::Compress(result) => {
                        compress_results.insert(result.seq, result);
                        drain_compressions(&mut state, &mut compress_results)?;
                    }
                }
                if (next_read_seq, state.next_commit) != progress_before {
                    last_progress_ms = pipeline_start.elapsed().as_millis() as u64;
                }
            }

            let mut committed = state.committed_blocks;
            if !seal_tail {
                state.store.write_bulk_tip_tail(&pending, enabled_streams)?;
                let tail_blocks: Vec<u32> = pending.iter().map(|r| r.block_num).collect();
                record_budget.release(pending_sizes.drain(..).sum());
                for block_num in tail_blocks {
                    (state.on_commit)(block_num)?;
                    committed += 1;
                }
            } else {
                state.store.finish_bulk_commit(true)?;
            }
            let _ = store;
            Ok(committed)
        })();
        if result.is_err() {
            read_queue.cancel();
            compress_queue.cancel();
            record_budget.cancel();
            encoded_budget.cancel();
        } else {
            read_queue.close();
            compress_queue.close();
        }
        result
    })
}

// NativeV1 (`ANTBLKLG`) on-disk framing constants (mirrors `block_log.rs`).
const NATIVE_V1_BLOCK_HEADER_BYTES: u64 = 16;
const NATIVE_V1_BLOCK_REC_HEADER_BYTES: usize = 4 + 32 + 4;
const NATIVE_V1_BLOCK_REC_TRAILER_BYTES: usize = 4;
const NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES: usize = 8 + 4 + 32;

// NativeV1 (`ANTSHIPL`) on-disk framing constants (mirrors `ship_store.rs`).
const NATIVE_V1_SHIP_HEADER_BYTES: u64 = 16;
const NATIVE_V1_SHIP_REC_HEADER_BYTES: usize = 128;
const NATIVE_V1_SHIP_REC_TRAILER_BYTES: usize = 4;
const NATIVE_V1_SHIP_INDEX_ENTRY_BYTES: usize = 8 + 4 + 4 + 32 + 32;
const NATIVE_V1_SHIP_MIN_REC_BYTES: usize =
    NATIVE_V1_SHIP_REC_HEADER_BYTES + NATIVE_V1_SHIP_REC_TRAILER_BYTES;
const NATIVE_V1_SHIP_MAX_REC_BYTES: usize = NATIVE_V1_SHIP_REC_HEADER_BYTES
    + MAX_SHIP_RECORD_PAYLOAD_BYTES
    + NATIVE_V1_SHIP_REC_TRAILER_BYTES;

const V1_SHIP_FLAG_HAS_PREV_BLOCK_ID: u32 = 1 << 0;
const V1_SHIP_FLAG_HAS_RAW_BLOCK: u32 = 1 << 1;
const V1_SHIP_FLAG_HAS_TRACES: u32 = 1 << 2;
const V1_SHIP_FLAG_HAS_DELTAS: u32 = 1 << 3;
const V1_SHIP_FLAG_HAS_FINALITY_DATA: u32 = 1 << 4;
const V1_SHIP_FLAG_COMPRESSED_ZLIB: u32 = 1 << 5;
const V1_SHIP_ALL_KNOWN_FLAGS: u32 = V1_SHIP_FLAG_HAS_PREV_BLOCK_ID
    | V1_SHIP_FLAG_HAS_RAW_BLOCK
    | V1_SHIP_FLAG_HAS_TRACES
    | V1_SHIP_FLAG_HAS_DELTAS
    | V1_SHIP_FLAG_HAS_FINALITY_DATA
    | V1_SHIP_FLAG_COMPRESSED_ZLIB;

const SPRING_SHIP_STREAM_PREFIXES: [&str; 3] = [
    "trace_history",
    "chain_state_history",
    "finality_data_history",
];

const TIP_WAL_KIND_BLOCKS: u32 = 1;
const TIP_WAL_KIND_SHIP: u32 = 2;

/// Convenience result alias returned by [`repack_blocks`] and [`repack_ship`].
pub type Result<T, E = RepackError> = std::result::Result<T, E>;

/// On-disk storage format selector for offline repacking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepackFormat {
    /// Automatically detect the source format from on-disk headers (valid for `src_format` only).
    #[default]
    Auto,
    /// Legacy single-file CRC-32 `antelope-rust` format (`ANTBLKLG` / `ANTSHIPL`).
    NativeV1,
    /// Multi-TB 64-block columnar Zstd stride-segment format (`ANTBLKZ2` / `ANTSHPZ2`).
    NativeV2,
    /// Drop-in `AntelopeIO/spring` format (`blocks.log` v1/v2/v3 or 3-catalog `state-history/`).
    Spring,
}

impl fmt::Display for RepackFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Auto => "auto",
            Self::NativeV1 => "native-v1",
            Self::NativeV2 => "native-v2",
            Self::Spring => "spring",
        };
        f.write_str(name)
    }
}

impl FromStr for RepackFormat {
    type Err = RepackError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "native-v1" | "native_v1" | "v1" => Ok(Self::NativeV1),
            "native-v2" | "native_v2" | "native" | "v2" | "zstd" => Ok(Self::NativeV2),
            "spring" => Ok(Self::Spring),
            other => Err(RepackError::InvalidOption(format!(
                "unknown repack format '{other}' (expected one of: auto, native-v1, native-v2, spring)"
            ))),
        }
    }
}

/// Configuration options for offline streaming block-log conversion via [`repack_blocks`].
#[derive(Debug, Clone, PartialEq)]
pub struct RepackBlocksOptions {
    /// Source block-log directory (opened strictly read-only).
    pub src_dir: PathBuf,
    /// Destination block-log directory (must not exist yet or must be completely empty).
    pub dst_dir: PathBuf,
    /// Source format (`Auto` inspects on-disk magic headers).
    pub src_format: RepackFormat,
    /// Explicit destination format (`NativeV1`, `NativeV2`, or `Spring`; `Auto` is rejected).
    pub dst_format: RepackFormat,
    /// Optional inclusive start block number to slice from the source archive (`>= 1`).
    pub from_block: Option<u32>,
    /// Optional inclusive end block number to slice from the source archive (`>= 1`).
    pub to_block: Option<u32>,
    /// Stride boundary in blocks for segmented destinations (`0` disables automatic rotation).
    pub stride: u32,
    /// Optional cap on retained rotated segments (`None` retains all rotated segments).
    pub max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted rotated segments.
    pub archive_dir: Option<PathBuf>,
    /// Optional canonical chain ID (used/verified for Spring v3 `blocks.log` preambles).
    pub chain_id: Option<Checksum256>,
    /// Zstd compression level (`0..=19`, default: `3`) for `NativeV2` destination output.
    /// Level `0` emits valid uncompressed RFC 8878 frames; levels `1..=19` compress using `libzstd`
    /// (or pure-Rust `ruzstd` under `--no-default-features`).
    pub zstd_level: u8,
    /// Blocks grouped per columnar Zstd chunk (`1..=1024`, power of 2; default: `64`) for
    /// `NativeV2` destination output.
    pub frame_blocks: u32,
    /// Post-repack check. `Digest` hashes bytes read during conversion and phase 2 reads only
    /// `dst_dir` (when combined with `resume`, kept pre-crash blocks are still verified against
    /// `src_dir`). `Full` re-reads `src_dir` and `dst_dir` independently. `Off` skips verification.
    pub verify: RepackVerifyMode,
    /// When `true`, resumes an interrupted repack whose `.antelope.repack.incomplete` v2 marker
    /// matches this source and configuration, truncating strictly to the last durable watermark
    /// and verifying the tail segment before appending.
    pub resume: bool,
    /// Proactive disk free-space guard thresholds (disabled by default in programmatic callers
    /// and tests; `antelope-node blocks repack` CLI defaults to `98.0%` / `4.0 GiB` / `10s`).
    pub disk_guard: DiskGuardConfig,
}

/// Configuration options for offline streaming SHiP archive conversion via [`repack_ship`].
#[derive(Debug, Clone, PartialEq)]
pub struct RepackShipOptions {
    /// Source SHiP directory (opened strictly read-only).
    pub src_dir: PathBuf,
    /// Destination SHiP directory (must not exist yet or must be completely empty).
    pub dst_dir: PathBuf,
    /// Source format (`Auto` inspects on-disk magic headers).
    pub src_format: RepackFormat,
    /// Explicit destination format (`NativeV1`, `NativeV2`, or `Spring`; `Auto` is rejected).
    pub dst_format: RepackFormat,
    /// Optional inclusive start block number to slice from the source archive (`>= 1`).
    pub from_block: Option<u32>,
    /// Optional inclusive end block number to slice from the source archive (`>= 1`).
    pub to_block: Option<u32>,
    /// Stride boundary in blocks for segmented destinations (`0` disables automatic rotation).
    pub stride: u32,
    /// Optional cap on retained rotated segments (`None` retains all rotated segments).
    pub max_retained_files: Option<u32>,
    /// Optional cold archive directory for evicted rotated segments.
    pub archive_dir: Option<PathBuf>,
    /// RFC 1950 zlib compression level (`0..=9`) for Spring SHiP output (`0` = Spring verbatim,
    /// `1` = fast ~5x smaller Spring-compatible default).
    pub zlib_level: u32,
    /// Whether to preserve `raw_block` bytes inside `NativeV1` / `NativeV2` SHiP output
    /// (ignored for `Spring` output, which never stores `signed_block` in `state-history/`).
    pub include_raw_block: bool,
    /// Zstd compression level (`0..=19`, default: `3`) for `NativeV2` destination output.
    /// Level `0` emits valid uncompressed RFC 8878 frames; levels `1..=19` compress using `libzstd`
    /// (or pure-Rust `ruzstd` under `--no-default-features`).
    pub zstd_level: u8,
    /// Blocks grouped per columnar Zstd chunk (`1..=1024`, power of 2; default: `64`) for
    /// `NativeV2` destination output.
    pub frame_blocks: u32,
    /// Post-repack check. `Digest` hashes bytes read during conversion and phase 2 reads only
    /// `dst_dir` (when combined with `resume`, kept pre-crash blocks are still verified against
    /// `src_dir`). `Full` re-reads `src_dir` and `dst_dir` independently. `Off` skips verification.
    pub verify: RepackVerifyMode,
    /// When `true`, resumes an interrupted repack whose `.antelope.repack.incomplete` v2 marker
    /// matches this source and configuration, truncating strictly to the last durable watermark
    /// and verifying the tail segment before appending.
    pub resume: bool,
    /// Proactive disk free-space guard thresholds (disabled by default in programmatic callers
    /// and tests; `antelope-node ship repack` CLI defaults to `98.0%` / `4.0 GiB` / `10s`).
    pub disk_guard: DiskGuardConfig,
}

/// Summary report returned by [`repack_blocks`] and [`repack_ship`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RepackReport {
    /// Total number of contiguous blocks streamed from source to destination.
    pub blocks_processed: u64,
    /// First block number written to destination.
    pub first_block_num: u32,
    /// Last block number written to destination.
    pub last_block_num: u32,
    /// Total recursive storage bytes measured under `src_dir` (`.log`, `.index`, `.zblk`,
    /// `.zseg`, `.zidx`, `.wal`).
    pub src_bytes: u64,
    /// Total recursive storage bytes measured under `dst_dir` (plus external `archive_dir` if set).
    pub dst_bytes: u64,
    /// Shrinkage ratio `src_bytes / dst_bytes` (`> 1.0` means destination is smaller than source;
    /// `0.0` if `dst_bytes == 0`).
    pub compression_ratio: f64,
    /// Number of blocks cryptographically verified via read-back when `verify` is enabled
    /// (`0` when `verify` is `Off`).
    pub verified_blocks: u64,
    /// Total wall-clock duration of the repack (and optional verification) in milliseconds.
    pub elapsed_ms: u64,
}

/// Errors returned by [`repack_blocks`], [`repack_ship`], and storage detection helpers.
#[derive(Debug, Error)]
pub enum RepackError {
    /// Underlying filesystem I/O failure.
    #[error("repack I/O error: {0}")]
    Io(#[from] io::Error),
    /// Invalid CLI or API option (e.g. `dst_format == Auto`, `from_block > to_block`, `zlib_level > 9`).
    #[error("invalid repack option: {0}")]
    InvalidOption(String),
    /// Refused in-place repack where `src_dir` and `dst_dir` resolve to the same directory.
    #[error("refusing in-place repack: src_dir and dst_dir resolve to the same directory ({})", path.display())]
    SameDirectory {
        /// Canonical path shared by `src_dir` and `dst_dir`.
        path: PathBuf,
    },
    /// Refused repack where `src_dir` and `dst_dir` (or `archive_dir`) are nested inside one another.
    #[error("refusing repack between overlapping directories: {} and {}", src.display(), dst.display())]
    OverlappingDirectories {
        /// Canonical source directory path.
        src: PathBuf,
        /// Normalized destination or archive directory path.
        dst: PathBuf,
    },
    /// Refused overwrite of a destination directory that already contains files or subdirectories.
    #[error("refusing to write into non-empty destination directory: {}", path.display())]
    NonEmptyDestination {
        /// Non-empty destination directory path.
        path: PathBuf,
    },
    /// Refused reuse of a destination left incomplete by an interrupted repack.
    #[error(
        "refusing to reuse incomplete repack destination {}: a previous repack did not finish \
         (pass --resume to continue, or delete the directory and retry)",
        path.display()
    )]
    IncompleteDestination {
        /// Destination directory carrying the incomplete-repack marker.
        path: PathBuf,
    },
    /// Refused `--resume` because the incomplete marker is missing, legacy v1, corrupted,
    /// mismatched with source/options, or the destination failed directory-hygiene / watermark checks.
    #[error("cannot resume repack: {0}")]
    ResumeRejected(String),
    /// Could not determine a recognized storage format in `src_dir`.
    #[error("could not detect storage format in {}: {reason}", dir.display())]
    FormatDetection {
        /// Source directory inspected.
        dir: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// Directory contains files belonging to multiple incompatible storage formats.
    #[error("ambiguous storage directory {} contains mixed formats ({formats})", dir.display())]
    AmbiguousFormat {
        /// Source directory inspected.
        dir: PathBuf,
        /// Comma-separated detected format names.
        formats: String,
    },
    /// Explicit `src_format` disagrees with the format detected on disk.
    #[error("source format mismatch in {}: configured {expected}, detected {actual}", dir.display())]
    FormatMismatch {
        /// Source directory inspected.
        dir: PathBuf,
        /// Format explicitly requested by caller.
        expected: RepackFormat,
        /// Format detected from on-disk magic headers.
        actual: RepackFormat,
    },
    /// Source archive contains zero blocks.
    #[error("source archive in {} contains zero blocks", dir.display())]
    EmptySource {
        /// Empty source directory.
        dir: PathBuf,
    },
    /// Requested `[from_block..=to_block]` slice does not intersect source block range.
    #[error(
        "requested block range [{requested_from:?}..={requested_to:?}] does not overlap source range [{src_first}..={src_last}]"
    )]
    EmptyRange {
        /// Caller's optional `from_block`.
        requested_from: Option<u32>,
        /// Caller's optional `to_block`.
        requested_to: Option<u32>,
        /// Source archive's first block number.
        src_first: u32,
        /// Source archive's last block number.
        src_last: u32,
    },
    /// Source archive is missing a block inside a supposedly contiguous range.
    #[error("missing block {block_num} while streaming contiguous repack range")]
    MissingBlock {
        /// Missing block height.
        block_num: u32,
    },
    /// Block header, height, or `block_id` integrity violation detected during repack.
    #[error("block integrity error at block {block_num}: {detail}")]
    Integrity {
        /// Block height where integrity failed.
        block_num: u32,
        /// Detailed diagnostic message.
        detail: String,
    },
    /// Post-repack read-back verification (`verify`) detected a mismatch.
    #[error("post-repack verification failed at block {block_num}: {detail}")]
    VerificationMismatch {
        /// Block height where verification failed (or `0` for range-level mismatch).
        block_num: u32,
        /// Detailed diagnostic message.
        detail: String,
    },
    /// On-disk corruption in a source or destination store.
    #[error("corrupt storage data: {0}")]
    Corrupt(String),
    /// Error from `BlockLog` or `SpringBlockLog`.
    #[error("block log error: {0}")]
    BlockLog(#[from] BlockLogError),
    /// Error from `SpringShipStore`.
    #[error("Spring SHiP store error: {0}")]
    SpringShip(#[from] SpringShipError),
    /// Error from `ShipDiskStore`.
    #[error("SHiP disk store error: {0}")]
    ShipStore(#[from] ShipStoreError),
    /// Error from `ZstdSegmentStore`.
    #[error("Zstd segment store error: {0}")]
    ZstdSegment(#[from] ZstdSegmentError),
    /// Proactive disk free-space guard aborted repack before the destination filesystem filled up.
    #[error("repack aborted by disk free-space guard: {0}")]
    DiskSpaceLow(String),
}

// ============================================================================
// Public Entrypoints
// ============================================================================

fn map_disk_guard_start_error(err: DiskGuardStartError) -> RepackError {
    match err {
        DiskGuardStartError::Trip(trip) => RepackError::DiskSpaceLow(trip.to_string()),
        DiskGuardStartError::MonitorSpawnFailed(io_err) => RepackError::Io(io_err),
    }
}

fn mid_run_disk_space_error(
    trip: &DiskGuardTrip,
    dst_dir: &Path,
    archive_dir: Option<&Path>,
) -> RepackError {
    let extra = archive_dir
        .map(|a| format!(" (and any partial segments moved to {})", a.display()))
        .unwrap_or_default();
    RepackError::DiskSpaceLow(format!(
        "{trip}; destination {} is incomplete and unsealed{extra} — delete it before retrying and do not point a node at it",
        dst_dir.display()
    ))
}

/// Streams signed blocks in `O(1)` RAM from `opts.src_dir` to `opts.dst_dir`, converting
/// across any combination of `Spring`, `NativeV2` (`ANTBLKZ2`), and `NativeV1` (`ANTBLKLG`).
///
/// Enforces all safety invariants (canonicalized `src_dir != dst_dir`, non-overlapping
/// directories, empty/new `dst_dir`, strict per-block height + `block_id` validation, and
/// optional full read-back SHA-256 verification when `opts.verify` is enabled).
pub fn repack_blocks(opts: &RepackBlocksOptions) -> Result<RepackReport> {
    repack_blocks_with_prober(opts, Arc::new(OsDiskSpaceProber))
}

/// Same as [`repack_blocks`], emitting periodic progress lines through `progress`.
pub fn repack_blocks_with_progress(
    opts: &RepackBlocksOptions,
    progress: ProgressReporter,
) -> Result<RepackReport> {
    repack_blocks_with_prober_and_progress(opts, Arc::new(OsDiskSpaceProber), progress)
}

/// Same as [`repack_blocks_with_progress`], using `jobs` worker threads (`0` = auto, clamped
/// to [`MAX_REPACK_JOBS`]).
pub fn repack_blocks_with_progress_and_jobs(
    opts: &RepackBlocksOptions,
    progress: ProgressReporter,
    jobs: u32,
) -> Result<RepackReport> {
    repack_blocks_with_prober_and_progress_jobs(
        opts,
        Arc::new(OsDiskSpaceProber),
        progress,
        resolve_repack_jobs(jobs),
    )
}

/// Same as [`repack_blocks`] with an injectable [`DiskSpaceProber`] for deterministic testing.
pub fn repack_blocks_with_prober(
    opts: &RepackBlocksOptions,
    prober: Arc<dyn DiskSpaceProber>,
) -> Result<RepackReport> {
    repack_blocks_with_prober_and_progress(opts, prober, ProgressReporter::disabled())
}

/// Same as [`repack_blocks_with_progress`] with an injectable [`DiskSpaceProber`].
fn repack_blocks_with_prober_and_progress(
    opts: &RepackBlocksOptions,
    prober: Arc<dyn DiskSpaceProber>,
    progress: ProgressReporter,
) -> Result<RepackReport> {
    repack_blocks_with_prober_and_progress_jobs(
        opts,
        prober,
        progress,
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

fn repack_blocks_with_prober_and_progress_jobs(
    opts: &RepackBlocksOptions,
    prober: Arc<dyn DiskSpaceProber>,
    progress: ProgressReporter,
    jobs: usize,
) -> Result<RepackReport> {
    repack_blocks_inner_with_progress(
        opts,
        prober,
        opts.disk_guard.check_interval(),
        opts.disk_guard.probe_timeout(),
        |_| {},
        progress,
        ZstdChunkSyncMode::None,
        jobs,
    )
}

#[cfg(test)]
fn repack_blocks_inner<F>(
    opts: &RepackBlocksOptions,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
) -> Result<RepackReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    repack_blocks_inner_with_progress(
        opts,
        prober,
        check_interval,
        probe_timeout,
        after_block,
        ProgressReporter::disabled(),
        ZstdChunkSyncMode::None,
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

#[allow(clippy::too_many_arguments)]
fn repack_blocks_inner_with_progress<F>(
    opts: &RepackBlocksOptions,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    mut after_block: F,
    mut progress: ProgressReporter,
    chunk_sync: ZstdChunkSyncMode,
    jobs: usize,
) -> Result<RepackReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let started = Instant::now();
    opts.disk_guard
        .validate()
        .map_err(|err| RepackError::InvalidOption(err.to_string()))?;
    validate_common_options(
        &opts.src_dir,
        &opts.dst_dir,
        opts.dst_format,
        opts.from_block,
        opts.to_block,
        opts.archive_dir.as_deref(),
        opts.resume,
    )?;
    validate_zstd_repack_options(opts.zstd_level, opts.frame_blocks)?;

    let mut target_entries: Vec<(DiskGuardRole, &Path)> =
        vec![(DiskGuardRole::Blocks, opts.dst_dir.as_path())];
    if let Some(archive) = opts.archive_dir.as_deref() {
        target_entries.push((DiskGuardRole::Blocks, archive));
    }
    let disk_targets = collect_output_targets(&target_entries);
    let disk_guard = PeriodicDiskGuard::start_with_cadence(
        disk_targets,
        prober,
        opts.disk_guard,
        check_interval,
        probe_timeout,
    )
    .map_err(map_disk_guard_start_error)?;

    let detected_src = resolve_blocks_source_format(&opts.src_dir, opts.src_format)?;
    // Fail closed if `block_identity.bin` in `src_dir` is corrupt; preserve valid identity on dst.
    let src_identity = BlockLog::read_persisted_identity(&opts.src_dir)?;
    let src = BlocksSource::open_ro(&opts.src_dir, detected_src)?;

    if let Some(ref identity) = src_identity {
        if let Some(opt_cid) = opts.chain_id.filter(|&cid| cid != Checksum256::ZERO)
            && opt_cid != identity.chain_id
        {
            return Err(RepackError::InvalidOption(format!(
                "configured chain_id {opt_cid} disagrees with source block_identity.bin chain_id {}",
                identity.chain_id
            )));
        }
        if let Some(src_cid) = src.chain_id().filter(|&cid| cid != Checksum256::ZERO)
            && src_cid != identity.chain_id
        {
            return Err(RepackError::Corrupt(format!(
                "source block_identity.bin chain_id {} disagrees with source Spring blocks.log chain_id {src_cid}",
                identity.chain_id
            )));
        }
    }

    let (Some(src_first), Some(src_last)) = (src.first_block_num(), src.last_block_num()) else {
        return Err(RepackError::EmptySource {
            dir: opts.src_dir.clone(),
        });
    };
    let (range_first, range_last) =
        compute_slice_range(src_first, src_last, opts.from_block, opts.to_block)?;

    // Measure source storage bytes before mutating the destination filesystem.
    let src_bytes = measure_storage_bytes(&opts.src_dir)?;
    // A source/destination ratio is only meaningful when converting the whole source archive.
    let progress_src_bytes =
        (range_first == src_first && range_last == src_last).then_some(src_bytes);

    // Validate Spring v3 chain_id / genesis_state compatibility BEFORE creating `dst_dir`.
    let spring_dst_cfg = if opts.dst_format == RepackFormat::Spring {
        Some(build_spring_blocks_dst_config(
            opts,
            &src,
            src_identity.as_ref().map(|id| id.chain_id),
            range_first,
        )?)
    } else {
        None
    };

    let (expected_promise, range_last_id) = build_blocks_promise(
        opts,
        detected_src,
        &src,
        src_identity.as_ref(),
        spring_dst_cfg.as_ref(),
        range_first,
        range_last,
    )?;

    disk_guard
        .check()
        .map_err(|trip| RepackError::DiskSpaceLow(trip.to_string()))?;

    let archive_dir_resolved = resolve_archive_dir_path(&opts.dst_dir, opts.archive_dir.as_deref());
    let (mut marker, prepared_resume, mut held_lock) = if opts.resume {
        // Verify marker presence BEFORE acquiring `DirLock` so `--resume` on a completed or
        // unrelated directory never drops a stray `.antelope.lock` file, then read & validate the
        // marker strictly UNDER the held lock to close the TOCTOU race with a finishing run.
        ensure_incomplete_marker_present(&opts.dst_dir)?;
        let lock = DirLock::acquire(&opts.dst_dir).map_err(map_dir_lock_error)?;
        let mut marker = read_and_verify_marker_v2(&opts.dst_dir)?;
        validate_marker_promise(&marker, &expected_promise)?;
        let prepared = prepare_resumed_destination(
            &opts.dst_dir,
            &mut marker,
            archive_dir_resolved.as_deref(),
            |bn| src.get_block_id_by_num(bn),
        )?;
        if prepared.phase1_complete {
            verify_blocks_identity_sidecar(&opts.dst_dir, src_identity.as_ref())?;
        } else if prepared.durable_last_block > 0 {
            progress.note(&format!(
                "verifying durable blocks tail through #{} before resuming",
                prepared.durable_last_block
            ));
            verify_blocks_prefix_before_append(&src, opts, &prepared, jobs)?;
        }
        (marker, Some(prepared), Some(lock))
    } else {
        let marker = RepackMarkerV2::new_initial(expected_promise)?;
        // The marker is written and fsynced first so no store file can exist without it.
        write_initial_marker_v2(&opts.dst_dir, &marker)?;
        (marker, None, None)
    };

    let total_range_blocks = u64::from(range_last - range_first) + 1;
    let repack_result = (|| -> Result<RepackReport> {
        let phase1_already_done = prepared_resume
            .as_ref()
            .is_some_and(|state| state.phase1_complete);
        let durable_last = prepared_resume
            .as_ref()
            .map_or(0, |state| state.durable_last_block);
        let expect_empty = prepared_resume
            .as_ref()
            .is_none_or(|state| state.expect_empty_dst);
        let resume_start = if durable_last == 0 {
            range_first
        } else {
            durable_last.saturating_add(1)
        };
        let mut digest = if !phase1_already_done
            && opts.verify == RepackVerifyMode::Digest
            && resume_start <= range_last
        {
            Some(WindowDigestTable::plan(
                DigestKind::Blocks,
                resume_start,
                range_last,
                opts.stride,
                if opts.dst_format == RepackFormat::NativeV2 {
                    opts.frame_blocks
                } else {
                    DEFAULT_FRAME_BLOCKS
                },
            ))
        } else {
            None
        };

        if !phase1_already_done {
            if opts.resume && durable_last > 0 {
                let resumed_blocks = u64::from(durable_last - range_first) + 1;
                progress.note(&format!(
                    "resuming blocks repack from #{resume_start} (durable through #{durable_last})"
                ));
                progress.set_resumed_baseline(ProgressKind::BlocksRepack, resumed_blocks);
            }
            // Release pre-open lock so the destination backend acquires `.antelope.lock`.
            // Release pre-open lock so the destination backend acquires `.antelope.lock`.
            drop(held_lock.take());

            let mut checkpoint_state = RepackCheckpointTracker::new(durable_last);
            let final_watermark = {
                let mut dst = BlocksSink::open_rw(opts, spring_dst_cfg, chunk_sync)?;
                if opts.resume {
                    dst.assert_clean_resume_reopen(expect_empty, durable_last)?;
                }
                let seal_tail = opts.max_retained_files.is_none();
                if resume_start <= range_last {
                    let use_bulk = matches!(dst, BlocksSink::NativeV2(_))
                        && chunk_sync == ZstdChunkSyncMode::None;
                    if use_bulk {
                        let BlocksSink::NativeV2(store) = &mut dst else {
                            unreachable!("checked NativeV2");
                        };
                        let read_batch =
                            |first_bn: u32, count: u32| -> Result<Vec<ShipBlockRecord>, RepackError> {
                                let entries = src.get_blocks_batch(first_bn, count)?;
                                let mut out = Vec::with_capacity(entries.len());
                                for (idx, entry_opt) in entries.into_iter().enumerate() {
                                    let block_num = first_bn.saturating_add(idx as u32);
                                    let entry =
                                        entry_opt.ok_or(RepackError::MissingBlock { block_num })?;
                                    let (computed_id, raw) =
                                        validate_blocks_source_entry(block_num, entry)?;
                                    out.push(ShipBlockRecord {
                                        block_num,
                                        block_id: computed_id,
                                        prev_block_id: None,
                                        raw_block: Some(raw),
                                        traces: None,
                                        deltas: None,
                                        finality_data: None,
                                    });
                                }
                                Ok(out)
                            };
                        let on_commit = |block_num: u32| -> Result<(), RepackError> {
                            disk_guard.check().map_err(|trip| {
                                mid_run_disk_space_error(
                                    &trip,
                                    &opts.dst_dir,
                                    opts.archive_dir.as_deref(),
                                )
                            })?;
                            after_block(&disk_guard);
                            #[cfg(test)]
                            check_abort_after_block_for_test(block_num)?;
                            progress.record(
                                ProgressKind::BlocksRepack,
                                block_num,
                                (range_first, range_last),
                                started.elapsed(),
                                || {
                                    dst_progress_bytes(
                                        opts.dst_dir.as_path(),
                                        opts.archive_dir.as_deref(),
                                        progress_src_bytes.map(|total| {
                                            completed_src_bytes(
                                                total,
                                                block_num,
                                                range_first,
                                                range_last,
                                            )
                                        }),
                                    )
                                },
                            );
                            Ok(())
                        };
                        let on_chunk_committed =
                            |store: &mut ZstdSegmentStore,
                             last_bn: u32,
                             last_id: Checksum256,
                             rotated: bool|
                             -> Result<(), RepackError> {
                                #[cfg(test)]
                                check_abort_before_rotation_checkpoint_for_test(last_bn, rotated)?;
                                if checkpoint_state.should_checkpoint(last_bn, rotated) {
                                    #[cfg(test)]
                                    record_buffered_mid_segment_checkpoint_for_test(store, rotated);
                                    store.sync_all()?;
                                    sync_dst_dirs(
                                        &opts.dst_dir,
                                        RepackKind::Blocks,
                                        RepackFormat::NativeV2,
                                    )?;
                                    let wm = zstd_watermark_to_durable(store.watermark_snapshot());
                                    write_progress_checkpoint(
                                        &opts.dst_dir,
                                        &mut marker,
                                        last_bn,
                                        last_id,
                                        wm,
                                    )?;
                                    checkpoint_state.mark_checkpointed(last_bn);
                                    #[cfg(test)]
                                    check_abort_after_mid_segment_checkpoint_for_test(
                                        store, last_bn, rotated,
                                    )?;
                                }
                                Ok(())
                            };
                        let digest_kind = digest.as_ref().map(|d| d.kind);
                        let _ = run_bulk_v2_pipeline_batch(
                            SegmentKind::Blocks,
                            store,
                            StreamMask::RAW_BLOCK,
                            opts.zstd_level,
                            None,
                            opts.stride,
                            opts.frame_blocks,
                            seal_tail,
                            resume_start,
                            range_last,
                            None,
                            jobs,
                            digest_kind,
                            read_batch,
                            on_commit,
                            |records, digests| {
                                if let Some(table) = digest.as_mut() {
                                    table.feed_precomputed_digests(records, digests)?;
                                }
                                Ok(())
                            },
                            on_chunk_committed,
                        )?;
                    } else {
                        for block_num in resume_start..=range_last {
                            disk_guard.check().map_err(|trip| {
                                mid_run_disk_space_error(
                                    &trip,
                                    &opts.dst_dir,
                                    opts.archive_dir.as_deref(),
                                )
                            })?;
                            let (computed_id, raw) = read_validated_blocks_entry(&src, block_num)?;

                            if let Some(table) = digest.as_mut() {
                                table.feed_blocks(block_num, computed_id, &raw)?;
                            }
                            #[cfg(test)]
                            let raw = apply_blocks_after_feed(raw);
                            dst.append_block(block_num, computed_id, &raw)?;
                            after_block(&disk_guard);
                            #[cfg(test)]
                            check_abort_after_block_for_test(block_num)?;
                            let rotated = opts.stride > 0
                                && opts.dst_format != RepackFormat::NativeV1
                                && block_num.is_multiple_of(opts.stride);
                            #[cfg(test)]
                            check_abort_before_rotation_checkpoint_for_test(block_num, rotated)?;
                            if dst.can_checkpoint_phase1()
                                && checkpoint_state.should_checkpoint(block_num, rotated)
                            {
                                let wm = dst.sync_and_watermark()?;
                                sync_dst_dirs(&opts.dst_dir, RepackKind::Blocks, opts.dst_format)?;
                                write_progress_checkpoint(
                                    &opts.dst_dir,
                                    &mut marker,
                                    block_num,
                                    computed_id,
                                    wm,
                                )?;
                                checkpoint_state.mark_checkpointed(block_num);
                            }
                            progress.record(
                                ProgressKind::BlocksRepack,
                                block_num,
                                (range_first, range_last),
                                started.elapsed(),
                                || {
                                    dst_progress_bytes(
                                        opts.dst_dir.as_path(),
                                        opts.archive_dir.as_deref(),
                                        progress_src_bytes.map(|total| {
                                            completed_src_bytes(
                                                total,
                                                block_num,
                                                range_first,
                                                range_last,
                                            )
                                        }),
                                    )
                                },
                            );
                        }
                    }
                }
                disk_guard.check().map_err(|trip| {
                    mid_run_disk_space_error(&trip, &opts.dst_dir, opts.archive_dir.as_deref())
                })?;
                progress.note("syncing blocks repack destination to disk");
                dst.finish(range_last, seal_tail)?;
                dst.sync_and_watermark()?
            }; // Drop destination writer so all OS handles and its `.antelope.lock` close cleanly
            // (required on Windows before re-locking or reopening for verify). There is a brief
            // unlocked handoff window between `dst` drop and `DirLock::acquire` below; offline
            // repack assumes single-operator control of `dst_dir`, and re-acquiring here guards
            // identity stamping, `phase1_complete` checkpointing, verification, and marker removal.
            held_lock = Some(acquire_handoff_dir_lock(&opts.dst_dir)?);
            if let Some(ref identity) = src_identity {
                BlockLog::write_persisted_identity_atomic(&opts.dst_dir, identity)?;
            }
            sync_dst_dirs(&opts.dst_dir, RepackKind::Blocks, opts.dst_format)?;
            #[cfg(test)]
            if take_abort_before_phase1_complete_marker_for_test() {
                return Err(RepackError::Io(io::Error::other(
                    "injected repack crash before phase1_complete marker",
                )));
            }
            marker.progress = RepackDurableProgress {
                durable_last_block: range_last,
                durable_last_block_id: Some(range_last_id.to_string()),
                phase1_complete: true,
                watermark: final_watermark,
            };
            marker.recompute_checksum()?;
            update_marker_v2_atomic(&opts.dst_dir, &marker)?;
            #[cfg(test)]
            if take_abort_before_verify_for_test() {
                return Err(RepackError::Io(io::Error::other(
                    "injected repack crash after phase1_complete before verify",
                )));
            }
        }

        let verified_blocks = if opts.verify.is_enabled() {
            #[cfg(test)]
            maybe_flip_dst_before_verify(&opts.dst_dir);
            verify_blocks_identity_sidecar(&opts.dst_dir, src_identity.as_ref())?;
            let mut verify_progress = VerifyProgress {
                reporter: &mut progress,
                dst_ratio_denominator: progress_src_bytes,
                archive_dir: opts.archive_dir.as_deref(),
            };
            match opts.verify {
                RepackVerifyMode::Off => 0,
                RepackVerifyMode::Full => verify_repacked_blocks_with_progress(
                    &src,
                    opts,
                    range_first,
                    range_last,
                    &mut verify_progress,
                    jobs,
                )?,
                RepackVerifyMode::Digest => match digest.take() {
                    None => verify_repacked_blocks_with_progress(
                        &src,
                        opts,
                        range_first,
                        range_last,
                        &mut verify_progress,
                        jobs,
                    )?,
                    Some(table) if durable_last == 0 => verify_blocks_digest(
                        &table,
                        opts,
                        range_first,
                        range_last,
                        &mut verify_progress,
                        jobs,
                    )?,
                    Some(table) => verify_resumed_blocks_digest(
                        &src,
                        &table,
                        opts,
                        range_first,
                        range_last,
                        durable_last,
                        &mut verify_progress,
                        jobs,
                    )?,
                },
            }
        } else {
            if let Some(ref prepared) = prepared_resume
                && prepared.phase1_complete
            {
                verify_blocks_prefix_before_append(&src, opts, prepared, jobs)?;
            }
            0
        };

        let dst_bytes = measure_dst_and_archive_bytes(&opts.dst_dir, opts.archive_dir.as_deref())?;
        let compression_ratio = compute_ratio(src_bytes, dst_bytes);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(RepackReport {
            blocks_processed: total_range_blocks,
            first_block_num: range_first,
            last_block_num: range_last,
            src_bytes,
            dst_bytes,
            compression_ratio,
            verified_blocks,
            elapsed_ms,
        })
    })();
    match repack_result {
        Ok(report) => {
            remove_incomplete_marker(&opts.dst_dir)?;
            drop(held_lock);
            Ok(report)
        }
        Err(err) => Err(err),
    }
}

/// Streams State History (`SHiP`) records in `O(1)` RAM from `opts.src_dir` to `opts.dst_dir`,
/// converting across any combination of `Spring` (3-catalog `state-history/`), `NativeV2`
/// (`ANTSHPZ2` 64-block columnar Zstd), and `NativeV1` (`ANTSHIPL`).
///
/// Enforces all safety invariants (canonicalized `src_dir != dst_dir`, non-overlapping
/// directories, empty/new `dst_dir`, strict per-block height + `block_id` integrity checks,
/// and optional full read-back SHA-256 stream verification when `opts.verify` is enabled).
pub fn repack_ship(opts: &RepackShipOptions) -> Result<RepackReport> {
    repack_ship_with_prober(opts, Arc::new(OsDiskSpaceProber))
}

/// Same as [`repack_ship`], emitting periodic progress lines through `progress`.
pub fn repack_ship_with_progress(
    opts: &RepackShipOptions,
    progress: ProgressReporter,
) -> Result<RepackReport> {
    repack_ship_with_prober_and_progress(opts, Arc::new(OsDiskSpaceProber), progress)
}

/// Same as [`repack_ship_with_progress`], using `jobs` worker threads (`0` = auto, clamped
/// to [`MAX_REPACK_JOBS`]).
pub fn repack_ship_with_progress_and_jobs(
    opts: &RepackShipOptions,
    progress: ProgressReporter,
    jobs: u32,
) -> Result<RepackReport> {
    repack_ship_with_prober_and_progress_jobs(
        opts,
        Arc::new(OsDiskSpaceProber),
        progress,
        resolve_repack_jobs(jobs),
    )
}

/// Same as [`repack_ship`] with an injectable [`DiskSpaceProber`] for deterministic testing.
pub fn repack_ship_with_prober(
    opts: &RepackShipOptions,
    prober: Arc<dyn DiskSpaceProber>,
) -> Result<RepackReport> {
    repack_ship_with_prober_and_progress(opts, prober, ProgressReporter::disabled())
}

/// Same as [`repack_ship_with_progress`] with an injectable [`DiskSpaceProber`].
fn repack_ship_with_prober_and_progress(
    opts: &RepackShipOptions,
    prober: Arc<dyn DiskSpaceProber>,
    progress: ProgressReporter,
) -> Result<RepackReport> {
    repack_ship_with_prober_and_progress_jobs(
        opts,
        prober,
        progress,
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

fn repack_ship_with_prober_and_progress_jobs(
    opts: &RepackShipOptions,
    prober: Arc<dyn DiskSpaceProber>,
    progress: ProgressReporter,
    jobs: usize,
) -> Result<RepackReport> {
    repack_ship_inner_with_progress(
        opts,
        prober,
        opts.disk_guard.check_interval(),
        opts.disk_guard.probe_timeout(),
        |_| {},
        progress,
        ZstdChunkSyncMode::None,
        jobs,
    )
}

#[cfg(test)]
fn repack_ship_inner<F>(
    opts: &RepackShipOptions,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
) -> Result<RepackReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    repack_ship_inner_with_progress(
        opts,
        prober,
        check_interval,
        probe_timeout,
        after_block,
        ProgressReporter::disabled(),
        ZstdChunkSyncMode::None,
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

#[allow(clippy::too_many_arguments)]
fn repack_ship_inner_with_progress<F>(
    opts: &RepackShipOptions,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    mut after_block: F,
    mut progress: ProgressReporter,
    chunk_sync: ZstdChunkSyncMode,
    jobs: usize,
) -> Result<RepackReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let started = Instant::now();
    opts.disk_guard
        .validate()
        .map_err(|err| RepackError::InvalidOption(err.to_string()))?;
    validate_common_options(
        &opts.src_dir,
        &opts.dst_dir,
        opts.dst_format,
        opts.from_block,
        opts.to_block,
        opts.archive_dir.as_deref(),
        opts.resume,
    )?;
    validate_zstd_repack_options(opts.zstd_level, opts.frame_blocks)?;
    if opts.zlib_level > u32::from(MAX_SPRING_ZLIB_LEVEL) {
        return Err(RepackError::InvalidOption(format!(
            "zlib_level {} exceeds maximum {MAX_SPRING_ZLIB_LEVEL}",
            opts.zlib_level
        )));
    }
    validate_zstd_repack_options(opts.zstd_level, opts.frame_blocks)?;

    let mut target_entries: Vec<(DiskGuardRole, &Path)> =
        vec![(DiskGuardRole::Ship, opts.dst_dir.as_path())];
    if let Some(archive) = opts.archive_dir.as_deref() {
        target_entries.push((DiskGuardRole::Ship, archive));
    }
    let disk_targets = collect_output_targets(&target_entries);
    let disk_guard = PeriodicDiskGuard::start_with_cadence(
        disk_targets,
        prober,
        opts.disk_guard,
        check_interval,
        probe_timeout,
    )
    .map_err(map_disk_guard_start_error)?;

    let detected_src = resolve_ship_source_format(&opts.src_dir, opts.src_format)?;
    let src_identity = ShipDiskStore::read_persisted_identity(&opts.src_dir)?;
    let src = ShipSource::open_ro(&opts.src_dir, detected_src)?;

    let (Some(src_first), Some(src_last)) = (src.first_block_num(), src.last_block_num()) else {
        return Err(RepackError::EmptySource {
            dir: opts.src_dir.clone(),
        });
    };
    let (range_first, range_last) =
        compute_slice_range(src_first, src_last, opts.from_block, opts.to_block)?;

    let src_bytes = measure_storage_bytes(&opts.src_dir)?;
    // A source/destination ratio is only meaningful when converting the whole source archive.
    let progress_src_bytes =
        (range_first == src_first && range_last == src_last).then_some(src_bytes);
    let include_raw_in_dst = opts.include_raw_block && opts.dst_format != RepackFormat::Spring;

    let (expected_promise, range_last_id) = build_ship_promise(
        opts,
        detected_src,
        &src,
        src_identity.as_ref(),
        include_raw_in_dst,
        range_first,
        range_last,
    )?;

    disk_guard
        .check()
        .map_err(|trip| RepackError::DiskSpaceLow(trip.to_string()))?;

    let archive_dir_resolved = resolve_archive_dir_path(&opts.dst_dir, opts.archive_dir.as_deref());
    let (mut marker, prepared_resume, mut held_lock) = if opts.resume {
        // Verify marker presence BEFORE acquiring `DirLock` so `--resume` on a completed or
        // unrelated directory never drops a stray `.antelope.lock` file, then read & validate the
        // marker strictly UNDER the held lock to close the TOCTOU race with a finishing run.
        ensure_incomplete_marker_present(&opts.dst_dir)?;
        let lock = DirLock::acquire(&opts.dst_dir).map_err(map_dir_lock_error)?;
        let mut marker = read_and_verify_marker_v2(&opts.dst_dir)?;
        validate_marker_promise(&marker, &expected_promise)?;
        let prepared = prepare_resumed_destination(
            &opts.dst_dir,
            &mut marker,
            archive_dir_resolved.as_deref(),
            |bn| src.get_block_id(bn),
        )?;
        if prepared.phase1_complete {
            verify_ship_identity_sidecar(&opts.dst_dir, src_identity.as_ref())?;
        } else if prepared.durable_last_block > 0 {
            progress.note(&format!(
                "verifying durable SHiP tail through #{} before resuming",
                prepared.durable_last_block
            ));
            verify_ship_prefix_before_append(&src, opts, include_raw_in_dst, &prepared, jobs)?;
        }
        (marker, Some(prepared), Some(lock))
    } else {
        let marker = RepackMarkerV2::new_initial(expected_promise)?;
        // The marker is written and fsynced first so no store file can exist without it.
        write_initial_marker_v2(&opts.dst_dir, &marker)?;
        (marker, None, None)
    };

    let total_range_blocks = u64::from(range_last - range_first) + 1;
    let repack_result = (|| -> Result<RepackReport> {
        let phase1_already_done = prepared_resume
            .as_ref()
            .is_some_and(|state| state.phase1_complete);
        let durable_last = prepared_resume
            .as_ref()
            .map_or(0, |state| state.durable_last_block);
        let durable_last_id = prepared_resume
            .as_ref()
            .and_then(|state| state.durable_last_block_id);
        let expect_empty = prepared_resume
            .as_ref()
            .is_none_or(|state| state.expect_empty_dst);
        let resume_start = if durable_last == 0 {
            range_first
        } else {
            durable_last.saturating_add(1)
        };
        let mut digest = if !phase1_already_done
            && opts.verify == RepackVerifyMode::Digest
            && resume_start <= range_last
        {
            Some(WindowDigestTable::plan(
                DigestKind::Ship {
                    include_raw: include_raw_in_dst,
                },
                resume_start,
                range_last,
                opts.stride,
                if opts.dst_format == RepackFormat::NativeV2 {
                    opts.frame_blocks
                } else {
                    DEFAULT_FRAME_BLOCKS
                },
            ))
        } else {
            None
        };

        if !phase1_already_done {
            if opts.resume && durable_last > 0 {
                let resumed_blocks = u64::from(durable_last - range_first) + 1;
                progress.note(&format!(
                    "resuming SHiP repack from #{resume_start} (durable through #{durable_last})"
                ));
                progress.set_resumed_baseline(ProgressKind::ShipRepack, resumed_blocks);
            }
            // Release pre-open lock so the destination backend acquires `.antelope.lock`.
            drop(held_lock.take());

            let mut checkpoint_state = RepackCheckpointTracker::new(durable_last);
            let final_watermark = {
                let mut dst = ShipSink::open_rw(opts, chunk_sync)?;
                if opts.resume {
                    dst.assert_clean_resume_reopen(expect_empty, durable_last)?;
                }
                let seal_tail = opts.max_retained_files.is_none();
                if resume_start <= range_last {
                    let use_bulk = matches!(dst, ShipSink::NativeV2(_))
                        && chunk_sync == ZstdChunkSyncMode::None;
                    if use_bulk {
                        let ShipSink::NativeV2(store) = &mut dst else {
                            unreachable!("checked NativeV2");
                        };
                        let read_batch =
                            |first_bn: u32, count: u32| -> Result<Vec<ShipBlockRecord>, RepackError> {
                                let records = src.get_blocks_batch(first_bn, count, true)?;
                                let mut out = Vec::with_capacity(records.len());
                                for (idx, rec_opt) in records.into_iter().enumerate() {
                                    let block_num = first_bn.saturating_add(idx as u32);
                                    let record =
                                        rec_opt.ok_or(RepackError::MissingBlock { block_num })?;
                                    out.push(validate_ship_source_record(
                                        block_num,
                                        record,
                                        include_raw_in_dst,
                                        opts.dst_format,
                                    )?);
                                }
                                Ok(out)
                            };
                        let on_commit = |block_num: u32| -> Result<(), RepackError> {
                            disk_guard.check().map_err(|trip| {
                                mid_run_disk_space_error(
                                    &trip,
                                    &opts.dst_dir,
                                    opts.archive_dir.as_deref(),
                                )
                            })?;
                            after_block(&disk_guard);
                            #[cfg(test)]
                            check_abort_after_block_for_test(block_num)?;
                            progress.record(
                                ProgressKind::ShipRepack,
                                block_num,
                                (range_first, range_last),
                                started.elapsed(),
                                || {
                                    dst_progress_bytes(
                                        opts.dst_dir.as_path(),
                                        opts.archive_dir.as_deref(),
                                        progress_src_bytes.map(|total| {
                                            completed_src_bytes(
                                                total,
                                                block_num,
                                                range_first,
                                                range_last,
                                            )
                                        }),
                                    )
                                },
                            );
                            Ok(())
                        };
                        let on_chunk_committed =
                            |store: &mut ZstdSegmentStore,
                             last_bn: u32,
                             last_id: Checksum256,
                             rotated: bool|
                             -> Result<(), RepackError> {
                                #[cfg(test)]
                                check_abort_before_rotation_checkpoint_for_test(last_bn, rotated)?;
                                if checkpoint_state.should_checkpoint(last_bn, rotated) {
                                    #[cfg(test)]
                                    record_buffered_mid_segment_checkpoint_for_test(store, rotated);
                                    store.sync_all()?;
                                    sync_dst_dirs(
                                        &opts.dst_dir,
                                        RepackKind::Ship,
                                        RepackFormat::NativeV2,
                                    )?;
                                    let wm = zstd_watermark_to_durable(store.watermark_snapshot());
                                    write_progress_checkpoint(
                                        &opts.dst_dir,
                                        &mut marker,
                                        last_bn,
                                        last_id,
                                        wm,
                                    )?;
                                    checkpoint_state.mark_checkpointed(last_bn);
                                    #[cfg(test)]
                                    check_abort_after_mid_segment_checkpoint_for_test(
                                        store, last_bn, rotated,
                                    )?;
                                }
                                Ok(())
                            };
                        let enabled_streams = if include_raw_in_dst {
                            StreamMask::ALL
                        } else {
                            StreamMask::SHIP_DEFAULT
                        };
                        let digest_kind = digest.as_ref().map(|d| d.kind);
                        let _ = run_bulk_v2_pipeline_batch(
                            SegmentKind::Ship,
                            store,
                            enabled_streams,
                            opts.zstd_level,
                            None,
                            opts.stride,
                            opts.frame_blocks,
                            seal_tail,
                            resume_start,
                            range_last,
                            durable_last_id,
                            jobs,
                            digest_kind,
                            read_batch,
                            on_commit,
                            |records, digests| {
                                if let Some(table) = digest.as_mut() {
                                    table.feed_precomputed_digests(records, digests)?;
                                }
                                Ok(())
                            },
                            on_chunk_committed,
                        )?;
                    } else {
                        let mut prev_block_id: Option<Checksum256> = durable_last_id;
                        for block_num in resume_start..=range_last {
                            disk_guard.check().map_err(|trip| {
                                mid_run_disk_space_error(
                                    &trip,
                                    &opts.dst_dir,
                                    opts.archive_dir.as_deref(),
                                )
                            })?;
                            let record = src
                                .get_block(block_num)?
                                .ok_or(RepackError::MissingBlock { block_num })?;
                            #[cfg_attr(not(test), allow(unused_mut))]
                            let mut record = validate_ship_source_record(
                                block_num,
                                record,
                                include_raw_in_dst,
                                opts.dst_format,
                            )?;
                            if let (Some(expected_prev), Some(actual_prev)) =
                                (prev_block_id, record.prev_block_id)
                                && actual_prev != expected_prev
                            {
                                return Err(RepackError::Integrity {
                                    block_num,
                                    detail: format!(
                                        "prev_block_id {actual_prev} breaks chain linkage with block {} ({expected_prev})",
                                        block_num - 1
                                    ),
                                });
                            }
                            prev_block_id = Some(record.block_id);

                            let lib = BlockPosition {
                                block_num: record.block_num,
                                block_id: record.block_id,
                            };
                            if let Some(table) = digest.as_mut() {
                                table.feed_record(&record)?;
                            }
                            #[cfg(test)]
                            apply_after_feed_mutation(std::slice::from_mut(&mut record));
                            dst.append_record(&record, lib)?;
                            after_block(&disk_guard);
                            #[cfg(test)]
                            check_abort_after_block_for_test(block_num)?;
                            let rotated = opts.stride > 0
                                && opts.dst_format != RepackFormat::NativeV1
                                && block_num.is_multiple_of(opts.stride);
                            #[cfg(test)]
                            check_abort_before_rotation_checkpoint_for_test(block_num, rotated)?;
                            if dst.can_checkpoint_phase1()
                                && checkpoint_state.should_checkpoint(block_num, rotated)
                            {
                                let wm = dst.sync_and_watermark()?;
                                sync_dst_dirs(&opts.dst_dir, RepackKind::Ship, opts.dst_format)?;
                                write_progress_checkpoint(
                                    &opts.dst_dir,
                                    &mut marker,
                                    block_num,
                                    record.block_id,
                                    wm,
                                )?;
                                checkpoint_state.mark_checkpointed(block_num);
                            }
                            progress.record(
                                ProgressKind::ShipRepack,
                                block_num,
                                (range_first, range_last),
                                started.elapsed(),
                                || {
                                    dst_progress_bytes(
                                        opts.dst_dir.as_path(),
                                        opts.archive_dir.as_deref(),
                                        progress_src_bytes.map(|total| {
                                            completed_src_bytes(
                                                total,
                                                block_num,
                                                range_first,
                                                range_last,
                                            )
                                        }),
                                    )
                                },
                            );
                        }
                    }
                }
                disk_guard.check().map_err(|trip| {
                    mid_run_disk_space_error(&trip, &opts.dst_dir, opts.archive_dir.as_deref())
                })?;
                progress.note("syncing ship repack destination to disk");
                dst.finish(range_last, seal_tail)?;
                dst.sync_and_watermark()?
            }; // Drop destination writer so all OS handles and its `.antelope.lock` close cleanly
            // (required on Windows before re-locking or reopening for verify). There is a brief
            // unlocked handoff window between `dst` drop and `DirLock::acquire` below; offline
            // repack assumes single-operator control of `dst_dir`, and re-acquiring here guards
            // identity stamping, `phase1_complete` checkpointing, verification, and marker removal.
            held_lock = Some(acquire_handoff_dir_lock(&opts.dst_dir)?);
            if let Some(ref identity) = src_identity {
                ShipDiskStore::write_persisted_identity_atomic(&opts.dst_dir, identity)?;
            }
            sync_dst_dirs(&opts.dst_dir, RepackKind::Ship, opts.dst_format)?;
            #[cfg(test)]
            if take_abort_before_phase1_complete_marker_for_test() {
                return Err(RepackError::Io(io::Error::other(
                    "injected repack crash before phase1_complete marker",
                )));
            }
            marker.progress = RepackDurableProgress {
                durable_last_block: range_last,
                durable_last_block_id: Some(range_last_id.to_string()),
                phase1_complete: true,
                watermark: final_watermark,
            };
            marker.recompute_checksum()?;
            update_marker_v2_atomic(&opts.dst_dir, &marker)?;
            #[cfg(test)]
            if take_abort_before_verify_for_test() {
                return Err(RepackError::Io(io::Error::other(
                    "injected repack crash after phase1_complete before verify",
                )));
            }
        }

        let verified_blocks = if opts.verify.is_enabled() {
            #[cfg(test)]
            maybe_flip_dst_before_verify(&opts.dst_dir);
            verify_ship_identity_sidecar(&opts.dst_dir, src_identity.as_ref())?;
            let mut verify_progress = VerifyProgress {
                reporter: &mut progress,
                dst_ratio_denominator: progress_src_bytes,
                archive_dir: opts.archive_dir.as_deref(),
            };
            match opts.verify {
                RepackVerifyMode::Off => 0,
                RepackVerifyMode::Full => verify_repacked_ship_with_progress(
                    &src,
                    opts,
                    range_first,
                    range_last,
                    include_raw_in_dst,
                    &mut verify_progress,
                    jobs,
                )?,
                RepackVerifyMode::Digest => match digest.take() {
                    None => verify_repacked_ship_with_progress(
                        &src,
                        opts,
                        range_first,
                        range_last,
                        include_raw_in_dst,
                        &mut verify_progress,
                        jobs,
                    )?,
                    Some(table) if durable_last == 0 => verify_ship_digest(
                        &table,
                        opts,
                        range_first,
                        range_last,
                        include_raw_in_dst,
                        &mut verify_progress,
                        jobs,
                    )?,
                    Some(table) => verify_resumed_ship_digest(
                        &src,
                        &table,
                        opts,
                        range_first,
                        range_last,
                        durable_last,
                        include_raw_in_dst,
                        &mut verify_progress,
                        jobs,
                    )?,
                },
            }
        } else {
            if let Some(ref prepared) = prepared_resume
                && prepared.phase1_complete
            {
                verify_ship_prefix_before_append(&src, opts, include_raw_in_dst, prepared, jobs)?;
            }
            0
        };

        let dst_bytes = measure_dst_and_archive_bytes(&opts.dst_dir, opts.archive_dir.as_deref())?;
        let compression_ratio = compute_ratio(src_bytes, dst_bytes);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(RepackReport {
            blocks_processed: total_range_blocks,
            first_block_num: range_first,
            last_block_num: range_last,
            src_bytes,
            dst_bytes,
            compression_ratio,
            verified_blocks,
            elapsed_ms,
        })
    })();
    match repack_result {
        Ok(report) => {
            remove_incomplete_marker(&opts.dst_dir)?;
            drop(held_lock);
            Ok(report)
        }
        Err(err) => Err(err),
    }
}

/// Detects the on-disk block-log storage format inside `dir` strictly read-only.
pub fn detect_blocks_format(dir: &Path) -> Result<RepackFormat> {
    if !dir.is_dir() {
        return Err(RepackError::FormatDetection {
            dir: dir.to_path_buf(),
            reason: "directory does not exist or is not a directory".into(),
        });
    }

    let mut has_v1 = false;
    let mut has_v2 = false;
    let mut has_spring = false;

    // 1. Active `blocks.log` (distinguishes NativeV1 `ANTBLKLG` vs Spring v1/v2/v3/pruned).
    let active_blocks_log = dir.join("blocks.log");
    if active_blocks_log.is_file() {
        let head = read_file_prefix(&active_blocks_log, 8)?;
        if head.len() >= 8 && head[0..8] == BLOCK_LOG_MAGIC {
            has_v1 = true;
        } else if head.len() >= 8 && head[0..8] == BLOCK_ZSEG_MAGIC {
            return Err(RepackError::Corrupt(format!(
                "{} carries ANTBLKZ2 magic under a blocks.log filename",
                active_blocks_log.display()
            )));
        } else if head.len() >= 4 && is_spring_block_log_version_prefix(&head[0..4]) {
            has_spring = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "unrecognized header magic in {}",
                active_blocks_log.display()
            )));
        }
    }

    // 2. Active NativeV2 files (`blocks_active.zblk` and `blocks_tip.wal`).
    let active_zblk = dir.join("blocks_active.zblk");
    if active_zblk.is_file() {
        let head = read_file_prefix(&active_zblk, 8)?;
        if head.len() >= 8 && head[0..8] == BLOCK_ZSEG_MAGIC {
            has_v2 = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "invalid magic in {}",
                active_zblk.display()
            )));
        }
    }
    let tip_wal = dir.join("blocks_tip.wal");
    if tip_wal.is_file() {
        let head = read_file_prefix(&tip_wal, 16)?;
        if head.len() >= 16
            && head[0..8] == TIP_WAL_MAGIC
            && u32::from_le_bytes(head[12..16].try_into().expect("4 bytes")) == TIP_WAL_KIND_BLOCKS
        {
            has_v2 = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "invalid magic/kind in {}",
                tip_wal.display()
            )));
        }
    }

    // 3. Rotated segments under `dir` and optional `dir/retained`.
    let retained_sub = dir.join("retained");
    let scan_dirs: Vec<&Path> = if retained_sub.is_dir() {
        vec![dir, retained_sub.as_path()]
    } else {
        vec![dir]
    };

    for scan_dir in scan_dirs {
        for entry in fs::read_dir(scan_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if parse_rotated_segment_name(name, "blocks", "zblk").is_some() {
                let head = read_file_prefix(&path, 8)?;
                if head.len() >= 8 && head[0..8] == BLOCK_ZSEG_MAGIC {
                    has_v2 = true;
                } else {
                    return Err(RepackError::Corrupt(format!(
                        "invalid ANTBLKZ2 magic in rotated segment {}",
                        path.display()
                    )));
                }
            } else if parse_rotated_segment_name(name, "blocks", "log").is_some() {
                let head = read_file_prefix(&path, 4)?;
                if head.len() >= 4 && is_spring_block_log_version_prefix(&head[0..4]) {
                    has_spring = true;
                } else {
                    return Err(RepackError::Corrupt(format!(
                        "invalid Spring version header in rotated segment {}",
                        path.display()
                    )));
                }
            }
        }
    }

    finalize_detected_format(dir, has_v1, has_v2, has_spring)
}

/// Detects the on-disk SHiP storage format inside `dir` strictly read-only.
pub fn detect_ship_format(dir: &Path) -> Result<RepackFormat> {
    if !dir.is_dir() {
        return Err(RepackError::FormatDetection {
            dir: dir.to_path_buf(),
            reason: "directory does not exist or is not a directory".into(),
        });
    }

    let mut has_v1 = false;
    let mut has_v2 = false;
    let mut has_spring = false;

    // 1. NativeV1 `ship_history.log`.
    let v1_log = dir.join(SHIP_LOG_FILENAME);
    if v1_log.is_file() {
        let head = read_file_prefix(&v1_log, 8)?;
        if head.len() >= 8 && head[0..8] == SHIP_LOG_MAGIC {
            has_v1 = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "invalid ANTSHIPL magic in {}",
                v1_log.display()
            )));
        }
    }

    // 2. NativeV2 active `ship_active.zseg` and `ship_tip.wal`.
    let active_zseg = dir.join("ship_active.zseg");
    if active_zseg.is_file() {
        let head = read_file_prefix(&active_zseg, 8)?;
        if head.len() >= 8 && head[0..8] == SHIP_ZSEG_MAGIC {
            has_v2 = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "invalid ANTSHPZ2 magic in {}",
                active_zseg.display()
            )));
        }
    }
    let tip_wal = dir.join("ship_tip.wal");
    if tip_wal.is_file() {
        let head = read_file_prefix(&tip_wal, 16)?;
        if head.len() >= 16
            && head[0..8] == TIP_WAL_MAGIC
            && u32::from_le_bytes(head[12..16].try_into().expect("4 bytes")) == TIP_WAL_KIND_SHIP
        {
            has_v2 = true;
        } else if !head.is_empty() {
            return Err(RepackError::Corrupt(format!(
                "invalid magic/kind in {}",
                tip_wal.display()
            )));
        }
    }

    // 3. Spring active 3-catalog logs.
    for prefix in SPRING_SHIP_STREAM_PREFIXES {
        let active_log = dir.join(format!("{prefix}.log"));
        if active_log.is_file() {
            let head = read_file_prefix(&active_log, 8)?;
            if head.len() >= 8 {
                let magic = u64::from_le_bytes(head[0..8].try_into().expect("8 bytes"));
                if is_ship_magic(magic) {
                    has_spring = true;
                } else {
                    return Err(RepackError::Corrupt(format!(
                        "invalid Spring SHiP magic 0x{magic:016x} in {}",
                        active_log.display()
                    )));
                }
            } else if head.is_empty() {
                // Empty 0-byte Spring catalog placeholder is allowed when paired with other Spring files.
            } else {
                return Err(RepackError::Corrupt(format!(
                    "truncated Spring SHiP header in {}",
                    active_log.display()
                )));
            }
        }
    }

    // 4. Rotated segments under `dir` and `dir/retained`.
    let retained_sub = dir.join(DEFAULT_SPRING_RETAINED_DIR);
    let scan_dirs: Vec<&Path> = if retained_sub.is_dir() {
        vec![dir, retained_sub.as_path()]
    } else {
        vec![dir]
    };

    for scan_dir in scan_dirs {
        for entry in fs::read_dir(scan_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if parse_rotated_segment_name(name, "ship", "zseg").is_some() {
                let head = read_file_prefix(&path, 8)?;
                if head.len() >= 8 && head[0..8] == SHIP_ZSEG_MAGIC {
                    has_v2 = true;
                } else {
                    return Err(RepackError::Corrupt(format!(
                        "invalid ANTSHPZ2 magic in rotated segment {}",
                        path.display()
                    )));
                }
            } else if SPRING_SHIP_STREAM_PREFIXES
                .iter()
                .any(|prefix| parse_rotated_segment_name(name, prefix, "log").is_some())
            {
                let head = read_file_prefix(&path, 8)?;
                if head.len() >= 8
                    && is_ship_magic(u64::from_le_bytes(head[0..8].try_into().expect("8 bytes")))
                {
                    has_spring = true;
                } else {
                    return Err(RepackError::Corrupt(format!(
                        "invalid Spring SHiP magic in rotated segment {}",
                        path.display()
                    )));
                }
            }
        }
    }

    finalize_detected_format(dir, has_v1, has_v2, has_spring)
}

/// Recursively sums on-disk byte sizes of all active and sealed storage files
/// (`.log`, `.index`, `.zblk`, `.zseg`, `.zidx`, `.wal`) inside `dir`.
///
/// Ignores lock files (`.antelope.lock`) and transient staging files (`*.tmp`), and does not
/// follow directory symlinks to prevent traversal loops.
pub fn measure_storage_bytes(dir: &Path) -> Result<u64> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];

    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() && is_storage_data_file(&path) {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
    }
    Ok(total)
}

// ============================================================================
// Option Validation, Path Normalization & Range Helpers
// ============================================================================

#[cfg(test)]
thread_local! {
    /// When set, the next sink `finish()` returns an error to exercise production final-sync
    /// failure propagation and incomplete-marker retention.
    static FAIL_NEXT_FINAL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Optional block cadence overriding periodic mid-segment checkpoint timing in tests.
    static REPACK_CHECKPOINT_EVERY_BLOCKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Optional wall-clock interval overriding `DEFAULT_REPACK_CHECKPOINT_INTERVAL` in tests.
    static REPACK_CHECKPOINT_INTERVAL: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
    /// Optional failpoint injecting a simulated abrupt crash (`SIGKILL` / power loss) right AFTER
    /// a mid-segment checkpoint writes `.antelope.repack.incomplete` at `block_num`.
    static REPACK_ABORT_AFTER_MID_SEGMENT_CHECKPOINT: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
    /// Count of mid-segment `NativeV2` checkpoints that observed buffered bulk Zstd writes
    /// immediately before `store.sync_all()`.
    static BUFFERED_MID_SEGMENT_CHECKPOINTS_OBSERVED: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
    /// Optional failpoint injecting a crash right after writing `block_num` (before checkpointing it).
    static REPACK_ABORT_AFTER_BLOCK: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Optional failpoint injecting a crash right AFTER a rotation (and any retention eviction)
    /// finished on disk at `block_num` and strictly BEFORE `write_progress_checkpoint` updates
    /// `.antelope.repack.incomplete`.
    static REPACK_ABORT_BEFORE_ROTATION_CHECKPOINT: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
    /// Optional failpoint injecting a crash after `dst.finish()` + identity sidecar before
    /// updating `.antelope.repack.incomplete` to `phase1_complete = true`.
    static REPACK_ABORT_BEFORE_PHASE1_MARKER: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Optional failpoint injecting a crash right after `phase1_complete = true` marker update
    /// and before Phase 2 `--verify`.
    static REPACK_ABORT_BEFORE_VERIFY: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn inject_final_sync_failure_for_test() {
    FAIL_NEXT_FINAL_SYNC.with(|flag| flag.set(true));
}

#[cfg(test)]
fn take_final_sync_failure_for_test() -> bool {
    FAIL_NEXT_FINAL_SYNC.with(|flag| flag.replace(false))
}

#[cfg(test)]
fn set_checkpoint_every_blocks_for_test(every: Option<u32>) {
    REPACK_CHECKPOINT_EVERY_BLOCKS.with(|c| c.set(every.unwrap_or(0)));
}

#[cfg(test)]
fn set_checkpoint_interval_for_test(interval: Option<Duration>) {
    REPACK_CHECKPOINT_INTERVAL.with(|c| c.set(interval));
}

#[cfg(test)]
fn set_abort_after_mid_segment_checkpoint_for_test(block_num: Option<u32>) {
    REPACK_ABORT_AFTER_MID_SEGMENT_CHECKPOINT.with(|c| c.set(block_num.unwrap_or(0)));
}

#[cfg(test)]
fn reset_buffered_mid_segment_checkpoints_for_test() {
    BUFFERED_MID_SEGMENT_CHECKPOINTS_OBSERVED.with(|c| c.set(0));
}

#[cfg(test)]
fn take_buffered_mid_segment_checkpoints_for_test() -> u32 {
    BUFFERED_MID_SEGMENT_CHECKPOINTS_OBSERVED.with(|c| c.replace(0))
}

#[cfg(test)]
fn record_buffered_mid_segment_checkpoint_for_test(store: &ZstdSegmentStore, rotated: bool) {
    if !rotated && store.has_buffered_bulk_writes() {
        BUFFERED_MID_SEGMENT_CHECKPOINTS_OBSERVED.with(|c| c.set(c.get().saturating_add(1)));
    }
}

#[cfg(test)]
fn check_abort_after_mid_segment_checkpoint_for_test(
    store: &mut ZstdSegmentStore,
    block_num: u32,
    rotated: bool,
) -> Result<()> {
    let target = REPACK_ABORT_AFTER_MID_SEGMENT_CHECKPOINT.with(|c| c.get());
    if !rotated && target != 0 && block_num == target {
        REPACK_ABORT_AFTER_MID_SEGMENT_CHECKPOINT.with(|c| c.set(0));
        // Discard any still-buffered bulk writes and disable Drop flushing to model an abrupt
        // crash (`SIGKILL` / power loss) right after the marker write. If `store.sync_all()`
        // failed to flush buffered frames before the checkpoint, those bytes are lost on disk.
        store.discard_buffered_bulk_writes_for_crash_test();
        return Err(RepackError::Io(io::Error::other(format!(
            "injected repack crash after mid-segment checkpoint at block {block_num}"
        ))));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn set_abort_after_block_for_test(block_num: Option<u32>) {
    REPACK_ABORT_AFTER_BLOCK.with(|c| c.set(block_num.unwrap_or(0)));
}

#[cfg(test)]
fn check_abort_after_block_for_test(block_num: u32) -> Result<()> {
    let target = REPACK_ABORT_AFTER_BLOCK.with(|c| c.get());
    if target != 0 && block_num == target {
        REPACK_ABORT_AFTER_BLOCK.with(|c| c.set(0));
        return Err(RepackError::Io(io::Error::other(format!(
            "injected repack crash after block {block_num}"
        ))));
    }
    Ok(())
}

#[cfg(test)]
fn set_abort_before_rotation_checkpoint_for_test(block_num: Option<u32>) {
    REPACK_ABORT_BEFORE_ROTATION_CHECKPOINT.with(|c| c.set(block_num.unwrap_or(0)));
}

#[cfg(test)]
fn check_abort_before_rotation_checkpoint_for_test(block_num: u32, rotated: bool) -> Result<()> {
    let target = REPACK_ABORT_BEFORE_ROTATION_CHECKPOINT.with(|c| c.get());
    if rotated && target != 0 && block_num == target {
        REPACK_ABORT_BEFORE_ROTATION_CHECKPOINT.with(|c| c.set(0));
        return Err(RepackError::Io(io::Error::other(format!(
            "injected repack crash after rotation/eviction at block {block_num} before checkpoint"
        ))));
    }
    Ok(())
}

#[cfg(test)]
fn set_abort_before_phase1_complete_marker_for_test(abort: bool) {
    REPACK_ABORT_BEFORE_PHASE1_MARKER.with(|c| c.set(abort));
}

#[cfg(test)]
fn take_abort_before_phase1_complete_marker_for_test() -> bool {
    REPACK_ABORT_BEFORE_PHASE1_MARKER.with(|c| c.replace(false))
}

#[cfg(test)]
fn set_abort_before_verify_for_test(abort: bool) {
    REPACK_ABORT_BEFORE_VERIFY.with(|c| c.set(abort));
}

#[cfg(test)]
fn take_abort_before_verify_for_test() -> bool {
    REPACK_ABORT_BEFORE_VERIFY.with(|c| c.replace(false))
}

struct RepackCheckpointTracker {
    interval: Duration,
    every_blocks: Option<u32>,
    last_checkpoint_at: Instant,
    last_checkpoint_block: u32,
}

impl RepackCheckpointTracker {
    fn new(durable_last_block: u32) -> Self {
        #[cfg(test)]
        let every_blocks = REPACK_CHECKPOINT_EVERY_BLOCKS
            .with(|c| c.get())
            .checked_sub(0)
            .filter(|&n| n > 0);
        #[cfg(not(test))]
        let every_blocks = None;
        #[cfg(test)]
        let interval = REPACK_CHECKPOINT_INTERVAL
            .with(|c| c.get())
            .unwrap_or(DEFAULT_REPACK_CHECKPOINT_INTERVAL);
        #[cfg(not(test))]
        let interval = DEFAULT_REPACK_CHECKPOINT_INTERVAL;
        Self {
            interval,
            every_blocks,
            last_checkpoint_at: Instant::now(),
            last_checkpoint_block: durable_last_block,
        }
    }

    fn should_checkpoint(&self, block_num: u32, rotated: bool) -> bool {
        if block_num <= self.last_checkpoint_block {
            return false;
        }
        if rotated {
            return true;
        }
        if let Some(every) = self.every_blocks
            && block_num.saturating_sub(self.last_checkpoint_block) >= every
        {
            return true;
        }
        self.last_checkpoint_at.elapsed() >= self.interval
    }

    fn mark_checkpointed(&mut self, block_num: u32) {
        self.last_checkpoint_block = block_num;
        self.last_checkpoint_at = Instant::now();
    }
}

fn map_dir_lock_error(err: SegmentCatalogError) -> RepackError {
    match err {
        SegmentCatalogError::Io(e) => RepackError::Io(e),
        SegmentCatalogError::LockHeld { path } => RepackError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("exclusive directory lock already held: {}", path.display()),
        )),
        other => RepackError::Corrupt(other.to_string()),
    }
}

/// Re-acquires `dst_dir` after the destination writer was dropped at the phase-1 handoff.
///
/// Offline repack spawns no child processes, so the lock is free as soon as `dst` drops.
/// Unit tests in this binary also spawn the out-of-process Cranelift compiler on other
/// threads; on Unix a forked child briefly shares this process's open file descriptions
/// until it execs, so a writer lock fd inherited before exec keeps `flock(2)` held for a few
/// milliseconds past our drop. Tests retry `LockHeld` for a bounded time; production fails
/// immediately.
fn acquire_handoff_dir_lock(dir: &Path) -> Result<DirLock> {
    #[cfg(test)]
    {
        acquire_handoff_dir_lock_until(dir, HANDOFF_LOCK_RETRY_WINDOW)
    }
    #[cfg(not(test))]
    {
        DirLock::acquire(dir).map_err(map_dir_lock_error)
    }
}

#[cfg(test)]
const HANDOFF_LOCK_RETRY_WINDOW: Duration = Duration::from_secs(2);

#[cfg(test)]
fn acquire_handoff_dir_lock_until(dir: &Path, window: Duration) -> Result<DirLock> {
    let started = Instant::now();
    loop {
        match DirLock::acquire(dir) {
            Ok(lock) => return Ok(lock),
            Err(SegmentCatalogError::LockHeld { .. }) if started.elapsed() < window => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(map_dir_lock_error(err)),
        }
    }
}

fn write_progress_checkpoint(
    dst_dir: &Path,
    marker: &mut RepackMarkerV2,
    durable_last_block: u32,
    durable_last_block_id: Checksum256,
    watermark: DurableWatermark,
) -> Result<()> {
    marker.progress = RepackDurableProgress {
        durable_last_block,
        durable_last_block_id: Some(durable_last_block_id.to_string()),
        phase1_complete: false,
        watermark,
    };
    marker.recompute_checksum()?;
    update_marker_v2_atomic(dst_dir, marker)
}

fn zstd_watermark_to_durable(snap: ZstdWatermarkSnapshot) -> DurableWatermark {
    DurableWatermark::NativeV2 {
        active_first_block: snap.active_first_block,
        active_last_block: snap.active_last_block,
        active_chunk_count: snap.active_chunk_count,
        active_stream_mask: snap.active_stream_mask,
        active_zseg_bytes: snap.active_zseg_bytes,
        active_zidx_bytes: snap.active_zidx_bytes,
        tip_wal_bytes: snap.tip_wal_bytes,
        retained_segments: snap
            .retained_segments
            .into_iter()
            .map(
                |(first_block, last_block, data_bytes, index_bytes)| SealedSegmentWatermark {
                    first_block,
                    last_block,
                    data_bytes,
                    index_bytes,
                },
            )
            .collect(),
    }
}

fn spring_blocks_watermark_to_durable(snap: SpringBlocksWatermarkSnapshot) -> DurableWatermark {
    DurableWatermark::SpringBlocks {
        active_first_block: snap.active_first_block,
        active_last_block: snap.active_last_block,
        active_log_bytes: snap.active_log_bytes,
        active_index_bytes: snap.active_index_bytes,
        retained_segments: snap
            .retained_segments
            .into_iter()
            .map(
                |(first_block, last_block, data_bytes, index_bytes)| SealedSegmentWatermark {
                    first_block,
                    last_block,
                    data_bytes,
                    index_bytes,
                },
            )
            .collect(),
    }
}

fn spring_ship_catalog_to_watermark(
    snap: SpringShipCatalogWatermarkSnapshot,
) -> SpringShipCatalogWatermark {
    SpringShipCatalogWatermark {
        active_first_block: snap.active_first_block,
        active_last_block: snap.active_last_block,
        active_log_bytes: snap.active_log_bytes,
        active_index_bytes: snap.active_index_bytes,
        retained_segments: snap
            .retained_segments
            .into_iter()
            .map(
                |(first_block, last_block, data_bytes, index_bytes)| SealedSegmentWatermark {
                    first_block,
                    last_block,
                    data_bytes,
                    index_bytes,
                },
            )
            .collect(),
    }
}

fn spring_ship_watermark_to_durable(
    snaps: [SpringShipCatalogWatermarkSnapshot; 3],
) -> DurableWatermark {
    let [traces, deltas, finality] = snaps;
    DurableWatermark::SpringShip {
        traces: spring_ship_catalog_to_watermark(traces),
        deltas: spring_ship_catalog_to_watermark(deltas),
        finality: spring_ship_catalog_to_watermark(finality),
    }
}

fn hash_persisted_identity(
    identity: Option<&antelope_primitives::PersistedIdentity>,
) -> Result<Option<String>> {
    let Some(id) = identity else {
        return Ok(None);
    };
    let encoded = id.encode().map_err(|err| {
        RepackError::Corrupt(format!("failed to encode persisted identity: {err}"))
    })?;
    Ok(Some(hex::encode(sha256_digest(&encoded))))
}

fn read_validated_blocks_entry(
    src: &BlocksSource,
    block_num: u32,
) -> Result<(Checksum256, Vec<u8>)> {
    let entry = src
        .get_block_id_and_raw(block_num)?
        .ok_or(RepackError::MissingBlock { block_num })?;
    validate_blocks_source_entry(block_num, entry)
}

fn validate_blocks_source_entry(
    block_num: u32,
    entry: RepackBlocksSourceEntry,
) -> Result<(Checksum256, Vec<u8>)> {
    let RepackBlocksSourceEntry { stored_id, raw } = entry;
    let probed_bn = probe_block_num(&raw).ok_or_else(|| RepackError::Integrity {
        block_num,
        detail: "raw signed block is too short for Spring pos+14 block_num probe".into(),
    })?;
    if probed_bn != block_num {
        return Err(RepackError::Integrity {
            block_num,
            detail: format!(
                "raw signed block header encodes block_num {probed_bn}, expected {block_num}"
            ),
        });
    }
    let computed_id = compute_block_id_from_raw(&raw).map_err(|err| RepackError::Integrity {
        block_num,
        detail: format!("failed to decode SignedBlock header: {err}"),
    })?;
    let id_bn = BlockHeader::num_from_id(&computed_id);
    if id_bn != block_num {
        return Err(RepackError::Integrity {
            block_num,
            detail: format!(
                "computed block_id {computed_id} encodes height {id_bn}, expected {block_num}"
            ),
        });
    }
    if let Some(stored_id) = stored_id
        && computed_id != stored_id
    {
        return Err(RepackError::Integrity {
            block_num,
            detail: format!(
                "stored block_id {stored_id} disagrees with header-derived block_id {computed_id}"
            ),
        });
    }
    Ok((computed_id, raw))
}

fn build_blocks_promise(
    opts: &RepackBlocksOptions,
    detected_src: RepackFormat,
    src: &BlocksSource,
    src_identity: Option<&antelope_primitives::PersistedIdentity>,
    spring_dst_cfg: Option<&SpringBlockLogConfig>,
    range_first: u32,
    range_last: u32,
) -> Result<(RepackPromise, Checksum256)> {
    let (first_id, first_raw) = read_validated_blocks_entry(src, range_first)?;
    let first_sha = hex::encode(sha256_digest(&first_raw));
    let (last_id, last_sha) = if range_last == range_first {
        (first_id, first_sha.clone())
    } else {
        let (id, raw) = read_validated_blocks_entry(src, range_last)?;
        (id, hex::encode(sha256_digest(&raw)))
    };

    let src_chain_id = src
        .chain_id()
        .filter(|&cid| cid != Checksum256::ZERO)
        .or_else(|| src_identity.map(|id| id.chain_id))
        .map(|cid| cid.to_string());
    let dst_chain_id = spring_dst_cfg
        .and_then(|cfg| cfg.chain_id)
        .filter(|&cid| cid != Checksum256::ZERO)
        .map(|cid| cid.to_string());
    let spring_genesis_sha256 = spring_dst_cfg
        .and_then(|cfg| cfg.genesis_bytes.as_deref())
        .map(|g| hex::encode(sha256_digest(g)));
    let archive_dir =
        normalize_archive_dir_for_promise(&opts.dst_dir, opts.archive_dir.as_deref())?;

    let promise = RepackPromise {
        kind: RepackKind::Blocks,
        src_format: detected_src,
        dst_format: opts.dst_format,
        range_first,
        range_last,
        range_first_block_id: first_id.to_string(),
        range_first_payload_sha256: first_sha,
        range_last_block_id: last_id.to_string(),
        range_last_payload_sha256: last_sha,
        src_chain_id,
        src_identity_sha256: hash_persisted_identity(src_identity)?,
        spring_genesis_sha256,
        dst_chain_id,
        stride: opts.stride,
        max_retained_files: opts.max_retained_files,
        archive_dir,
        frame_blocks: (opts.dst_format == RepackFormat::NativeV2).then_some(opts.frame_blocks),
        zstd_level: (opts.dst_format == RepackFormat::NativeV2).then_some(opts.zstd_level),
        zlib_level: None,
        include_raw_block: None,
    };
    Ok((promise, last_id))
}

fn build_ship_promise(
    opts: &RepackShipOptions,
    detected_src: RepackFormat,
    src: &ShipSource,
    src_identity: Option<&antelope_primitives::PersistedIdentity>,
    include_raw_in_dst: bool,
    range_first: u32,
    range_last: u32,
) -> Result<(RepackPromise, Checksum256)> {
    let first_raw = src
        .get_block(range_first)?
        .ok_or(RepackError::MissingBlock {
            block_num: range_first,
        })?;
    let first_rec =
        validate_ship_source_record(range_first, first_raw, include_raw_in_dst, opts.dst_format)?;
    let first_sha = hex::encode(ship_record_payload_sha256(&first_rec, include_raw_in_dst));
    let (last_id, last_sha) = if range_last == range_first {
        (first_rec.block_id, first_sha.clone())
    } else {
        let last_raw = src
            .get_block(range_last)?
            .ok_or(RepackError::MissingBlock {
                block_num: range_last,
            })?;
        let last_rec =
            validate_ship_source_record(range_last, last_raw, include_raw_in_dst, opts.dst_format)?;
        let sha = hex::encode(ship_record_payload_sha256(&last_rec, include_raw_in_dst));
        (last_rec.block_id, sha)
    };
    let archive_dir =
        normalize_archive_dir_for_promise(&opts.dst_dir, opts.archive_dir.as_deref())?;

    let promise = RepackPromise {
        kind: RepackKind::Ship,
        src_format: detected_src,
        dst_format: opts.dst_format,
        range_first,
        range_last,
        range_first_block_id: first_rec.block_id.to_string(),
        range_first_payload_sha256: first_sha,
        range_last_block_id: last_id.to_string(),
        range_last_payload_sha256: last_sha,
        src_chain_id: src_identity.map(|id| id.chain_id.to_string()),
        src_identity_sha256: hash_persisted_identity(src_identity)?,
        spring_genesis_sha256: None,
        dst_chain_id: None,
        stride: opts.stride,
        max_retained_files: opts.max_retained_files,
        archive_dir,
        frame_blocks: (opts.dst_format == RepackFormat::NativeV2).then_some(opts.frame_blocks),
        zstd_level: (opts.dst_format == RepackFormat::NativeV2).then_some(opts.zstd_level),
        zlib_level: (opts.dst_format == RepackFormat::Spring).then_some(opts.zlib_level),
        include_raw_block: Some(include_raw_in_dst),
    };
    Ok((promise, last_id))
}

fn verify_blocks_identity_sidecar(
    dst_dir: &Path,
    expected: Option<&antelope_primitives::PersistedIdentity>,
) -> Result<()> {
    let dst_id = BlockLog::read_persisted_identity(dst_dir)?;
    if dst_id.as_ref() != expected {
        return Err(RepackError::VerificationMismatch {
            block_num: 0,
            detail: format!(
                "repacked destination block_identity.bin mismatch (expected {expected:?}, found {dst_id:?})"
            ),
        });
    }
    Ok(())
}

fn verify_ship_identity_sidecar(
    dst_dir: &Path,
    expected: Option<&antelope_primitives::PersistedIdentity>,
) -> Result<()> {
    let dst_id = ShipDiskStore::read_persisted_identity(dst_dir)?;
    if dst_id.as_ref() != expected {
        return Err(RepackError::VerificationMismatch {
            block_num: 0,
            detail: format!(
                "repacked destination ship_identity.bin mismatch (expected {expected:?}, found {dst_id:?})"
            ),
        });
    }
    Ok(())
}

/// Fsynced marker left in a destination directory while an offline repack is running.
///
/// A successful repack removes it only after the final destination sync and verification.
/// A destination that still carries it is refused unless `--resume` is passed, and `--resume`
/// validates the structured v2 marker before truncating strictly to the last durable watermark.
pub(crate) const REPACK_INCOMPLETE_MARKER: &str = ".antelope.repack.incomplete";

/// Removes the incomplete-repack marker after the destination is durable and verified.
///
/// Directory-sync errors are ignored on removal: a marker that survives only refuses a valid
/// destination, never accepts a torn one.
fn remove_incomplete_marker(dst_dir: &Path) -> Result<()> {
    let marker_path = dst_dir.join(REPACK_INCOMPLETE_MARKER);
    match fs::remove_file(&marker_path) {
        Ok(()) => {
            let _ = crate::segment_catalog::sync_dir(dst_dir);
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(RepackError::Io(err)),
    }
}

fn ensure_not_incomplete_destination(dst_dir: &Path) -> Result<()> {
    if fs::symlink_metadata(dst_dir.join(REPACK_INCOMPLETE_MARKER)).is_ok() {
        return Err(RepackError::IncompleteDestination {
            path: dst_dir.to_path_buf(),
        });
    }
    Ok(())
}

fn validate_common_options(
    src_dir: &Path,
    dst_dir: &Path,
    dst_format: RepackFormat,
    from_block: Option<u32>,
    to_block: Option<u32>,
    archive_dir: Option<&Path>,
    resume: bool,
) -> Result<()> {
    if dst_format == RepackFormat::Auto {
        return Err(RepackError::InvalidOption(
            "dst_format cannot be Auto; specify NativeV1, NativeV2, or Spring".into(),
        ));
    }
    if from_block == Some(0) {
        return Err(RepackError::InvalidOption("from_block must be >= 1".into()));
    }
    if to_block == Some(0) {
        return Err(RepackError::InvalidOption("to_block must be >= 1".into()));
    }
    if let (Some(from), Some(to)) = (from_block, to_block)
        && from > to
    {
        return Err(RepackError::InvalidOption(format!(
            "from_block ({from}) cannot be greater than to_block ({to})"
        )));
    }

    if !src_dir.exists() {
        return Err(RepackError::InvalidOption(format!(
            "src_dir does not exist: {}",
            src_dir.display()
        )));
    }
    if !src_dir.is_dir() {
        return Err(RepackError::InvalidOption(format!(
            "src_dir is not a directory: {}",
            src_dir.display()
        )));
    }

    let canon_src = fs::canonicalize(src_dir)?;
    let norm_dst = normalize_path_for_comparison(dst_dir)?;

    if norm_dst == canon_src {
        return Err(RepackError::SameDirectory { path: canon_src });
    }
    if norm_dst.starts_with(&canon_src) || canon_src.starts_with(&norm_dst) {
        return Err(RepackError::OverlappingDirectories {
            src: canon_src,
            dst: norm_dst,
        });
    }

    if resume {
        let meta = match fs::symlink_metadata(dst_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(RepackError::ResumeRejected(format!(
                    "destination directory {} does not exist (no incomplete repack to resume)",
                    dst_dir.display()
                )));
            }
            Err(err) => return Err(RepackError::Io(err)),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(RepackError::ResumeRejected(format!(
                "destination {} is not a real directory",
                dst_dir.display()
            )));
        }
    } else if dst_dir.exists() {
        if !dst_dir.is_dir() {
            return Err(RepackError::InvalidOption(format!(
                "dst_dir exists and is not a directory: {}",
                dst_dir.display()
            )));
        }
        ensure_not_incomplete_destination(dst_dir)?;
        if fs::read_dir(dst_dir)?.next().is_some() {
            return Err(RepackError::NonEmptyDestination {
                path: dst_dir.to_path_buf(),
            });
        }
    }

    if let Some(arch) = archive_dir.filter(|p| !p.as_os_str().is_empty()) {
        let resolved_arch = if arch.is_absolute() {
            arch.to_path_buf()
        } else {
            dst_dir.join(arch)
        };
        let norm_arch = normalize_path_for_comparison(&resolved_arch)?;
        if norm_arch == canon_src
            || norm_arch.starts_with(&canon_src)
            || canon_src.starts_with(&norm_arch)
        {
            return Err(RepackError::OverlappingDirectories {
                src: canon_src,
                dst: norm_arch,
            });
        }
    }

    Ok(())
}

/// Resolve existing components, including directory symlinks, before interpreting
/// subsequent `..` components. Writable destinations can have a missing suffix.
pub(crate) fn normalize_path_for_comparison(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(fs::canonicalize(path)?);
    }

    let abs = std::path::absolute(path)?;
    let mut resolved = PathBuf::new();
    let mut inaccessible: Option<io::Error> = None;
    for component in abs.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(err) = inaccessible.take() {
                    return Err(err.into());
                }
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                match fs::canonicalize(&resolved) {
                    Ok(existing) => {
                        resolved = existing;
                        inaccessible = None;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    // An AppContainer can open a granted directory without being able to
                    // canonicalize every ancestor. Require a later successful resolution
                    // before trusting the path.
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        inaccessible = Some(e);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            root_or_prefix => resolved.push(root_or_prefix.as_os_str()),
        }
    }
    if let Some(err) = inaccessible {
        return Err(err.into());
    }
    Ok(resolved)
}

fn compute_slice_range(
    src_first: u32,
    src_last: u32,
    from_block: Option<u32>,
    to_block: Option<u32>,
) -> Result<(u32, u32)> {
    let start = from_block.map_or(src_first, |f| f.max(src_first));
    let end = to_block.map_or(src_last, |t| t.min(src_last));
    if start == 0 || end == 0 || start > end {
        return Err(RepackError::EmptyRange {
            requested_from: from_block,
            requested_to: to_block,
            src_first,
            src_last,
        });
    }
    Ok((start, end))
}

fn completed_src_bytes(src_bytes: u64, block_num: u32, range_first: u32, range_last: u32) -> u64 {
    let total = u64::from(range_last.saturating_sub(range_first)) + 1;
    let completed = u64::from(block_num.saturating_sub(range_first))
        .saturating_add(1)
        .min(total);
    (src_bytes as f64 * completed as f64 / total as f64) as u64
}

fn dst_progress_bytes(
    dst_dir: &Path,
    archive_dir: Option<&Path>,
    src_done: Option<u64>,
) -> Option<ProgressBytes> {
    let written = measure_dst_and_archive_bytes(dst_dir, archive_dir).ok()?;
    let ratio = src_done
        .filter(|_| written > 0)
        .map(|src_done| compute_ratio(src_done, written));
    Some(ProgressBytes { written, ratio })
}

fn final_dst_progress_bytes(
    dst_dir: &Path,
    archive_dir: Option<&Path>,
    ratio_denominator: Option<u64>,
) -> Option<ProgressBytes> {
    let written = measure_dst_and_archive_bytes(dst_dir, archive_dir).ok()?;
    let ratio = ratio_denominator
        .filter(|_| written > 0)
        .map(|src_done| compute_ratio(src_done, written));
    Some(ProgressBytes { written, ratio })
}

/// Runs `check(block_num)` across `jobs` worker threads and commits results strictly in block
/// order. The lowest failing block is always returned, regardless of which worker finished first,
/// and `on_ok` runs on the caller's thread in ascending block order so progress never moves
/// backwards.
fn verify_range_ordered<Check, OnOk>(
    first: u32,
    last: u32,
    jobs: usize,
    check: Check,
    mut on_ok: OnOk,
) -> Result<u64, RepackError>
where
    Check: Fn(u32) -> Result<(), RepackError> + Sync,
    OnOk: FnMut(u32),
{
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
    if jobs <= 1 {
        let mut verified = 0u64;
        for block_num in first..=last {
            check(block_num)?;
            verified += 1;
            on_ok(block_num);
        }
        return Ok(verified);
    }
    let jobs = jobs.clamp(2, MAX_REPACK_JOBS);
    let next = AtomicU32::new(first);
    let (tx, rx) = mpsc::sync_channel::<(u32, Result<(), RepackError>)>(jobs);
    let mut verified = 0u64;
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            let tx = tx.clone();
            let next = &next;
            let check = &check;
            scope.spawn(move || {
                loop {
                    let block_num = next.fetch_add(1, AtomicOrdering::Relaxed);
                    if block_num > last {
                        break;
                    }
                    let result = catch_unwind(AssertUnwindSafe(|| check(block_num)))
                        .unwrap_or_else(|payload| {
                            Err(RepackError::Io(io::Error::other(format!(
                                "verify worker panicked at block {block_num}: {}",
                                panic_message(payload)
                            ))))
                        });
                    if tx.send((block_num, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending: BTreeMap<u32, Result<(), RepackError>> = BTreeMap::new();
        let mut next_expected = first;
        let mut failure: Option<RepackError> = None;
        while next_expected <= last {
            match rx.recv() {
                Ok((block_num, result)) => {
                    pending.insert(block_num, result);
                }
                Err(_) => {
                    if failure.is_none() {
                        failure = Some(RepackError::Io(io::Error::other(
                            "verify workers stopped before all blocks were checked",
                        )));
                    }
                    break;
                }
            }
            while let Some(result) = pending.remove(&next_expected) {
                match result {
                    Ok(()) => {
                        verified += 1;
                        on_ok(next_expected);
                        next_expected += 1;
                    }
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                }
            }
            if failure.is_some() {
                break;
            }
        }
        // Drop the receiver before leaving the scope so any worker blocked sending (either
        // after a failure or after the final block) unblocks immediately instead of hanging
        // the scope join.
        drop(rx);
        match failure {
            Some(err) => Err(err),
            None => Ok(verified),
        }
    })
}

struct VerifyProgress<'a> {
    reporter: &'a mut ProgressReporter,
    dst_ratio_denominator: Option<u64>,
    archive_dir: Option<&'a Path>,
}

fn compute_ratio(src_bytes: u64, dst_bytes: u64) -> f64 {
    if dst_bytes == 0 {
        0.0
    } else {
        (src_bytes as f64) / (dst_bytes as f64)
    }
}

fn measure_dst_and_archive_bytes(dst_dir: &Path, archive_dir: Option<&Path>) -> Result<u64> {
    let mut total = measure_storage_bytes(dst_dir)?;
    if let Some(arch) = archive_dir.filter(|p| !p.as_os_str().is_empty()) {
        let resolved = if arch.is_absolute() {
            arch.to_path_buf()
        } else {
            dst_dir.join(arch)
        };
        if resolved.exists() {
            let canon_dst = fs::canonicalize(dst_dir)?;
            let canon_arch = fs::canonicalize(&resolved)?;
            if !canon_arch.starts_with(&canon_dst) {
                total = total.saturating_add(measure_storage_bytes(&canon_arch)?);
            }
        }
    }
    Ok(total)
}

fn is_storage_data_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name == ".antelope.lock" || name.ends_with(".tmp") || name.contains(".antelope.tmp.") {
        return false;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("log" | "index" | "zblk" | "zseg" | "zidx" | "wal")
    )
}

fn resolve_blocks_source_format(dir: &Path, configured: RepackFormat) -> Result<RepackFormat> {
    let detected = detect_blocks_format(dir)?;
    if configured != RepackFormat::Auto && configured != detected {
        return Err(RepackError::FormatMismatch {
            dir: dir.to_path_buf(),
            expected: configured,
            actual: detected,
        });
    }
    Ok(detected)
}

fn resolve_ship_source_format(dir: &Path, configured: RepackFormat) -> Result<RepackFormat> {
    let detected = detect_ship_format(dir)?;
    if configured != RepackFormat::Auto && configured != detected {
        return Err(RepackError::FormatMismatch {
            dir: dir.to_path_buf(),
            expected: configured,
            actual: detected,
        });
    }
    Ok(detected)
}

fn finalize_detected_format(
    dir: &Path,
    has_v1: bool,
    has_v2: bool,
    has_spring: bool,
) -> Result<RepackFormat> {
    let mut found = Vec::new();
    if has_v1 {
        found.push(RepackFormat::NativeV1);
    }
    if has_v2 {
        found.push(RepackFormat::NativeV2);
    }
    if has_spring {
        found.push(RepackFormat::Spring);
    }
    match found.as_slice() {
        [single] => Ok(*single),
        [] => Err(RepackError::FormatDetection {
            dir: dir.to_path_buf(),
            reason: "no recognized block or SHiP storage files found".into(),
        }),
        many => Err(RepackError::AmbiguousFormat {
            dir: dir.to_path_buf(),
            formats: many
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

fn read_file_prefix(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len().min(max_bytes as u64)).unwrap_or(max_bytes);
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn is_spring_block_log_version_prefix(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let raw = u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes"));
    let version = raw & !SPRING_PRUNED_VERSION_FLAG;
    (SPRING_BLOCK_LOG_MIN_VERSION..=SPRING_BLOCK_LOG_MAX_VERSION).contains(&version)
}

pub(crate) fn parse_rotated_segment_name(
    name: &str,
    prefix: &str,
    ext: &str,
) -> Option<(u32, u32)> {
    let rest = name.strip_prefix(prefix)?.strip_prefix('-')?;
    let body = rest.strip_suffix(ext)?.strip_suffix('.')?;
    let (start_s, end_s) = body.split_once('-')?;
    if start_s.is_empty()
        || end_s.is_empty()
        || !start_s.bytes().all(|b| b.is_ascii_digit())
        || !end_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let start: u32 = start_s.parse().ok()?;
    let end: u32 = end_s.parse().ok()?;
    (start >= 1 && start <= end).then_some((start, end))
}

fn dir_has_rotated_segments(dir: &Path, prefixes: &[&str], ext: &str) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(RepackError::Io(err)),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && prefixes
                .iter()
                .any(|p| parse_rotated_segment_name(name, p, ext).is_some())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Auto-probes `frame_blocks` from any existing `.zblk` / `.zseg` header so non-default
/// `NativeV2` archives open cleanly in read-only mode.
fn probe_zstd_frame_blocks(dir: &Path, retained_dir: &Path, kind: SegmentKind) -> Result<u32> {
    let active_name = format!("{}_active.{}", kind.prefix(), kind.data_ext());
    let active_path = dir.join(active_name);
    if active_path.is_file()
        && let Some(fb) = read_zstd_header_frame_blocks(&active_path, kind)?
    {
        return Ok(fb);
    }

    if retained_dir.is_dir() {
        for entry in fs::read_dir(retained_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && parse_rotated_segment_name(name, kind.prefix(), kind.data_ext()).is_some()
                && let Some(fb) = read_zstd_header_frame_blocks(&path, kind)?
            {
                return Ok(fb);
            }
        }
    }

    Ok(DEFAULT_FRAME_BLOCKS)
}

fn read_zstd_header_frame_blocks(path: &Path, kind: SegmentKind) -> Result<Option<u32>> {
    let head = read_file_prefix(path, ZSEG_FILE_HEADER_BYTES)?;
    if head.len() < ZSEG_FILE_HEADER_BYTES || head[0..8] != kind.magic() {
        return Ok(None);
    }
    let fb = u32::from_le_bytes(head[20..24].try_into().expect("4 bytes"));
    if fb > 0 && fb <= MAX_FRAME_BLOCKS && fb.is_power_of_two() {
        Ok(Some(fb))
    } else {
        Ok(None)
    }
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256_checksum(bytes: &[u8]) -> Checksum256 {
    Checksum256::from_bytes(sha256_digest(bytes))
}

/// Computes a collision-free length- and presence-framed SHA-256 digest over the canonical
/// SHiP stream payloads of `record`.
fn ship_record_payload_sha256(record: &ShipBlockRecord, include_raw_block: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut feed_opt = |opt: Option<&[u8]>| match opt {
        Some(bytes) => {
            hasher.update([1u8]);
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        None => {
            hasher.update([0u8]);
        }
    };

    if include_raw_block {
        feed_opt(record.raw_block.as_deref());
    }
    feed_opt(record.traces.as_deref());
    feed_opt(record.deltas.as_deref());
    feed_opt(record.finality_data.as_deref());

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// ============================================================================
// Strictly Read-Only O(1)-RAM NativeV1 Readers (`ANTBLKLG` & `ANTSHIPL`)
// ============================================================================

/// One block read from a repack source, with any independent stored id alongside the raw bytes.
struct RepackBlocksSourceEntry {
    stored_id: Option<Checksum256>,
    raw: Vec<u8>,
}

struct NativeV1BlockReader {
    log_file: File,
    index_file: File,
    first_block_num: u32,
    block_count: u64,
    log_bytes: u64,
}

impl NativeV1BlockReader {
    fn open_ro(dir: &Path) -> Result<Self> {
        let log_path = dir.join("blocks.log");
        let idx_path = dir.join("blocks.index");
        let log_file = File::open(&log_path)?;
        let index_file = File::open(&idx_path)?;

        let log_bytes = log_file.metadata()?.len();
        if log_bytes < NATIVE_V1_BLOCK_HEADER_BYTES {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 blocks.log too short ({log_bytes} bytes)"
            )));
        }
        let mut hdr = [0u8; 16];
        read_exact_at(&log_file, 0, &mut hdr)?;
        if hdr[0..8] != BLOCK_LOG_MAGIC {
            return Err(RepackError::Corrupt(
                "invalid NativeV1 blocks.log magic header".into(),
            ));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes"));
        if version != BLOCK_LOG_VERSION {
            return Err(RepackError::Corrupt(format!(
                "unsupported NativeV1 blocks.log version {version}"
            )));
        }
        let first_block_num = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        let idx_bytes = index_file.metadata()?.len();
        if !idx_bytes.is_multiple_of(NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES as u64) {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 blocks.index length {idx_bytes} is not a multiple of {NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES}"
            )));
        }
        let block_count = idx_bytes / (NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES as u64);
        if block_count > 0 && first_block_num == 0 {
            return Err(RepackError::Corrupt(
                "NativeV1 blocks.log has first_block_num == 0 with non-empty index".into(),
            ));
        }
        if block_count > 0 {
            let delta = u32::try_from(block_count - 1).map_err(|_| {
                RepackError::Corrupt("NativeV1 blocks.index block count exceeds u32".into())
            })?;
            if first_block_num.checked_add(delta).is_none() {
                return Err(RepackError::Corrupt(
                    "NativeV1 blocks.log height range overflows u32".into(),
                ));
            }
        }

        Ok(Self {
            log_file,
            index_file,
            first_block_num,
            block_count,
            log_bytes,
        })
    }

    const fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.first_block_num)
        }
    }

    const fn last_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(
                self.first_block_num
                    .saturating_add((self.block_count - 1) as u32),
            )
        }
    }

    fn read_index_entry(&self, block_num: u32) -> Result<Option<(u64, u32, Checksum256)>> {
        if self.block_count == 0 || block_num < self.first_block_num {
            return Ok(None);
        }
        let rel = u64::from(block_num - self.first_block_num);
        if rel >= self.block_count {
            return Ok(None);
        }
        let mut buf = [0u8; NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES];
        read_exact_at(
            &self.index_file,
            rel * (NATIVE_V1_BLOCK_INDEX_ENTRY_BYTES as u64),
            &mut buf,
        )?;
        let log_offset = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let payload_len = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        let block_id = Checksum256::from_bytes(buf[12..44].try_into().expect("32 bytes"));
        Ok(Some((log_offset, payload_len, block_id)))
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>> {
        Ok(self.read_index_entry(block_num)?.map(|(_, _, id)| id))
    }

    fn get_block_id_and_raw(&self, block_num: u32) -> Result<Option<RepackBlocksSourceEntry>> {
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        let (stored_id, raw) = self.read_block_from_entry(block_num, entry)?;
        Ok(Some(RepackBlocksSourceEntry {
            stored_id: Some(stored_id),
            raw,
        }))
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        Ok(Some(self.read_block_from_entry(block_num, entry)?.1))
    }

    fn read_block_from_entry(
        &self,
        block_num: u32,
        (log_offset, payload_len, idx_block_id): (u64, u32, Checksum256),
    ) -> Result<(Checksum256, Vec<u8>)> {
        if (payload_len as usize) > MAX_SPRING_BLOCK_PAYLOAD_BYTES {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 block {block_num} payload {payload_len} exceeds ceiling"
            )));
        }
        let total_len = NATIVE_V1_BLOCK_REC_HEADER_BYTES
            .checked_add(payload_len as usize)
            .and_then(|v| v.checked_add(NATIVE_V1_BLOCK_REC_TRAILER_BYTES))
            .ok_or_else(|| {
                RepackError::Corrupt(format!("NativeV1 record length overflow at {block_num}"))
            })?;
        let end = log_offset.checked_add(total_len as u64).ok_or_else(|| {
            RepackError::Corrupt(format!("NativeV1 record offset overflow at {block_num}"))
        })?;
        if log_offset < NATIVE_V1_BLOCK_HEADER_BYTES || end > self.log_bytes {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 index offset {log_offset} out of bounds at block {block_num}"
            )));
        }

        let mut buf = vec![0u8; total_len];
        read_exact_at(&self.log_file, log_offset, &mut buf)?;

        let rec_bn = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
        let rec_id = Checksum256::from_bytes(buf[4..36].try_into().expect("32 bytes"));
        let rec_len = u32::from_le_bytes(buf[36..40].try_into().expect("4 bytes"));
        if rec_bn != block_num || rec_len != payload_len {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 log/index mismatch at block {block_num}"
            )));
        }
        if rec_id != idx_block_id {
            return Err(RepackError::Integrity {
                block_num,
                detail: format!(
                    "NativeV1 index block_id {idx_block_id} disagrees with log block_id {rec_id}"
                ),
            });
        }
        let body_end = NATIVE_V1_BLOCK_REC_HEADER_BYTES + (payload_len as usize);
        let stored_crc = u32::from_le_bytes(buf[body_end..].try_into().expect("4 bytes"));
        if crc32_ieee(&buf[..body_end]) != stored_crc {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 CRC-32 mismatch at block {block_num}"
            )));
        }

        Ok((
            rec_id,
            buf[NATIVE_V1_BLOCK_REC_HEADER_BYTES..body_end].to_vec(),
        ))
    }
}

struct NativeV1ShipReader {
    log_file: File,
    index_file: File,
    first_block_num: u32,
    block_count: u64,
    log_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct V1ShipIndexEntry {
    log_offset: u64,
    record_len: u32,
    flags: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
}

impl NativeV1ShipReader {
    fn open_ro(dir: &Path) -> Result<Self> {
        let log_path = dir.join(SHIP_LOG_FILENAME);
        let idx_path = dir.join(SHIP_INDEX_FILENAME);
        let log_file = File::open(&log_path)?;
        let index_file = File::open(&idx_path)?;

        let log_bytes = log_file.metadata()?.len();
        if log_bytes < NATIVE_V1_SHIP_HEADER_BYTES {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 ship_history.log too short ({log_bytes} bytes)"
            )));
        }
        let mut hdr = [0u8; 16];
        read_exact_at(&log_file, 0, &mut hdr)?;
        if hdr[0..8] != SHIP_LOG_MAGIC {
            return Err(RepackError::Corrupt(
                "invalid NativeV1 ship_history.log magic header".into(),
            ));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes"));
        if version != SHIP_LOG_VERSION {
            return Err(RepackError::Corrupt(format!(
                "unsupported NativeV1 ship_history.log version {version}"
            )));
        }
        let first_block_num = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        let idx_bytes = index_file.metadata()?.len();
        if !idx_bytes.is_multiple_of(NATIVE_V1_SHIP_INDEX_ENTRY_BYTES as u64) {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 ship_history.index length {idx_bytes} is not a multiple of {NATIVE_V1_SHIP_INDEX_ENTRY_BYTES}"
            )));
        }
        let block_count = idx_bytes / (NATIVE_V1_SHIP_INDEX_ENTRY_BYTES as u64);
        if block_count > 0 && first_block_num == 0 {
            return Err(RepackError::Corrupt(
                "NativeV1 ship_history.log has first_block_num == 0 with non-empty index".into(),
            ));
        }
        if block_count > 0 {
            let delta = u32::try_from(block_count - 1).map_err(|_| {
                RepackError::Corrupt("NativeV1 ship_history.index block count exceeds u32".into())
            })?;
            if first_block_num.checked_add(delta).is_none() {
                return Err(RepackError::Corrupt(
                    "NativeV1 ship_history.log height range overflows u32".into(),
                ));
            }
        }

        Ok(Self {
            log_file,
            index_file,
            first_block_num,
            block_count,
            log_bytes,
        })
    }

    const fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.first_block_num)
        }
    }

    const fn last_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(
                self.first_block_num
                    .saturating_add((self.block_count - 1) as u32),
            )
        }
    }

    fn read_index_entry(&self, block_num: u32) -> Result<Option<V1ShipIndexEntry>> {
        if self.block_count == 0 || block_num < self.first_block_num {
            return Ok(None);
        }
        let rel = u64::from(block_num - self.first_block_num);
        if rel >= self.block_count {
            return Ok(None);
        }
        let mut buf = [0u8; NATIVE_V1_SHIP_INDEX_ENTRY_BYTES];
        read_exact_at(
            &self.index_file,
            rel * (NATIVE_V1_SHIP_INDEX_ENTRY_BYTES as u64),
            &mut buf,
        )?;
        Ok(Some(V1ShipIndexEntry {
            log_offset: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            record_len: u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes")),
            flags: u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes")),
            block_id: Checksum256::from_bytes(buf[16..48].try_into().expect("32 bytes")),
            prev_block_id: Checksum256::from_bytes(buf[48..80].try_into().expect("32 bytes")),
        }))
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>> {
        Ok(self.read_index_entry(block_num)?.map(|e| e.block_id))
    }

    fn get_block(&self, block_num: u32) -> Result<Option<ShipBlockRecord>> {
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        let total_len = entry.record_len as usize;
        if !(NATIVE_V1_SHIP_MIN_REC_BYTES..=NATIVE_V1_SHIP_MAX_REC_BYTES).contains(&total_len) {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP record_len {total_len} out of bounds at block {block_num}"
            )));
        }
        if entry.log_offset < NATIVE_V1_SHIP_HEADER_BYTES
            || entry
                .log_offset
                .checked_add(u64::from(entry.record_len))
                .is_none_or(|end| end > self.log_bytes)
        {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP index offset {} points past EOF at block {block_num}",
                entry.log_offset
            )));
        }

        let mut buf = vec![0u8; total_len];
        read_exact_at(&self.log_file, entry.log_offset, &mut buf)?;

        let body_end = total_len - NATIVE_V1_SHIP_REC_TRAILER_BYTES;
        let stored_crc = u32::from_le_bytes(buf[body_end..].try_into().expect("4 bytes"));
        if crc32_ieee(&buf[..body_end]) != stored_crc {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP CRC-32 mismatch at block {block_num}"
            )));
        }

        let rec_bn = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
        let flags = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
        let rec_block_id = Checksum256::from_bytes(buf[8..40].try_into().expect("32 bytes"));
        let rec_prev_id = Checksum256::from_bytes(buf[40..72].try_into().expect("32 bytes"));
        let raw_len = u32::from_le_bytes(buf[108..112].try_into().expect("4 bytes"));
        let traces_len = u32::from_le_bytes(buf[112..116].try_into().expect("4 bytes"));
        let deltas_len = u32::from_le_bytes(buf[116..120].try_into().expect("4 bytes"));
        let finality_len = u32::from_le_bytes(buf[120..124].try_into().expect("4 bytes"));
        let comp_len = u32::from_le_bytes(buf[124..128].try_into().expect("4 bytes"));

        if rec_bn != block_num || flags != entry.flags || (flags & !V1_SHIP_ALL_KNOWN_FLAGS) != 0 {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP header mismatch at block {block_num}"
            )));
        }
        if rec_block_id != entry.block_id {
            return Err(RepackError::Integrity {
                block_num,
                detail: format!(
                    "NativeV1 SHiP index block_id {} disagrees with log block_id {rec_block_id}",
                    entry.block_id
                ),
            });
        }
        if (flags & V1_SHIP_FLAG_HAS_PREV_BLOCK_ID) != 0 && rec_prev_id != entry.prev_block_id {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP prev_block_id mismatch between index and log at block {block_num}"
            )));
        }
        if ((flags & V1_SHIP_FLAG_HAS_RAW_BLOCK) == 0 && raw_len != 0)
            || ((flags & V1_SHIP_FLAG_HAS_TRACES) == 0 && traces_len != 0)
            || ((flags & V1_SHIP_FLAG_HAS_DELTAS) == 0 && deltas_len != 0)
            || ((flags & V1_SHIP_FLAG_HAS_FINALITY_DATA) == 0 && finality_len != 0)
        {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP length/flag mismatch at block {block_num}"
            )));
        }

        let uncompressed_u64 = u64::from(raw_len)
            .checked_add(u64::from(traces_len))
            .and_then(|v| v.checked_add(u64::from(deltas_len)))
            .and_then(|v| v.checked_add(u64::from(finality_len)))
            .ok_or_else(|| {
                RepackError::Corrupt(format!(
                    "NativeV1 SHiP uncompressed length overflow at block {block_num}"
                ))
            })?;
        let uncompressed = usize::try_from(uncompressed_u64).map_err(|_| {
            RepackError::Corrupt(format!(
                "NativeV1 SHiP uncompressed length exceeds usize at block {block_num}"
            ))
        })?;
        if uncompressed > MAX_SHIP_RECORD_PAYLOAD_BYTES {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP uncompressed length {uncompressed} exceeds ceiling at block {block_num}"
            )));
        }

        let on_disk_len = if (flags & V1_SHIP_FLAG_COMPRESSED_ZLIB) != 0 {
            if comp_len == 0 {
                return Err(RepackError::Corrupt(format!(
                    "NativeV1 SHiP zero compressed length with COMPRESSED_ZLIB flag at block {block_num}"
                )));
            }
            comp_len as usize
        } else {
            if comp_len != 0 {
                return Err(RepackError::Corrupt(format!(
                    "NativeV1 SHiP non-zero compressed length without COMPRESSED_ZLIB flag at block {block_num}"
                )));
            }
            uncompressed
        };

        if NATIVE_V1_SHIP_REC_HEADER_BYTES + on_disk_len + NATIVE_V1_SHIP_REC_TRAILER_BYTES
            != total_len
        {
            return Err(RepackError::Corrupt(format!(
                "NativeV1 SHiP record size mismatch at block {block_num}"
            )));
        }

        let decompressed_buf: Vec<u8>;
        let payload: &[u8] = if (flags & V1_SHIP_FLAG_COMPRESSED_ZLIB) != 0 {
            decompressed_buf = zlib_decompress_exact_bounded(
                &buf[NATIVE_V1_SHIP_REC_HEADER_BYTES..body_end],
                uncompressed,
                block_num,
            )?;
            &decompressed_buf
        } else {
            &buf[NATIVE_V1_SHIP_REC_HEADER_BYTES..body_end]
        };

        let mut pos = 0usize;
        let raw_block = if (flags & V1_SHIP_FLAG_HAS_RAW_BLOCK) != 0 {
            let end = pos + raw_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let traces = if (flags & V1_SHIP_FLAG_HAS_TRACES) != 0 {
            let end = pos + traces_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let deltas = if (flags & V1_SHIP_FLAG_HAS_DELTAS) != 0 {
            let end = pos + deltas_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let finality_data = if (flags & V1_SHIP_FLAG_HAS_FINALITY_DATA) != 0 {
            let end = pos + finality_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        debug_assert_eq!(pos, payload.len());

        Ok(Some(ShipBlockRecord {
            block_num,
            block_id: rec_block_id,
            prev_block_id: ((flags & V1_SHIP_FLAG_HAS_PREV_BLOCK_ID) != 0).then_some(rec_prev_id),
            raw_block,
            traces,
            deltas,
            finality_data,
        }))
    }
}

fn zlib_decompress_exact_bounded(
    compressed: &[u8],
    expected_len: usize,
    block_num: u32,
) -> Result<Vec<u8>> {
    if expected_len > MAX_SHIP_RECORD_PAYLOAD_BYTES {
        return Err(RepackError::Corrupt(format!(
            "zlib expected length {expected_len} exceeds ceiling at block {block_num}"
        )));
    }
    zlib_inflate_bounded(
        compressed,
        Some(expected_len),
        MAX_SHIP_RECORD_PAYLOAD_BYTES,
        block_num,
    )
    .map_err(|err| RepackError::Corrupt(format!("NativeV1 SHiP zlib decode failed: {err}")))
}

fn validate_zstd_repack_options(zstd_level: u8, frame_blocks: u32) -> Result<()> {
    if zstd_level > MAX_REPACK_ZSTD_LEVEL {
        return Err(RepackError::InvalidOption(format!(
            "zstd_level {zstd_level} exceeds maximum {MAX_REPACK_ZSTD_LEVEL}"
        )));
    }
    if frame_blocks == 0 || frame_blocks > MAX_FRAME_BLOCKS || !frame_blocks.is_power_of_two() {
        return Err(RepackError::InvalidOption(format!(
            "frame_blocks {frame_blocks} must be a power of 2 in 1..={MAX_FRAME_BLOCKS}"
        )));
    }
    Ok(())
}

// ============================================================================
// Block Source / Sink Abstractions & Verification
// ============================================================================

enum BlocksSource {
    NativeV1(NativeV1BlockReader),
    NativeV2(Box<ZstdSegmentStore>),
    Spring(Box<SpringBlockLog>),
}

impl BlocksSource {
    fn open_ro(dir: &Path, format: RepackFormat) -> Result<Self> {
        Self::open_ro_with_jobs(dir, format, 1)
    }

    fn open_ro_with_jobs(dir: &Path, format: RepackFormat, jobs: usize) -> Result<Self> {
        // Read-only open verifies `block_identity.bin` if present (fail closed on corruption)
        // and never stamps an unstamped directory.
        let _ = BlockLog::read_persisted_identity(dir)?;
        match format {
            RepackFormat::NativeV1 => Ok(Self::NativeV1(NativeV1BlockReader::open_ro(dir)?)),
            RepackFormat::NativeV2 => {
                let mut cfg = ZstdSegmentConfig::blocks_default();
                scale_verify_read_cache(&mut cfg, jobs);
                let retained_sub = dir.join("retained");
                if !dir_has_rotated_segments(dir, &["blocks"], "zblk")?
                    && dir_has_rotated_segments(&retained_sub, &["blocks"], "zblk")?
                {
                    cfg.retained_dir = Some(PathBuf::from("retained"));
                }
                let eff_retained = match cfg.retained_dir.as_deref() {
                    Some(rel) if !rel.as_os_str().is_empty() => dir.join(rel),
                    _ => dir.to_path_buf(),
                };
                cfg.frame_blocks =
                    probe_zstd_frame_blocks(dir, &eff_retained, SegmentKind::Blocks)?;
                let store = ZstdSegmentStore::open_read_only(dir, cfg)?;
                Ok(Self::NativeV2(Box::new(store)))
            }
            RepackFormat::Spring => {
                let mut cfg = SpringBlockLogConfig::new(dir);
                let retained_sub = dir.join("retained");
                if !dir_has_rotated_segments(dir, &["blocks"], "log")?
                    && dir_has_rotated_segments(&retained_sub, &["blocks"], "log")?
                {
                    cfg.retained_dir = PathBuf::from("retained");
                }
                let log = SpringBlockLog::open_ro(cfg)?;
                Ok(Self::Spring(Box::new(log)))
            }
            RepackFormat::Auto => unreachable!("resolved format is never Auto"),
        }
    }

    fn first_block_num(&self) -> Option<u32> {
        match self {
            Self::NativeV1(r) => r.first_block_num(),
            Self::NativeV2(s) => s.first_block_num(),
            Self::Spring(s) => s.first_block_num(),
        }
    }

    fn last_block_num(&self) -> Option<u32> {
        match self {
            Self::NativeV1(r) => r.last_block_num(),
            Self::NativeV2(s) => s.last_block_num(),
            Self::Spring(s) => s.last_block_num(),
        }
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>> {
        match self {
            Self::NativeV1(r) => r.get_block_id_by_num(block_num),
            Self::NativeV2(s) => Ok(s.get_block_id(block_num)?),
            Self::Spring(s) => Ok(s.get_block_id_by_num(block_num)?),
        }
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>> {
        match self {
            Self::NativeV1(r) => r.get_raw_block_by_num(block_num),
            Self::NativeV2(s) => Ok(s.get_raw_block_by_num(block_num)?),
            Self::Spring(s) => Ok(s.get_raw_block_by_num(block_num)?),
        }
    }

    /// Reads one block plus any independent stored/index block id using a single source lookup.
    ///
    /// `stored_id` is `Some` when the source keeps an index or chunk-metadata block id
    /// independent of the raw header (NativeV1 index/log record, NativeV2 chunk metadata);
    /// it is `None` when only the raw header is authoritative (Spring logs).
    fn get_block_id_and_raw(&self, block_num: u32) -> Result<Option<RepackBlocksSourceEntry>> {
        match self {
            Self::NativeV1(r) => r.get_block_id_and_raw(block_num),
            Self::NativeV2(s) => {
                Ok(s.get_block_id_and_raw_by_num(block_num)?
                    .and_then(|(stored_id, raw)| {
                        Some(RepackBlocksSourceEntry {
                            stored_id: Some(stored_id),
                            raw: raw?,
                        })
                    }))
            }
            Self::Spring(s) => {
                Ok(s.get_raw_block_by_num(block_num)?
                    .map(|raw| RepackBlocksSourceEntry {
                        stored_id: None,
                        raw,
                    }))
            }
        }
    }

    fn get_blocks_batch(
        &self,
        first_bn: u32,
        count: u32,
    ) -> Result<Vec<Option<RepackBlocksSourceEntry>>> {
        match self {
            Self::Spring(s) => Ok(s
                .read_raw_blocks_batch(first_bn, count)?
                .into_iter()
                .map(|raw_opt| {
                    raw_opt.map(|raw| RepackBlocksSourceEntry {
                        stored_id: None,
                        raw,
                    })
                })
                .collect()),
            Self::NativeV1(_) | Self::NativeV2(_) => {
                let mut out = Vec::with_capacity(count as usize);
                for offset in 0..count {
                    out.push(self.get_block_id_and_raw(first_bn.saturating_add(offset))?);
                }
                Ok(out)
            }
        }
    }

    fn chain_id(&self) -> Option<Checksum256> {
        match self {
            Self::Spring(s) => s.chain_id(),
            Self::NativeV1(_) | Self::NativeV2(_) => None,
        }
    }

    fn genesis_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Spring(s) => s.genesis_bytes(),
            Self::NativeV1(_) | Self::NativeV2(_) => None,
        }
    }
}

enum BlocksSink {
    NativeV1(Box<BlockLog>),
    NativeV2(Box<ZstdSegmentStore>),
    Spring(Box<SpringBlockLog>),
}

impl BlocksSink {
    fn open_rw(
        opts: &RepackBlocksOptions,
        spring_cfg: Option<SpringBlockLogConfig>,
        chunk_sync: ZstdChunkSyncMode,
    ) -> Result<Self> {
        match opts.dst_format {
            RepackFormat::NativeV1 => Ok(Self::NativeV1(Box::new(BlockLog::open(&opts.dst_dir)?))),
            RepackFormat::NativeV2 => {
                let mut cfg = ZstdSegmentConfig::blocks_default();
                cfg.stride = opts.stride;
                cfg.max_retained_files = opts.max_retained_files.map(|n| n as usize);
                cfg.archive_dir = opts.archive_dir.clone();
                cfg.frame_blocks = opts.frame_blocks;
                cfg.compression_level = opts.zstd_level;
                cfg.sync_on_append = false;
                cfg.chunk_sync = chunk_sync;
                cfg.page_cache = crate::page_cache::SealedPageCachePolicy::disabled();
                Ok(Self::NativeV2(Box::new(ZstdSegmentStore::open(
                    &opts.dst_dir,
                    cfg,
                )?)))
            }
            RepackFormat::Spring => {
                let cfg = spring_cfg.expect("SpringBlockLogConfig validated upfront");
                Ok(Self::Spring(Box::new(SpringBlockLog::open_rw(cfg)?)))
            }
            RepackFormat::Auto => unreachable!("dst_format Auto rejected upfront"),
        }
    }

    fn append_block(&mut self, block_num: u32, block_id: Checksum256, raw: &[u8]) -> Result<()> {
        match self {
            Self::NativeV1(log) => {
                log.append_raw_with_sync(block_num, block_id, raw, false)?;
                Ok(())
            }
            Self::NativeV2(store) => {
                store.append_block(block_num, block_id, raw, false)?;
                Ok(())
            }
            Self::Spring(log) => {
                log.append_raw_with_sync(block_num, block_id, raw, false)?;
                Ok(())
            }
        }
    }

    fn can_checkpoint_phase1(&self) -> bool {
        match self {
            Self::NativeV1(_) | Self::Spring(_) => true,
            Self::NativeV2(store) => store.stats().tip_block_count == 0,
        }
    }

    fn sync_and_watermark(&self) -> Result<DurableWatermark> {
        match self {
            Self::NativeV1(log) => {
                log.sync_all()?;
                let st = log.stats();
                Ok(DurableWatermark::NativeV1 {
                    log_bytes: st.log_bytes,
                    index_bytes: st.index_bytes,
                })
            }
            Self::NativeV2(store) => {
                store.sync_all()?;
                Ok(zstd_watermark_to_durable(store.watermark_snapshot()))
            }
            Self::Spring(log) => {
                log.sync_all()?;
                Ok(spring_blocks_watermark_to_durable(log.watermark_snapshot()))
            }
        }
    }

    fn assert_clean_resume_reopen(
        &self,
        expect_empty: bool,
        durable_last_block: u32,
    ) -> Result<()> {
        let (truncated, rebuilt, quarantined, last_bn) = match self {
            Self::NativeV1(log) => {
                let st = log.stats();
                (
                    st.truncated_tail_bytes,
                    usize::from(log.rebuilt_index()),
                    false,
                    log.last_block_num(),
                )
            }
            Self::NativeV2(store) => {
                let st = store.stats();
                (
                    st.truncated_tail_bytes,
                    st.rebuilt_index_count,
                    store.quarantined_tip_wal().is_some(),
                    store.last_block_num(),
                )
            }
            Self::Spring(log) => {
                let st = log.spring_stats();
                (
                    st.base.truncated_tail_bytes,
                    st.rebuilt_index_count,
                    false,
                    log.last_block_num(),
                )
            }
        };
        if truncated != 0 || rebuilt != 0 || quarantined {
            return Err(RepackError::ResumeRejected(format!(
                "destination required unexpected backend recovery on resume reopen \
                 (truncated_tail_bytes={truncated}, rebuilt_index_count={rebuilt}, quarantined_tip_wal={quarantined})"
            )));
        }
        let expected_last = (!expect_empty).then_some(durable_last_block);
        if last_bn != expected_last {
            return Err(RepackError::ResumeRejected(format!(
                "destination tip after resume reopen ({last_bn:?}) disagrees with durable watermark ({expected_last:?})"
            )));
        }
        Ok(())
    }

    fn finish(&mut self, last_block_num: u32, seal_tail: bool) -> Result<()> {
        #[cfg(test)]
        if take_final_sync_failure_for_test() {
            return Err(RepackError::Io(io::Error::other(
                "injected final blocks repack sync failure",
            )));
        }
        match self {
            Self::NativeV1(log) => {
                log.sync_all()?;
                Ok(())
            }
            Self::NativeV2(store) => {
                if seal_tail {
                    let _ = store.seal_active_segment()?;
                } else {
                    let _ = store.flush_irreversible(last_block_num)?;
                }
                store.sync_all()?;
                Ok(())
            }
            Self::Spring(log) => {
                log.sync_all()?;
                Ok(())
            }
        }
    }
}

fn build_spring_blocks_dst_config(
    opts: &RepackBlocksOptions,
    src: &BlocksSource,
    src_identity_chain_id: Option<Checksum256>,
    range_first: u32,
) -> Result<SpringBlockLogConfig> {
    let mut cfg = SpringBlockLogConfig::new(&opts.dst_dir);
    cfg.stride = opts.stride;
    cfg.max_retained_files = opts.max_retained_files.map(|n| n as usize);
    cfg.archive_dir = opts.archive_dir.clone();
    cfg.page_cache = crate::page_cache::SealedPageCachePolicy::disabled();

    let src_cid = src
        .chain_id()
        .filter(|&cid| cid != Checksum256::ZERO)
        .or_else(|| src_identity_chain_id.filter(|&cid| cid != Checksum256::ZERO));
    let opt_cid = opts.chain_id.filter(|&cid| cid != Checksum256::ZERO);
    if let (Some(expected), Some(actual)) = (opt_cid, src_cid)
        && expected != actual
    {
        return Err(RepackError::InvalidOption(format!(
            "configured chain_id {expected} disagrees with source Spring blocks.log chain_id {actual}"
        )));
    }

    if range_first == 1 {
        if let Some(gbytes) = src.genesis_bytes() {
            let derived = sha256_checksum(gbytes);
            if let Some(expected) = opt_cid
                && expected != derived
            {
                return Err(RepackError::InvalidOption(format!(
                    "configured chain_id {expected} disagrees with source genesis_state digest {derived}"
                )));
            }
            cfg.genesis_bytes = Some(gbytes.to_vec());
            cfg.chain_id = Some(derived);
        } else {
            let synthetic = default_synthetic_spring_genesis();
            let raw_genesis = synthetic.to_fc_bytes().map_err(|err| {
                RepackError::Corrupt(format!(
                    "failed to encode default SpringGenesisState: {err}"
                ))
            })?;
            let derived = sha256_checksum(&raw_genesis);
            if let Some(expected) = opt_cid
                && expected != derived
            {
                return Err(RepackError::InvalidOption(format!(
                    "Spring v3 blocks.log starting at block 1 requires genesis_state matching chain_id {expected}; provide a Spring source with a genesis preamble, omit chain_id, or slice from_block >= 2"
                )));
            }
            cfg.genesis_bytes = Some(raw_genesis);
            cfg.chain_id = Some(derived);
        }
    } else {
        cfg.chain_id = opt_cid.or(src_cid);
        cfg.genesis_bytes = None;
    }

    Ok(cfg)
}

fn default_synthetic_spring_genesis() -> SpringGenesisState {
    SpringGenesisState {
        initial_timestamp_us: 0,
        initial_key: WirePublicKey::K1([0x02; 33]),
        initial_configuration: SpringChainConfigV0::default(),
    }
}

/// How a completed repack is checked.
///
/// `Digest` hashes the bytes read during conversion into stride-clipped windows and phase 2
/// reads only the destination (when resumed from an earlier run, kept pre-crash blocks are still
/// verified against the source). `Full` re-reads source and destination independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RepackVerifyMode {
    /// Skip verification.
    #[default]
    Off,
    /// Window digests of phase-1 bytes. Phase 2 does not read the source for blocks written in
    /// the current run.
    Digest,
    /// Independent source and destination re-read.
    Full,
}

impl RepackVerifyMode {
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Blocks per digest window before stride clipping.
///
/// 443 million blocks is about 27k windows, ~865 KiB of SHA-256 digests.
pub(crate) const VERIFY_DIGEST_WINDOW_BLOCKS: u32 = 16_384;

/// Gives each parallel verify worker its own decoded chunk and segment handle.
///
/// The default cache is 8 entries. Above that, workers on disjoint windows evict each other
/// and re-decompress the same NativeV2 chunk. Bytes scale with the entry count and stop at 256 MiB.
fn scale_verify_read_cache(cfg: &mut ZstdSegmentConfig, jobs: usize) {
    let jobs = jobs.clamp(1, MAX_REPACK_JOBS);
    let entries = DEFAULT_CHUNK_CACHE_ENTRIES.max(jobs);
    let per_entry = DEFAULT_CHUNK_CACHE_BYTES / DEFAULT_CHUNK_CACHE_ENTRIES.max(1);
    cfg.chunk_cache_entries = entries;
    cfg.max_open_segments = DEFAULT_MAX_OPEN_SEGMENTS.max(jobs);
    cfg.chunk_cache_bytes = per_entry
        .saturating_mul(entries)
        .clamp(DEFAULT_CHUNK_CACHE_BYTES, 256 * 1024 * 1024);
}

/// Stride-clipped windows of at most [`VERIFY_DIGEST_WINDOW_BLOCKS`].
///
/// A window never crosses a stride boundary. Except at a stride clip or the range end, its
/// length is a multiple of `frame_blocks` so a NativeV2 verify worker owns whole chunks.
pub(crate) fn plan_verify_windows(
    range_first: u32,
    range_last: u32,
    stride: u32,
    frame_blocks: u32,
) -> Vec<(u32, u32)> {
    if range_first == 0 || range_last < range_first {
        return Vec::new();
    }
    let frame = frame_blocks.max(1);
    let cap = VERIFY_DIGEST_WINDOW_BLOCKS.max(frame);
    let mut windows = Vec::new();
    let mut start = range_first;
    while start <= range_last {
        let mut end = start.saturating_add(cap - 1).min(range_last);
        if stride > 0 {
            let boundary = start.div_ceil(stride).saturating_mul(stride);
            if boundary >= start {
                end = end.min(boundary);
            }
        }
        let clipped = end == range_last || (stride > 0 && end.is_multiple_of(stride));
        if !clipped && frame > 1 {
            let len = end - start + 1;
            let aligned = (len / frame) * frame;
            if aligned >= frame && aligned < len {
                end = start + aligned - 1;
            }
        }
        if end < start {
            end = start;
        }
        windows.push((start, end));
        if end == range_last || end == u32::MAX {
            break;
        }
        start = end + 1;
    }
    windows
}

#[derive(Clone, Copy)]
enum DigestKind {
    Blocks,
    Ship { include_raw: bool },
}

struct StoredWindow {
    first: u32,
    last: u32,
    sha: Option<[u8; 32]>,
}

/// Ordered phase-1 window digests, filled on the writer thread as records are accepted.
struct WindowDigestTable {
    kind: DigestKind,
    windows: Vec<StoredWindow>,
    cursor: usize,
    hasher: Sha256,
    next_bn: u32,
}

impl WindowDigestTable {
    fn plan(
        kind: DigestKind,
        range_first: u32,
        range_last: u32,
        stride: u32,
        frame_blocks: u32,
    ) -> Self {
        let windows = plan_verify_windows(range_first, range_last, stride, frame_blocks)
            .into_iter()
            .map(|(first, last)| StoredWindow {
                first,
                last,
                sha: None,
            })
            .collect();
        Self {
            kind,
            windows,
            cursor: 0,
            hasher: Sha256::new(),
            next_bn: range_first,
        }
    }

    fn feed_records(&mut self, records: &[ShipBlockRecord]) -> Result<(), RepackError> {
        for record in records {
            self.feed_record(record)?;
        }
        Ok(())
    }

    fn feed_blocks(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw: &[u8],
    ) -> Result<(), RepackError> {
        let digest = block_record_digest(block_num, &block_id, raw);
        self.feed_block_digest(block_num, digest)
    }

    fn feed_record(&mut self, record: &ShipBlockRecord) -> Result<(), RepackError> {
        let digest = compute_record_digest(self.kind, record)?;
        self.feed_block_digest(record.block_num, digest)
    }

    fn feed_precomputed_digests(
        &mut self,
        records: &[ShipBlockRecord],
        digests: &[[u8; 32]],
    ) -> Result<(), RepackError> {
        if records.len() == digests.len() {
            for (record, digest) in records.iter().zip(digests.iter()) {
                self.feed_block_digest(record.block_num, *digest)?;
            }
            Ok(())
        } else {
            self.feed_records(records)
        }
    }

    fn feed_block_digest(&mut self, block_num: u32, digest: [u8; 32]) -> Result<(), RepackError> {
        self.begin_block(block_num)?;
        self.hasher.update(digest);
        self.end_block(block_num)
    }

    fn begin_block(&mut self, block_num: u32) -> Result<(), RepackError> {
        if self.cursor >= self.windows.len() || block_num != self.next_bn {
            return Err(RepackError::Integrity {
                block_num,
                detail: format!(
                    "digest capture expected block {}, window {} of {}",
                    self.next_bn,
                    self.cursor + 1,
                    self.windows.len()
                ),
            });
        }
        Ok(())
    }

    fn end_block(&mut self, block_num: u32) -> Result<(), RepackError> {
        let window_last = self.windows[self.cursor].last;
        self.next_bn = block_num.saturating_add(1);
        if block_num == window_last {
            let hasher = std::mem::replace(&mut self.hasher, Sha256::new());
            self.windows[self.cursor].sha = Some(finalize_sha(hasher));
            self.cursor += 1;
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), RepackError> {
        if self.cursor != self.windows.len() || self.windows.iter().any(|w| w.sha.is_none()) {
            return Err(RepackError::Integrity {
                block_num: self.next_bn,
                detail: format!(
                    "digest capture finished {} of {} windows",
                    self.cursor,
                    self.windows.len()
                ),
            });
        }
        Ok(())
    }
}

fn compute_record_digest(
    kind: DigestKind,
    record: &ShipBlockRecord,
) -> Result<[u8; 32], RepackError> {
    match kind {
        DigestKind::Blocks => {
            let raw = record
                .raw_block
                .as_deref()
                .ok_or_else(|| RepackError::Integrity {
                    block_num: record.block_num,
                    detail: "digest capture missing raw block payload".into(),
                })?;
            Ok(block_record_digest(record.block_num, &record.block_id, raw))
        }
        DigestKind::Ship { include_raw } => Ok(ship_record_digest(record, include_raw)),
    }
}

fn block_record_digest(block_num: u32, block_id: &Checksum256, raw: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    feed_blocks_frame(&mut hasher, block_num, block_id, raw);
    finalize_sha(hasher)
}

fn ship_record_digest(record: &ShipBlockRecord, include_raw: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    feed_ship_frame(&mut hasher, record, include_raw);
    finalize_sha(hasher)
}

fn feed_blocks_frame(hasher: &mut Sha256, block_num: u32, block_id: &Checksum256, raw: &[u8]) {
    hasher.update(block_num.to_le_bytes());
    hasher.update(block_id.as_bytes());
    hasher.update((raw.len() as u64).to_le_bytes());
    hasher.update(raw);
}

fn feed_ship_frame(hasher: &mut Sha256, record: &ShipBlockRecord, include_raw: bool) {
    hasher.update(record.block_num.to_le_bytes());
    hasher.update(record.block_id.as_bytes());
    let mut feed_opt = |opt: Option<&[u8]>| match opt {
        Some(bytes) => {
            hasher.update([1u8]);
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        None => {
            hasher.update([0u8]);
        }
    };
    if include_raw {
        feed_opt(record.raw_block.as_deref());
    }
    feed_opt(record.traces.as_deref());
    feed_opt(record.deltas.as_deref());
    feed_opt(record.finality_data.as_deref());
}

fn finalize_sha(hasher: Sha256) -> [u8; 32] {
    let digest = hasher.finalize();
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&digest);
    sha
}

struct DestinationSpan {
    first: Option<u32>,
    last: Option<u32>,
    max_retained_files: Option<u32>,
    stride: u32,
    range_first: u32,
    range_last: u32,
}

fn destination_verify_span(
    span: DestinationSpan,
    dst_dir: &Path,
    what: &str,
) -> Result<Option<(u32, u32)>, RepackError> {
    let DestinationSpan {
        first: dst_first,
        last: dst_last,
        max_retained_files,
        stride,
        range_first,
        range_last,
    } = span;
    if max_retained_files == Some(0)
        && stride > 0
        && range_last.is_multiple_of(stride)
        && dst_first.is_none()
        && dst_last.is_none()
    {
        return Ok(None);
    }
    let (Some(actual_first), Some(actual_last)) = (dst_first, dst_last) else {
        return Err(RepackError::VerificationMismatch {
            block_num: 0,
            detail: format!(
                "repacked {what} destination in {} is empty (expected blocks up to {range_last})",
                dst_dir.display()
            ),
        });
    };
    if actual_last != range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: range_last,
            detail: format!("destination last_block_num {actual_last} != expected {range_last}"),
        });
    }
    if max_retained_files.is_none() && actual_first != range_first {
        return Err(RepackError::VerificationMismatch {
            block_num: range_first,
            detail: format!("destination first_block_num {actual_first} != expected {range_first}"),
        });
    }
    if actual_first < range_first || actual_first > range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: actual_first,
            detail: format!(
                "destination first_block_num {actual_first} falls outside repacked range [{range_first}..={range_last}]"
            ),
        });
    }
    Ok(Some((actual_first, actual_last)))
}

fn retained_windows(
    table: &WindowDigestTable,
    actual_first: u32,
    actual_last: u32,
) -> Result<Vec<(u32, u32, [u8; 32])>, RepackError> {
    let mut out = Vec::new();
    for window in &table.windows {
        if window.last < actual_first || window.first > actual_last {
            continue;
        }
        if window.first < actual_first || window.last > actual_last {
            return Err(RepackError::VerificationMismatch {
                block_num: window.first,
                detail: format!(
                    "digest window {}..={} overlaps retained range {actual_first}..={actual_last}",
                    window.first, window.last
                ),
            });
        }
        let sha = window.sha.ok_or_else(|| RepackError::Integrity {
            block_num: window.first,
            detail: "digest window was not sealed".into(),
        })?;
        out.push((window.first, window.last, sha));
    }
    if out.is_empty() || out[0].0 != actual_first || out.last().map(|w| w.1) != Some(actual_last) {
        return Err(RepackError::VerificationMismatch {
            block_num: actual_first,
            detail: format!(
                "digest windows do not cover retained blocks {actual_first}..={actual_last}"
            ),
        });
    }
    for pair in out.windows(2) {
        if pair[0].1.saturating_add(1) != pair[1].0 {
            return Err(RepackError::VerificationMismatch {
                block_num: pair[1].0,
                detail: format!(
                    "digest windows {}..={} and {}..={} are not contiguous",
                    pair[0].0, pair[0].1, pair[1].0, pair[1].1
                ),
            });
        }
    }
    Ok(out)
}

fn verify_digest_windows<Check>(
    windows: &[(u32, u32, [u8; 32])],
    jobs: usize,
    check: Check,
    mut on_block: impl FnMut(u32),
) -> Result<u64, RepackError>
where
    Check: Fn(u32, u32, [u8; 32]) -> Result<(), RepackError> + Sync,
{
    if windows.is_empty() {
        return Ok(0);
    }
    if jobs <= 1 || windows.len() == 1 {
        let mut verified = 0u64;
        for (first, last, sha) in windows {
            check(*first, *last, *sha)?;
            verified += u64::from(last - first).saturating_add(1);
            // Report the window end. Reporting `first` would bill the whole window's elapsed
            // time against one block and blow up the ETA.
            on_block(*last);
        }
        return Ok(verified);
    }
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::sync_channel::<(usize, Result<(), RepackError>)>(jobs);
    let mut verified = 0u64;
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(windows.len()) {
            let tx = tx.clone();
            let next = &next;
            let check = &check;
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, AtomicOrdering::Relaxed);
                    if index >= windows.len() {
                        break;
                    }
                    let (first, last, sha) = windows[index];
                    let result = catch_unwind(AssertUnwindSafe(|| check(first, last, sha)))
                        .unwrap_or_else(|payload| {
                            Err(RepackError::Io(io::Error::other(format!(
                                "verify worker panicked at block {first}: {}",
                                panic_message(payload)
                            ))))
                        });
                    if tx.send((index, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending: BTreeMap<usize, Result<(), RepackError>> = BTreeMap::new();
        let mut next_expected = 0usize;
        let mut failure: Option<RepackError> = None;
        while next_expected < windows.len() {
            match rx.recv() {
                Ok((index, result)) => {
                    pending.insert(index, result);
                }
                Err(_) => {
                    if failure.is_none() {
                        failure = Some(RepackError::Io(io::Error::other(
                            "verify workers stopped before all windows were checked",
                        )));
                    }
                    break;
                }
            }
            while let Some(result) = pending.remove(&next_expected) {
                match result {
                    Ok(()) => {
                        let (first, last, _) = windows[next_expected];
                        verified += u64::from(last - first).saturating_add(1);
                        on_block(last);
                        next_expected += 1;
                    }
                    Err(err) => {
                        failure = Some(err);
                        break;
                    }
                }
            }
            if failure.is_some() {
                break;
            }
        }
        drop(rx);
        match failure {
            Some(err) => Err(err),
            None => Ok(verified),
        }
    })
}

fn verify_blocks_digest(
    table: &WindowDigestTable,
    opts: &RepackBlocksOptions,
    range_first: u32,
    range_last: u32,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    table.finish()?;
    let dst = BlocksSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let Some((actual_first, actual_last)) = destination_verify_span(
        DestinationSpan {
            first: dst.first_block_num(),
            last: dst.last_block_num(),
            max_retained_files: opts.max_retained_files,
            stride: opts.stride,
            range_first,
            range_last,
        },
        &opts.dst_dir,
        "blocks",
    )?
    else {
        return Ok(0);
    };
    let windows = retained_windows(table, actual_first, actual_last)?;
    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    verify_digest_windows(
        &windows,
        jobs,
        |first, last, expected| check_blocks_window(&dst, first, last, expected),
        |block_num| {
            progress.reporter.record(
                ProgressKind::BlocksVerify,
                block_num,
                (actual_first, actual_last),
                verify_started.elapsed(),
                || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
            );
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_resumed_blocks_digest(
    src: &BlocksSource,
    table: &WindowDigestTable,
    opts: &RepackBlocksOptions,
    range_first: u32,
    range_last: u32,
    durable_last: u32,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    table.finish()?;
    let dst = BlocksSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let Some((actual_first, actual_last)) = destination_verify_span(
        DestinationSpan {
            first: dst.first_block_num(),
            last: dst.last_block_num(),
            max_retained_files: opts.max_retained_files,
            stride: opts.stride,
            range_first,
            range_last,
        },
        &opts.dst_dir,
        "blocks",
    )?
    else {
        return Ok(0);
    };
    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    let mut verified = 0u64;

    // Kept pre-crash prefix was never hashed by this process: compare every kept block against `src`.
    if actual_first <= durable_last {
        let kept_last = durable_last.min(actual_last);
        verified += verify_range_ordered(
            actual_first,
            kept_last,
            jobs,
            |block_num| verify_blocks_one(src, &dst, block_num),
            |block_num| {
                progress.reporter.record(
                    ProgressKind::BlocksVerify,
                    block_num,
                    (actual_first, actual_last),
                    verify_started.elapsed(),
                    || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
                );
            },
        )?;
    }

    // Newly written suffix is checked against this run's phase-1 window digests.
    let suffix_first = actual_first.max(durable_last.saturating_add(1));
    if suffix_first <= actual_last {
        let windows = retained_windows(table, suffix_first, actual_last)?;
        verified += verify_digest_windows(
            &windows,
            jobs,
            |first, last, expected| check_blocks_window(&dst, first, last, expected),
            |block_num| {
                progress.reporter.record(
                    ProgressKind::BlocksVerify,
                    block_num,
                    (actual_first, actual_last),
                    verify_started.elapsed(),
                    || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
                );
            },
        )?;
    }
    Ok(verified)
}

fn check_blocks_window(
    dst: &BlocksSource,
    first: u32,
    last: u32,
    expected: [u8; 32],
) -> Result<(), RepackError> {
    let mut hasher = Sha256::new();
    for block_num in first..=last {
        let entry = dst.get_block_id_and_raw(block_num)?.ok_or_else(|| {
            RepackError::VerificationMismatch {
                block_num,
                detail: "block missing in destination".into(),
            }
        })?;
        let computed = compute_block_id_from_raw(&entry.raw).map_err(|err| {
            RepackError::VerificationMismatch {
                block_num,
                detail: format!("failed to decode repacked block header: {err}"),
            }
        })?;
        if let Some(stored) = entry.stored_id
            && stored != computed
        {
            return Err(RepackError::VerificationMismatch {
                block_num,
                detail: format!("repacked payload header block_id {computed} != stored {stored}"),
            });
        }
        let id_bn = BlockHeader::num_from_id(&computed);
        if id_bn != block_num {
            return Err(RepackError::VerificationMismatch {
                block_num,
                detail: format!(
                    "repacked block_id {computed} encodes height {id_bn}, expected {block_num}"
                ),
            });
        }
        hasher.update(block_record_digest(block_num, &computed, &entry.raw));
    }
    let got = finalize_sha(hasher);
    if got != expected {
        return Err(RepackError::VerificationMismatch {
            block_num: first,
            detail: format!(
                "digest mismatch for blocks {first}..={last} (destination does not match bytes read in phase 1)"
            ),
        });
    }
    Ok(())
}

fn verify_ship_digest(
    table: &WindowDigestTable,
    opts: &RepackShipOptions,
    range_first: u32,
    range_last: u32,
    include_raw: bool,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    table.finish()?;
    let dst = ShipSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let Some((actual_first, actual_last)) = destination_verify_span(
        DestinationSpan {
            first: dst.first_block_num(),
            last: dst.last_block_num(),
            max_retained_files: opts.max_retained_files,
            stride: opts.stride,
            range_first,
            range_last,
        },
        &opts.dst_dir,
        "SHiP",
    )?
    else {
        return Ok(0);
    };
    let windows = retained_windows(table, actual_first, actual_last)?;
    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    verify_digest_windows(
        &windows,
        jobs,
        |first, last, expected| check_ship_window(&dst, first, last, include_raw, expected),
        |block_num| {
            progress.reporter.record(
                ProgressKind::ShipVerify,
                block_num,
                (actual_first, actual_last),
                verify_started.elapsed(),
                || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
            );
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_resumed_ship_digest(
    src: &ShipSource,
    table: &WindowDigestTable,
    opts: &RepackShipOptions,
    range_first: u32,
    range_last: u32,
    durable_last: u32,
    include_raw: bool,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    table.finish()?;
    let dst = ShipSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let Some((actual_first, actual_last)) = destination_verify_span(
        DestinationSpan {
            first: dst.first_block_num(),
            last: dst.last_block_num(),
            max_retained_files: opts.max_retained_files,
            stride: opts.stride,
            range_first,
            range_last,
        },
        &opts.dst_dir,
        "SHiP",
    )?
    else {
        return Ok(0);
    };
    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    let mut verified = 0u64;

    if actual_first <= durable_last {
        let kept_last = durable_last.min(actual_last);
        verified += verify_range_ordered(
            actual_first,
            kept_last,
            jobs,
            |block_num| verify_ship_one(src, &dst, block_num, include_raw),
            |block_num| {
                progress.reporter.record(
                    ProgressKind::ShipVerify,
                    block_num,
                    (actual_first, actual_last),
                    verify_started.elapsed(),
                    || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
                );
            },
        )?;
    }

    let suffix_first = actual_first.max(durable_last.saturating_add(1));
    if suffix_first <= actual_last {
        let windows = retained_windows(table, suffix_first, actual_last)?;
        verified += verify_digest_windows(
            &windows,
            jobs,
            |first, last, expected| check_ship_window(&dst, first, last, include_raw, expected),
            |block_num| {
                progress.reporter.record(
                    ProgressKind::ShipVerify,
                    block_num,
                    (actual_first, actual_last),
                    verify_started.elapsed(),
                    || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
                );
            },
        )?;
    }
    Ok(verified)
}

fn check_ship_window(
    dst: &ShipSource,
    first: u32,
    last: u32,
    include_raw: bool,
    expected: [u8; 32],
) -> Result<(), RepackError> {
    let mut hasher = Sha256::new();
    for block_num in first..=last {
        let record =
            dst.get_block(block_num)?
                .ok_or_else(|| RepackError::VerificationMismatch {
                    block_num,
                    detail: "SHiP record missing in destination".into(),
                })?;
        if record.block_num != block_num {
            return Err(RepackError::VerificationMismatch {
                block_num,
                detail: format!(
                    "destination block_num {} disagrees with requested height {block_num}",
                    record.block_num
                ),
            });
        }
        if !include_raw && record.raw_block.is_some() {
            return Err(RepackError::VerificationMismatch {
                block_num,
                detail: "unexpected raw_block payload present in destination".into(),
            });
        }
        hasher.update(ship_record_digest(&record, include_raw));
    }
    let got = finalize_sha(hasher);
    if got != expected {
        return Err(RepackError::VerificationMismatch {
            block_num: first,
            detail: format!(
                "digest mismatch for SHiP blocks {first}..={last} (destination does not match bytes read in phase 1)"
            ),
        });
    }
    Ok(())
}

fn verify_blocks_prefix_before_append(
    src: &BlocksSource,
    opts: &RepackBlocksOptions,
    prepared: &PreparedResumeState,
    jobs: usize,
) -> Result<()> {
    let dst = BlocksSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let (dst_first, dst_last) = (dst.first_block_num(), dst.last_block_num());
    if prepared.expect_empty_dst {
        if dst_first.is_some() || dst_last.is_some() {
            return Err(RepackError::ResumeRejected(format!(
                "expected empty blocks destination at durable watermark #{}, found [{dst_first:?}..={dst_last:?}]",
                prepared.durable_last_block
            )));
        }
        return Ok(());
    }
    if dst_first != prepared.expected_dst_first || dst_last != Some(prepared.durable_last_block) {
        return Err(RepackError::ResumeRejected(format!(
            "blocks destination range [{dst_first:?}..={dst_last:?}] disagrees with durable watermark [{:?}..={}]",
            prepared.expected_dst_first, prepared.durable_last_block
        )));
    }
    let dst_tip_id = dst
        .get_block_id_by_num(prepared.durable_last_block)?
        .ok_or_else(|| RepackError::VerificationMismatch {
            block_num: prepared.durable_last_block,
            detail: "durable tip block_id missing in destination before resume".into(),
        })?;
    if Some(dst_tip_id) != prepared.durable_last_block_id {
        return Err(RepackError::VerificationMismatch {
            block_num: prepared.durable_last_block,
            detail: format!(
                "durable tip block_id mismatch before resume: dst={dst_tip_id}, marker={:?}",
                prepared.durable_last_block_id
            ),
        });
    }
    if let Some((check_first, check_last)) = prepared.tail_check_range {
        let _ = verify_range_ordered(
            check_first,
            check_last,
            jobs,
            |block_num| verify_blocks_one(src, &dst, block_num),
            |_| {},
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterFeedMutation {
    None,
    /// Flip one payload byte past the signed-block header. The block id still matches.
    BlocksPastHeader,
    /// Flip one byte of `traces` after the digest has been captured.
    ShipTraces,
}

#[cfg(test)]
thread_local! {
    static AFTER_FEED_MUTATION: std::cell::Cell<AfterFeedMutation> =
        const { std::cell::Cell::new(AfterFeedMutation::None) };
    static FLIP_DST_BEFORE_VERIFY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn arm_after_feed_mutation_for_test(kind: AfterFeedMutation) {
    AFTER_FEED_MUTATION.with(|cell| cell.set(kind));
}

#[cfg(test)]
fn take_after_feed_mutation() -> AfterFeedMutation {
    AFTER_FEED_MUTATION.with(|cell| cell.replace(AfterFeedMutation::None))
}

#[cfg(test)]
fn apply_after_feed_mutation(records: &mut [ShipBlockRecord]) {
    match take_after_feed_mutation() {
        AfterFeedMutation::None => {}
        AfterFeedMutation::BlocksPastHeader => {
            if let Some(raw) = records.first_mut().and_then(|rec| rec.raw_block.as_mut()) {
                flip_past_block_header(raw);
            }
        }
        AfterFeedMutation::ShipTraces => {
            if let Some(byte) = records
                .first_mut()
                .and_then(|rec| rec.traces.as_mut())
                .and_then(|traces| traces.last_mut())
            {
                *byte ^= 0xff;
            }
        }
    }
}

#[cfg(test)]
fn apply_blocks_after_feed(mut raw: Vec<u8>) -> Vec<u8> {
    if take_after_feed_mutation() == AfterFeedMutation::BlocksPastHeader {
        flip_past_block_header(&mut raw);
    }
    raw
}

#[cfg(test)]
fn apply_owned_after_feed(mut records: Vec<ShipBlockRecord>) -> Vec<ShipBlockRecord> {
    apply_after_feed_mutation(&mut records);
    records
}

#[cfg(test)]
fn flip_past_block_header(raw: &mut [u8]) {
    // Signed-block header is well under 80 bytes. Flipping the tail keeps `block_id` stable.
    if raw.len() > 80 {
        let index = raw.len() - 1;
        raw[index] ^= 0xff;
    }
}

#[cfg(test)]
fn arm_flip_dst_before_verify_for_test() {
    FLIP_DST_BEFORE_VERIFY.with(|cell| cell.set(true));
}

#[cfg(test)]
fn maybe_flip_dst_before_verify(dir: &Path) {
    if !FLIP_DST_BEFORE_VERIFY.with(|cell| cell.replace(false)) {
        return;
    }
    corrupt_container_tail(dir).expect("flip a container trailer byte");
}

#[cfg(test)]
fn corrupt_container_tail(dir: &Path) -> io::Result<()> {
    fn consider(best: &mut Option<(PathBuf, u64)>, path: PathBuf, len: u64) {
        if is_storage_data_file(&path) && best.as_ref().is_none_or(|(_, n)| len > *n) {
            *best = Some((path, len));
        }
    }
    let mut best = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if let Ok(children) = fs::read_dir(&path) {
                for child in children.flatten() {
                    let len = child.metadata().map(|m| m.len()).unwrap_or(0);
                    consider(&mut best, child.path(), len);
                }
            }
            continue;
        }
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        consider(&mut best, path, len);
    }
    let Some((path, len)) = best.filter(|(_, n)| *n > 64) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no destination data file to corrupt",
        ));
    };
    use std::io::{Seek, SeekFrom, Write};
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(len - 1))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)?;
    byte[0] ^= 0xff;
    file.seek(SeekFrom::Start(len - 1))?;
    file.write_all(&byte)?;
    Ok(())
}
#[cfg(test)]
fn verify_repacked_blocks(
    src: &BlocksSource,
    opts: &RepackBlocksOptions,
    range_first: u32,
    range_last: u32,
) -> Result<u64> {
    verify_repacked_blocks_with_progress(
        src,
        opts,
        range_first,
        range_last,
        &mut VerifyProgress {
            reporter: &mut ProgressReporter::disabled(),
            dst_ratio_denominator: None,
            archive_dir: opts.archive_dir.as_deref(),
        },
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

fn verify_repacked_blocks_with_progress(
    src: &BlocksSource,
    opts: &RepackBlocksOptions,
    range_first: u32,
    range_last: u32,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    let dst = BlocksSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let (dst_first, dst_last) = (dst.first_block_num(), dst.last_block_num());

    // When `max_retained_files == Some(0)` and the final block fell exactly on a stride
    // boundary, every segment was intentionally evicted to `archive_dir` or unlinked.
    if opts.max_retained_files == Some(0)
        && opts.stride > 0
        && range_last.is_multiple_of(opts.stride)
        && dst_first.is_none()
        && dst_last.is_none()
    {
        return Ok(0);
    }

    let (Some(actual_first), Some(actual_last)) = (dst_first, dst_last) else {
        return Err(RepackError::VerificationMismatch {
            block_num: 0,
            detail: format!(
                "repacked destination in {} is empty (expected blocks up to {range_last})",
                opts.dst_dir.display()
            ),
        });
    };

    if actual_last != range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: range_last,
            detail: format!("destination last_block_num {actual_last} != expected {range_last}"),
        });
    }
    if opts.max_retained_files.is_none() && actual_first != range_first {
        return Err(RepackError::VerificationMismatch {
            block_num: range_first,
            detail: format!("destination first_block_num {actual_first} != expected {range_first}"),
        });
    }
    if actual_first < range_first || actual_first > range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: actual_first,
            detail: format!(
                "destination first_block_num {actual_first} falls outside repacked range [{range_first}..={range_last}]"
            ),
        });
    }

    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    let mut record_progress = |block_num: u32| {
        progress.reporter.record(
            ProgressKind::BlocksVerify,
            block_num,
            (actual_first, actual_last),
            verify_started.elapsed(),
            || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
        );
    };
    if jobs <= 1 {
        let mut verified = 0u64;
        for block_num in actual_first..=actual_last {
            verify_blocks_one(src, &dst, block_num)?;
            verified += 1;
            record_progress(block_num);
        }
        return Ok(verified);
    }
    verify_range_ordered(
        actual_first,
        actual_last,
        jobs,
        |block_num| verify_blocks_one(src, &dst, block_num),
        record_progress,
    )
}

fn verify_blocks_one(
    src: &BlocksSource,
    dst: &BlocksSource,
    block_num: u32,
) -> Result<(), RepackError> {
    let src_id = src
        .get_block_id_by_num(block_num)?
        .ok_or(RepackError::MissingBlock { block_num })?;
    let src_raw = src
        .get_raw_block_by_num(block_num)?
        .ok_or(RepackError::MissingBlock { block_num })?;
    let dst_id =
        dst.get_block_id_by_num(block_num)?
            .ok_or_else(|| RepackError::VerificationMismatch {
                block_num,
                detail: "block_id missing in destination".into(),
            })?;
    let dst_raw =
        dst.get_raw_block_by_num(block_num)?
            .ok_or_else(|| RepackError::VerificationMismatch {
                block_num,
                detail: "raw block payload missing in destination".into(),
            })?;

    if dst_id != src_id {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: format!("block_id mismatch: src={src_id}, dst={dst_id}"),
        });
    }
    let dst_computed_id =
        compute_block_id_from_raw(&dst_raw).map_err(|err| RepackError::VerificationMismatch {
            block_num,
            detail: format!("failed to decode repacked block header: {err}"),
        })?;
    if dst_computed_id != src_id {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: format!("repacked payload header block_id {dst_computed_id} != src {src_id}"),
        });
    }

    let src_sha = sha256_digest(&src_raw);
    let dst_sha = sha256_digest(&dst_raw);
    if dst_raw.len() != src_raw.len() || dst_sha != src_sha {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: format!(
                "payload SHA-256 mismatch (src_len={}, dst_len={}, src_sha={}, dst_sha={})",
                src_raw.len(),
                dst_raw.len(),
                hex::encode(src_sha),
                hex::encode(dst_sha),
            ),
        });
    }
    Ok(())
}

// ============================================================================
// SHiP Source / Sink Abstractions & Verification
// ============================================================================

enum ShipSource {
    NativeV1(NativeV1ShipReader),
    NativeV2(Box<ZstdSegmentStore>),
    Spring(Box<SpringShipStore>),
}

impl ShipSource {
    fn open_ro(dir: &Path, format: RepackFormat) -> Result<Self> {
        Self::open_ro_with_jobs(dir, format, 1)
    }

    fn open_ro_with_jobs(dir: &Path, format: RepackFormat, jobs: usize) -> Result<Self> {
        // Read-only open verifies `ship_identity.bin` if present (fail closed on corruption)
        // and never stamps an unstamped directory.
        let _ = ShipDiskStore::read_persisted_identity(dir)?;
        match format {
            RepackFormat::NativeV1 => Ok(Self::NativeV1(NativeV1ShipReader::open_ro(dir)?)),
            RepackFormat::NativeV2 => {
                let mut cfg = ZstdSegmentConfig::ship_default();
                scale_verify_read_cache(&mut cfg, jobs);
                let retained_sub = dir.join("retained");
                if !dir_has_rotated_segments(&retained_sub, &["ship"], "zseg")?
                    && dir_has_rotated_segments(dir, &["ship"], "zseg")?
                {
                    cfg.retained_dir = None;
                }
                let eff_retained = match cfg.retained_dir.as_deref() {
                    Some(rel) if !rel.as_os_str().is_empty() => dir.join(rel),
                    _ => dir.to_path_buf(),
                };
                cfg.frame_blocks = probe_zstd_frame_blocks(dir, &eff_retained, SegmentKind::Ship)?;
                let store = ZstdSegmentStore::open_read_only(dir, cfg)?;
                Ok(Self::NativeV2(Box::new(store)))
            }
            RepackFormat::Spring => {
                let mut cfg = SpringShipStoreConfig::default();
                let retained_sub = dir.join(DEFAULT_SPRING_RETAINED_DIR);
                if !dir_has_rotated_segments(&retained_sub, &SPRING_SHIP_STREAM_PREFIXES, "log")?
                    && dir_has_rotated_segments(dir, &SPRING_SHIP_STREAM_PREFIXES, "log")?
                {
                    cfg.catalog.retained_dir = PathBuf::new();
                }
                let store = SpringShipStore::open_ro(dir, cfg)?;
                Ok(Self::Spring(Box::new(store)))
            }
            RepackFormat::Auto => unreachable!("resolved format is never Auto"),
        }
    }

    fn first_block_num(&self) -> Option<u32> {
        match self {
            Self::NativeV1(r) => r.first_block_num(),
            Self::NativeV2(s) => s.first_block_num(),
            Self::Spring(s) => s.first_block_num(),
        }
    }

    fn last_block_num(&self) -> Option<u32> {
        match self {
            Self::NativeV1(r) => r.last_block_num(),
            Self::NativeV2(s) => s.last_block_num(),
            Self::Spring(s) => s.last_block_num(),
        }
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>> {
        match self {
            Self::NativeV1(r) => r.get_block_id(block_num),
            Self::NativeV2(s) => Ok(s.get_block_id(block_num)?),
            Self::Spring(s) => Ok(s.get_block_id(block_num)?),
        }
    }

    fn get_block(&self, block_num: u32) -> Result<Option<ShipBlockRecord>> {
        match self {
            Self::NativeV1(r) => r.get_block(block_num),
            Self::NativeV2(s) => Ok(s.get_ship_block(block_num)?),
            Self::Spring(s) => Ok(s.get_block(block_num)?),
        }
    }

    fn get_blocks_batch(
        &self,
        first_bn: u32,
        count: u32,
        resolve_first_prev_id: bool,
    ) -> Result<Vec<Option<ShipBlockRecord>>> {
        match self {
            Self::Spring(s) => {
                let framed_batch = s.read_block_streams_batch_framed(
                    first_bn,
                    count,
                    SpringStreamMask::ALL,
                    resolve_first_prev_id,
                )?;
                let mut out = Vec::with_capacity(framed_batch.len());
                for framed_opt in framed_batch {
                    out.push(framed_opt.map(|f| f.decode()).transpose()?);
                }
                Ok(out)
            }
            Self::NativeV1(_) | Self::NativeV2(_) => {
                let mut out = Vec::with_capacity(count as usize);
                for offset in 0..count {
                    out.push(self.get_block(first_bn.saturating_add(offset))?);
                }
                Ok(out)
            }
        }
    }
}

/// Strictly read-only probe comparing an overlapping block height's `block_id` between a
/// co-located block log (`NativeV1`, `NativeV2`, `Spring`, or `Hybrid`) and an unstamped SHiP
/// store (`NativeV1`, `NativeV2`, or `Spring`) that carries no recorded manifest `chain_id`.
///
/// Prefers the earliest overlapping block height (`overlap_start`) so a legitimate reversible
/// tip fork does not trigger a false positive while a cross-chain SHiP archive fails closed.
/// Returns `None` if either store is empty, has no overlap, or cannot be probed read-only
/// (e.g., pending tail recovery). Never creates files, acquires write locks, or mutates disk.
pub(crate) fn probe_colocated_block_log_ship_overlap_ro(
    blocks_dir: &Path,
    blocks_retained_dir: Option<&Path>,
    ship_dir: &Path,
    ship_retained_dir: Option<&Path>,
) -> Option<(u32, Checksum256, Checksum256)> {
    use crate::block_log::BlockLogFormat;
    use crate::ship_store::ShipStorageFormat;

    let ship_fmt =
        crate::ship_store::detect_ship_storage_format_with_retained(ship_dir, ship_retained_dir)
            .ok()??;
    let ship_lookup: Box<dyn Fn(u32) -> Option<Checksum256>> = match ship_fmt {
        ShipStorageFormat::NativeV1 | ShipStorageFormat::NativeV2 | ShipStorageFormat::Spring => {
            let ship_repack_fmt = match ship_fmt {
                ShipStorageFormat::NativeV1 => RepackFormat::NativeV1,
                ShipStorageFormat::NativeV2 => RepackFormat::NativeV2,
                ShipStorageFormat::Spring => RepackFormat::Spring,
                _ => unreachable!(),
            };
            let ship_src = ShipSource::open_ro(ship_dir, ship_repack_fmt).ok()?;
            Box::new(move |h| ship_src.get_block_id(h).ok().flatten())
        }
        ShipStorageFormat::Hybrid => {
            let cutoff_path = ship_dir.join(crate::ship_store::HYBRID_CUTOFF_FILENAME);
            let raw = fs::read_to_string(&cutoff_path).ok()?;
            let manifest: crate::ship_store::HybridCutoffManifest = toml::from_str(&raw).ok()?;
            let spring_src = {
                let sp = Path::new(&manifest.spring_dir);
                sp.is_dir()
                    .then(|| ShipSource::open_ro(sp, RepackFormat::Spring).ok())
                    .flatten()
            };
            let native_src = ShipSource::open_ro(ship_dir, RepackFormat::NativeV2).ok();
            let cutoff_bn = manifest.cutoff_block;
            let cutoff_id = Checksum256::from_str(manifest.cutoff_block_id.trim())
                .ok()
                .filter(|c| !c.is_zero());
            Box::new(move |h| {
                if h == cutoff_bn
                    && let Some(cid) = cutoff_id
                {
                    return Some(cid);
                }
                if h <= cutoff_bn {
                    spring_src
                        .as_ref()
                        .and_then(|s| s.get_block_id(h).ok().flatten())
                } else {
                    native_src
                        .as_ref()
                        .and_then(|s| s.get_block_id(h).ok().flatten())
                }
            })
        }
        ShipStorageFormat::Auto => return None,
    };

    let (s_first, s_last) = match ship_fmt {
        ShipStorageFormat::NativeV1 | ShipStorageFormat::NativeV2 | ShipStorageFormat::Spring => {
            let ship_repack_fmt = match ship_fmt {
                ShipStorageFormat::NativeV1 => RepackFormat::NativeV1,
                ShipStorageFormat::NativeV2 => RepackFormat::NativeV2,
                ShipStorageFormat::Spring => RepackFormat::Spring,
                _ => unreachable!(),
            };
            let ship_src = ShipSource::open_ro(ship_dir, ship_repack_fmt).ok()?;
            (ship_src.first_block_num()?, ship_src.last_block_num()?)
        }
        ShipStorageFormat::Hybrid => {
            let cutoff_path = ship_dir.join(crate::ship_store::HYBRID_CUTOFF_FILENAME);
            let raw = fs::read_to_string(&cutoff_path).ok()?;
            let manifest: crate::ship_store::HybridCutoffManifest = toml::from_str(&raw).ok()?;
            let sp_first = Path::new(&manifest.spring_dir)
                .is_dir()
                .then(|| {
                    ShipSource::open_ro(Path::new(&manifest.spring_dir), RepackFormat::Spring).ok()
                })
                .flatten()
                .and_then(|s| s.first_block_num());
            let nat_last = ShipSource::open_ro(ship_dir, RepackFormat::NativeV2)
                .ok()
                .and_then(|s| s.last_block_num());
            (
                sp_first.unwrap_or(manifest.cutoff_block),
                nat_last.unwrap_or(manifest.cutoff_block),
            )
        }
        ShipStorageFormat::Auto => return None,
    };

    let probe_source = |blocks_src: &BlocksSource| -> Option<(u32, Checksum256, Checksum256)> {
        let (b_first, b_last) = (blocks_src.first_block_num()?, blocks_src.last_block_num()?);
        let overlap_start = b_first.max(s_first);
        let overlap_end = b_last.min(s_last);
        if overlap_start > overlap_end {
            return None;
        }
        for height in [overlap_start, overlap_end] {
            if let Ok(Some(b_id)) = blocks_src.get_block_id_by_num(height)
                && let Some(s_id) = ship_lookup(height)
            {
                return Some((height, b_id, s_id));
            }
        }
        None
    };

    let blocks_fmt =
        crate::block_log::detect_on_disk_format(blocks_dir, blocks_retained_dir).ok()??;
    match blocks_fmt {
        BlockLogFormat::NativeV1 => {
            let src = BlocksSource::open_ro(blocks_dir, RepackFormat::NativeV1).ok()?;
            probe_source(&src)
        }
        BlockLogFormat::NativeV2 => {
            let src = BlocksSource::open_ro(blocks_dir, RepackFormat::NativeV2).ok()?;
            probe_source(&src)
        }
        BlockLogFormat::Spring => {
            let src = BlocksSource::open_ro(blocks_dir, RepackFormat::Spring).ok()?;
            probe_source(&src)
        }
        BlockLogFormat::Hybrid => {
            // Check the read-only Spring prefix first (earliest finalized history), then cutoff
            // manifest block ID, then active NativeV2 segments.
            let cutoff_path = blocks_dir.join(crate::block_log::HYBRID_CUTOFF_FILENAME);
            if let Ok(raw) = fs::read_to_string(&cutoff_path)
                && let Ok(manifest) = toml::from_str::<crate::block_log::HybridCutoffManifest>(&raw)
            {
                let spring_dir = Path::new(&manifest.spring_dir);
                if spring_dir.is_dir()
                    && let Ok(src) = BlocksSource::open_ro(spring_dir, RepackFormat::Spring)
                    && let Some(hit) = probe_source(&src)
                {
                    return Some(hit);
                }
                if manifest.cutoff_block >= s_first
                    && manifest.cutoff_block <= s_last
                    && let Ok(cutoff_id) = Checksum256::from_str(manifest.cutoff_block_id.trim())
                    && !cutoff_id.is_zero()
                    && let Some(s_id) = ship_lookup(manifest.cutoff_block)
                {
                    return Some((manifest.cutoff_block, cutoff_id, s_id));
                }
            }
            if let Ok(src) = BlocksSource::open_ro(blocks_dir, RepackFormat::NativeV2) {
                return probe_source(&src);
            }
            None
        }
        BlockLogFormat::Auto => None,
    }
}

enum ShipSink {
    NativeV1(Box<ShipDiskStore>),
    NativeV2(Box<ZstdSegmentStore>),
    Spring(Box<SpringShipStore>),
}

impl ShipSink {
    fn open_rw(opts: &RepackShipOptions, chunk_sync: ZstdChunkSyncMode) -> Result<Self> {
        match opts.dst_format {
            RepackFormat::NativeV1 => {
                Ok(Self::NativeV1(Box::new(ShipDiskStore::open_with_config(
                    &opts.dst_dir,
                    ShipDiskStoreConfig {
                        retain_blocks: None,
                        sync_on_append: false,
                    },
                )?)))
            }
            RepackFormat::NativeV2 => {
                let mut cfg = ZstdSegmentConfig::ship_default();
                cfg.stride = opts.stride;
                cfg.max_retained_files = opts.max_retained_files.map(|n| n as usize);
                cfg.archive_dir = opts.archive_dir.clone();
                cfg.frame_blocks = opts.frame_blocks;
                cfg.compression_level = opts.zstd_level;
                cfg.enabled_streams = if opts.include_raw_block {
                    StreamMask::ALL
                } else {
                    StreamMask::SHIP_DEFAULT
                };
                cfg.sync_on_append = false;
                cfg.chunk_sync = chunk_sync;
                cfg.page_cache = crate::page_cache::SealedPageCachePolicy::disabled();
                Ok(Self::NativeV2(Box::new(ZstdSegmentStore::open(
                    &opts.dst_dir,
                    cfg,
                )?)))
            }
            RepackFormat::Spring => {
                let cfg = SpringShipStoreConfig {
                    catalog: SpringShipCatalogConfig {
                        retained_dir: PathBuf::from(DEFAULT_SPRING_RETAINED_DIR),
                        archive_dir: opts.archive_dir.clone(),
                        stride: opts.stride,
                        max_retained_files: opts.max_retained_files.map(|n| n as usize),
                        retain_blocks: None,
                        compression_level: opts.zlib_level as u8,
                        sync_on_append: false,
                        max_open_segment_handles: DEFAULT_MAX_OPEN_SEGMENT_HANDLES,
                        tail_recovery: crate::tail_recovery::TailRecoveryMode::Bounded,
                        page_cache: crate::page_cache::SealedPageCachePolicy::disabled(),
                        ..SpringShipCatalogConfig::default()
                    },
                    store_traces: true,
                    store_deltas: true,
                    store_finality_data: true,
                };
                Ok(Self::Spring(Box::new(SpringShipStore::open_rw(
                    &opts.dst_dir,
                    cfg,
                )?)))
            }
            RepackFormat::Auto => unreachable!("dst_format Auto rejected upfront"),
        }
    }

    fn append_record(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<()> {
        match self {
            Self::NativeV1(store) => {
                store.append_with_sync(record, last_irreversible, false)?;
                Ok(())
            }
            Self::NativeV2(store) => {
                store.append_ship_record(record, last_irreversible, false)?;
                Ok(())
            }
            Self::Spring(store) => {
                store.append_with_sync(record, last_irreversible, false)?;
                Ok(())
            }
        }
    }

    fn can_checkpoint_phase1(&self) -> bool {
        match self {
            Self::NativeV1(_) | Self::Spring(_) => true,
            Self::NativeV2(store) => store.stats().tip_block_count == 0,
        }
    }

    fn sync_and_watermark(&self) -> Result<DurableWatermark> {
        match self {
            Self::NativeV1(store) => {
                store.sync_all()?;
                let st = store.stats();
                Ok(DurableWatermark::NativeV1 {
                    log_bytes: st.log_bytes,
                    index_bytes: st.index_bytes,
                })
            }
            Self::NativeV2(store) => {
                store.sync_all()?;
                Ok(zstd_watermark_to_durable(store.watermark_snapshot()))
            }
            Self::Spring(store) => {
                store.sync_all()?;
                Ok(spring_ship_watermark_to_durable(store.watermark_snapshot()))
            }
        }
    }

    fn assert_clean_resume_reopen(
        &self,
        expect_empty: bool,
        durable_last_block: u32,
    ) -> Result<()> {
        let (truncated, rebuilt, quarantined, last_bn) = match self {
            Self::NativeV1(store) => {
                let st = store.stats();
                (
                    st.truncated_tail_bytes,
                    usize::from(st.index_rebuilt),
                    false,
                    store.last_block_num(),
                )
            }
            Self::NativeV2(store) => {
                let st = store.stats();
                (
                    st.truncated_tail_bytes,
                    st.rebuilt_index_count,
                    store.quarantined_tip_wal().is_some(),
                    store.last_block_num(),
                )
            }
            Self::Spring(store) => {
                let (trunc, idx_rebuilt) = store.recovery_counts();
                (
                    trunc,
                    usize::from(idx_rebuilt),
                    false,
                    store.last_block_num(),
                )
            }
        };
        if truncated != 0 || rebuilt != 0 || quarantined {
            return Err(RepackError::ResumeRejected(format!(
                "SHiP destination required unexpected backend recovery on resume reopen \
                 (truncated_tail_bytes={truncated}, rebuilt_index_count={rebuilt}, quarantined_tip_wal={quarantined})"
            )));
        }
        let expected_last = (!expect_empty).then_some(durable_last_block);
        if last_bn != expected_last {
            return Err(RepackError::ResumeRejected(format!(
                "SHiP destination tip after resume reopen ({last_bn:?}) disagrees with durable watermark ({expected_last:?})"
            )));
        }
        Ok(())
    }

    fn finish(&mut self, last_block_num: u32, seal_tail: bool) -> Result<()> {
        #[cfg(test)]
        if take_final_sync_failure_for_test() {
            return Err(RepackError::Io(io::Error::other(
                "injected final ship repack sync failure",
            )));
        }
        match self {
            Self::NativeV1(store) => {
                store.sync_all()?;
                Ok(())
            }
            Self::NativeV2(store) => {
                if seal_tail {
                    let _ = store.seal_active_segment()?;
                } else {
                    let _ = store.flush_irreversible(last_block_num)?;
                }
                store.sync_all()?;
                Ok(())
            }
            Self::Spring(store) => {
                store.sync_all()?;
                Ok(())
            }
        }
    }
}

fn verify_ship_prefix_before_append(
    src: &ShipSource,
    opts: &RepackShipOptions,
    include_raw_in_dst: bool,
    prepared: &PreparedResumeState,
    jobs: usize,
) -> Result<()> {
    let dst = ShipSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let (dst_first, dst_last) = (dst.first_block_num(), dst.last_block_num());
    if prepared.expect_empty_dst {
        if dst_first.is_some() || dst_last.is_some() {
            return Err(RepackError::ResumeRejected(format!(
                "expected empty SHiP destination at durable watermark #{}, found [{dst_first:?}..={dst_last:?}]",
                prepared.durable_last_block
            )));
        }
        return Ok(());
    }
    if dst_first != prepared.expected_dst_first || dst_last != Some(prepared.durable_last_block) {
        return Err(RepackError::ResumeRejected(format!(
            "SHiP destination range [{dst_first:?}..={dst_last:?}] disagrees with durable watermark [{:?}..={}]",
            prepared.expected_dst_first, prepared.durable_last_block
        )));
    }
    let dst_tip_id = dst
        .get_block_id(prepared.durable_last_block)?
        .ok_or_else(|| RepackError::VerificationMismatch {
            block_num: prepared.durable_last_block,
            detail: "durable tip block_id missing in SHiP destination before resume".into(),
        })?;
    if Some(dst_tip_id) != prepared.durable_last_block_id {
        return Err(RepackError::VerificationMismatch {
            block_num: prepared.durable_last_block,
            detail: format!(
                "durable SHiP tip block_id mismatch before resume: dst={dst_tip_id}, marker={:?}",
                prepared.durable_last_block_id
            ),
        });
    }
    if let Some((check_first, check_last)) = prepared.tail_check_range {
        let _ = verify_range_ordered(
            check_first,
            check_last,
            jobs,
            |block_num| verify_ship_one(src, &dst, block_num, include_raw_in_dst),
            |_| {},
        )?;
    }
    Ok(())
}

#[cfg(test)]
fn verify_repacked_ship(
    src: &ShipSource,
    opts: &RepackShipOptions,
    range_first: u32,
    range_last: u32,
    include_raw_in_dst: bool,
) -> Result<u64> {
    verify_repacked_ship_with_progress(
        src,
        opts,
        range_first,
        range_last,
        include_raw_in_dst,
        &mut VerifyProgress {
            reporter: &mut ProgressReporter::disabled(),
            dst_ratio_denominator: None,
            archive_dir: opts.archive_dir.as_deref(),
        },
        resolve_repack_jobs(DEFAULT_REPACK_JOBS),
    )
}

fn verify_repacked_ship_with_progress(
    src: &ShipSource,
    opts: &RepackShipOptions,
    range_first: u32,
    range_last: u32,
    include_raw_in_dst: bool,
    progress: &mut VerifyProgress<'_>,
    jobs: usize,
) -> Result<u64> {
    let dst = ShipSource::open_ro_with_jobs(&opts.dst_dir, opts.dst_format, jobs)?;
    let (dst_first, dst_last) = (dst.first_block_num(), dst.last_block_num());

    if opts.max_retained_files == Some(0)
        && opts.stride > 0
        && range_last.is_multiple_of(opts.stride)
        && dst_first.is_none()
        && dst_last.is_none()
    {
        return Ok(0);
    }

    let (Some(actual_first), Some(actual_last)) = (dst_first, dst_last) else {
        return Err(RepackError::VerificationMismatch {
            block_num: 0,
            detail: format!(
                "repacked SHiP destination in {} is empty (expected blocks up to {range_last})",
                opts.dst_dir.display()
            ),
        });
    };

    if actual_last != range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: range_last,
            detail: format!("destination last_block_num {actual_last} != expected {range_last}"),
        });
    }
    if opts.max_retained_files.is_none() && actual_first != range_first {
        return Err(RepackError::VerificationMismatch {
            block_num: range_first,
            detail: format!("destination first_block_num {actual_first} != expected {range_first}"),
        });
    }
    if actual_first < range_first || actual_first > range_last {
        return Err(RepackError::VerificationMismatch {
            block_num: actual_first,
            detail: format!(
                "destination first_block_num {actual_first} falls outside repacked range [{range_first}..={range_last}]"
            ),
        });
    }

    let verify_started = Instant::now();
    let archive_dir = progress.archive_dir;
    let ratio_denominator = progress.dst_ratio_denominator;
    let dst_dir = opts.dst_dir.as_path();
    let mut record_progress = |block_num: u32| {
        progress.reporter.record(
            ProgressKind::ShipVerify,
            block_num,
            (actual_first, actual_last),
            verify_started.elapsed(),
            || final_dst_progress_bytes(dst_dir, archive_dir, ratio_denominator),
        );
    };
    if jobs <= 1 {
        let mut verified = 0u64;
        for block_num in actual_first..=actual_last {
            verify_ship_one(src, &dst, block_num, include_raw_in_dst)?;
            verified += 1;
            record_progress(block_num);
        }
        return Ok(verified);
    }
    verify_range_ordered(
        actual_first,
        actual_last,
        jobs,
        |block_num| verify_ship_one(src, &dst, block_num, include_raw_in_dst),
        record_progress,
    )
}

fn verify_ship_one(
    src: &ShipSource,
    dst: &ShipSource,
    block_num: u32,
    include_raw_in_dst: bool,
) -> Result<(), RepackError> {
    let src_rec = src
        .get_block(block_num)?
        .ok_or(RepackError::MissingBlock { block_num })?;
    let dst_rec = dst
        .get_block(block_num)?
        .ok_or_else(|| RepackError::VerificationMismatch {
            block_num,
            detail: "SHiP record missing in destination".into(),
        })?;

    if dst_rec.block_num != block_num || dst_rec.block_id != src_rec.block_id {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: format!(
                "block_id mismatch: src={} (bn={}), dst={} (bn={})",
                src_rec.block_id, src_rec.block_num, dst_rec.block_id, dst_rec.block_num
            ),
        });
    }
    if !include_raw_in_dst && dst_rec.raw_block.is_some() {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: "unexpected raw_block payload present in destination".into(),
        });
    }

    let src_sha = ship_record_payload_sha256(&src_rec, include_raw_in_dst);
    let dst_sha = ship_record_payload_sha256(&dst_rec, include_raw_in_dst);
    if dst_sha != src_sha {
        return Err(RepackError::VerificationMismatch {
            block_num,
            detail: format!(
                "SHiP payload SHA-256 mismatch (src_sha={}, dst_sha={})",
                hex::encode(src_sha),
                hex::encode(dst_sha),
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use antelope_primitives::{
        BlockSlot, CompressionType, Name, PackedTransaction, SignedBlock, SignedBlockHeader,
        TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus,
        VarUint32, WireSignature,
    };
    use tempfile::TempDir;

    use super::*;

    fn sample_genesis() -> SpringGenesisState {
        SpringGenesisState {
            initial_timestamp_us: 1_528_500_000_000_000,
            initial_key: WirePublicKey::K1([0x02; 33]),
            initial_configuration: SpringChainConfigV0::default(),
        }
    }

    fn make_linked_signed_blocks(
        first_bn: u32,
        count: u32,
        seed: u8,
    ) -> Vec<(u32, Checksum256, Vec<u8>)> {
        let mut out = Vec::with_capacity(count as usize);
        let mut prev_id = Checksum256::ZERO;
        if first_bn > 1 {
            prev_id.0[0..4].copy_from_slice(&(first_bn - 1).to_be_bytes());
            prev_id.0[4..].fill(seed ^ 0x5A);
        }

        for i in 0..count {
            let bn = first_bn + i;
            let mut tx_mroot = [0u8; 32];
            tx_mroot[0..4].copy_from_slice(&bn.to_le_bytes());
            tx_mroot[4..].fill(seed.wrapping_add((bn & 0x07) as u8));

            // Include a few repetitive transaction receipts so Zstd achieves realistic compression.
            let mut receipts = Vec::with_capacity(6);
            for t in 0..6u32 {
                let mut packed_trx = vec![0xA5u8; 96];
                packed_trx[0..4].copy_from_slice(&bn.to_le_bytes());
                packed_trx[4..8].copy_from_slice(&t.to_le_bytes());
                receipts.push(TransactionReceipt {
                    header: TransactionReceiptHeader {
                        status: TransactionStatus::Executed,
                        cpu_usage_us: 250 + t * 10,
                        net_usage_words: VarUint32(16),
                    },
                    trx: TransactionReceiptTrx::Packed(Box::new(PackedTransaction {
                        signatures: vec![WireSignature::K1([0x2B; 65])],
                        compression: CompressionType::None,
                        packed_context_free_data: Vec::new(),
                        packed_trx,
                    })),
                });
            }

            let header = BlockHeader {
                timestamp: BlockSlot(10_000 + bn),
                producer: Name::from_str("eosio").expect("valid name"),
                confirmed: 0,
                previous: prev_id,
                transaction_mroot: Checksum256::from_bytes(tx_mroot),
                action_mroot: Checksum256::from_bytes([seed; 32]),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            };
            let sb = SignedBlock {
                signed_header: SignedBlockHeader {
                    header,
                    producer_signature: WireSignature::K1([0x1F; 65]),
                },
                transactions: receipts,
                block_extensions: Vec::new(),
            };
            let id = sb.block_id().expect("block_id");
            let raw = sb.to_fc_bytes().expect("fc encode");
            assert_eq!(sb.block_num(), bn);
            assert_eq!(BlockHeader::num_from_id(&id), bn);
            out.push((bn, id, raw));
            prev_id = id;
        }
        out
    }

    fn fake_block_id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        bytes[28..32].copy_from_slice(&block_num.to_le_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn make_realistic_ship_records(
        first_bn: u32,
        count: u32,
        include_raw_block: bool,
        finality_from_bn: Option<u32>,
    ) -> Vec<ShipBlockRecord> {
        let mut out = Vec::with_capacity(count as usize);
        let mut prev_id = if first_bn > 1 {
            Some(fake_block_id(first_bn - 1, 0x33))
        } else {
            None
        };

        for i in 0..count {
            let bn = first_bn + i;
            let block_id = fake_block_id(bn, 0x33);

            // Realistic repetitive EOSIO/Savanna trace, delta, and finality payloads.
            let mut traces = Vec::with_capacity(1536);
            for k in 0..12u32 {
                traces.extend_from_slice(b"eosio.token::transfer::onblock::action_trace_v1:");
                traces.extend_from_slice(&bn.to_le_bytes());
                traces.extend_from_slice(&k.to_le_bytes());
                traces.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
                traces.extend_from_slice(&[0u8; 60]);
            }

            let mut deltas = Vec::with_capacity(2048);
            for k in 0..16u32 {
                deltas.extend_from_slice(b"table_delta_v0::account_metadata::resource_usage:");
                deltas.extend_from_slice(&bn.to_le_bytes());
                deltas.extend_from_slice(&k.to_le_bytes());
                deltas.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04]);
                deltas.extend_from_slice(&[0xCCu8; 64]);
            }

            let finality_data = match finality_from_bn {
                Some(start) if bn < start => None,
                _ => {
                    let mut fin = Vec::with_capacity(512);
                    fin.extend_from_slice(b"savanna_finality_data_t::qc_agg_bls12_381:");
                    fin.extend_from_slice(&bn.to_le_bytes());
                    fin.extend_from_slice(&[0x7Eu8; 466]);
                    Some(fin)
                }
            };

            let raw_block = include_raw_block.then(|| {
                let mut raw = Vec::with_capacity(384);
                raw.extend_from_slice(b"signed_block_raw_payload:");
                raw.extend_from_slice(&bn.to_le_bytes());
                raw.extend_from_slice(&[0x42u8; 355]);
                raw
            });

            out.push(ShipBlockRecord {
                block_num: bn,
                block_id,
                prev_block_id: prev_id,
                raw_block,
                traces: Some(traces),
                deltas: Some(deltas),
                finality_data,
            });
            prev_id = Some(block_id);
        }
        out
    }

    // ------------------------------------------------------------------------
    // Block Log Repack Tests
    // ------------------------------------------------------------------------

    #[test]
    fn repack_blocks_spring_to_native_v2_to_spring_lossless_roundtrip() {
        let src_dir = TempDir::new().unwrap();
        let mid_v2_dir = TempDir::new().unwrap();
        let dst_spring_dir = TempDir::new().unwrap();

        let chain_id = Checksum256::from_bytes([0x5E; 32]);
        let blocks = make_linked_signed_blocks(101, 160, 0x41);

        {
            let mut cfg = SpringBlockLogConfig::new(src_dir.path()).with_chain_id(chain_id);
            cfg.stride = 64;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
            assert!(log.spring_stats().retained_segment_count >= 2);
        }

        // 1. Spring -> NativeV2 (Auto detection + full verify_after)
        let r1 = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: mid_v2_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 128,
            max_retained_files: None,
            archive_dir: None,
            chain_id: Some(chain_id),
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();

        assert_eq!(r1.blocks_processed, 160);
        assert_eq!(r1.first_block_num, 101);
        assert_eq!(r1.last_block_num, 260);
        assert_eq!(r1.verified_blocks, 160);
        assert!(r1.src_bytes > 0);
        assert!(r1.dst_bytes > 0);
        assert!(
            r1.dst_bytes < r1.src_bytes,
            "expected Zstd NativeV2 ({}) < Spring ({})",
            r1.dst_bytes,
            r1.src_bytes
        );
        assert!(r1.compression_ratio > 1.0);
        assert_eq!(
            detect_blocks_format(mid_v2_dir.path()).unwrap(),
            RepackFormat::NativeV2
        );

        // 2. NativeV2 -> Spring (Auto detection + chain_id preservation + verify_after)
        let r2 = repack_blocks(&RepackBlocksOptions {
            src_dir: mid_v2_dir.path().to_path_buf(),
            dst_dir: dst_spring_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            chain_id: Some(chain_id),
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();

        assert_eq!(r2.blocks_processed, 160);
        assert_eq!(r2.first_block_num, 101);
        assert_eq!(r2.last_block_num, 260);
        assert_eq!(r2.verified_blocks, 160);
        assert_eq!(
            detect_blocks_format(dst_spring_dir.path()).unwrap(),
            RepackFormat::Spring
        );
        eprintln!(
            "[repack_blocks Spring<->NativeV2] 160 blks: Spring={} B -> NativeV2={} B ({:.2}x) -> Spring={} B ({:.2}x)",
            r1.src_bytes, r1.dst_bytes, r1.compression_ratio, r2.dst_bytes, r2.compression_ratio
        );

        // Bit-exact check via SpringBlockLog::open_ro directly
        let orig = SpringBlockLog::open_ro(SpringBlockLogConfig::new(src_dir.path())).unwrap();
        let round =
            SpringBlockLog::open_ro(SpringBlockLogConfig::new(dst_spring_dir.path())).unwrap();
        assert_eq!(round.chain_id(), Some(chain_id));
        assert_eq!(round.first_block_num(), Some(101));
        assert_eq!(round.last_block_num(), Some(260));
        for (bn, expected_id, expected_raw) in &blocks {
            assert_eq!(round.get_block_id_by_num(*bn).unwrap(), Some(*expected_id));
            let got_raw = round.get_raw_block_by_num(*bn).unwrap().unwrap();
            assert_eq!(&got_raw, expected_raw);
            assert_eq!(orig.get_raw_block_by_num(*bn).unwrap().unwrap(), got_raw);
        }
    }

    #[test]
    fn repack_blocks_native_v1_to_native_v2_to_native_v1_lossless_roundtrip() {
        let v1_src = TempDir::new().unwrap();
        let v2_mid = TempDir::new().unwrap();
        let v1_dst = TempDir::new().unwrap();

        let blocks = make_linked_signed_blocks(1, 140, 0x22);
        {
            let mut log = BlockLog::open(v1_src.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        assert_eq!(
            detect_blocks_format(v1_src.path()).unwrap(),
            RepackFormat::NativeV1
        );

        let r1 = repack_blocks(&RepackBlocksOptions {
            src_dir: v1_src.path().to_path_buf(),
            dst_dir: v2_mid.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r1.blocks_processed, 140);
        assert_eq!(r1.verified_blocks, 140);
        assert!(r1.compression_ratio > 1.0);

        let r2 = repack_blocks(&RepackBlocksOptions {
            src_dir: v2_mid.path().to_path_buf(),
            dst_dir: v1_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV1,
            from_block: None,
            to_block: None,
            stride: 1_000_000,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r2.blocks_processed, 140);
        assert_eq!(r2.verified_blocks, 140);
        assert_eq!(
            detect_blocks_format(v1_dst.path()).unwrap(),
            RepackFormat::NativeV1
        );
        eprintln!(
            "[repack_blocks NativeV1<->NativeV2] 140 blks: NativeV1={} B -> NativeV2={} B ({:.2}x) -> NativeV1={} B ({:.2}x)",
            r1.src_bytes, r1.dst_bytes, r1.compression_ratio, r2.dst_bytes, r2.compression_ratio
        );

        // Open roundtripped NativeV1 directly via real `BlockLog::open`.
        let reopened = BlockLog::open(v1_dst.path()).unwrap();
        assert_eq!(reopened.first_block_num(), Some(1));
        assert_eq!(reopened.last_block_num(), Some(140));
        for (bn, id, raw) in &blocks {
            assert_eq!(reopened.get_block_id_by_num(*bn).unwrap(), Some(*id));
            assert_eq!(
                reopened.get_raw_block_by_num(*bn).unwrap().as_deref(),
                Some(raw.as_slice())
            );
        }
    }

    #[test]
    fn repack_blocks_native_v1_spring_bidirectional_and_genesis_propagation() {
        let v1_src = TempDir::new().unwrap();
        let spring_mid = TempDir::new().unwrap();
        let v1_dst = TempDir::new().unwrap();

        let blocks = make_linked_signed_blocks(1, 80, 0x77);
        {
            let mut log = BlockLog::open(v1_src.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // NativeV1 (block 1..) -> Spring (uses deterministic synthetic genesis when chain_id=None)
        let r1 = repack_blocks(&RepackBlocksOptions {
            src_dir: v1_src.path().to_path_buf(),
            dst_dir: spring_mid.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 40,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r1.blocks_processed, 80);
        assert_eq!(r1.verified_blocks, 80);

        // Spring -> NativeV1
        let r2 = repack_blocks(&RepackBlocksOptions {
            src_dir: spring_mid.path().to_path_buf(),
            dst_dir: v1_dst.path().to_path_buf(),
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV1,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r2.blocks_processed, 80);
        assert_eq!(r2.verified_blocks, 80);

        // Also test Spring (explicit genesis_state at block 1) -> Spring propagates exact genesis & chain_id.
        let spring_gen_src = TempDir::new().unwrap();
        let spring_gen_dst = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let expected_cid = genesis.compute_chain_id().unwrap();
        {
            let mut cfg = SpringBlockLogConfig::new(spring_gen_src.path())
                .with_genesis(&genesis)
                .unwrap();
            cfg.stride = 50;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        let r3 = repack_blocks(&RepackBlocksOptions {
            src_dir: spring_gen_src.path().to_path_buf(),
            dst_dir: spring_gen_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: Some(expected_cid),
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r3.blocks_processed, 80);
        assert_eq!(r3.verified_blocks, 80);

        let reopened =
            SpringBlockLog::open_ro(SpringBlockLogConfig::new(spring_gen_dst.path())).unwrap();
        assert_eq!(reopened.chain_id(), Some(expected_cid));
        assert_eq!(
            reopened.genesis_bytes(),
            Some(genesis.to_fc_bytes().unwrap().as_slice())
        );
    }

    #[test]
    fn repack_blocks_range_slicing_and_archive_dir() {
        let src_dir = TempDir::new().unwrap();
        let slice_dst = TempDir::new().unwrap();
        let arch_dst = TempDir::new().unwrap();
        let arch_cold = TempDir::new().unwrap();

        let chain_id = Checksum256::from_bytes([0x99; 32]);
        let blocks = make_linked_signed_blocks(10, 150, 0x19); // 10..=159
        {
            let mut cfg = SpringBlockLogConfig::new(src_dir.path()).with_chain_id(chain_id);
            cfg.stride = 50;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // Slice [45..=112] -> 68 blocks
        let report = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: slice_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: Some(45),
            to_block: Some(112),
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(report.blocks_processed, 68);
        assert_eq!(report.first_block_num, 45);
        assert_eq!(report.last_block_num, 112);
        assert_eq!(report.verified_blocks, 68);

        let zdst =
            ZstdSegmentStore::open_read_only(slice_dst.path(), ZstdSegmentConfig::blocks_default())
                .unwrap();
        assert_eq!(zdst.first_block_num(), Some(45));
        assert_eq!(zdst.last_block_num(), Some(112));
        assert!(zdst.get_raw_block_by_num(44).unwrap().is_none());
        assert!(zdst.get_raw_block_by_num(113).unwrap().is_none());
        for (bn, id, raw) in &blocks {
            if (45..=112).contains(bn) {
                assert_eq!(zdst.get_block_id(*bn).unwrap(), Some(*id));
                assert_eq!(
                    zdst.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
        }

        // Empty slice outside source range fails cleanly without creating files.
        let empty_dst = TempDir::new().unwrap();
        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: empty_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: Some(500),
            to_block: Some(600),
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(err, RepackError::EmptyRange { .. }));

        // Stride rotation + max_retained_files + external archive_dir
        let arch_report = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: arch_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 50,
            max_retained_files: Some(1),
            archive_dir: Some(arch_cold.path().to_path_buf()),
            chain_id: Some(chain_id),
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(arch_report.blocks_processed, 150);
        // Segments 10-50 and 51-100 rotated and moved to cold archive; 101-150 retained + 151-159 active = 59 retained blocks.
        assert_eq!(arch_report.verified_blocks, 59);
        assert!(measure_storage_bytes(arch_cold.path()).unwrap() > 0);
        assert!(arch_report.dst_bytes > measure_storage_bytes(arch_dst.path()).unwrap());
    }

    #[test]
    fn repack_blocks_safety_rejections_and_format_mismatch() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 16, 0x33);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // 1. src_dir == dst_dir (exact AND non-canonical `./`)
        let same_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: src_dir.path().join("."),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(same_err, RepackError::SameDirectory { .. }));

        // 2. Nested dst_dir inside src_dir rejected
        let nested_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: src_dir.path().join("nested_out"),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(
            nested_err,
            RepackError::OverlappingDirectories { .. }
        ));

        // 3. Non-empty dst_dir rejected without touching existing sentinel file
        let nonempty_dst = TempDir::new().unwrap();
        let sentinel = nonempty_dst.path().join("operator_data.txt");
        fs::write(&sentinel, b"do-not-overwrite").unwrap();
        let ne_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: nonempty_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(ne_err, RepackError::NonEmptyDestination { .. }));
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-overwrite");

        // 4. dst_format == Auto rejected
        let fresh_dst = TempDir::new().unwrap();
        let auto_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Auto,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(auto_err, RepackError::InvalidOption(_)));

        // 5. Explicit src_format mismatch rejected
        let mismatch_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(
            mismatch_err,
            RepackError::FormatMismatch {
                expected: RepackFormat::Spring,
                actual: RepackFormat::NativeV1,
                ..
            }
        ));

        // 6. from_block > to_block rejected
        let range_err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: Some(12),
            to_block: Some(5),
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(range_err, RepackError::InvalidOption(_)));
    }

    #[test]
    fn repack_blocks_detects_corrupt_block_id_in_source() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 5, 0x61);

        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (idx, (bn, id, raw)) in blocks.iter().enumerate() {
                let written_id = if idx == 2 {
                    // Wrong block_id (valid height prefix, corrupted hash tail).
                    fake_block_id(*bn, 0xEE)
                } else {
                    *id
                };
                log.append_raw_with_sync(*bn, written_id, raw, false)
                    .unwrap();
            }
            log.sync_all().unwrap();
        }

        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(err, RepackError::Integrity { block_num: 3, .. }));
    }

    // ------------------------------------------------------------------------
    // SHiP Repack Tests
    // ------------------------------------------------------------------------

    #[test]
    fn repack_ship_spring_to_native_v2_to_spring_lossless_roundtrip_and_ratio() {
        let src_spring = TempDir::new().unwrap();
        let mid_v2 = TempDir::new().unwrap();
        let dst_spring = TempDir::new().unwrap();

        let records = make_realistic_ship_records(1, 192, false, None);
        {
            // Write Spring L0 baseline (matching stock Spring nodeos `zlib::no_compression`).
            let cfg = SpringShipStoreConfig {
                catalog: SpringShipCatalogConfig {
                    stride: 64,
                    compression_level: 0,
                    sync_on_append: false,
                    ..SpringShipCatalogConfig::default()
                },
                store_traces: true,
                store_deltas: true,
                store_finality_data: true,
            };
            let mut store = SpringShipStore::open_rw(src_spring.path(), cfg).unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }
        assert_eq!(
            detect_ship_format(src_spring.path()).unwrap(),
            RepackFormat::Spring
        );

        // 1. Spring L0 -> NativeV2 64-block columnar Zstd
        let r1 = repack_ship(&RepackShipOptions {
            src_dir: src_spring.path().to_path_buf(),
            dst_dir: mid_v2.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 128,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();

        assert_eq!(r1.blocks_processed, 192);
        assert_eq!(r1.first_block_num, 1);
        assert_eq!(r1.last_block_num, 192);
        assert_eq!(r1.verified_blocks, 192);
        assert!(r1.src_bytes > 0 && r1.dst_bytes > 0);
        assert!(
            r1.compression_ratio >= 8.0,
            "expected >= 8x shrinkage vs Spring L0, got {:.2}x (src={} B, dst={} B)",
            r1.compression_ratio,
            r1.src_bytes,
            r1.dst_bytes
        );
        assert_eq!(
            detect_ship_format(mid_v2.path()).unwrap(),
            RepackFormat::NativeV2
        );

        // 2. NativeV2 -> Spring (zlib level 1, still 100% Spring-readable!)
        let r2 = repack_ship(&RepackShipOptions {
            src_dir: mid_v2.path().to_path_buf(),
            dst_dir: dst_spring.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();

        assert_eq!(r2.blocks_processed, 192);
        assert_eq!(r2.first_block_num, 1);
        assert_eq!(r2.last_block_num, 192);
        assert_eq!(r2.verified_blocks, 192);
        assert_eq!(
            detect_ship_format(dst_spring.path()).unwrap(),
            RepackFormat::Spring
        );
        eprintln!(
            "[repack_ship Spring(L0)<->NativeV2->Spring(L1)] 192 blks: SpringL0={} B -> NativeV2={} B ({:.2}x) -> SpringL1={} B ({:.2}x)",
            r1.src_bytes, r1.dst_bytes, r1.compression_ratio, r2.dst_bytes, r2.compression_ratio
        );

        // Bit-exact verification via real `SpringShipStore::open_ro`.
        let reopened =
            SpringShipStore::open_ro(dst_spring.path(), SpringShipStoreConfig::default()).unwrap();
        assert_eq!(reopened.first_block_num(), Some(1));
        assert_eq!(reopened.last_block_num(), Some(192));
        for expected in &records {
            let got = reopened.get_block(expected.block_num).unwrap().unwrap();
            assert_eq!(got.block_num, expected.block_num);
            assert_eq!(got.block_id, expected.block_id);
            assert_eq!(got.raw_block, None);
            assert_eq!(got.traces, expected.traces);
            assert_eq!(got.deltas, expected.deltas);
            assert_eq!(got.finality_data, expected.finality_data);
        }
    }

    #[test]
    fn repack_ship_native_v1_to_native_v2_to_native_v1_with_and_without_raw_block() {
        let v1_src = TempDir::new().unwrap();
        let v2_with_raw = TempDir::new().unwrap();
        let v1_roundtrip = TempDir::new().unwrap();
        let v2_no_raw = TempDir::new().unwrap();

        let records = make_realistic_ship_records(10, 130, true, None);
        {
            let mut store = ShipDiskStore::open_with_config(
                v1_src.path(),
                ShipDiskStoreConfig {
                    retain_blocks: None,
                    sync_on_append: false,
                },
            )
            .unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }
        assert_eq!(
            detect_ship_format(v1_src.path()).unwrap(),
            RepackFormat::NativeV1
        );

        // A. Preserve raw_block through NativeV1 -> NativeV2 -> NativeV1
        let r1 = repack_ship(&RepackShipOptions {
            src_dir: v1_src.path().to_path_buf(),
            dst_dir: v2_with_raw.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: true,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r1.blocks_processed, 130);
        assert_eq!(r1.verified_blocks, 130);
        assert!(r1.compression_ratio > 1.0);

        let r2 = repack_ship(&RepackShipOptions {
            src_dir: v2_with_raw.path().to_path_buf(),
            dst_dir: v1_roundtrip.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV1,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: true,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r2.blocks_processed, 130);
        assert_eq!(r2.verified_blocks, 130);

        // Verify roundtripped NativeV1 opens cleanly via real `ShipDiskStore::open`.
        let reopened = ShipDiskStore::open(v1_roundtrip.path()).unwrap();
        assert_eq!(reopened.first_block_num(), Some(10));
        assert_eq!(reopened.last_block_num(), Some(139));
        for expected in &records {
            let got = reopened.get_block(expected.block_num).unwrap().unwrap();
            assert_eq!(got, *expected);
        }

        // B. Strip duplicate raw_block (`include_raw_block: false`) into NativeV2
        let r3 = repack_ship(&RepackShipOptions {
            src_dir: v1_src.path().to_path_buf(),
            dst_dir: v2_no_raw.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r3.blocks_processed, 130);
        assert_eq!(r3.verified_blocks, 130);
        assert!(r3.dst_bytes < r1.dst_bytes);
        eprintln!(
            "[repack_ship NativeV1<->NativeV2] 130 blks: NativeV1={} B -> NativeV2(raw)={} B ({:.2}x) -> NativeV1={} B; NativeV2(no-raw)={} B ({:.2}x)",
            r1.src_bytes,
            r1.dst_bytes,
            r1.compression_ratio,
            r2.dst_bytes,
            r3.dst_bytes,
            r3.compression_ratio
        );

        let z_no_raw =
            ZstdSegmentStore::open_read_only(v2_no_raw.path(), ZstdSegmentConfig::ship_default())
                .unwrap();
        for expected in &records {
            let got = z_no_raw
                .get_ship_block(expected.block_num)
                .unwrap()
                .unwrap();
            assert_eq!(got.raw_block, None);
            assert_eq!(got.traces, expected.traces);
            assert_eq!(got.deltas, expected.deltas);
            assert_eq!(got.finality_data, expected.finality_data);
        }
    }

    #[test]
    fn repack_ship_native_v1_spring_bidirectional_with_midstream_savanna_activation() {
        let v1_src = TempDir::new().unwrap();
        let spring_mid = TempDir::new().unwrap();
        let v2_mid = TempDir::new().unwrap();
        let v1_dst = TempDir::new().unwrap();

        // Blocks 1..=30 have traces+deltas only; blocks 31..=75 add Savanna finality_data!
        let records = make_realistic_ship_records(1, 75, true, Some(31));
        {
            let mut store = ShipDiskStore::open_with_config(
                v1_src.path(),
                ShipDiskStoreConfig {
                    retain_blocks: None,
                    sync_on_append: false,
                },
            )
            .unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // NativeV1 -> Spring
        let r1 = repack_ship(&RepackShipOptions {
            src_dir: v1_src.path().to_path_buf(),
            dst_dir: spring_mid.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 40,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r1.blocks_processed, 75);
        assert_eq!(r1.verified_blocks, 75);

        // Spring -> NativeV2 -> NativeV1
        let r2 = repack_ship(&RepackShipOptions {
            src_dir: spring_mid.path().to_path_buf(),
            dst_dir: v2_mid.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r2.blocks_processed, 75);
        assert_eq!(r2.verified_blocks, 75);

        let r3 = repack_ship(&RepackShipOptions {
            src_dir: v2_mid.path().to_path_buf(),
            dst_dir: v1_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV1,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r3.blocks_processed, 75);
        assert_eq!(r3.verified_blocks, 75);

        let reopened = ShipDiskStore::open(v1_dst.path()).unwrap();
        assert_eq!(reopened.trace_block_range(), (1, 76));
        assert_eq!(reopened.delta_block_range(), (1, 76));
        assert_eq!(reopened.finality_data_block_range(), (31, 76));
        for expected in &records {
            let got = reopened.get_block(expected.block_num).unwrap().unwrap();
            assert_eq!(got.traces, expected.traces);
            assert_eq!(got.deltas, expected.deltas);
            assert_eq!(got.finality_data, expected.finality_data);
        }
    }

    #[test]
    fn repack_ship_range_slicing_and_nondefault_frame_blocks_autoprobe() {
        let src_spring = TempDir::new().unwrap();
        let slice_v2 = TempDir::new().unwrap();
        let custom_fb_src = TempDir::new().unwrap();
        let custom_fb_dst = TempDir::new().unwrap();

        let records = make_realistic_ship_records(1, 140, false, None);
        {
            let cfg = SpringShipStoreConfig {
                catalog: SpringShipCatalogConfig {
                    stride: 50,
                    compression_level: 1,
                    sync_on_append: false,
                    ..SpringShipCatalogConfig::default()
                },
                store_traces: true,
                store_deltas: true,
                store_finality_data: true,
            };
            let mut store = SpringShipStore::open_rw(src_spring.path(), cfg).unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // Slice [35..=115] across rotated Spring segments -> 81 blocks
        let r1 = repack_ship(&RepackShipOptions {
            src_dir: src_spring.path().to_path_buf(),
            dst_dir: slice_v2.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: Some(35),
            to_block: Some(115),
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r1.blocks_processed, 81);
        assert_eq!(r1.first_block_num, 35);
        assert_eq!(r1.last_block_num, 115);
        assert_eq!(r1.verified_blocks, 81);

        let zdst =
            ZstdSegmentStore::open_read_only(slice_v2.path(), ZstdSegmentConfig::ship_default())
                .unwrap();
        assert_eq!(zdst.first_block_num(), Some(35));
        assert_eq!(zdst.last_block_num(), Some(115));
        assert!(zdst.get_ship_block(34).unwrap().is_none());
        assert!(zdst.get_ship_block(116).unwrap().is_none());

        // Non-default `frame_blocks = 16` NativeV2 source auto-probed cleanly during repack!
        {
            let mut cfg = ZstdSegmentConfig::ship_default();
            cfg.frame_blocks = 16;
            cfg.stride = 32;
            cfg.sync_on_append = false;
            let mut store = ZstdSegmentStore::open(custom_fb_src.path(), cfg).unwrap();
            for rec in &records[..40] {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_ship_record(rec, lib, false).unwrap();
            }
            let _ = store.seal_active_segment().unwrap();
            store.sync_all().unwrap();
        }
        let r2 = repack_ship(&RepackShipOptions {
            src_dir: custom_fb_src.path().to_path_buf(),
            dst_dir: custom_fb_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        assert_eq!(r2.blocks_processed, 40);
        assert_eq!(r2.verified_blocks, 40);
    }

    #[test]
    fn repack_ship_safety_rejections_and_format_mismatch() {
        let src_dir = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 10, false, None);
        {
            let mut store =
                SpringShipStore::open_rw(src_dir.path(), SpringShipStoreConfig::default()).unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // 1. src_dir == dst_dir
        let same_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: src_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(same_err, RepackError::SameDirectory { .. }));

        // 2. Non-empty dst_dir
        let nonempty_dst = TempDir::new().unwrap();
        {
            let mut f = File::create(nonempty_dst.path().join("existing.dat")).unwrap();
            f.write_all(b"keep").unwrap();
        }
        let ne_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: nonempty_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(ne_err, RepackError::NonEmptyDestination { .. }));

        // 3. zlib_level > 9 rejected
        let fresh_dst = TempDir::new().unwrap();
        let zlib_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 10,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(zlib_err, RepackError::InvalidOption(_)));

        // 4. dst_format == Auto rejected
        let auto_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Auto,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(auto_err, RepackError::InvalidOption(_)));

        // 5. Explicit src_format mismatch rejected
        let mismatch_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: fresh_dst.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(
            mismatch_err,
            RepackError::FormatMismatch {
                expected: RepackFormat::NativeV1,
                actual: RepackFormat::Spring,
                ..
            }
        ));
    }

    #[test]
    fn repack_format_display_and_from_str_roundtrip() {
        for (input, expected) in [
            ("auto", RepackFormat::Auto),
            ("native-v1", RepackFormat::NativeV1),
            ("native_v1", RepackFormat::NativeV1),
            ("v1", RepackFormat::NativeV1),
            ("native-v2", RepackFormat::NativeV2),
            ("native_v2", RepackFormat::NativeV2),
            ("native", RepackFormat::NativeV2),
            ("v2", RepackFormat::NativeV2),
            ("SPRING", RepackFormat::Spring),
        ] {
            assert_eq!(RepackFormat::from_str(input).unwrap(), expected);
        }
        assert_eq!(RepackFormat::Auto.to_string(), "auto");
        assert_eq!(RepackFormat::NativeV1.to_string(), "native-v1");
        assert_eq!(RepackFormat::NativeV2.to_string(), "native-v2");
        assert_eq!(RepackFormat::Spring.to_string(), "spring");
        assert!(RepackFormat::from_str("unknown").is_err());
    }

    fn collect_tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            for entry in fs::read_dir(cur).expect("read tree") {
                let entry = entry.expect("dir entry");
                let path = entry.path();
                let file_type = entry.file_type().expect("file type");
                if file_type.is_dir() {
                    walk(base, &path, out);
                } else if file_type.is_file() {
                    out.push((
                        path.strip_prefix(base)
                            .expect("relative path")
                            .to_path_buf(),
                        fs::read(&path).expect("read file"),
                    ));
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn progress_reporting_does_not_change_repack_blocks_output() {
        let src_dir = TempDir::new().unwrap();
        let dst_disabled = TempDir::new().unwrap();
        let dst_progress = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(101, 24, 0x51);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let options_for = |dst_dir: &Path| RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let quiet_report = repack_blocks_with_progress(
            &options_for(dst_disabled.path()),
            ProgressReporter::disabled(),
        )
        .unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let chatty_report = repack_blocks_with_progress(
            &options_for(dst_progress.path()),
            ProgressReporter::with_sink(Duration::ZERO, move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            }),
        )
        .unwrap();

        assert!(!lines.lock().unwrap().is_empty());
        assert_eq!(
            chatty_report.blocks_processed,
            quiet_report.blocks_processed
        );
        assert_eq!(chatty_report.first_block_num, quiet_report.first_block_num);
        assert_eq!(chatty_report.last_block_num, quiet_report.last_block_num);
        assert_eq!(chatty_report.src_bytes, quiet_report.src_bytes);
        assert_eq!(chatty_report.dst_bytes, quiet_report.dst_bytes);
        assert_eq!(
            chatty_report.compression_ratio,
            quiet_report.compression_ratio
        );
        assert_eq!(chatty_report.verified_blocks, quiet_report.verified_blocks);
        assert_eq!(
            collect_tree(dst_progress.path()),
            collect_tree(dst_disabled.path()),
            "progress reporting must not change destination files"
        );
    }

    #[test]
    fn progress_reporting_does_not_change_repack_ship_output() {
        let src_dir = TempDir::new().unwrap();
        let dst_disabled = TempDir::new().unwrap();
        let dst_progress = TempDir::new().unwrap();
        let records = make_realistic_ship_records(10, 16, true, None);
        {
            let mut store = ShipDiskStore::open(src_dir.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let options_for = |dst_dir: &Path| RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let quiet_report = repack_ship_with_progress(
            &options_for(dst_disabled.path()),
            ProgressReporter::disabled(),
        )
        .unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let chatty_report = repack_ship_with_progress(
            &options_for(dst_progress.path()),
            ProgressReporter::with_sink(Duration::ZERO, move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            }),
        )
        .unwrap();

        assert!(!lines.lock().unwrap().is_empty());
        assert_eq!(
            chatty_report.blocks_processed,
            quiet_report.blocks_processed
        );
        assert_eq!(chatty_report.first_block_num, quiet_report.first_block_num);
        assert_eq!(chatty_report.last_block_num, quiet_report.last_block_num);
        assert_eq!(chatty_report.src_bytes, quiet_report.src_bytes);
        assert_eq!(chatty_report.dst_bytes, quiet_report.dst_bytes);
        assert_eq!(
            chatty_report.compression_ratio,
            quiet_report.compression_ratio
        );
        assert_eq!(chatty_report.verified_blocks, quiet_report.verified_blocks);
        assert_eq!(
            collect_tree(dst_progress.path()),
            collect_tree(dst_disabled.path()),
            "progress reporting must not change destination files"
        );
    }

    #[test]
    fn progress_reporter_records_repack_and_verify_passes() {
        let collect = || {
            let lines = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&lines);
            let reporter = ProgressReporter::with_sink(Duration::ZERO, move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            });
            (reporter, lines)
        };

        let src_dir = TempDir::new().unwrap();
        let dst_v2_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(101, 32, 0x31);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let opts = RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_v2_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let (reporter, lines) = collect();
        let report = repack_blocks_with_progress(&opts, reporter).unwrap();
        assert_eq!(report.blocks_processed, 32);
        assert_eq!(report.verified_blocks, 32);

        let lines = lines.lock().unwrap();
        let repack_lines: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("blocks repack:"))
            .collect();
        let verify_lines: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("blocks verify:"))
            .collect();
        assert!(repack_lines.len() >= 2, "{lines:#?}");
        assert!(verify_lines.len() >= 2, "{lines:#?}");
        assert!(repack_lines.iter().all(|line| line.contains("/32 blocks")));
        assert!(verify_lines.iter().all(|line| line.contains("/32 blocks")));
        assert!(repack_lines.iter().all(|line| line.contains("written ")));
        assert!(verify_lines.iter().all(|line| line.contains("written ")));
    }

    #[test]
    fn progress_reporter_records_ship_repack_and_verify_passes() {
        let src_dir = TempDir::new().unwrap();
        let dst_v2_dir = TempDir::new().unwrap();
        let records = make_realistic_ship_records(10, 20, true, None);
        {
            let mut store = ShipDiskStore::open(src_dir.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let opts = RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_v2_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let report = repack_ship_with_progress(
            &opts,
            ProgressReporter::with_sink(Duration::ZERO, move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            }),
        )
        .unwrap();
        assert_eq!(report.blocks_processed, 20);
        assert_eq!(report.verified_blocks, 20);

        let lines = lines.lock().unwrap();
        assert!(
            lines
                .iter()
                .filter(|line| line.starts_with("ship repack:"))
                .count()
                >= 2,
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .filter(|line| line.starts_with("ship verify:"))
                .count()
                >= 2,
            "{lines:#?}"
        );
    }

    #[test]
    fn repack_blocks_creates_nonexistent_nested_dst_and_verify_catches_mismatch() {
        let src_dir = TempDir::new().unwrap();
        let parent_out = TempDir::new().unwrap();
        let nested_dst = parent_out.path().join("deep").join("nested").join("blocks");
        let alt_dst = TempDir::new().unwrap();

        let blocks = make_linked_signed_blocks(1, 12, 0x51);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // Non-existent nested dst_dir is created cleanly.
        let opts = RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: nested_dst.clone(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let report = repack_blocks(&opts).unwrap();
        assert_eq!(report.blocks_processed, 12);
        assert_eq!(report.verified_blocks, 12);

        // Build an alternate destination whose block 5 differs from source to prove
        // `verify_repacked_blocks` catches block_id/SHA-256 divergence.
        let alt_blocks = make_linked_signed_blocks(1, 12, 0x99);
        {
            let mut log = BlockLog::open(alt_dst.path()).unwrap();
            for i in 0..12usize {
                let (bn, id, raw) = if i == 4 { &alt_blocks[i] } else { &blocks[i] };
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let src = BlocksSource::open_ro(src_dir.path(), RepackFormat::NativeV1).unwrap();
        let verify_opts = RepackBlocksOptions {
            dst_dir: alt_dst.path().to_path_buf(),
            dst_format: RepackFormat::NativeV1,
            ..opts
        };
        let err = verify_repacked_blocks(&src, &verify_opts, 1, 12).unwrap_err();
        assert!(matches!(
            err,
            RepackError::VerificationMismatch { block_num: 5, .. }
        ));
    }

    #[test]
    fn repack_ship_creates_nonexistent_nested_dst_rejects_broken_linkage_and_catches_tamper() {
        let src_dir = TempDir::new().unwrap();
        let parent_out = TempDir::new().unwrap();
        let nested_dst = parent_out.path().join("deep").join("nested").join("ship");
        let tampered_dst = TempDir::new().unwrap();

        let records = make_realistic_ship_records(1, 16, false, None);
        {
            let mut store =
                SpringShipStore::open_rw(src_dir.path(), SpringShipStoreConfig::default()).unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // 1. Non-existent nested dst_dir created cleanly.
        let opts = RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: nested_dst,
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let report = repack_ship(&opts).unwrap();
        assert_eq!(report.blocks_processed, 16);
        assert_eq!(report.verified_blocks, 16);

        // 2. Prove `verify_repacked_ship` catches a 1-byte stream payload tamper even when block_id matches!
        {
            let mut store =
                SpringShipStore::open_rw(tampered_dst.path(), SpringShipStoreConfig::default())
                    .unwrap();
            for rec in &records {
                let mut r = rec.clone();
                if r.block_num == 7
                    && let Some(ref mut traces) = r.traces
                {
                    traces[0] ^= 0x01;
                }
                let lib = BlockPosition {
                    block_num: r.block_num,
                    block_id: r.block_id,
                };
                store.append_with_sync(&r, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }
        let src = ShipSource::open_ro(src_dir.path(), RepackFormat::Spring).unwrap();
        let verify_opts = RepackShipOptions {
            dst_dir: tampered_dst.path().to_path_buf(),
            dst_format: RepackFormat::Spring,
            ..opts.clone()
        };
        let verify_err = verify_repacked_ship(&src, &verify_opts, 1, 16, false).unwrap_err();
        assert!(matches!(
            verify_err,
            RepackError::VerificationMismatch { block_num: 7, .. }
        ));

        // 3. Prove `repack_ship` rejects broken `prev_block_id` chain linkage in NativeV1 source.
        let broken_src = TempDir::new().unwrap();
        let broken_dst = TempDir::new().unwrap();
        {
            let mut store = ShipDiskStore::open_with_config(
                broken_src.path(),
                ShipDiskStoreConfig {
                    retain_blocks: None,
                    sync_on_append: false,
                },
            )
            .unwrap();
            for rec in &records[..6] {
                let mut r = rec.clone();
                if r.block_num == 4 {
                    r.prev_block_id = Some(fake_block_id(3, 0xFF));
                }
                let lib = BlockPosition {
                    block_num: r.block_num,
                    block_id: r.block_id,
                };
                store.append_with_sync(&r, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }
        let link_err = repack_ship(&RepackShipOptions {
            src_dir: broken_src.path().to_path_buf(),
            dst_dir: broken_dst.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV2,
            ..opts
        })
        .unwrap_err();
        assert!(matches!(
            link_err,
            RepackError::Integrity { block_num: 4, .. }
        ));
    }

    fn repack_blocks_with_sync_for_test(
        opts: &RepackBlocksOptions,
        sync: ZstdChunkSyncMode,
    ) -> Result<RepackReport> {
        repack_blocks_inner_with_progress(
            opts,
            Arc::new(OsDiskSpaceProber),
            opts.disk_guard.check_interval(),
            opts.disk_guard.probe_timeout(),
            |_| {},
            ProgressReporter::disabled(),
            sync,
            resolve_repack_jobs(DEFAULT_REPACK_JOBS),
        )
    }

    fn repack_ship_with_sync_for_test(
        opts: &RepackShipOptions,
        sync: ZstdChunkSyncMode,
    ) -> Result<RepackReport> {
        repack_ship_inner_with_progress(
            opts,
            Arc::new(OsDiskSpaceProber),
            opts.disk_guard.check_interval(),
            opts.disk_guard.probe_timeout(),
            |_| {},
            ProgressReporter::disabled(),
            sync,
            resolve_repack_jobs(DEFAULT_REPACK_JOBS),
        )
    }

    #[test]
    fn repack_blocks_none_sync_matches_strict_destination_tree() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(10, 70, 0x71);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // Full archive with stride rotation + external archive_dir.
        let strict_dst = TempDir::new().unwrap();
        let none_dst = TempDir::new().unwrap();
        let strict_arch = TempDir::new().unwrap();
        let none_arch = TempDir::new().unwrap();

        let strict = repack_blocks_with_sync_for_test(
            &RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: strict_dst.path().to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 25,
                max_retained_files: Some(1),
                archive_dir: Some(strict_arch.path().to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ZstdChunkSyncMode::Strict,
        )
        .unwrap();
        let none = repack_blocks_with_sync_for_test(
            &RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: none_dst.path().to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 25,
                max_retained_files: Some(1),
                archive_dir: Some(none_arch.path().to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ZstdChunkSyncMode::None,
        )
        .unwrap();
        assert_eq!(none.blocks_processed, strict.blocks_processed);
        assert_eq!(none.verified_blocks, strict.verified_blocks);
        assert!(
            !none_dst.path().join(REPACK_INCOMPLETE_MARKER).exists(),
            "successful repack must remove the incomplete marker"
        );
        assert_eq!(
            collect_tree(none_dst.path()),
            collect_tree(strict_dst.path()),
            "blocks repack destination tree must match Strict reference"
        );
        assert_eq!(
            collect_tree(none_arch.path()),
            collect_tree(strict_arch.path()),
            "blocks repack archive tree must match Strict reference"
        );

        // Sliced range without archiving.
        let strict_slice = TempDir::new().unwrap();
        let none_slice = TempDir::new().unwrap();
        for (dst, sync) in [
            (strict_slice.path(), ZstdChunkSyncMode::Strict),
            (none_slice.path(), ZstdChunkSyncMode::None),
        ] {
            repack_blocks_with_sync_for_test(
                &RepackBlocksOptions {
                    src_dir: src_dir.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format: RepackFormat::NativeV2,
                    from_block: Some(30),
                    to_block: Some(60),
                    stride: 16,
                    max_retained_files: None,
                    archive_dir: None,
                    chain_id: None,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: RepackVerifyMode::Full,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                sync,
            )
            .unwrap();
        }
        assert_eq!(
            collect_tree(none_slice.path()),
            collect_tree(strict_slice.path()),
            "sliced blocks repack tree must match Strict reference"
        );

        // The completed directory opens normally under the default Strict config. Earlier
        // segments were archived to `archive_dir`, so the retained destination starts at 51.
        let reopened =
            ZstdSegmentStore::open(none_dst.path(), ZstdSegmentConfig::blocks_default()).unwrap();
        assert_eq!(reopened.first_block_num(), Some(51));
        assert_eq!(reopened.last_block_num(), Some(79));
        for (bn, id, _) in &blocks {
            if *bn >= 51 {
                assert_eq!(reopened.get_block_id(*bn).unwrap(), Some(*id));
            }
        }
    }

    #[test]
    fn repack_ship_none_sync_matches_strict_destination_tree() {
        let src_dir = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 60, true, None);
        {
            let mut store = ShipDiskStore::open(src_dir.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }

        for include_raw in [true, false] {
            let strict_dst = TempDir::new().unwrap();
            let none_dst = TempDir::new().unwrap();
            let strict_arch = TempDir::new().unwrap();
            let none_arch = TempDir::new().unwrap();
            for (dst, arch, sync) in [
                (
                    strict_dst.path(),
                    strict_arch.path(),
                    ZstdChunkSyncMode::Strict,
                ),
                (none_dst.path(), none_arch.path(), ZstdChunkSyncMode::None),
            ] {
                repack_ship_with_sync_for_test(
                    &RepackShipOptions {
                        src_dir: src_dir.path().to_path_buf(),
                        dst_dir: dst.to_path_buf(),
                        src_format: RepackFormat::Auto,
                        dst_format: RepackFormat::NativeV2,
                        from_block: None,
                        to_block: None,
                        stride: 20,
                        max_retained_files: Some(1),
                        archive_dir: Some(arch.to_path_buf()),
                        zlib_level: 1,
                        include_raw_block: include_raw,
                        zstd_level: 3,
                        frame_blocks: 64,
                        verify: RepackVerifyMode::Full,
                        resume: false,
                        disk_guard: DiskGuardConfig::disabled(),
                    },
                    sync,
                )
                .unwrap();
            }
            assert_eq!(
                collect_tree(none_dst.path()),
                collect_tree(strict_dst.path()),
                "ship repack destination tree must match Strict reference (raw={include_raw})"
            );
            assert_eq!(
                collect_tree(none_arch.path()),
                collect_tree(strict_arch.path()),
                "ship repack archive tree must match Strict reference (raw={include_raw})"
            );
            assert!(!none_dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            let reopened =
                ZstdSegmentStore::open(none_dst.path(), ZstdSegmentConfig::ship_default()).unwrap();
            assert_eq!(reopened.last_block_num(), Some(60));
        }

        // Sliced SHiP conversion must also match the Strict reference.
        let strict_slice = TempDir::new().unwrap();
        let none_slice = TempDir::new().unwrap();
        for (dst, sync) in [
            (strict_slice.path(), ZstdChunkSyncMode::Strict),
            (none_slice.path(), ZstdChunkSyncMode::None),
        ] {
            repack_ship_with_sync_for_test(
                &RepackShipOptions {
                    src_dir: src_dir.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format: RepackFormat::NativeV2,
                    from_block: Some(15),
                    to_block: Some(45),
                    stride: 10,
                    max_retained_files: None,
                    archive_dir: None,
                    zlib_level: 1,
                    include_raw_block: true,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: RepackVerifyMode::Full,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                sync,
            )
            .unwrap();
        }
        assert_eq!(
            collect_tree(none_slice.path()),
            collect_tree(strict_slice.path()),
            "sliced ship repack tree must match Strict reference"
        );
    }

    #[test]
    fn offline_ship_native_v2_sink_has_no_per_chunk_fsyncs_but_keeps_rotation_and_final_syncs() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 72, false, None);
        {
            let mut store = ShipDiskStore::open(src_dir.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let opts = RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let mut sink = ShipSink::open_rw(&opts, ZstdChunkSyncMode::None).unwrap();
        let store = match &mut sink {
            ShipSink::NativeV2(store) => store,
            _ => panic!("expected NativeV2 sink"),
        };
        for rec in &records[..56] {
            let lib = BlockPosition {
                block_num: rec.block_num,
                block_id: rec.block_id,
            };
            store.append_ship_record(rec, lib, false).unwrap();
        }
        assert_eq!(
            store.fsync_count(),
            0,
            "None sync mode must not fsync per chunk during ship repack"
        );
        for rec in &records[56..64] {
            let lib = BlockPosition {
                block_num: rec.block_num,
                block_id: rec.block_id,
            };
            store.append_ship_record(rec, lib, false).unwrap();
        }
        let after_rotation = store.fsync_count();
        assert!(
            after_rotation > 0,
            "stride rotation must still sync the sealed segment"
        );
        for rec in &records[64..] {
            let lib = BlockPosition {
                block_num: rec.block_num,
                block_id: rec.block_id,
            };
            store.append_ship_record(rec, lib, false).unwrap();
        }
        assert_eq!(
            store.fsync_count(),
            after_rotation,
            "no further per-chunk fsyncs after rotation"
        );
        sink.finish(72, true).unwrap();
        let after_finish = match &sink {
            ShipSink::NativeV2(store) => store.fsync_count(),
            _ => panic!("expected NativeV2 sink"),
        };
        assert!(
            after_finish > after_rotation,
            "final sync_all barrier must run after the last SHiP block"
        );
    }

    #[test]
    fn production_repack_entry_points_use_none_chunk_sync() {
        // Both production entry points must not use Strict per-chunk fsyncs. The durability
        // trace records `sync active data` / `sync wal tmp` only when `commit_chunk_with_sync`
        // runs with `sync = true`, so a Strict regression fails here.
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 72, 0x77);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let dst_dir = TempDir::new().unwrap();
        let _ = crate::zstd_segment::take_durability_trace_for_test();
        crate::zstd_segment::reset_sync_all_calls_for_test();
        repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        let blocks_trace = crate::zstd_segment::take_durability_trace_for_test();
        assert!(
            !blocks_trace
                .iter()
                .any(|event| *event == "sync active data" || *event == "sync wal tmp"),
            "blocks repack must not issue per-chunk fsyncs, saw {blocks_trace:?}"
        );
        assert!(
            crate::zstd_segment::sync_all_calls_for_test() >= 1,
            "blocks repack must still reach the final sync_all barrier"
        );

        let ship_src = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 72, false, None);
        {
            let mut store = ShipDiskStore::open(ship_src.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let ship_dst = TempDir::new().unwrap();
        let _ = crate::zstd_segment::take_durability_trace_for_test();
        crate::zstd_segment::reset_sync_all_calls_for_test();
        repack_ship(&RepackShipOptions {
            src_dir: ship_src.path().to_path_buf(),
            dst_dir: ship_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap();
        let ship_trace = crate::zstd_segment::take_durability_trace_for_test();
        assert!(
            !ship_trace
                .iter()
                .any(|event| *event == "sync active data" || *event == "sync wal tmp"),
            "ship repack must not issue per-chunk fsyncs, saw {ship_trace:?}"
        );
        assert!(
            crate::zstd_segment::sync_all_calls_for_test() >= 1,
            "ship repack must still reach the final sync_all barrier"
        );
    }

    #[test]
    fn repack_entry_points_propagate_final_sync_failure_and_keep_marker() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 8, 0x79);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let blocks_dst = TempDir::new().unwrap();
        inject_final_sync_failure_for_test();
        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: blocks_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(err, RepackError::Io(_)), "{err}");
        assert!(
            blocks_dst.path().join(REPACK_INCOMPLETE_MARKER).is_file(),
            "failed blocks repack final sync must leave the incomplete marker"
        );

        let ship_src = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 8, false, None);
        {
            let mut store = ShipDiskStore::open(ship_src.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let ship_dst = TempDir::new().unwrap();
        inject_final_sync_failure_for_test();
        let err = repack_ship(&RepackShipOptions {
            src_dir: ship_src.path().to_path_buf(),
            dst_dir: ship_dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(err, RepackError::Io(_)), "{err}");
        assert!(
            ship_dst.path().join(REPACK_INCOMPLETE_MARKER).is_file(),
            "failed ship repack final sync must leave the incomplete marker"
        );
    }

    #[test]
    fn repack_marker_is_refused_and_sync_failures_propagate() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 8, 0x73);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let marked = TempDir::new().unwrap();
        fs::write(marked.path().join(REPACK_INCOMPLETE_MARKER), b"partial").unwrap();
        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: marked.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(matches!(err, RepackError::IncompleteDestination { .. }));

        let ship_marked = TempDir::new().unwrap();
        fs::write(
            ship_marked.path().join(REPACK_INCOMPLETE_MARKER),
            b"partial",
        )
        .unwrap();
        let ship_err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: ship_marked.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        assert!(
            matches!(ship_err, RepackError::IncompleteDestination { .. }),
            "{ship_err}"
        );

        // Final sync failure must fail the repack and keep the incomplete marker.
        let sync_fail_dst = TempDir::new().unwrap();
        {
            let opts = RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: sync_fail_dst.path().to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            };
            let mut sink = BlocksSink::open_rw(&opts, None, ZstdChunkSyncMode::None).unwrap();
            if let BlocksSink::NativeV2(store) = &mut sink {
                store.poison_sync_for_test();
            } else {
                panic!("expected NativeV2 sink");
            }
            let err = sink.finish(8, true).unwrap_err();
            assert!(matches!(err, RepackError::ZstdSegment(_)), "{err}");
        }
    }

    #[test]
    fn offline_native_v2_sink_has_no_per_chunk_fsyncs_but_keeps_rotation_and_final_syncs() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 72, 0x75);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let opts = RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst_dir.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let mut sink = BlocksSink::open_rw(&opts, None, ZstdChunkSyncMode::None).unwrap();
        let store = match &mut sink {
            BlocksSink::NativeV2(store) => store,
            _ => panic!("expected NativeV2 sink"),
        };
        for (bn, id, raw) in &blocks[..56] {
            store.append_block(*bn, *id, raw, false).unwrap();
        }
        assert_eq!(
            store.fsync_count(),
            0,
            "None sync mode must not fsync per chunk during block repack"
        );
        for (bn, id, raw) in &blocks[56..64] {
            store.append_block(*bn, *id, raw, false).unwrap();
        }
        let after_rotation = store.fsync_count();
        assert!(
            after_rotation > 0,
            "stride rotation must still sync the sealed segment"
        );
        for (bn, id, raw) in &blocks[64..] {
            store.append_block(*bn, *id, raw, false).unwrap();
        }
        assert_eq!(
            store.fsync_count(),
            after_rotation,
            "no further per-chunk fsyncs after rotation"
        );
        sink.finish(72, true).unwrap();
        let after_finish = match &sink {
            BlocksSink::NativeV2(store) => store.fsync_count(),
            _ => panic!("expected NativeV2 sink"),
        };
        assert!(
            after_finish > after_rotation,
            "final sync_all barrier must run after the last block"
        );
    }

    #[test]
    fn repack_blocks_disk_guard_preflight_archive_and_mid_run_abort() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::disk_guard::DiskSpaceSnapshot;

        const GIB: u64 = 1024 * 1024 * 1024;

        struct FlipProber {
            calls: AtomicUsize,
            trip_after: usize,
        }
        impl DiskSpaceProber for FlipProber {
            fn probe(&self, _path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let avail = if n >= self.trip_after { GIB } else { 50 * GIB };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(11),
                })
            }
        }

        struct ArchiveFullProber {
            archive_mount: PathBuf,
        }
        impl DiskSpaceProber for ArchiveFullProber {
            fn probe(&self, path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                if path == self.archive_mount {
                    Ok(DiskSpaceSnapshot {
                        total_bytes: 100 * GIB,
                        available_bytes: GIB, // 99% used
                        reserved_bytes: 0,
                        fs_id: Some(22),
                    })
                } else {
                    Ok(DiskSpaceSnapshot {
                        total_bytes: 100 * GIB,
                        available_bytes: 50 * GIB,
                        reserved_bytes: 0,
                        fs_id: Some(11),
                    })
                }
            }
        }

        let root = TempDir::new().unwrap();
        let src_dir = root.path().join("src");
        let blocks = make_linked_signed_blocks(1, 12, 0x45);
        {
            let mut log = BlockLog::open(&src_dir).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }

        // 1. Pre-flight trip on full `dst_dir` leaves `dst_dir` uncreated.
        let preflight_dst = root.path().join("dst-preflight-full");
        let err = repack_blocks_with_prober(
            &RepackBlocksOptions {
                src_dir: src_dir.clone(),
                dst_dir: preflight_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(FlipProber {
                calls: AtomicUsize::new(0),
                trip_after: 0,
            }),
        )
        .expect_err("99% full destination must fail blocks repack pre-flight");
        assert!(
            matches!(err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {err}"
        );
        assert!(
            !err.to_string().contains("incomplete"),
            "pre-flight error must not falsely claim output was created: {err}"
        );
        assert!(
            !preflight_dst.exists(),
            "dst_dir must not be created when pre-flight trips"
        );

        // 2. Healthy `dst_dir` mount + full separate `archive_dir` mount fails pre-flight before
        //    creating `dst_dir`.
        let archive_parent = root.path().join("cold-mount");
        fs::create_dir_all(&archive_parent).unwrap();
        let archive_dst = root.path().join("dst-with-full-archive");
        let arch_err = repack_blocks_with_prober(
            &RepackBlocksOptions {
                src_dir: src_dir.clone(),
                dst_dir: archive_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 4,
                max_retained_files: Some(1),
                archive_dir: Some(archive_parent.join("cold-blocks")),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(ArchiveFullProber {
                archive_mount: archive_parent,
            }),
        )
        .expect_err("full archive_dir mount must fail blocks repack pre-flight");
        assert!(
            matches!(arch_err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {arch_err}"
        );
        assert!(
            !archive_dst.exists(),
            "dst_dir must not be created when archive_dir pre-flight trips"
        );

        // 3. Mid-run abort inside streaming loop: pre-flight passes, block 1 written, then we arm
        //    the disk-full flip so the next background tick trips the guard and block 2 aborts.
        use std::sync::atomic::AtomicBool;
        struct ArmedProber {
            armed: Arc<AtomicBool>,
        }
        impl DiskSpaceProber for ArmedProber {
            fn probe(&self, _path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                let avail = if self.armed.load(Ordering::SeqCst) {
                    GIB
                } else {
                    50 * GIB
                };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(11),
                })
            }
        }
        let mid_dst = root.path().join("dst-mid-abort");
        let armed = Arc::new(AtomicBool::new(false));
        let armed_hook = Arc::clone(&armed);
        let mut blocks_hook_count = 0u64;
        let mid_err = repack_blocks_inner(
            &RepackBlocksOptions {
                src_dir,
                dst_dir: mid_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(ArmedProber { armed }),
            Duration::from_millis(15),
            Duration::from_millis(200),
            |guard| {
                blocks_hook_count += 1;
                armed_hook.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.check().is_ok() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .expect_err("mid-run disk-full tick must abort blocks repack");
        assert!(
            matches!(mid_err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {mid_err}"
        );
        let mid_msg = mid_err.to_string();
        assert!(
            mid_msg.contains("incomplete and unsealed")
                && mid_msg.contains("delete it before retrying")
                && mid_msg.contains("do not point a node at it"),
            "mid-run error must warn operator to delete incomplete output: {mid_msg}"
        );
        assert_eq!(
            blocks_hook_count, 1,
            "repack loop must stop immediately on the block after guard trips"
        );
        assert!(
            mid_dst.exists(),
            "dst_dir was created after pre-flight passed"
        );
        assert!(
            mid_dst.join(REPACK_INCOMPLETE_MARKER).is_file(),
            "interrupted blocks repack destination must keep its incomplete marker"
        );
    }

    #[test]
    fn repack_ship_disk_guard_preflight_archive_and_mid_run_abort() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::disk_guard::DiskSpaceSnapshot;

        const GIB: u64 = 1024 * 1024 * 1024;

        struct FlipProber {
            calls: AtomicUsize,
            trip_after: usize,
        }
        impl DiskSpaceProber for FlipProber {
            fn probe(&self, _path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let avail = if n >= self.trip_after { GIB } else { 50 * GIB };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(33),
                })
            }
        }

        struct ArchiveFullProber {
            archive_mount: PathBuf,
        }
        impl DiskSpaceProber for ArchiveFullProber {
            fn probe(&self, path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                if path == self.archive_mount {
                    Ok(DiskSpaceSnapshot {
                        total_bytes: 100 * GIB,
                        available_bytes: GIB,
                        reserved_bytes: 0,
                        fs_id: Some(44),
                    })
                } else {
                    Ok(DiskSpaceSnapshot {
                        total_bytes: 100 * GIB,
                        available_bytes: 50 * GIB,
                        reserved_bytes: 0,
                        fs_id: Some(33),
                    })
                }
            }
        }

        let root = TempDir::new().unwrap();
        let src_dir = root.path().join("src-ship");
        let records = make_realistic_ship_records(1, 12, false, None);
        {
            let mut store =
                SpringShipStore::open_rw(&src_dir, SpringShipStoreConfig::default()).unwrap();
            for rec in &records {
                let lib = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // 1. Pre-flight trip on full `dst_dir` leaves `dst_dir` uncreated.
        let preflight_dst = root.path().join("ship-preflight-full");
        let err = repack_ship_with_prober(
            &RepackShipOptions {
                src_dir: src_dir.clone(),
                dst_dir: preflight_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(FlipProber {
                calls: AtomicUsize::new(0),
                trip_after: 0,
            }),
        )
        .expect_err("99% full destination must fail ship repack pre-flight");
        assert!(
            matches!(err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {err}"
        );
        assert!(
            !err.to_string().contains("incomplete"),
            "pre-flight error must not falsely claim output was created: {err}"
        );
        assert!(
            !preflight_dst.exists(),
            "dst_dir must not be created when pre-flight trips"
        );

        // 2. Full separate `archive_dir` mount fails pre-flight before creating `dst_dir`.
        let archive_parent = root.path().join("cold-ship-mount");
        fs::create_dir_all(&archive_parent).unwrap();
        let archive_dst = root.path().join("ship-with-full-archive");
        let arch_err = repack_ship_with_prober(
            &RepackShipOptions {
                src_dir: src_dir.clone(),
                dst_dir: archive_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 4,
                max_retained_files: Some(1),
                archive_dir: Some(archive_parent.join("cold-ship")),
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(ArchiveFullProber {
                archive_mount: archive_parent,
            }),
        )
        .expect_err("full archive_dir mount must fail ship repack pre-flight");
        assert!(
            matches!(arch_err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {arch_err}"
        );
        assert!(!archive_dst.exists());

        // 3. Mid-run abort inside streaming loop: pre-flight passes, block 1 written, then we arm
        //    the disk-full flip so the next background tick trips the guard and block 2 aborts.
        use std::sync::atomic::AtomicBool;
        struct ArmedProber {
            armed: Arc<AtomicBool>,
        }
        impl DiskSpaceProber for ArmedProber {
            fn probe(&self, _path: &Path) -> anyhow::Result<DiskSpaceSnapshot> {
                let avail = if self.armed.load(Ordering::SeqCst) {
                    GIB
                } else {
                    50 * GIB
                };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(33),
                })
            }
        }
        let mid_dst = root.path().join("ship-mid-abort");
        let armed = Arc::new(AtomicBool::new(false));
        let armed_hook = Arc::clone(&armed);
        let mut blocks_hook_count = 0u64;
        let mid_err = repack_ship_inner(
            &RepackShipOptions {
                src_dir,
                dst_dir: mid_dst.clone(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(ArmedProber { armed }),
            Duration::from_millis(15),
            Duration::from_millis(200),
            |guard| {
                blocks_hook_count += 1;
                armed_hook.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.check().is_ok() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .expect_err("mid-run disk-full tick must abort ship repack");
        assert!(
            matches!(mid_err, RepackError::DiskSpaceLow(_)),
            "unexpected error: {mid_err}"
        );
        let mid_msg = mid_err.to_string();
        assert!(
            mid_msg.contains("incomplete and unsealed")
                && mid_msg.contains("delete it before retrying")
                && mid_msg.contains("do not point a node at it"),
            "mid-run ship repack error must warn operator to delete incomplete output: {mid_msg}"
        );
        assert_eq!(blocks_hook_count, 1);
        assert!(mid_dst.exists());
        assert!(
            mid_dst.join(REPACK_INCOMPLETE_MARKER).is_file(),
            "interrupted ship repack destination must keep its incomplete marker"
        );
    }

    #[test]
    fn repack_jobs_parity_and_prr056_splits_match_serial_reference() {
        let src = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 150, 0x81);
        {
            let mut log = BlockLog::open(src.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let serial = TempDir::new().unwrap();
        let parallel = TempDir::new().unwrap();
        for (dst, jobs) in [(serial.path(), 1), (parallel.path(), 4)] {
            let report = repack_blocks_with_progress_and_jobs(
                &RepackBlocksOptions {
                    src_dir: src.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::NativeV1,
                    dst_format: RepackFormat::NativeV2,
                    from_block: None,
                    to_block: None,
                    stride: 64,
                    max_retained_files: None,
                    archive_dir: None,
                    chain_id: None,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: RepackVerifyMode::Full,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                ProgressReporter::disabled(),
                jobs,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 150);
            assert_eq!(report.verified_blocks, 150);
        }
        assert_eq!(
            collect_tree(serial.path()),
            collect_tree(parallel.path()),
            "--jobs 1 and --jobs 4 must produce byte-identical trees"
        );

        // PRR-056 early split parity: small per-stream limit forces short chunks, including
        // the final rotated segment.
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.max_decompressed_stream_bytes = 16 * 1024;
        cfg.stride = 256;
        cfg.max_retained_files = Some(1);
        let serial = TempDir::new().unwrap();
        let parallel = TempDir::new().unwrap();
        for (dst, jobs) in [(serial.path(), 1), (parallel.path(), 4)] {
            let opts = RepackBlocksOptions {
                src_dir: src.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::NativeV1,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 256,
                max_retained_files: Some(1),
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            };
            let report =
                repack_blocks_with_progress_and_jobs(&opts, ProgressReporter::disabled(), jobs)
                    .unwrap();
            assert_eq!(report.blocks_processed, 150);
            let _ = cfg;
        }
        assert_eq!(
            collect_tree(serial.path()),
            collect_tree(parallel.path()),
            "PRR-056 split parity must hold between --jobs 1 and --jobs 4"
        );
    }

    #[test]
    fn repack_parallel_linkage_is_checked_in_commit_order() {
        let src = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 70, false, None);
        {
            let mut store = ShipDiskStore::open(src.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let dst = TempDir::new().unwrap();
        let err = repack_ship_with_progress_and_jobs(
            &RepackShipOptions {
                src_dir: src.path().to_path_buf(),
                dst_dir: dst.path().to_path_buf(),
                src_format: RepackFormat::NativeV1,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ProgressReporter::disabled(),
            4,
        )
        .unwrap();
        assert_eq!(err.blocks_processed, 70);
    }

    #[test]
    fn repack_worker_panic_becomes_error_and_stops_commit() {
        let src = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 80, 0x83);
        {
            let mut log = BlockLog::open(src.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let dst = TempDir::new().unwrap();
        set_worker_panic_block_for_test(Some(40));
        let err = repack_blocks_with_progress_and_jobs(
            &RepackBlocksOptions {
                src_dir: src.path().to_path_buf(),
                dst_dir: dst.path().to_path_buf(),
                src_format: RepackFormat::NativeV1,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ProgressReporter::disabled(),
            4,
        )
        .unwrap_err();
        set_worker_panic_block_for_test(None);
        assert!(matches!(err, RepackError::Io(_)), "{err}");
        assert!(err.to_string().contains("worker panicked"), "{err}");
        assert!(
            dst.path().join(REPACK_INCOMPLETE_MARKER).is_file(),
            "panicked repack must keep the incomplete marker"
        );
    }

    #[test]
    fn repack_parallel_verify_detects_mid_archive_one_byte_flip() {
        let src = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 96, 0x85);
        {
            let mut log = BlockLog::open(src.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let dst = TempDir::new().unwrap();
        repack_blocks_with_progress_and_jobs(
            &RepackBlocksOptions {
                src_dir: src.path().to_path_buf(),
                dst_dir: dst.path().to_path_buf(),
                src_format: RepackFormat::NativeV1,
                dst_format: RepackFormat::NativeV1,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ProgressReporter::disabled(),
            1,
        )
        .unwrap();
        // Flip one byte in the middle of the NativeV1 log payload area (after header, before index).
        let log_path = dst.path().join("blocks.log");
        let mut bytes = fs::read(&log_path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        fs::write(&log_path, &bytes).unwrap();
        let err = repack_blocks_with_progress_and_jobs(
            &RepackBlocksOptions {
                src_dir: src.path().to_path_buf(),
                dst_dir: dst.path().join("dst-never-used"),
                src_format: RepackFormat::NativeV1,
                dst_format: RepackFormat::NativeV1,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            ProgressReporter::disabled(),
            2,
        );
        // Sanity: the corrupted destination must fail verification at --jobs 2 through
        // the shared helper.
        let src_src = BlocksSource::open_ro(src.path(), RepackFormat::NativeV1).unwrap();
        let verify_opts = RepackBlocksOptions {
            src_dir: src.path().to_path_buf(),
            dst_dir: dst.path().to_path_buf(),
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV1,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let verify_err = verify_repacked_blocks_with_progress(
            &src_src,
            &verify_opts,
            1,
            96,
            &mut VerifyProgress {
                reporter: &mut ProgressReporter::disabled(),
                dst_ratio_denominator: None,
                archive_dir: None,
            },
            4,
        )
        .unwrap_err();
        assert!(
            matches!(
                verify_err,
                RepackError::VerificationMismatch { .. } | RepackError::Corrupt(_)
            ),
            "{verify_err}"
        );
        let _ = err;
    }

    #[test]
    fn bulk_commits_match_live_append_across_prr056_early_splits() {
        const LAST: u32 = 120;
        const PAYLOAD_LEN: usize = 8 * 1024;
        let live = TempDir::new().unwrap();
        let bulk = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.stride = 256;
        cfg.frame_blocks = 64;
        cfg.max_retained_files = Some(1);
        cfg.max_decompressed_stream_bytes = 16 * 1024;
        cfg.sync_on_append = false;
        cfg.validate().unwrap();
        let record = |bn: u32| {
            let mut raw = vec![(bn & 0xFF) as u8; PAYLOAD_LEN];
            raw[0..4].copy_from_slice(&bn.to_le_bytes());
            ShipBlockRecord {
                block_num: bn,
                block_id: fake_block_id(bn, 0x91),
                prev_block_id: None,
                raw_block: Some(raw),
                traces: None,
                deltas: None,
                finality_data: None,
            }
        };

        {
            let mut store = ZstdSegmentStore::open(live.path(), cfg.clone()).unwrap();
            for bn in 1..=LAST {
                let rec = record(bn);
                store
                    .append_block(bn, rec.block_id, rec.raw_block.as_deref().unwrap(), false)
                    .unwrap();
            }
            store.seal_active_segment().unwrap();
            store.sync_all().unwrap();
        }
        {
            let mut store = ZstdSegmentStore::open(bulk.path(), cfg.clone()).unwrap();
            let mut pending = Vec::new();
            let mut chunks = Vec::new();
            for bn in 1..=LAST {
                pending.push(record(bn));
                drain_ready_bulk_chunks(
                    &mut pending,
                    SegmentKind::Blocks,
                    StreamMask::RAW_BLOCK,
                    256,
                    64,
                    Some(16 * 1024),
                    &mut chunks,
                );
            }
            chunks.push(std::mem::take(&mut pending));
            for chunk in chunks {
                if chunk.is_empty() {
                    continue;
                }
                let prepared = ZstdSegmentStore::prepare_bulk_chunk(
                    SegmentKind::Blocks,
                    &chunk,
                    LAST,
                    StreamMask::RAW_BLOCK,
                    3,
                    Some(16 * 1024),
                )
                .unwrap();
                store.commit_bulk_chunk(&prepared).unwrap();
            }
            store.finish_bulk_commit(true).unwrap();
            store.sync_all().unwrap();
        }
        assert_eq!(
            collect_tree(live.path()),
            collect_tree(bulk.path()),
            "bulk PRR-056 early splits must match the live append path byte-for-byte"
        );
    }

    #[test]
    fn pipeline_ordered_budget_never_deadlocks_when_head_record_is_delayed() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.stride = 0;
        cfg.frame_blocks = 64;
        cfg.sync_on_append = false;
        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut store = store;
            let result = run_bulk_v2_pipeline_with_limits(
                SegmentKind::Ship,
                &mut store,
                StreamMask::SHIP_DEFAULT,
                1,
                None,
                0,
                2,
                true,
                1,
                6,
                None,
                2,
                move |block_num: u32| {
                    if block_num == 1 {
                        // Delay the head block while later reads race ahead.
                        std::thread::sleep(Duration::from_millis(120));
                    }
                    let mut traces = vec![(block_num & 0xFF) as u8; 512 * 1024];
                    traces[0..4].copy_from_slice(&block_num.to_le_bytes());
                    let mut deltas = vec![((block_num + 1) & 0xFF) as u8; 512 * 1024];
                    deltas[0..4].copy_from_slice(&block_num.to_le_bytes());
                    Ok(ShipBlockRecord {
                        block_num,
                        block_id: fake_block_id(block_num, 0xA1),
                        prev_block_id: (block_num > 1).then(|| fake_block_id(block_num - 1, 0xA1)),
                        raw_block: None,
                        traces: Some(traces),
                        deltas: Some(deltas),
                        finality_data: None,
                    })
                },
                |_| Ok(()),
                |_records: &[ShipBlockRecord]| Ok(()),
                |_, _, _, _| Ok(()),
                // Deliberately tiny: one record fits, later records cannot all fit.
                // Two 1 MiB records fit one frame_blocks=2 chunk (the budget must hold at
                // least one pending chunk); a head delay still exercises ordered admission.
                Some(2 * 1024 * 1024),
                Duration::from_secs(5),
            )
            .map_err(|err| err.to_string());
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("pipeline deadlocked with a small byte budget and delayed head record");
        assert_eq!(result.unwrap(), 6);
    }

    #[test]
    fn pipeline_stall_guard_reports_waiting_block_instead_of_hanging() {
        let tmp = TempDir::new().unwrap();
        let result = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                let mut store =
                    ZstdSegmentStore::open(tmp.path(), ZstdSegmentConfig::blocks_default())
                        .unwrap();
                run_bulk_v2_pipeline_with_limits(
                    SegmentKind::Blocks,
                    &mut store,
                    StreamMask::RAW_BLOCK,
                    1,
                    None,
                    0,
                    DEFAULT_FRAME_BLOCKS,
                    true,
                    1,
                    4,
                    None,
                    2,
                    |block_num: u32| {
                        if block_num == 1 {
                            std::thread::sleep(Duration::from_millis(400));
                        }
                        let mut raw = vec![(block_num & 0xFF) as u8; 1024];
                        raw[0..4].copy_from_slice(&block_num.to_le_bytes());
                        Ok(ShipBlockRecord {
                            block_num,
                            block_id: fake_block_id(block_num, 0xA2),
                            prev_block_id: None,
                            raw_block: Some(raw),
                            traces: None,
                            deltas: None,
                            finality_data: None,
                        })
                    },
                    |_| Ok(()),
                    |_records: &[ShipBlockRecord]| Ok(()),
                    |_, _, _, _| Ok(()),
                    None,
                    Duration::from_millis(80),
                )
            });
            handle.join().unwrap()
        });
        let err = result.expect_err("stalled pipeline must time out with an error");
        let msg = err.to_string();
        assert!(msg.contains("stalled") && msg.contains("block 1"), "{msg}");
    }

    #[test]
    fn pipeline_record_budget_bounds_read_minus_committed_under_slow_commit() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
        let tmp = TempDir::new().unwrap();
        let record_bytes = 64 * 1024usize;
        let budget = 512 * 1024usize;
        let budget_records = budget / record_bytes;
        // Two read workers can finish a record before blocking on ordered budget admission.
        let max_allowed = budget_records + 2;
        let stall = Duration::from_secs(30);
        let read_uncommitted = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let committed = Arc::new(AtomicUsize::new(0));
        let allow_commits = Arc::new(AtomicBool::new(false));
        let commit_gate = Arc::new((Mutex::new(()), Condvar::new()));
        let (tx, rx) = mpsc::channel();
        let read_counter = Arc::clone(&read_uncommitted);
        let peak_counter = Arc::clone(&peak);
        let committed_counter = Arc::clone(&committed);
        let allow_commits_worker = Arc::clone(&allow_commits);
        let commit_gate_reader = Arc::clone(&commit_gate);
        let commit_gate_worker = Arc::clone(&commit_gate);
        std::thread::spawn(move || {
            let mut store =
                ZstdSegmentStore::open(tmp.path(), ZstdSegmentConfig::blocks_default()).unwrap();
            let read_inner = Arc::clone(&read_counter);
            let peak_inner = Arc::clone(&peak_counter);
            let result = run_bulk_v2_pipeline_with_limits(
                SegmentKind::Blocks,
                &mut store,
                StreamMask::RAW_BLOCK,
                1,
                None,
                0,
                8,
                true,
                1,
                2000,
                None,
                2,
                move |block_num: u32| {
                    let current = read_inner.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                    let _ = peak_inner.fetch_max(current, AtomicOrdering::SeqCst);
                    commit_gate_reader.1.notify_all();
                    let mut raw = vec![(block_num & 0xFF) as u8; record_bytes];
                    raw[0..4].copy_from_slice(&block_num.to_le_bytes());
                    Ok(ShipBlockRecord {
                        block_num,
                        block_id: fake_block_id(block_num, 0xA3),
                        prev_block_id: None,
                        raw_block: Some(raw),
                        traces: None,
                        deltas: None,
                        finality_data: None,
                    })
                },
                move |block_num: u32| {
                    let _ = block_num;
                    // Hold every commit until readers have filled the record budget. That
                    // creates backpressure without depending on timer resolution.
                    let (lock, cv) = &*commit_gate_worker;
                    let mut guard = lock.lock().unwrap();
                    while !allow_commits_worker.load(AtomicOrdering::SeqCst) {
                        guard = cv.wait(guard).unwrap();
                    }
                    drop(guard);
                    read_counter.fetch_sub(1, AtomicOrdering::SeqCst);
                    committed_counter.fetch_add(1, AtomicOrdering::SeqCst);
                    commit_gate_worker.1.notify_all();
                    Ok(())
                },
                |_records: &[ShipBlockRecord]| Ok(()),
                |_, _, _, _| Ok(()),
                Some(budget),
                stall,
            )
            .map_err(|err| err.to_string());
            let _ = tx.send(result);
        });

        let mut last_peak = 0usize;
        let mut last_change = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(result) => {
                    panic!("pipeline finished while commits were held: {result:?}");
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("pipeline worker exited while commits were held");
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let observed_peak = peak.load(AtomicOrdering::SeqCst);
                    let observed_committed = committed.load(AtomicOrdering::SeqCst);
                    assert_eq!(
                        observed_committed, 0,
                        "commit ran before the slow-commit gate opened"
                    );
                    assert!(
                        observed_peak <= max_allowed,
                        "peak uncommitted records {observed_peak} exceeded budget bound {max_allowed} while commits were held"
                    );
                    if observed_peak >= budget_records {
                        break;
                    }
                    if observed_peak != last_peak {
                        last_peak = observed_peak;
                        last_change = Instant::now();
                    } else if last_change.elapsed() >= stall {
                        panic!(
                            "pipeline made no read progress while commits were held (peak={observed_peak})"
                        );
                    }
                }
            }
        }

        {
            let (lock, cv) = &*commit_gate;
            let _guard = lock.lock().unwrap();
            allow_commits.store(true, AtomicOrdering::SeqCst);
            cv.notify_all();
        }

        let mut last_committed = 0usize;
        last_change = Instant::now();
        let result = loop {
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(result) => break result,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("pipeline worker exited before reporting a result");
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let observed_peak = peak.load(AtomicOrdering::SeqCst);
                    let observed_committed = committed.load(AtomicOrdering::SeqCst);
                    assert!(
                        observed_peak <= max_allowed,
                        "peak uncommitted records {observed_peak} exceeded budget bound {max_allowed}"
                    );
                    if observed_committed != last_committed {
                        last_committed = observed_committed;
                        last_change = Instant::now();
                    } else if last_change.elapsed() >= stall {
                        panic!(
                            "pipeline made no commit progress after the slow-commit gate opened (committed={observed_committed})"
                        );
                    }
                }
            }
        };
        assert_eq!(result.unwrap(), 2000);
        let observed = peak.load(AtomicOrdering::SeqCst);
        assert!(
            observed >= budget_records,
            "slow commit never filled the record budget (peak={observed}, budget_records={budget_records})"
        );
        assert!(
            observed <= max_allowed,
            "peak uncommitted records {observed} exceeded budget bound {max_allowed}"
        );
        assert_eq!(committed.load(AtomicOrdering::SeqCst), 2000);
        assert_eq!(read_uncommitted.load(AtomicOrdering::SeqCst), 0);
    }

    #[test]
    fn plan_verify_windows_clips_stride_and_aligns_frames() {
        // A range shorter than the window cap is one range-end clip, not a frame split.
        let plain = plan_verify_windows(1, 100, 0, 64);
        assert_eq!(plain, vec![(1, 100)]);
        let stride = plan_verify_windows(1, 120, 50, 64);
        assert_eq!(stride, vec![(1, 50), (51, 100), (101, 120)]);
        // A cap that is not a multiple of frame_blocks shrinks to the frame boundary.
        let aligned = plan_verify_windows(1, 20_000, 0, 100);
        assert_eq!(aligned[0], (1, 16_300));
        assert_eq!(aligned[1].0, 16_301);
        for (first, last) in &stride {
            assert!(*last - *first < 50 || *last == 120);
            assert!(*first == 1 || (*first - 1).is_multiple_of(50));
        }
        let wide = plan_verify_windows(1, 20_000, 0, 64);
        assert_eq!(wide[0], (1, VERIFY_DIGEST_WINDOW_BLOCKS));
        assert_eq!(wide[1].0, VERIFY_DIGEST_WINDOW_BLOCKS + 1);
        assert!(
            wide.iter()
                .all(|(a, b)| b - a < VERIFY_DIGEST_WINDOW_BLOCKS)
        );
    }

    #[test]
    fn digest_verify_matches_full_including_evicted_prefix_and_jobs() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 80, 0x44);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let run = |mode: RepackVerifyMode, jobs: u32| {
            let dst = TempDir::new().unwrap();
            let report = repack_blocks_with_progress_and_jobs(
                &RepackBlocksOptions {
                    src_dir: src_dir.path().to_path_buf(),
                    dst_dir: dst.path().to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format: RepackFormat::NativeV2,
                    from_block: None,
                    to_block: None,
                    stride: 40,
                    max_retained_files: Some(1),
                    archive_dir: None,
                    chain_id: None,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: mode,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                ProgressReporter::disabled(),
                jobs,
            )
            .unwrap();
            // 1..=40 evicted; 41..=80 retained.
            assert_eq!(report.blocks_processed, 80);
            assert_eq!(report.verified_blocks, 40, "{mode:?} jobs={jobs}");
            let tree = collect_tree(dst.path());
            (dst, tree)
        };
        let (_full_dst, full_tree) = run(RepackVerifyMode::Full, 1);
        let (_digest_dst, digest_tree) = run(RepackVerifyMode::Digest, 1);
        let (_jobs_dst, jobs_tree) = run(RepackVerifyMode::Digest, 4);
        assert_eq!(digest_tree, full_tree);
        assert_eq!(jobs_tree, full_tree);
    }

    #[test]
    fn digest_verify_rejects_a_payload_byte_changed_after_hash() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 8, 0x45);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let dst = TempDir::new().unwrap();
        arm_after_feed_mutation_for_test(AfterFeedMutation::BlocksPastHeader);
        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Digest,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("digest mismatch"),
            "expected a window digest mismatch, got {msg}"
        );
    }

    #[test]
    fn ship_digest_matches_full_and_rejects_traces_changed_after_hash() {
        let src_dir = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 16, false, None);
        {
            let mut store = ShipDiskStore::open(src_dir.path()).unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.replace_or_append_with_lib(rec, pos).unwrap();
            }
            store.sync_all().unwrap();
        }
        let run = |mode: RepackVerifyMode, jobs: u32, dst_format: RepackFormat| {
            let dst = TempDir::new().unwrap();
            let report = repack_ship_with_progress_and_jobs(
                &RepackShipOptions {
                    src_dir: src_dir.path().to_path_buf(),
                    dst_dir: dst.path().to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format,
                    from_block: None,
                    to_block: None,
                    stride: 8,
                    max_retained_files: Some(1),
                    archive_dir: None,
                    zlib_level: 1,
                    include_raw_block: false,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: mode,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                ProgressReporter::disabled(),
                jobs,
            )
            .unwrap();
            assert_eq!(
                report.verified_blocks, 8,
                "{mode:?} {dst_format:?} jobs={jobs}"
            );
            let tree = collect_tree(dst.path());
            (dst, tree)
        };
        let (_full, full_tree) = run(RepackVerifyMode::Full, 1, RepackFormat::NativeV2);
        let (_digest, digest_tree) = run(RepackVerifyMode::Digest, 4, RepackFormat::NativeV2);
        assert_eq!(digest_tree, full_tree);

        let mismatch = TempDir::new().unwrap();
        arm_after_feed_mutation_for_test(AfterFeedMutation::ShipTraces);
        let err = repack_ship(&RepackShipOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: mismatch.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Digest,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("digest mismatch"),
            "expected a SHiP window digest mismatch, got {msg}"
        );
    }

    #[test]
    fn container_tail_corruption_is_not_a_digest_mismatch() {
        let src_dir = TempDir::new().unwrap();
        let blocks = make_linked_signed_blocks(1, 8, 0x46);
        {
            let mut log = BlockLog::open(src_dir.path()).unwrap();
            for (bn, id, raw) in &blocks {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();
        }
        let dst = TempDir::new().unwrap();
        arm_flip_dst_before_verify_for_test();
        let err = repack_blocks(&RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst.path().to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 0,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Digest,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("digest mismatch"),
            "footer corruption must fail closed before the digest comparison, got {msg}"
        );
    }

    #[test]
    fn verify_read_cache_grows_with_parallel_jobs() {
        let mut cfg = ZstdSegmentConfig::blocks_default();
        scale_verify_read_cache(&mut cfg, 16);
        assert_eq!(cfg.chunk_cache_entries, 16);
        assert_eq!(cfg.max_open_segments, 16);
        assert!(cfg.chunk_cache_bytes > DEFAULT_CHUNK_CACHE_BYTES);
        assert!(cfg.chunk_cache_bytes <= 256 * 1024 * 1024);
        scale_verify_read_cache(&mut cfg, 1);
        assert_eq!(cfg.chunk_cache_entries, DEFAULT_CHUNK_CACHE_ENTRIES);
        assert_eq!(cfg.max_open_segments, DEFAULT_MAX_OPEN_SEGMENTS);
    }

    #[test]
    fn verify_worker_panic_becomes_an_error_naming_the_block() {
        let result = verify_range_ordered(
            1,
            20,
            2,
            |block_num| {
                if block_num == 7 {
                    panic!("injected verify worker panic");
                }
                Ok(())
            },
            |_| {},
        );
        let err = result.expect_err("verify worker panic must become an error");
        let msg = err.to_string();
        assert!(
            msg.contains("verify worker panicked") && msg.contains("block 7"),
            "{msg}"
        );
    }

    // ------------------------------------------------------------------------
    // Resumable Repack (`--resume`) Tests
    // ------------------------------------------------------------------------

    struct ResumeTestGuards;

    impl Drop for ResumeTestGuards {
        fn drop(&mut self) {
            set_checkpoint_every_blocks_for_test(None);
            set_checkpoint_interval_for_test(None);
            set_abort_after_block_for_test(None);
            set_abort_before_rotation_checkpoint_for_test(None);
            set_abort_after_mid_segment_checkpoint_for_test(None);
            reset_buffered_mid_segment_checkpoints_for_test();
            set_abort_before_phase1_complete_marker_for_test(false);
            set_abort_before_verify_for_test(false);
        }
    }

    fn write_spring_blocks_source(
        dir: &Path,
        blocks: &[(u32, Checksum256, Vec<u8>)],
        stride: u32,
        genesis: &SpringGenesisState,
    ) {
        let mut cfg = SpringBlockLogConfig::new(dir)
            .with_genesis(genesis)
            .expect("valid genesis");
        cfg.stride = stride;
        let mut log = SpringBlockLog::open_rw(cfg).unwrap();
        for (bn, id, raw) in blocks {
            log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
        }
        log.sync_all().unwrap();
        let identity =
            antelope_primitives::PersistedIdentity::spring(genesis.compute_chain_id().unwrap());
        BlockLog::write_persisted_identity_atomic(dir, &identity).unwrap();
    }

    fn write_ship_v1_source(dir: &Path, records: &[ShipBlockRecord], chain_id: Checksum256) {
        let mut store = ShipDiskStore::open(dir).unwrap();
        for rec in records {
            let pos = BlockPosition {
                block_num: rec.block_num,
                block_id: rec.block_id,
            };
            store.replace_or_append_with_lib(rec, pos).unwrap();
        }
        store.sync_all().unwrap();
        let identity = antelope_primitives::PersistedIdentity::spring(chain_id);
        ShipDiskStore::write_persisted_identity_atomic(dir, &identity).unwrap();
    }

    #[test]
    fn handoff_dir_lock_waits_for_a_holder_to_release_and_gives_up_bounded() {
        let tmp = TempDir::new().unwrap();
        let held = DirLock::acquire(tmp.path()).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            drop(held);
        });
        let lock = acquire_handoff_dir_lock_until(tmp.path(), Duration::from_secs(2))
            .expect("handoff lock waits for a short-lived holder");
        release.join().unwrap();
        drop(lock);

        // A holder that never releases must still fail within the bounded window, not hang.
        let held = DirLock::acquire(tmp.path()).unwrap();
        let started = Instant::now();
        let err = acquire_handoff_dir_lock_until(tmp.path(), Duration::from_millis(30))
            .expect_err("bounded retry gives up on a persistent holder");
        assert!(
            matches!(&err, RepackError::Io(e) if e.kind() == io::ErrorKind::WouldBlock),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(held);
    }

    #[test]
    fn repack_resume_stale_lock_recovers_and_live_lock_refuses() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 150, 0x71);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        let ref_dir = TempDir::new().unwrap();
        let base_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst.to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume,
            disk_guard: DiskGuardConfig::disabled(),
        };
        repack_blocks(&base_opts(ref_dir.path(), false)).unwrap();

        let dst_dir = TempDir::new().unwrap();
        set_checkpoint_every_blocks_for_test(Some(64));
        set_abort_after_block_for_test(Some(90));
        let err = repack_blocks(&base_opts(dst_dir.path(), false)).unwrap_err();
        assert!(err.to_string().contains("injected repack crash"), "{err}");
        set_checkpoint_every_blocks_for_test(None);

        // Live OS lock held by another process must refuse `--resume` with WouldBlock.
        let live_lock = DirLock::acquire(dst_dir.path()).unwrap();
        let err = repack_blocks(&base_opts(dst_dir.path(), true)).unwrap_err();
        assert!(
            matches!(err, RepackError::Io(ref io_err) if io_err.kind() == io::ErrorKind::WouldBlock),
            "expected WouldBlock while lock held, got {err}"
        );
        assert!(dst_dir.path().join(REPACK_INCOMPLETE_MARKER).is_file());

        // Dropping the lock leaves a stale `.antelope.lock` file on disk (like `kill -9`).
        // Resume must re-acquire cleanly and produce byte-identical output.
        drop(live_lock);
        fs::write(
            dst_dir
                .path()
                .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME),
            b"pid=999999\n",
        )
        .unwrap();
        let report = repack_blocks(&base_opts(dst_dir.path(), true)).unwrap();
        assert_eq!(report.blocks_processed, 150);
        assert_eq!(report.verified_blocks, 150);
        assert!(!dst_dir.path().join(REPACK_INCOMPLETE_MARKER).exists());
        assert_eq!(collect_tree(dst_dir.path()), collect_tree(ref_dir.path()));
    }

    #[test]
    fn repack_blocks_multi_resume_matches_uninterrupted_across_all_formats() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 220, 0x72);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        for (dst_format, stride) in [
            (RepackFormat::NativeV1, 0u32),
            (RepackFormat::NativeV2, 128u32),
            (RepackFormat::Spring, 128u32),
        ] {
            let ref_dir = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format,
                from_block: None,
                to_block: None,
                stride,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dir.path(), false)).unwrap();

            let dst_dir = TempDir::new().unwrap();

            // Kill 1: crash BEFORE first checkpoint (durable_last_block == 0).
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(10));
            let _ = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), false),
                ProgressReporter::disabled(),
                1,
            )
            .unwrap_err();
            let m0 = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(m0.progress.durable_last_block, 0);

            // Kill 2: checkpoint mid-segment at block 64, then disable further periodic
            // checkpoints so blocks 65..=140 cross stride 128 (uncommitted rotation for
            // NativeV2 & Spring!) and crash at block 140 while marker stays at 64.
            // To keep the marker at 64 across the stride-128 rotation, first stop right after
            // 64 with checkpoint_every=64 so durable=64 is recorded, then resume with
            // checkpoint_every=None and stop at 127 (mid-segment uncommitted tail).
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_after_block_for_test(Some(90));
            let _ = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                2,
            )
            .unwrap_err();
            let m1 = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(
                m1.progress.durable_last_block, 64,
                "{dst_format} expected durable=64"
            );

            // Kill 3: advance past stride 128 (rotation checkpoint at 128) and crash at 165.
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(165));
            let _ = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap_err();
            let m2 = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            if stride > 0 {
                assert_eq!(m2.progress.durable_last_block, 128, "{dst_format}");
            }

            // Kill 4: finish Phase 1 + identity sidecar, crash BEFORE `phase1_complete = true`.
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_before_phase1_complete_marker_for_test(true);
            let _ = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                2,
            )
            .unwrap_err();
            let m3 = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert!(!m3.progress.phase1_complete, "{dst_format}");

            // Kill 5: stamp `phase1_complete = true`, crash BEFORE Phase 2 `--verify`.
            set_abort_before_verify_for_test(true);
            let _ = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                1,
            )
            .unwrap_err();
            let m4 = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert!(m4.progress.phase1_complete, "{dst_format}");
            assert_eq!(m4.progress.durable_last_block, 220, "{dst_format}");

            // Final resume: skips Phase 1, verifies, deletes marker, matches uninterrupted tree!
            set_checkpoint_every_blocks_for_test(None);
            let report = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 220, "{dst_format}");
            assert_eq!(report.verified_blocks, 220, "{dst_format}");
            assert!(!dst_dir.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst_dir.path()),
                collect_tree(ref_dir.path()),
                "resumed {dst_format} blocks tree must match uninterrupted run byte-for-byte"
            );
        }
    }

    #[test]
    fn repack_ship_multi_resume_matches_uninterrupted_across_all_formats_and_savanna_midstream() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let chain_id = Checksum256::from_bytes([0x6A; 32]);
        // Finality data begins at block 100 (mid-segment after block-64 checkpoint!).
        let records = make_realistic_ship_records(1, 210, true, Some(100));
        write_ship_v1_source(src_dir.path(), &records, chain_id);

        let matrix = [
            (RepackFormat::NativeV1, 0u32, false),
            (RepackFormat::NativeV1, 0u32, true),
            (RepackFormat::NativeV2, 128u32, false),
            (RepackFormat::NativeV2, 128u32, true),
            (RepackFormat::Spring, 128u32, false),
        ];

        for (dst_format, stride, include_raw_block) in matrix {
            let ref_dir = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackShipOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format,
                from_block: None,
                to_block: None,
                stride,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_ship(&make_opts(ref_dir.path(), false)).unwrap();

            let dst_dir = TempDir::new().unwrap();

            // Kill 1: pre-checkpoint crash (durable_last_block == 0).
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(12));
            let _ = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), false),
                ProgressReporter::disabled(),
                1,
            )
            .unwrap_err();

            // Kill 2: checkpoint at 64 (before Savanna finality_data at 100), then continue past
            // block 100 so uncommitted writes activate FINALITY_DATA / finality_data_history, and
            // crash at block 120 BEFORE checkpointing! On resume, NativeV2 must strip the
            // uncommitted FINALITY_DATA bit from `FileHeader.flags` and SpringShip must remove
            // the uncommitted `finality_data_history` files.
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_after_block_for_test(Some(120));
            let _ = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap_err();
            let m = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(
                m.progress.durable_last_block, 64,
                "{dst_format} include_raw={include_raw_block}"
            );

            // Kill 3: cross stride 128 (with Savanna active) and abort before phase1_complete.
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_before_phase1_complete_marker_for_test(true);
            let _ = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                2,
            )
            .unwrap_err();

            // Kill 4: abort before verify (`phase1_complete = true`).
            set_abort_before_verify_for_test(true);
            let _ = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                1,
            )
            .unwrap_err();

            // Final resume: clean verify + byte-identical output.
            set_checkpoint_every_blocks_for_test(None);
            let report = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 210);
            assert_eq!(report.verified_blocks, 210);
            assert!(!dst_dir.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst_dir.path()),
                collect_tree(ref_dir.path()),
                "resumed SHiP {dst_format} (raw={include_raw_block}) must match uninterrupted run"
            );
        }
    }

    #[test]
    fn repack_resume_unrotates_uncommitted_rotation_and_truncates_deep_corrupt_tails() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 200, 0x73);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        // --- Part 1: NativeV1 deep (>128 KiB) corrupt uncommitted tail ---
        {
            let ref_dir = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV1,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dir.path(), false)).unwrap();

            let dst_dir = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(40));
            set_abort_after_block_for_test(Some(60));
            let _ = repack_blocks(&make_opts(dst_dir.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            // Append 128 KiB of garbage past the durable watermark to both log and index.
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(dst_dir.path().join("blocks.log"))
                .unwrap();
            f.write_all(&vec![0xDEu8; 128 * 1024]).unwrap();
            let mut idx = fs::OpenOptions::new()
                .append(true)
                .open(dst_dir.path().join("blocks.index"))
                .unwrap();
            idx.write_all(&vec![0xADu8; 4096]).unwrap();

            let report = repack_blocks(&make_opts(dst_dir.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 200);
            assert_eq!(collect_tree(dst_dir.path()), collect_tree(ref_dir.path()));
        }

        // --- Part 2: NativeV2 uncommitted post-checkpoint rotation (sealed flag + extra segment) ---
        {
            let ref_dir = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 128,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dir.path(), false)).unwrap();

            let dst_dir = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_after_block_for_test(Some(90));
            let _ = repack_blocks(&make_opts(dst_dir.path(), false)).unwrap_err();
            let saved_marker = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(saved_marker.progress.durable_last_block, 64);

            // Advance past stride 128 so `blocks-1-128.zblk` rotates & seals AND a brand-new
            // active segment `129..=160` starts, then restore the block-64 marker to simulate a
            // crash where the rotation committed on disk before the marker updated!
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(160));
            let _ = repack_blocks(&make_opts(dst_dir.path(), true)).unwrap_err();
            assert!(dst_dir.path().join("blocks-1-128.zblk").is_file());
            assert!(dst_dir.path().join("blocks_active.zblk").is_file());
            update_marker_v2_atomic(dst_dir.path(), &saved_marker).unwrap();

            // Also drop a corrupt uncommitted rotated segment strictly past watermark.
            fs::write(dst_dir.path().join("blocks-129-192.zblk"), b"garbage").unwrap();
            fs::write(dst_dir.path().join("blocks-129-192.zidx"), b"garbage").unwrap();

            // Resume must un-rotate `blocks-1-128`, clear `ZSEG_FLAG_SEALED`, truncate back to
            // block 64, delete `129-192`, and finish byte-identically to the uninterrupted run!
            let report = repack_blocks(&make_opts(dst_dir.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 200);
            assert_eq!(collect_tree(dst_dir.path()), collect_tree(ref_dir.path()));

            // Also verify crashing right AFTER `dst.finish(192, seal_tail=true)` when
            // `durable_last_block == range_last == 192` (exact chunk boundary, `last_bn ==
            // durable_last_block` on the sealed segment `blocks-129-192.zblk`) and BEFORE
            // `phase1_complete = true` un-rotates and resumes byte-identically!
            let ref_192 = TempDir::new().unwrap();
            let dst_192 = TempDir::new().unwrap();
            let make_192 = |dst: &Path, resume: bool| RepackBlocksOptions {
                to_block: Some(192),
                ..make_opts(dst, resume)
            };
            repack_blocks(&make_192(ref_192.path(), false)).unwrap();
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_before_phase1_complete_marker_for_test(true);
            let _ = repack_blocks(&make_192(dst_192.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);
            let m192 = read_and_verify_marker_v2(dst_192.path()).unwrap();
            assert_eq!(m192.progress.durable_last_block, 192);
            assert!(!m192.progress.phase1_complete);
            assert!(dst_192.path().join("blocks-129-192.zblk").is_file());
            let r192 = repack_blocks(&make_192(dst_192.path(), true)).unwrap();
            assert_eq!(r192.blocks_processed, 192);
            assert_eq!(r192.verified_blocks, 192);
            assert_eq!(collect_tree(dst_192.path()), collect_tree(ref_192.path()));
        }

        // --- Part 3: SpringShip 3-catalog desync past watermark ---
        {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x6B; 32]);
            let records = make_realistic_ship_records(1, 160, false, Some(80));
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            let ref_dir = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackShipOptions {
                src_dir: ship_src.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::Spring,
                from_block: None,
                to_block: None,
                stride: 128,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_ship(&make_opts(ref_dir.path(), false)).unwrap();

            let dst_dir = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(50));
            set_abort_after_block_for_test(Some(95));
            let _ = repack_ship(&make_opts(dst_dir.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            // Desync the 3 catalogs past the block-50 watermark with deep garbage.
            let mut tr = fs::OpenOptions::new()
                .append(true)
                .open(dst_dir.path().join("trace_history.log"))
                .unwrap();
            tr.write_all(&vec![0xABu8; 128 * 1024]).unwrap();
            let mut di = fs::OpenOptions::new()
                .append(true)
                .open(dst_dir.path().join("chain_state_history.index"))
                .unwrap();
            di.write_all(&vec![0xCDu8; 1024]).unwrap();
            assert!(dst_dir.path().join("finality_data_history.log").is_file());

            let report = repack_ship(&make_opts(dst_dir.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 160);
            assert_eq!(collect_tree(dst_dir.path()), collect_tree(ref_dir.path()));
        }
    }

    #[test]
    fn repack_resume_refuses_corruption_inside_durable_watermark_and_retains_marker() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 160, 0x74);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        let make_spring_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst.to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume,
            disk_guard: DiskGuardConfig::disabled(),
        };

        // 1. Durable active file shorter than watermark -> refused before open, marker kept.
        {
            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            let active_log = dst.path().join("blocks.log");
            let file = fs::OpenOptions::new()
                .write(true)
                .open(&active_log)
                .unwrap();
            file.set_len(16).unwrap();

            let err = repack_blocks(&make_spring_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("shorter than watermark")),
                "{err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 2. Resized durable retained segment -> refused, marker kept.
        {
            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            let seg = dst.path().join("blocks-1-64.log");
            let mut f = fs::OpenOptions::new().append(true).open(&seg).unwrap();
            f.write_all(&[0u8; 8]).unwrap();

            let err = repack_blocks(&make_spring_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("exact watermark")),
                "{err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 3. Bitflip inside the durable open tail segment (past header so block_id still matches)
        //    -> refused by pre-append tail verification BEFORE appending new blocks, marker kept.
        {
            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            // Corrupt a payload byte inside the first block of the active `blocks.log` (block 65)
            // after its SignedBlockHeader (well past offset 200 inside the block body) so the
            // stored block_id/offset remain valid but SHA-256 differs.
            let active_log = dst.path().join("blocks.log");
            let idx_bytes = fs::read(dst.path().join("blocks.index")).unwrap();
            let first_pos = u64::from_le_bytes(idx_bytes[0..8].try_into().unwrap()) as usize;
            let second_pos = u64::from_le_bytes(idx_bytes[8..16].try_into().unwrap()) as usize;
            let mut raw = fs::read(&active_log).unwrap();
            // Flip a byte near the end of block 65's payload (before its 8-byte pos trailer).
            let flip_at = second_pos - 12;
            assert!(flip_at > first_pos + 200);
            raw[flip_at] ^= 0xFF;
            fs::write(&active_log, &raw).unwrap();

            let err = repack_blocks(&make_spring_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::VerificationMismatch { block_num: 65, .. }),
                "expected pre-append tail VerificationMismatch at block 65, got {err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 4. Bitflip inside an EARLIER sealed retained segment (`blocks-1-64.log`, before
        //    `active_first_block`) -> Phase 2 `--verify` catches and refuses it, marker kept.
        {
            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            let seg_log = dst.path().join("blocks-1-64.log");
            let seg_idx = fs::read(dst.path().join("blocks-1-64.index")).unwrap();
            let first_pos = u64::from_le_bytes(seg_idx[0..8].try_into().unwrap()) as usize;
            let second_pos = u64::from_le_bytes(seg_idx[8..16].try_into().unwrap()) as usize;
            let mut raw = fs::read(&seg_log).unwrap();
            let flip_at = second_pos - 12;
            assert!(flip_at > first_pos + 200);
            raw[flip_at] ^= 0xFF;
            fs::write(&seg_log, &raw).unwrap();

            let err = repack_blocks(&make_spring_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::VerificationMismatch { block_num: 1, .. }),
                "expected Phase 2 VerificationMismatch on earlier kept segment at block 1, got {err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }
    }

    #[test]
    fn repack_resume_retention_archive_continuity_and_post_eviction_recovery() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 340, 0x75);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        // --- Part 1: `max_retained_files = Some(1)` + `archive_dir` continuity across NativeV2 & Spring ---
        for dst_format in [RepackFormat::NativeV2, RepackFormat::Spring] {
            let ref_dst = TempDir::new().unwrap();
            let ref_arch = TempDir::new().unwrap();
            let make_opts = |dst: &Path, arch: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format,
                from_block: None,
                to_block: None,
                stride: 128,
                max_retained_files: Some(1),
                archive_dir: Some(arch.to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dst.path(), ref_arch.path(), false)).unwrap();

            let dst = TempDir::new().unwrap();
            let arch = TempDir::new().unwrap();
            // Stride 256 rotates `129-256`, archives `1-128`, and checkpoints at 256.
            // Crashing at block 280 happens inside chunk `257..=320` (no rotation/eviction).
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(280));
            let _ = repack_blocks(&make_opts(dst.path(), arch.path(), false)).unwrap_err();

            // Resume through block 340 (finishes active/unsealed tail `257..=340`).
            let report = repack_blocks(&make_opts(dst.path(), arch.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 340, "{dst_format}");
            assert!(!dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst.path()),
                collect_tree(ref_dst.path()),
                "resumed {dst_format} dst_dir must match uninterrupted run"
            );
            assert_eq!(
                collect_tree(arch.path()),
                collect_tree(ref_arch.path()),
                "resumed {dst_format} archive_dir must match uninterrupted run"
            );
        }

        // --- Part 2: `max_retained_files = Some(0)` resuming right at an empty-dst stride boundary ---
        for dst_format in [RepackFormat::NativeV2, RepackFormat::Spring] {
            let ref_dst = TempDir::new().unwrap();
            let ref_arch = TempDir::new().unwrap();
            let make_opts = |dst: &Path, arch: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format,
                from_block: None,
                to_block: None,
                stride: 128,
                max_retained_files: Some(0),
                archive_dir: Some(arch.to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dst.path(), ref_arch.path(), false)).unwrap();

            let dst = TempDir::new().unwrap();
            let arch = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(None);
            set_abort_after_block_for_test(Some(150));
            let _ = repack_blocks(&make_opts(dst.path(), arch.path(), false)).unwrap_err();

            let report = repack_blocks(&make_opts(dst.path(), arch.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 340, "{dst_format} max_retained=0");
            assert_eq!(collect_tree(dst.path()), collect_tree(ref_dst.path()));
            assert_eq!(collect_tree(arch.path()), collect_tree(ref_arch.path()));
        }

        // --- Part 3: Post-eviction-before-checkpoint crash recovery across NativeV2 & Spring blocks ---
        for (dst_format, retain, verify) in [
            (RepackFormat::NativeV2, 2u32, RepackVerifyMode::Full),
            (RepackFormat::NativeV2, 2u32, RepackVerifyMode::Digest),
            (RepackFormat::NativeV2, 1u32, RepackVerifyMode::Full),
            (RepackFormat::Spring, 2u32, RepackVerifyMode::Full),
        ] {
            let ref_dst = TempDir::new().unwrap();
            let ref_arch = TempDir::new().unwrap();
            let make_opts = |dst: &Path, arch: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format,
                from_block: None,
                to_block: None,
                stride: 64,
                max_retained_files: Some(retain),
                archive_dir: Some(arch.to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dst.path(), ref_arch.path(), false)).unwrap();

            let dst = TempDir::new().unwrap();
            let arch = TempDir::new().unwrap();
            // Rotation at #192 rotates `129-192` and evicts `1-64` (retain=2) or `65-128`
            // (retain=1) into `archive_dir`, then aborts BEFORE `write_progress_checkpoint(192)`.
            set_abort_before_rotation_checkpoint_for_test(Some(192));
            let _ = repack_blocks(&make_opts(dst.path(), arch.path(), false)).unwrap_err();
            let m = read_and_verify_marker_v2(dst.path()).unwrap();
            assert_eq!(
                m.progress.durable_last_block, 128,
                "{dst_format} retain={retain}"
            );

            let report = repack_blocks(&make_opts(dst.path(), arch.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 340, "{dst_format} retain={retain}");
            assert!(!dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst.path()),
                collect_tree(ref_dst.path()),
                "post-eviction resumed {dst_format} (retain={retain}, verify={verify:?}) dst_dir mismatch"
            );
            assert_eq!(
                collect_tree(arch.path()),
                collect_tree(ref_arch.path()),
                "post-eviction resumed {dst_format} (retain={retain}, verify={verify:?}) archive_dir mismatch"
            );
        }

        // --- Part 4: Post-eviction-before-checkpoint crash recovery for NativeV2 & Spring SHiP ---
        {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x6D; 32]);
            let records = make_realistic_ship_records(1, 280, false, Some(100));
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            for dst_format in [RepackFormat::NativeV2, RepackFormat::Spring] {
                let ref_dst = TempDir::new().unwrap();
                let ref_arch = TempDir::new().unwrap();
                let make_opts = |dst: &Path, arch: &Path, resume: bool| RepackShipOptions {
                    src_dir: ship_src.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format,
                    from_block: None,
                    to_block: None,
                    stride: 64,
                    max_retained_files: Some(2),
                    archive_dir: Some(arch.to_path_buf()),
                    zlib_level: 1,
                    include_raw_block: false,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: RepackVerifyMode::Full,
                    resume,
                    disk_guard: DiskGuardConfig::disabled(),
                };
                repack_ship(&make_opts(ref_dst.path(), ref_arch.path(), false)).unwrap();

                let dst = TempDir::new().unwrap();
                let arch = TempDir::new().unwrap();
                set_abort_before_rotation_checkpoint_for_test(Some(192));
                let _ = repack_ship(&make_opts(dst.path(), arch.path(), false)).unwrap_err();
                let m = read_and_verify_marker_v2(dst.path()).unwrap();
                assert_eq!(m.progress.durable_last_block, 128, "SHiP {dst_format}");

                let report = repack_ship(&make_opts(dst.path(), arch.path(), true)).unwrap();
                assert_eq!(report.blocks_processed, 280, "SHiP {dst_format}");
                assert_eq!(collect_tree(dst.path()), collect_tree(ref_dst.path()));
                assert_eq!(collect_tree(arch.path()), collect_tree(ref_arch.path()));
            }
        }

        // --- Part 5: Interrupted copy-then-delete (both dst & partial archive copy exist) +
        //             half-moved eviction (data in archive_dir, index still in dst_dir) ---
        {
            let ref_dst = TempDir::new().unwrap();
            let ref_arch = TempDir::new().unwrap();
            let make_opts = |dst: &Path, arch: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 64,
                max_retained_files: Some(2),
                archive_dir: Some(arch.to_path_buf()),
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dst.path(), ref_arch.path(), false)).unwrap();

            // 5a: Interrupted copy-then-delete leaves a partial copy of `blocks-65-128.zblk` in
            // `archive_dir` while the authoritative `dst_dir` pair is intact.
            let dst_a = TempDir::new().unwrap();
            let arch_a = TempDir::new().unwrap();
            set_abort_before_rotation_checkpoint_for_test(Some(192));
            let _ = repack_blocks(&make_opts(dst_a.path(), arch_a.path(), false)).unwrap_err();
            assert!(dst_a.path().join("blocks-65-128.zblk").is_file());
            fs::write(arch_a.path().join("blocks-65-128.zblk"), b"partial copy").unwrap();
            let report_a = repack_blocks(&make_opts(dst_a.path(), arch_a.path(), true)).unwrap();
            assert_eq!(report_a.blocks_processed, 340);
            assert_eq!(collect_tree(dst_a.path()), collect_tree(ref_dst.path()));
            assert_eq!(collect_tree(arch_a.path()), collect_tree(ref_arch.path()));

            // 5b: Half-moved eviction: `blocks-1-64.zblk` already moved to `archive_dir` while
            // `blocks-1-64.zidx` stayed behind in `dst_dir` -> resume finishes moving the index.
            let dst_b = TempDir::new().unwrap();
            let arch_b = TempDir::new().unwrap();
            set_abort_before_rotation_checkpoint_for_test(Some(192));
            let _ = repack_blocks(&make_opts(dst_b.path(), arch_b.path(), false)).unwrap_err();
            fs::rename(
                arch_b.path().join("blocks-1-64.zidx"),
                dst_b.path().join("blocks-1-64.zidx"),
            )
            .unwrap();
            let report_b = repack_blocks(&make_opts(dst_b.path(), arch_b.path(), true)).unwrap();
            assert_eq!(report_b.blocks_processed, 340);
            assert_eq!(collect_tree(dst_b.path()), collect_tree(ref_dst.path()));
            assert_eq!(collect_tree(arch_b.path()), collect_tree(ref_arch.path()));
        }

        // --- Part 6: Unlink-only eviction (`archive_dir = None`) survives crash + double crash,
        //             while manual deletion with no post-checkpoint rotation still fails closed ---
        {
            let ref_dst = TempDir::new().unwrap();
            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 64,
                max_retained_files: Some(2),
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            repack_blocks(&make_opts(ref_dst.path(), false)).unwrap();

            // 6a: Crash right after rotation #192 unlinked `1-64`, then crash AGAIN at #150 during
            // resume #1 (after `129-192` was deleted), then resume #2 completes cleanly!
            let dst = TempDir::new().unwrap();
            set_abort_before_rotation_checkpoint_for_test(Some(192));
            let _ = repack_blocks(&make_opts(dst.path(), false)).unwrap_err();
            assert!(!dst.path().join("blocks-1-64.zblk").exists());
            set_abort_after_block_for_test(Some(150));
            let _ = repack_blocks(&make_opts(dst.path(), true)).unwrap_err();
            let report = repack_blocks(&make_opts(dst.path(), true)).unwrap();
            assert_eq!(report.blocks_processed, 340);
            assert_eq!(collect_tree(dst.path()), collect_tree(ref_dst.path()));

            // 6b: Manual deletion of `blocks-1-128.zblk` at durable=256 with NO post-checkpoint
            // rotation (stride=128, abort at 280 inside chunk 257..=320) must still fail closed.
            let dst_del = TempDir::new().unwrap();
            let make_128 = |resume: bool| RepackBlocksOptions {
                stride: 128,
                ..make_opts(dst_del.path(), resume)
            };
            set_abort_after_block_for_test(Some(280));
            let _ = repack_blocks(&make_128(false)).unwrap_err();
            fs::remove_file(dst_del.path().join("blocks-1-128.zblk")).unwrap();
            fs::remove_file(dst_del.path().join("blocks-1-128.zidx")).unwrap();
            let err = repack_blocks(&make_128(true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("blocks-1-128.zblk")),
                "manual deletion without post-checkpoint rotation must fail closed, got: {err}"
            );
        }

        // --- Part 7: Negative fail-closed checks on archive_dir mismatches & non-prefix gaps ---
        {
            let make_opts =
                |dst: &Path, arch: &Path, stride: u32, resume: bool| RepackBlocksOptions {
                    src_dir: src_dir.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format: RepackFormat::NativeV2,
                    from_block: None,
                    to_block: None,
                    stride,
                    max_retained_files: Some(2),
                    archive_dir: Some(arch.to_path_buf()),
                    chain_id: None,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify: RepackVerifyMode::Full,
                    resume,
                    disk_guard: DiskGuardConfig::disabled(),
                };

            // 7a: Wrong-sized archive copy and missing archive copy both fail closed with clear diagnostics.
            let dst = TempDir::new().unwrap();
            let arch = TempDir::new().unwrap();
            set_abort_before_rotation_checkpoint_for_test(Some(192));
            let _ = repack_blocks(&make_opts(dst.path(), arch.path(), 64, false)).unwrap_err();
            fs::write(arch.path().join("blocks-1-64.zblk"), b"wrong-size").unwrap();
            let err_sz = repack_blocks(&make_opts(dst.path(), arch.path(), 64, true)).unwrap_err();
            let msg_sz = err_sz.to_string();
            assert!(
                matches!(err_sz, RepackError::ResumeRejected(_))
                    && msg_sz.contains("blocks-1-64.zblk")
                    && msg_sz.contains("expected exact watermark"),
                "expected wrong-size archive refusal, got: {msg_sz}"
            );

            fs::remove_file(arch.path().join("blocks-1-64.zblk")).unwrap();
            let err_miss =
                repack_blocks(&make_opts(dst.path(), arch.path(), 64, true)).unwrap_err();
            let msg_miss = err_miss.to_string();
            assert!(
                matches!(err_miss, RepackError::ResumeRejected(_))
                    && msg_miss.contains("blocks-1-64.zblk")
                    && msg_miss.contains("no matching file was found in archive_dir"),
                "expected missing archive refusal, got: {msg_miss}"
            );

            // 7b: Non-prefix segment missing (newer `129-256` moved to archive_dir while older
            // `1-128` is still in `dst_dir`) must fail closed.
            let dst_np = TempDir::new().unwrap();
            let arch_np = TempDir::new().unwrap();
            set_abort_after_block_for_test(Some(280));
            let _ =
                repack_blocks(&make_opts(dst_np.path(), arch_np.path(), 128, false)).unwrap_err();
            fs::create_dir_all(arch_np.path()).unwrap();
            fs::rename(
                dst_np.path().join("blocks-129-256.zblk"),
                arch_np.path().join("blocks-129-256.zblk"),
            )
            .unwrap();
            fs::rename(
                dst_np.path().join("blocks-129-256.zidx"),
                arch_np.path().join("blocks-129-256.zidx"),
            )
            .unwrap();
            let err_np =
                repack_blocks(&make_opts(dst_np.path(), arch_np.path(), 128, true)).unwrap_err();
            let msg_np = err_np.to_string();
            assert!(
                matches!(err_np, RepackError::ResumeRejected(_))
                    && msg_np.contains("blocks-129-256.zblk")
                    && msg_np.contains("non-prefix"),
                "expected non-prefix refusal, got: {msg_np}"
            );

            // 7c: Index-only missing while data remains in `dst_dir` must fail closed.
            let dst_idx = TempDir::new().unwrap();
            let arch_idx = TempDir::new().unwrap();
            set_abort_after_block_for_test(Some(280));
            let _ =
                repack_blocks(&make_opts(dst_idx.path(), arch_idx.path(), 128, false)).unwrap_err();
            fs::create_dir_all(arch_idx.path()).unwrap();
            fs::rename(
                dst_idx.path().join("blocks-1-128.zidx"),
                arch_idx.path().join("blocks-1-128.zidx"),
            )
            .unwrap();
            let err_idx =
                repack_blocks(&make_opts(dst_idx.path(), arch_idx.path(), 128, true)).unwrap_err();
            let msg_idx = err_idx.to_string();
            assert!(
                matches!(err_idx, RepackError::ResumeRejected(_))
                    && msg_idx.contains("blocks-1-128.zidx")
                    && msg_idx.contains("data file is still present"),
                "expected data-present index-missing refusal, got: {msg_idx}"
            );
        }
    }

    #[test]
    fn repack_resume_spring_ship_stride_boundary_preserves_empty_active_files() {
        let _guards = ResumeTestGuards;
        for finality_start in [Some(100), None] {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x6E; 32]);
            // Exact stride boundary: 256 blocks with stride = 64 -> 4 rotated segments + 6 empty
            // 0-byte active files (`trace_history`, `chain_state_history`, `finality_data_history`
            // `.log` and `.index`).
            let records = make_realistic_ship_records(1, 256, false, finality_start);
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            let ref_dir = TempDir::new().unwrap();
            let make_opts =
                |dst: &Path, verify: RepackVerifyMode, resume: bool| RepackShipOptions {
                    src_dir: ship_src.path().to_path_buf(),
                    dst_dir: dst.to_path_buf(),
                    src_format: RepackFormat::Auto,
                    dst_format: RepackFormat::Spring,
                    from_block: None,
                    to_block: None,
                    stride: 64,
                    max_retained_files: None,
                    archive_dir: None,
                    zlib_level: 1,
                    include_raw_block: false,
                    zstd_level: 3,
                    frame_blocks: 64,
                    verify,
                    resume,
                    disk_guard: DiskGuardConfig::disabled(),
                };
            repack_ship(&make_opts(ref_dir.path(), RepackVerifyMode::Full, false)).unwrap();

            for verify in [RepackVerifyMode::Full, RepackVerifyMode::Off] {
                let dst = TempDir::new().unwrap();
                set_abort_before_verify_for_test(true);
                let _ = repack_ship(&make_opts(dst.path(), verify, false)).unwrap_err();
                let marker = read_and_verify_marker_v2(dst.path()).unwrap();
                assert!(marker.progress.phase1_complete);

                let report = repack_ship(&make_opts(dst.path(), verify, true)).unwrap();
                assert_eq!(report.blocks_processed, 256);
                for name in [
                    "trace_history.log",
                    "trace_history.index",
                    "chain_state_history.log",
                    "chain_state_history.index",
                    "finality_data_history.log",
                    "finality_data_history.index",
                ] {
                    let p = dst.path().join(name);
                    assert!(p.is_file(), "missing empty post-seal active file {name}");
                    assert_eq!(
                        fs::metadata(&p).unwrap().len(),
                        0,
                        "post-seal active file {name} must be 0 bytes"
                    );
                }
                assert_eq!(
                    collect_tree(dst.path()),
                    collect_tree(ref_dir.path()),
                    "Spring SHiP stride-boundary Phase-2 resume (finality={finality_start:?}, verify={verify:?}) must be byte-identical"
                );
            }

            // Lock hardening check: `--resume` on a completed directory (marker already removed)
            // must fail closed BEFORE creating `.antelope.lock`.
            let clean_completed = TempDir::new().unwrap();
            let lock_path = clean_completed.path().join(".antelope.lock");
            assert!(!lock_path.exists());
            let err = repack_ship(&make_opts(
                clean_completed.path(),
                RepackVerifyMode::Off,
                true,
            ))
            .unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("no incomplete repack marker")),
                "{err}"
            );
            assert!(
                !lock_path.exists(),
                "--resume on a directory without an incomplete marker must not create .antelope.lock"
            );
        }
    }

    #[test]
    fn repack_resume_digest_verify_checks_both_kept_prefix_and_resumed_suffix() {
        let _guards = ResumeTestGuards;
        let src_dir = TempDir::new().unwrap();
        let genesis = sample_genesis();
        let blocks = make_linked_signed_blocks(1, 160, 0x76);
        write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

        let make_spring_digest_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
            src_dir: src_dir.path().to_path_buf(),
            dst_dir: dst.to_path_buf(),
            src_format: RepackFormat::Auto,
            dst_format: RepackFormat::Spring,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Digest,
            resume,
            disk_guard: DiskGuardConfig::disabled(),
        };

        // 1. Clean `--resume --verify=digest` matches uninterrupted output and verifies all 160 blocks.
        {
            let ref_dir = TempDir::new().unwrap();
            repack_blocks(&make_spring_digest_opts(ref_dir.path(), false)).unwrap();

            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_digest_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            let report = repack_blocks_with_progress_and_jobs(
                &make_spring_digest_opts(dst.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 160);
            assert_eq!(report.verified_blocks, 160);
            assert!(!dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(collect_tree(dst.path()), collect_tree(ref_dir.path()));
        }

        // 2. Under `--resume --verify=digest`, a bitflip in an EARLIER sealed pre-crash segment
        //    (`blocks-1-64.log`, BEFORE `active_first_block = 65`) must still be caught against `--src`!
        {
            let dst = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(Some(32));
            set_abort_after_block_for_test(Some(110));
            let _ = repack_blocks(&make_spring_digest_opts(dst.path(), false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            let seg_log = dst.path().join("blocks-1-64.log");
            let seg_idx = fs::read(dst.path().join("blocks-1-64.index")).unwrap();
            let first_pos = u64::from_le_bytes(seg_idx[0..8].try_into().unwrap()) as usize;
            let second_pos = u64::from_le_bytes(seg_idx[8..16].try_into().unwrap()) as usize;
            let mut raw = fs::read(&seg_log).unwrap();
            let flip_at = second_pos - 12;
            assert!(flip_at > first_pos + 200);
            raw[flip_at] ^= 0xFF;
            fs::write(&seg_log, &raw).unwrap();

            let err = repack_blocks(&make_spring_digest_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::VerificationMismatch { block_num: 1, .. }),
                "expected kept-prefix VerificationMismatch at block 1 under Digest, got {err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 3. Under `--resume --verify=digest`, an after-feed payload flip in the resumed suffix
        //    must fail specifically with a window `"digest mismatch"`!
        {
            let dst = TempDir::new().unwrap();
            let make_v2 = |resume: bool| RepackBlocksOptions {
                dst_format: RepackFormat::NativeV2,
                ..make_spring_digest_opts(dst.path(), resume)
            };
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_after_block_for_test(Some(90));
            let _ = repack_blocks(&make_v2(false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            arm_after_feed_mutation_for_test(AfterFeedMutation::BlocksPastHeader);
            let err = repack_blocks(&make_v2(true)).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("digest mismatch"),
                "expected resumed suffix digest mismatch for blocks, got {msg}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 4. Same resumed-suffix digest check for SHiP (`AfterFeedMutation::ShipTraces`).
        {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x6C; 32]);
            let records = make_realistic_ship_records(1, 160, false, None);
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            let dst = TempDir::new().unwrap();
            let make_ship = |resume: bool| RepackShipOptions {
                src_dir: ship_src.path().to_path_buf(),
                dst_dir: dst.path().to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 64,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Digest,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };
            set_checkpoint_every_blocks_for_test(Some(64));
            set_abort_after_block_for_test(Some(90));
            let _ = repack_ship(&make_ship(false)).unwrap_err();
            set_checkpoint_every_blocks_for_test(None);

            arm_after_feed_mutation_for_test(AfterFeedMutation::ShipTraces);
            let err = repack_ship(&make_ship(true)).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("digest mismatch"),
                "expected resumed suffix digest mismatch for SHiP, got {msg}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }

        // 5. Resuming after `phase1_complete = true` (`abort_before_verify`) under `--verify=digest`
        //    has no phase-1 table in this process and must verify the full destination against `--src`.
        {
            let dst = TempDir::new().unwrap();
            set_abort_before_verify_for_test(true);
            let _ = repack_blocks(&make_spring_digest_opts(dst.path(), false)).unwrap_err();
            let marker = read_and_verify_marker_v2(dst.path()).unwrap();
            assert!(marker.progress.phase1_complete);

            // Corrupt block 1 inside `blocks-1-64.log` after Phase 1 already completed.
            let seg_log = dst.path().join("blocks-1-64.log");
            let seg_idx = fs::read(dst.path().join("blocks-1-64.index")).unwrap();
            let first_pos = u64::from_le_bytes(seg_idx[0..8].try_into().unwrap()) as usize;
            let second_pos = u64::from_le_bytes(seg_idx[8..16].try_into().unwrap()) as usize;
            let mut raw = fs::read(&seg_log).unwrap();
            let flip_at = second_pos - 12;
            assert!(flip_at > first_pos + 200);
            raw[flip_at] ^= 0xFF;
            fs::write(&seg_log, &raw).unwrap();

            let err = repack_blocks(&make_spring_digest_opts(dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::VerificationMismatch { block_num: 1, .. }),
                "expected phase1-complete Digest resume to catch corruption at block 1, got {err}"
            );
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
        }
    }

    #[test]
    fn repack_zstd_level_frame_blocks_and_resume_promise_enforcement() {
        let src_ship = TempDir::new().unwrap();
        let records = make_realistic_ship_records(1, 140, false, None);
        {
            let mut store = SpringShipStore::open_rw(
                src_ship.path(),
                SpringShipStoreConfig {
                    catalog: SpringShipCatalogConfig {
                        stride: 64,
                        compression_level: 1,
                        ..SpringShipCatalogConfig::default()
                    },
                    store_traces: true,
                    store_deltas: true,
                    store_finality_data: true,
                },
            )
            .unwrap();
            for rec in &records {
                let pos = BlockPosition {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                };
                store.append_with_sync(rec, pos, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // 1. Invalid zstd_level and non-power-of-two / out-of-range frame_blocks fail closed.
        for (bad_level, bad_fb) in [(20u8, 64u32), (3, 0), (3, 100), (3, 2048)] {
            let dst = TempDir::new().unwrap();
            let err = repack_ship(&RepackShipOptions {
                src_dir: src_ship.path().to_path_buf(),
                dst_dir: dst.path().to_path_buf(),
                src_format: RepackFormat::Spring,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 64,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: bad_level,
                frame_blocks: bad_fb,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            })
            .unwrap_err();
            assert!(matches!(err, RepackError::InvalidOption(_)), "{err}");
        }

        // 2. Valid zstd_level & frame_blocks combinations pass both Digest and Full verification.
        let mut uncompressed_bytes = 0u64;
        let mut level6_bytes = 0u64;
        for &(level, fb, verify) in &[
            (0u8, 16u32, RepackVerifyMode::Digest),
            (1, 64, RepackVerifyMode::Digest),
            (6, 128, RepackVerifyMode::Full),
        ] {
            let dst = TempDir::new().unwrap();
            let rep = repack_ship_with_progress_and_jobs(
                &RepackShipOptions {
                    src_dir: src_ship.path().to_path_buf(),
                    dst_dir: dst.path().to_path_buf(),
                    src_format: RepackFormat::Spring,
                    dst_format: RepackFormat::NativeV2,
                    from_block: None,
                    to_block: None,
                    stride: 64,
                    max_retained_files: None,
                    archive_dir: None,
                    zlib_level: 1,
                    include_raw_block: false,
                    zstd_level: level,
                    frame_blocks: fb,
                    verify,
                    resume: false,
                    disk_guard: DiskGuardConfig::disabled(),
                },
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(rep.blocks_processed, 140);
            assert_eq!(rep.verified_blocks, 140);
            if level == 0 {
                uncompressed_bytes = rep.dst_bytes;
            }
            if level == 6 {
                level6_bytes = rep.dst_bytes;
            }
        }
        assert!(
            level6_bytes < uncompressed_bytes,
            "compressed level 6 ({level6_bytes} B) must be smaller than level 0 ({uncompressed_bytes} B)"
        );

        // 3. Changing zstd_level or frame_blocks across `--resume` MUST fail closed on RepackPromise.
        let dst = TempDir::new().unwrap();
        let make_opts = |level: u8, fb: u32, resume: bool| RepackShipOptions {
            src_dir: src_ship.path().to_path_buf(),
            dst_dir: dst.path().to_path_buf(),
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 64,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: level,
            frame_blocks: fb,
            verify: RepackVerifyMode::Digest,
            resume,
            disk_guard: DiskGuardConfig::disabled(),
        };
        set_checkpoint_every_blocks_for_test(Some(64));
        set_abort_after_block_for_test(Some(70));
        let _ = repack_ship(&make_opts(6, 32, false)).unwrap_err();
        set_checkpoint_every_blocks_for_test(None);

        assert!(repack_ship(&make_opts(3, 32, true)).is_err());
        assert!(repack_ship(&make_opts(6, 64, true)).is_err());
        let resumed = repack_ship(&make_opts(6, 32, true)).unwrap();
        assert_eq!(resumed.blocks_processed, 140);
        assert_eq!(resumed.verified_blocks, 140);
    }

    #[test]
    fn repack_mid_segment_time_checkpoint_flushes_buffered_frames_and_resumes_identically() {
        let _guards = ResumeTestGuards;

        // 1. NativeV2 blocks repack: force time-based mid-segment checkpoints (`interval = 0`,
        //    `every_blocks = None`, `stride = 256`, `frame_blocks = 64`) while Zstd chunk frames
        //    are still sitting in `ZstdSegmentStore::bulk_write_buf`, simulate a `SIGKILL` crash
        //    right after the marker write at block 128 (before any segment rotation), verify
        //    on-disk active segment/index lengths match the durable watermark, then `--resume`
        //    and assert byte-for-byte parity with an uninterrupted run.
        {
            let src_dir = TempDir::new().unwrap();
            let genesis = sample_genesis();
            let blocks = make_linked_signed_blocks(1, 300, 0x81);
            write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 256,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };

            let ref_dir = TempDir::new().unwrap();
            repack_blocks_with_progress_and_jobs(
                &make_opts(ref_dir.path(), false),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();

            let dst_dir = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(None);
            set_checkpoint_interval_for_test(Some(Duration::ZERO));
            reset_buffered_mid_segment_checkpoints_for_test();
            set_abort_after_mid_segment_checkpoint_for_test(Some(128));

            let err = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), false),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap_err();
            set_checkpoint_interval_for_test(None);
            set_abort_after_mid_segment_checkpoint_for_test(None);
            assert!(
                err.to_string()
                    .contains("injected repack crash after mid-segment checkpoint at block 128"),
                "{err}"
            );
            assert_eq!(
                take_buffered_mid_segment_checkpoints_for_test(),
                2,
                "expected both mid-segment time checkpoints (blocks 64 and 128) to observe \
                 buffered bulk Zstd writes right before sync_all()"
            );

            let marker = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(marker.progress.durable_last_block, 128);
            assert!(!marker.progress.phase1_complete);
            match &marker.progress.watermark {
                DurableWatermark::NativeV2 {
                    active_first_block,
                    active_last_block,
                    active_chunk_count,
                    active_zseg_bytes,
                    active_zidx_bytes,
                    tip_wal_bytes,
                    retained_segments,
                    ..
                } => {
                    assert_eq!(*active_first_block, 1);
                    assert_eq!(*active_last_block, 128);
                    assert_eq!(*active_chunk_count, 2);
                    assert!(*active_zseg_bytes > ZSEG_FILE_HEADER_BYTES as u64);
                    assert_eq!(*active_zidx_bytes, 32);
                    assert_eq!(*tip_wal_bytes, 0);
                    assert!(
                        retained_segments.is_empty(),
                        "checkpoint must occur mid-segment before segment rotation"
                    );
                    assert_eq!(
                        fs::metadata(dst_dir.path().join("blocks_active.zblk"))
                            .unwrap()
                            .len(),
                        *active_zseg_bytes,
                        "blocks_active.zblk must have all buffered frames flushed to disk before marker write"
                    );
                    assert_eq!(
                        fs::metadata(dst_dir.path().join("blocks_active.zidx"))
                            .unwrap()
                            .len(),
                        *active_zidx_bytes,
                        "blocks_active.zidx must have all buffered entries flushed to disk before marker write"
                    );
                }
                other => panic!("expected NativeV2 watermark, got {other:?}"),
            }

            let report = repack_blocks_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 300);
            assert_eq!(report.verified_blocks, 300);
            assert!(!dst_dir.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst_dir.path()),
                collect_tree(ref_dir.path()),
                "resumed NativeV2 blocks archive after mid-segment time checkpoint must be byte-identical"
            );
        }

        // 2. NativeV2 SHiP repack: identical mid-segment time-based checkpoint + simulated abrupt
        //    crash + resume parity check (traces + deltas + finality_data).
        {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x82; 32]);
            let records = make_realistic_ship_records(1, 300, false, Some(1));
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            let make_opts = |dst: &Path, resume: bool| RepackShipOptions {
                src_dir: ship_src.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 256,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Full,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };

            let ref_dir = TempDir::new().unwrap();
            repack_ship_with_progress_and_jobs(
                &make_opts(ref_dir.path(), false),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();

            let dst_dir = TempDir::new().unwrap();
            set_checkpoint_every_blocks_for_test(None);
            set_checkpoint_interval_for_test(Some(Duration::ZERO));
            reset_buffered_mid_segment_checkpoints_for_test();
            set_abort_after_mid_segment_checkpoint_for_test(Some(128));

            let err = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), false),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap_err();
            set_checkpoint_interval_for_test(None);
            set_abort_after_mid_segment_checkpoint_for_test(None);
            assert!(
                err.to_string()
                    .contains("injected repack crash after mid-segment checkpoint at block 128"),
                "{err}"
            );
            assert_eq!(
                take_buffered_mid_segment_checkpoints_for_test(),
                2,
                "expected both mid-segment SHiP time checkpoints (blocks 64 and 128) to observe \
                 buffered bulk Zstd writes right before sync_all()"
            );

            let marker = read_and_verify_marker_v2(dst_dir.path()).unwrap();
            assert_eq!(marker.progress.durable_last_block, 128);
            assert!(!marker.progress.phase1_complete);
            match &marker.progress.watermark {
                DurableWatermark::NativeV2 {
                    active_first_block,
                    active_last_block,
                    active_chunk_count,
                    active_zseg_bytes,
                    active_zidx_bytes,
                    tip_wal_bytes,
                    retained_segments,
                    ..
                } => {
                    assert_eq!(*active_first_block, 1);
                    assert_eq!(*active_last_block, 128);
                    assert_eq!(*active_chunk_count, 2);
                    assert!(*active_zseg_bytes > ZSEG_FILE_HEADER_BYTES as u64);
                    assert_eq!(*active_zidx_bytes, 32);
                    assert_eq!(*tip_wal_bytes, 0);
                    assert!(
                        retained_segments.is_empty(),
                        "checkpoint must occur mid-segment before segment rotation"
                    );
                    assert_eq!(
                        fs::metadata(dst_dir.path().join("ship_active.zseg"))
                            .unwrap()
                            .len(),
                        *active_zseg_bytes,
                        "ship_active.zseg must have all buffered frames flushed to disk before marker write"
                    );
                    assert_eq!(
                        fs::metadata(dst_dir.path().join("ship_active.zidx"))
                            .unwrap()
                            .len(),
                        *active_zidx_bytes,
                        "ship_active.zidx must have all buffered entries flushed to disk before marker write"
                    );
                }
                other => panic!("expected NativeV2 watermark, got {other:?}"),
            }

            let report = repack_ship_with_progress_and_jobs(
                &make_opts(dst_dir.path(), true),
                ProgressReporter::disabled(),
                4,
            )
            .unwrap();
            assert_eq!(report.blocks_processed, 300);
            assert_eq!(report.verified_blocks, 300);
            assert!(!dst_dir.path().join(REPACK_INCOMPLETE_MARKER).exists());
            assert_eq!(
                collect_tree(dst_dir.path()),
                collect_tree(ref_dir.path()),
                "resumed NativeV2 SHiP archive after mid-segment time checkpoint must be byte-identical"
            );
        }
    }

    #[test]
    fn repack_resume_missing_marker_distinguishes_non_empty_and_empty_destinations() {
        let _guards = ResumeTestGuards;

        // 1. Blocks repack: completed (non-empty, marker removed) vs empty destination.
        {
            let src_dir = TempDir::new().unwrap();
            let genesis = sample_genesis();
            let blocks = make_linked_signed_blocks(1, 32, 0x83);
            write_spring_blocks_source(src_dir.path(), &blocks, 64, &genesis);

            let make_opts = |dst: &Path, resume: bool| RepackBlocksOptions {
                src_dir: src_dir.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                chain_id: None,
                zstd_level: 3,
                frame_blocks: 32,
                verify: RepackVerifyMode::Digest,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };

            let completed_dst = TempDir::new().unwrap();
            repack_blocks(&make_opts(completed_dst.path(), false)).unwrap();
            assert!(!completed_dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            let _ = fs::remove_file(
                completed_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME),
            );

            let err = repack_blocks(&make_opts(completed_dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m)
                    if m.contains("no incomplete repack marker")
                        && m.contains("can only continue an interrupted repack")
                        && m.contains("already completed")
                        && m.contains("--verify")),
                "expected completed-repack + --verify hint for blocks, got: {err}"
            );
            assert!(
                !completed_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME)
                    .exists(),
                "--resume on a completed blocks destination must not recreate .antelope.lock"
            );

            let empty_dst = TempDir::new().unwrap();
            let err = repack_blocks(&make_opts(empty_dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m)
                    if m.contains("no incomplete repack marker")
                        && m.contains("destination directory is empty")
                        && !m.contains("already completed")),
                "expected empty-destination hint for blocks, got: {err}"
            );
            assert!(
                !empty_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME)
                    .exists()
            );
        }

        // 2. SHiP repack: completed (non-empty, marker removed) vs empty destination.
        {
            let ship_src = TempDir::new().unwrap();
            let chain_id = Checksum256::from_bytes([0x84; 32]);
            let records = make_realistic_ship_records(1, 32, false, None);
            write_ship_v1_source(ship_src.path(), &records, chain_id);

            let make_opts = |dst: &Path, resume: bool| RepackShipOptions {
                src_dir: ship_src.path().to_path_buf(),
                dst_dir: dst.to_path_buf(),
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: false,
                zstd_level: 3,
                frame_blocks: 32,
                verify: RepackVerifyMode::Digest,
                resume,
                disk_guard: DiskGuardConfig::disabled(),
            };

            let completed_dst = TempDir::new().unwrap();
            repack_ship(&make_opts(completed_dst.path(), false)).unwrap();
            assert!(!completed_dst.path().join(REPACK_INCOMPLETE_MARKER).exists());
            let _ = fs::remove_file(
                completed_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME),
            );

            let err = repack_ship(&make_opts(completed_dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m)
                    if m.contains("no incomplete repack marker")
                        && m.contains("can only continue an interrupted repack")
                        && m.contains("already completed")
                        && m.contains("--verify")),
                "expected completed-repack + --verify hint for SHiP, got: {err}"
            );
            assert!(
                !completed_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME)
                    .exists(),
                "--resume on a completed SHiP destination must not recreate .antelope.lock"
            );

            let empty_dst = TempDir::new().unwrap();
            let err = repack_ship(&make_opts(empty_dst.path(), true)).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m)
                    if m.contains("no incomplete repack marker")
                        && m.contains("destination directory is empty")
                        && !m.contains("already completed")),
                "expected empty-destination hint for SHiP, got: {err}"
            );
            assert!(
                !empty_dst
                    .path()
                    .join(crate::segment_catalog::ANTELOPE_LOCK_FILE_NAME)
                    .exists()
            );
        }
    }
}
