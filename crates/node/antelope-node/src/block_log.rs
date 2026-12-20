//! Unified zero-RAM-index [`BlockLog`] storage facade (`NativeV1`, `NativeV2` columnar Zstd,
//! drop-in `Spring`, and zero-copy `Hybrid`) plus atomic-`fsync` [`ForkDbStore`] for reversible
//! branch persistence across node restarts.
//!
//! # Storage Backends (100% Safe Rust, Zero `unsafe`, Zero Unbounded RAM Indexes)
//! - **`NativeV1` (`ANTBLKLG`):**
//!   - `blocks.log`: 16-byte header (`[8B "ANTBLKLG"][u32 LE ver=1][u32 LE first_block_num]`) +
//!     contiguous CRC-32 records (`[u32 bn][32B id][u32 len][payload][u32 crc32]`).
//!   - `blocks.index`: fixed 44-byte entries (`[u64 offset][u32 len][32B block_id]`).
//!   - `O(1)` startup verification (validates header, index alignment, entry 0, and tail CRC-32,
//!     falling back to zero-RAM streaming scan/rebuild only when missing/mis-sized/corrupt).
//!   - Zero-RAM `O(1)` `get_raw_block_by_id`: extracts `block_num` from `block_id[0..4]` big-endian,
//!     seeks directly into `blocks.index`, and verifies `stored_id == block_id`.
//! - **`NativeV2` (`ANTBLKZ2`):**
//!   - 64-block columnar Zstd stride segments + `blocks_tip.wal` via [`crate::zstd_segment`].
//! - **`Spring`:**
//!   - Drop-in `AntelopeIO/spring` `blocks.log`/`blocks.index` (v1/v2/v3 + pruned RO + v3 RW +
//!     stride rotation) via [`crate::block_log_spring`].
//! - **`Hybrid`:**
//!   - Strictly read-only historical Spring `blocks/` directory up to a persisted
//!     `hybrid_cutoff.toml` watermark + writable `NativeV2` Zstd stride segments above the cutoff.
//! - **`fork_db.dat` (`ForkDbStore`):**
//!   - Atomic write-temp -> `sync_all` -> `rename` (+ Unix parent-dir `fsync`), protected by
//!     magic, version, and trailing IEEE 802.3 CRC-32.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use antelope_finality::crc32_ieee;
use antelope_primitives::{
    BlockHeader, Checksum256, CodecError, FcDecode, FcReader, MAX_PERSISTED_IDENTITY_ENCODED_BYTES,
    PersistedIdentity, SignedBlock,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::block_log_spring::{
    SPRING_BLOCK_LOG_MAX_VERSION, SPRING_BLOCK_LOG_MIN_VERSION, SPRING_PRUNED_VERSION_FLAG,
    SpringBlockLog, SpringBlockLogConfig,
};
use crate::durability::ZstdChunkSyncMode;
use crate::page_cache::SealedPageCachePolicy;
use crate::segment_catalog::{
    DirLock, SegmentCatalogError, parse_segment_filename, read_exact_at, resolve_catalog_dir,
    sync_dir,
};
use crate::tail_recovery::{
    TailRecoveryError, TailRecoveryMode, TornTail, authorize_tail_truncation,
};
use crate::zstd_segment::{
    BLOCK_ZSEG_MAGIC, DEFAULT_FRAME_BLOCKS, DEFAULT_STRIDE, MAX_FRAME_BLOCKS,
    ZSEG_FILE_HEADER_BYTES, ZstdSegmentConfig, ZstdSegmentError, ZstdSegmentStore,
};

/// Operator guidance appended to errors when a block log has corruption deeper than a torn
/// tail (PRR-057).
pub(crate) const BLOCK_LOG_REPAIR_HINT: &str = "Stop the node and run `antelope-node blocks \
     repair --data-dir <DATA_DIR>` (it copies the original files to a backup directory, then \
     truncates the log at the first unreadable record), or restore the block log from a backup.";

pub(crate) fn map_tail_error(err: TailRecoveryError) -> BlockLogError {
    match err {
        TailRecoveryError::Io(e) => BlockLogError::Io(e),
        TailRecoveryError::Refused(msg) => BlockLogError::Corrupt(msg),
    }
}

/// 8-byte file header magic for legacy `NativeV1` `blocks.log`.
pub const BLOCK_LOG_MAGIC: [u8; 8] = *b"ANTBLKLG";

/// Current on-disk format version for legacy `NativeV1` `blocks.log` and `blocks.index`.
pub const BLOCK_LOG_VERSION: u32 = 1;

/// Filename storing the immutable watermark between RO Spring history and RW `NativeV2` segments.
pub const HYBRID_CUTOFF_FILENAME: &str = "hybrid_cutoff.toml";

/// Filename of the crash-atomic canonical [`PersistedIdentity`] sidecar inside a writable
/// `BlockLog` directory (`blocks_dir`).
///
/// Written ONLY in the writable `blocks_dir` — never inside a Hybrid read-only Spring source,
/// `retained_dir`, or `archive_dir`. Segments in `retained_dir` / `archive_dir` are bound to
/// `blocks_dir` at open via per-segment Spring preamble `chain_id` reconciliation (for `Spring`)
/// and cryptographic cross-segment hash-chain continuity (`header.previous == prev_block_id`)
/// across every adjacent segment boundary (`NativeV2`, `Spring`, and `Hybrid`).
pub const BLOCK_IDENTITY_FILENAME: &str = "block_identity.bin";

const BLOCK_IDENTITY_TMP_PREFIX: &str = ".tmp.block_identity.";

const HYBRID_CUTOFF_VERSION: u32 = 1;
const BLOCK_LOG_HEADER_BYTES: u64 = 16;
const RECORD_HEADER_BYTES: usize = 4 + 32 + 4;
const RECORD_TRAILER_BYTES: usize = 4;
const INDEX_ENTRY_BYTES: usize = 8 + 4 + 32;
const MAX_RECORD_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const STREAMING_INDEX_WRITE_BUF_BYTES: usize = 64 * 1024;

/// 8-byte file header magic for `fork_db.dat`.
pub const FORK_DB_MAGIC: [u8; 8] = *b"ANTFRKDB";

/// Legacy (`beta.2`) unstamped `fork_db.dat` format version (readable for Spring-only migration).
pub const FORK_DB_VERSION_V1: u32 = 1;

/// Current on-disk format version for `fork_db.dat` embedding canonical [`PersistedIdentity`].
pub const FORK_DB_VERSION: u32 = 2;

const FORK_DB_ENTRY_HEADER_BYTES: usize = 4 + 32 + 32 + 4;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static BLOCK_IDENTITY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors raised by [`BlockLog`] or [`ForkDbStore`].
#[derive(Debug, Error)]
pub enum BlockLogError {
    /// Filesystem I/O failure.
    #[error("block log I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// `fc::raw` signed-block decode failure.
    #[error("block log codec error: {0}")]
    Codec(#[from] CodecError),
    /// Header, checksum, format mismatch, or record corruption.
    #[error("corrupt block log data: {0}")]
    Corrupt(String),
    /// Read-only open encountered a torn tail or missing/unreadable index that requires writable
    /// recovery (the store is never mutated in read-only mode).
    #[error("read-only block log requires writable recovery: {0}")]
    ReadOnlyRecoveryRequired(String),
    /// Persisted chain/profile identity mismatch, unsupported future `fork_db.dat` version,
    /// invalid embedded identity block (with intact outer framing/CRC), cross-segment hash-chain
    /// discontinuity, or disallowed non-Spring migration of an unstamped pre-Step-3 store.
    ///
    /// Callers MUST fail closed and NEVER quarantine or wipe the store on this error.
    #[error("persisted identity mismatch: {0}")]
    IdentityMismatch(String),
    /// Attempted to append a non-contiguous block number.
    #[error("non-contiguous block append: expected block {expected}, got {actual}")]
    NonContiguous {
        /// Expected next sequential block number.
        expected: u32,
        /// Supplied block number.
        actual: u32,
    },
    /// Decoded block ID did not match expected index entry.
    #[error("block ID mismatch: expected {expected}, got {actual}")]
    BlockIdMismatch {
        /// Expected block ID from index or header.
        expected: Checksum256,
        /// Observed block ID in payload.
        actual: Checksum256,
    },
}

/// Summary metrics reported by [`BlockLog::stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockLogStats {
    /// First block number stored (`0` when empty).
    pub first_block_num: u32,
    /// Highest block number stored (`0` when empty).
    pub last_block_num: u32,
    /// Total number of blocks stored.
    pub block_count: u64,
    /// Total log/data bytes across all active and retained segments.
    pub log_bytes: u64,
    /// Total index bytes across all active and retained segments.
    pub index_bytes: u64,
    /// Bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
}

/// Storage backend format selected by [`BlockLogConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockLogFormat {
    /// Auto-detect existing directory layout (`hybrid_cutoff.toml` -> `Hybrid`,
    /// `ANTBLKZ2`/`blocks_tip.wal` -> `NativeV2`, Spring `blocks.log`/`blocks-*-*.log` -> `Spring`,
    /// `ANTBLKLG` -> `NativeV1`); creates `NativeV1` via legacy [`BlockLog::open`] or `NativeV2`
    /// via [`BlockLog::open_with_config`] on a fresh empty directory.
    #[default]
    Auto,
    /// Legacy single-file `ANTBLKLG` (`blocks.log` + 44-byte `blocks.index`) with zero-RAM `id`
    /// lookup and `O(1)` startup verification.
    NativeV1,
    /// Ultra-compact 64-block columnar Zstd `ANTBLKZ2` stride segments + `blocks_tip.wal`.
    NativeV2,
    /// Drop-in `AntelopeIO/spring` `blocks.log`/`blocks.index` (v1/v2/v3 + pruned RO + v3 RW +
    /// stride rotation).
    Spring,
    /// Zero-copy hybrid migration: read-only Spring history `<= cutoff_block` (pinned in
    /// `hybrid_cutoff.toml`) + writable `NativeV2` Zstd stride segments `> cutoff_block`.
    Hybrid,
}

/// Configuration for opening a [`BlockLog`] via [`BlockLog::open_with_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockLogConfig {
    /// Target storage backend format (`Auto`, `NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    pub format: BlockLogFormat,
    /// Optional directory for rotated stride segments (relative to `dir` or absolute).
    /// `None` or empty path resolves to `dir`.
    pub retained_dir: Option<PathBuf>,
    /// Optional cold archival directory for evicted segments (`None` or empty => `O(1)` unlink).
    pub archive_dir: Option<PathBuf>,
    /// Stride length in blocks (`0` disables automatic stride rotation; default `1_000_000`).
    pub stride: u32,
    /// Maximum number of retained rotated segments (`None` = unlimited).
    pub max_retained_files: Option<usize>,
    /// Sliding block retention window (`None` or `Some(0)` = unlimited; enforced in `NativeV2`/`Hybrid`).
    pub retain_blocks: Option<u32>,
    /// Number of blocks packed per columnar Zstd chunk in `NativeV2`/`Hybrid`
    /// (power of 2 in `1..=1024`, default `64`).
    pub frame_blocks: u32,
    /// Zstd compression level in `NativeV2`/`Hybrid` (`0..=19`, default `3`).
    pub compression_level: u8,
    /// Chain ID used for Spring v3 creation/validation and `Hybrid` `hybrid_cutoff.toml` checks.
    pub chain_id: Option<Checksum256>,
    /// Optional raw `fc::raw(genesis_state)` bytes required only when creating a new Spring v3
    /// block log starting at block `1`.
    pub genesis_bytes: Option<Vec<u8>>,
    /// Existing Spring `blocks/` directory mounted strictly read-only when `format == Hybrid`.
    pub spring_dir: Option<PathBuf>,
    /// Optional Spring `retained_dir` override for `Hybrid`'s read-only Spring mount.
    pub spring_retained_dir: Option<PathBuf>,
    /// Optional explicit upper watermark (`cutoff_block`) when initializing a new `Hybrid` mount
    /// (must lie within the RO Spring log range; defaults to `spring_log.last_block_num()`).
    pub hybrid_cutoff_block: Option<u32>,
    /// Open strictly read-only without acquiring `.antelope.lock` or mutating files on disk.
    pub read_only: bool,
    /// How far crash recovery on open may truncate (default [`TailRecoveryMode::Bounded`]:
    /// only a backed-up torn tail; deeper corruption fails closed). [`TailRecoveryMode::Repair`]
    /// is reserved for [`repair_block_log`].
    pub tail_recovery: TailRecoveryMode,
    /// Columnar Zstd chunk-sealing and `tip.wal` trim durability strategy (`NativeV2`/`Hybrid`;
    /// default [`ZstdChunkSyncMode::Strict`]).
    pub chunk_sync: ZstdChunkSyncMode,
    /// Optional canonical persisted chain/profile identity verified on open and stamped atomically
    /// to [`BLOCK_IDENTITY_FILENAME`] in writable `blocks_dir` on newly created or eligible
    /// unstamped Spring block logs (`read_only == false`).
    pub expected_identity: Option<PersistedIdentity>,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl Default for BlockLogConfig {
    fn default() -> Self {
        Self {
            format: BlockLogFormat::Auto,
            retained_dir: None,
            archive_dir: None,
            stride: DEFAULT_STRIDE,
            max_retained_files: None,
            retain_blocks: None,
            frame_blocks: DEFAULT_FRAME_BLOCKS,
            compression_level: 3,
            chain_id: None,
            genesis_bytes: None,
            spring_dir: None,
            spring_retained_dir: None,
            hybrid_cutoff_block: None,
            read_only: false,
            tail_recovery: TailRecoveryMode::Bounded,
            chunk_sync: ZstdChunkSyncMode::Strict,
            expected_identity: None,
            page_cache: SealedPageCachePolicy::default(),
        }
    }
}

impl BlockLogConfig {
    /// Creates a config explicitly targeting legacy [`BlockLogFormat::NativeV1`].
    #[must_use]
    pub fn native_v1() -> Self {
        Self {
            format: BlockLogFormat::NativeV1,
            ..Self::default()
        }
    }

    /// Creates a config explicitly targeting columnar Zstd [`BlockLogFormat::NativeV2`].
    #[must_use]
    pub fn native_v2() -> Self {
        Self {
            format: BlockLogFormat::NativeV2,
            ..Self::default()
        }
    }

    /// Creates a config explicitly targeting drop-in [`BlockLogFormat::Spring`].
    #[must_use]
    pub fn spring() -> Self {
        Self {
            format: BlockLogFormat::Spring,
            ..Self::default()
        }
    }

    /// Creates a config explicitly targeting [`BlockLogFormat::Hybrid`] backed by `spring_dir`
    /// mounted strictly read-only.
    #[must_use]
    pub fn hybrid(spring_dir: impl Into<PathBuf>) -> Self {
        Self {
            format: BlockLogFormat::Hybrid,
            spring_dir: Some(spring_dir.into()),
            ..Self::default()
        }
    }

    /// Sets the stride length in blocks (`0` disables automatic rotation).
    #[must_use]
    pub const fn with_stride(mut self, stride: u32) -> Self {
        self.stride = stride;
        self
    }

    /// Sets the maximum number of retained rotated segments.
    #[must_use]
    pub const fn with_max_retained_files(mut self, max_retained_files: Option<usize>) -> Self {
        self.max_retained_files = max_retained_files;
        self
    }

    /// Sets the optional cold archival directory for evicted segments.
    #[must_use]
    pub fn with_archive_dir(mut self, archive_dir: Option<PathBuf>) -> Self {
        self.archive_dir = archive_dir;
        self
    }

    /// Sets the optional rotated segment directory.
    #[must_use]
    pub fn with_retained_dir(mut self, retained_dir: Option<PathBuf>) -> Self {
        self.retained_dir = retained_dir;
        self
    }

    /// Sets the optional sliding block retention window.
    #[must_use]
    pub const fn with_retain_blocks(mut self, retain_blocks: Option<u32>) -> Self {
        self.retain_blocks = retain_blocks;
        self
    }

    /// Sets the columnar Zstd chunk size (`frame_blocks`) for `NativeV2`/`Hybrid`.
    #[must_use]
    pub const fn with_frame_blocks(mut self, frame_blocks: u32) -> Self {
        self.frame_blocks = frame_blocks;
        self
    }

    /// Sets the Zstd compression level (`0..=19`) for `NativeV2`/`Hybrid`.
    #[must_use]
    pub const fn with_compression_level(mut self, compression_level: u8) -> Self {
        self.compression_level = compression_level;
        self
    }

    /// Sets the columnar Zstd chunk-sealing durability mode (`NativeV2`/`Hybrid`).
    #[must_use]
    pub const fn with_chunk_sync(mut self, chunk_sync: ZstdChunkSyncMode) -> Self {
        self.chunk_sync = chunk_sync;
        self
    }

    /// Sets the expected `chain_id`.
    #[must_use]
    pub const fn with_chain_id(mut self, chain_id: Checksum256) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Sets raw `fc::raw(genesis_state)` bytes for creating a new Spring v3 log starting at block 1.
    #[must_use]
    pub fn with_genesis_bytes(mut self, genesis_bytes: Vec<u8>) -> Self {
        self.genesis_bytes = Some(genesis_bytes);
        self
    }

    /// Sets the optional `spring_retained_dir` override for `Hybrid` mode.
    #[must_use]
    pub fn with_spring_retained_dir(mut self, spring_retained_dir: Option<PathBuf>) -> Self {
        self.spring_retained_dir = spring_retained_dir;
        self
    }

    /// Pins an explicit `cutoff_block` when initializing a new `Hybrid` mount.
    #[must_use]
    pub const fn with_hybrid_cutoff_block(mut self, cutoff_block: u32) -> Self {
        self.hybrid_cutoff_block = Some(cutoff_block);
        self
    }

    /// Enables or disables strictly read-only open mode.
    #[must_use]
    pub const fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Sets [`Self::expected_identity`] (and matching [`Self::chain_id`]) for fail-closed block
    /// log identity verification and stamping on open.
    #[must_use]
    pub fn with_expected_identity(mut self, identity: PersistedIdentity) -> Self {
        self.chain_id = Some(identity.chain_id);
        self.expected_identity = Some(identity);
        self
    }

    /// Sets [`Self::page_cache`] controlling Linux `POSIX_FADV_DONTNEED` advice on sealed segments.
    #[must_use]
    pub const fn with_page_cache(mut self, page_cache: SealedPageCachePolicy) -> Self {
        self.page_cache = page_cache;
        self
    }
}

/// Persisted `hybrid_cutoff.toml` watermark pinning the boundary between a strictly read-only
/// historical Spring `blocks/` directory (`<= cutoff_block`) and writable `NativeV2` Zstd stride
/// segments (`> cutoff_block`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCutoffManifest {
    /// Manifest schema version (`1`).
    pub version: u32,
    /// Lowercase hex-encoded 32-byte chain ID (`64` hex chars).
    pub chain_id: String,
    /// Inclusive highest block number served from the read-only Spring directory.
    pub cutoff_block: u32,
    /// Lowercase hex-encoded 32-byte canonical block ID of `cutoff_block` (`64` hex chars).
    pub cutoff_block_id: String,
    /// Path to the read-only Spring `blocks/` directory.
    pub spring_dir: String,
    /// Optional Spring `retained_dir` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spring_retained_dir: Option<String>,
    /// Optional `NativeV2` `retained_dir` override for rotated `.zblk` segments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_retained_dir: Option<String>,
}

/// Unified storage backend trait powering [`BlockLog`].
pub trait BlockLogBackend: std::fmt::Debug + Send + Sync {
    /// Returns the concrete active format of this backend.
    fn format(&self) -> BlockLogFormat;

    /// Returns the primary storage directory managed by this backend.
    fn dir(&self) -> &Path;

    /// Returns the earliest readable block number stored, or `None` if empty.
    fn first_block_num(&self) -> Option<u32>;

    /// Returns the highest readable block number stored, or `None` if empty.
    fn last_block_num(&self) -> Option<u32>;

    /// Returns total readable blocks currently stored.
    fn block_count(&self) -> u64;

    /// Returns aggregated file sizes, block bounds, and startup truncation counts.
    fn stats(&self) -> BlockLogStats;

    /// Appends a raw `fc::raw`-encoded signed block with explicit `(block_num, block_id)`.
    fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError>;

    /// Durably flushes active log and index files to disk.
    fn sync_all(&self) -> Result<(), BlockLogError>;

    /// Returns `true` if startup had to rebuild or heal an index file.
    fn rebuilt_index(&self) -> bool {
        false
    }

    /// Flushes any batched ready chunks from `tip.wal` into committed columnar segments
    /// (`NativeV2`/`Hybrid` in [`ZstdChunkSyncMode::Batched`]; no-op on other formats).
    fn flush_pending_chunks(&mut self) -> Result<usize, BlockLogError> {
        Ok(0)
    }

    /// Test-only counter of `fsync` calls performed by this backend.
    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        0
    }

    /// Returns the stored block ID for `block_num` in `O(1)` time.
    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>, BlockLogError>;

    /// Reads and verifies raw `fc::raw`-encoded `SignedBlock` bytes by `block_num`.
    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError>;

    /// Reads raw `fc::raw`-encoded `SignedBlock` bytes by `block_id` in `O(1)` zero-RAM time.
    fn get_raw_block_by_id(&self, block_id: &Checksum256)
    -> Result<Option<Vec<u8>>, BlockLogError>;
}

// Only the runtime mounts append-only backends. Don't expose long-lived reads on stores
// that also support rewinding (in particular the SHiP use of ZstdSegmentStore).
trait AppendOnlyBackend: BlockLogBackend {
    fn pin_block(&self, block_num: u32) -> Result<Option<BlockSource>, BlockLogError>;

    fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        Vec::new()
    }
}

enum BlockSource {
    V1 {
        log: File,
        index: File,
        index_offset: u64,
    },
    V2(crate::zstd_segment::PinnedZstdBlock),
    Spring(crate::block_log_spring::PinnedSpringBlock),
}

/// A single published record. Neither index reads nor payload I/O need the append guard.
pub(crate) struct PinnedBlock {
    block_num: u32,
    source: BlockSource,
}

impl PinnedBlock {
    pub(crate) fn read(
        self,
        expected: Option<Checksum256>,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        #[cfg(test)]
        BEFORE_BLOCK_READ.with(|hook| {
            if let Some(pause) = hook.take() {
                pause();
            }
        });
        match self.source {
            BlockSource::V1 {
                log,
                index,
                index_offset,
            } => {
                let entry = read_v1_index(&index, index_offset)?;
                if expected.is_some_and(|id| id != entry.block_id) {
                    return Ok(None);
                }
                read_verified_v1_record(&log, self.block_num, entry).map(Some)
            }
            BlockSource::V2(block) => block.read(expected).map_err(map_zstd_error),
            BlockSource::Spring(block) => block.read(self.block_num, expected),
        }
    }

    pub(crate) fn id(self) -> Result<Checksum256, BlockLogError> {
        match self.source {
            BlockSource::V1 {
                index,
                index_offset,
                ..
            } => Ok(read_v1_index(&index, index_offset)?.block_id),
            BlockSource::V2(block) => block.id().map_err(map_zstd_error),
            BlockSource::Spring(block) => block.id(self.block_num),
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_BLOCK_READ: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

/// A Unix pread doesn't move the cursor. Windows seek_read does, so a duplicate of
/// the writer's handle would race seek + write. Open an independent, delete-sharing
/// reader there, while the active name still refers to this generation.
pub(crate) fn pin_active_file<P: AsRef<Path>>(
    file: &File,
    path: impl FnOnce() -> P,
) -> io::Result<File> {
    #[cfg(unix)]
    {
        let _ = path;
        file.try_clone()
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        File::open(path())
    }
}

// =============================================================================
// Backend 1: Legacy NativeV1 (`ANTBLKLG`) — Zero-RAM ID Lookup & O(1) Startup
// =============================================================================

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    log_offset: u64,
    payload_len: u32,
    block_id: Checksum256,
}

impl IndexEntry {
    fn encode(self) -> [u8; INDEX_ENTRY_BYTES] {
        let mut buf = [0u8; INDEX_ENTRY_BYTES];
        buf[0..8].copy_from_slice(&self.log_offset.to_le_bytes());
        buf[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[12..44].copy_from_slice(self.block_id.as_bytes());
        buf
    }

    fn decode(buf: &[u8; INDEX_ENTRY_BYTES]) -> Self {
        let log_offset = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let payload_len = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        let id_bytes: [u8; 32] = buf[12..44].try_into().expect("32 bytes");
        Self {
            log_offset,
            payload_len,
            block_id: Checksum256::from_bytes(id_bytes),
        }
    }
}

/// Legacy single-file `ANTBLKLG` (`blocks.log` + 44-byte `blocks.index`) storage engine refactored
/// for zero per-block RAM (`O(1)` `block_id[0..4]` lookup) and `O(1)` startup verification.
#[derive(Debug)]
pub struct NativeV1BlockLog {
    dir: PathBuf,
    read_only: bool,
    _dir_lock: Option<DirLock>,
    log_file: File,
    index_file: File,
    first_block_num: u32,
    block_count: u64,
    log_bytes: u64,
    truncated_tail_bytes: u64,
    used_o1_fast_open: bool,
    rebuilt_index: bool,
}

impl NativeV1BlockLog {
    /// Opens an existing `NativeV1` (`ANTBLKLG`) directory or creates a new one.
    ///
    /// Performs `O(1)` startup verification (header + `blocks.index` alignment + entry 0 + tail
    /// record CRC-32 + `O(1)` suffix/torn-tail check), falling back to a bounded-memory streaming
    /// scan and atomic index rebuild ONLY when `blocks.index` is missing, mis-sized, or tail
    /// verification fails. Only a bounded torn tail is truncated automatically (after copying
    /// it to a backup next to `blocks.log`); deeper corruption fails closed (PRR-057).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        Self::open_internal(dir.as_ref(), false, TailRecoveryMode::Bounded)
    }

    /// Opens an existing `NativeV1` (`ANTBLKLG`) directory strictly read-only (never acquires
    /// `.antelope.lock`, never truncates or mutates disk files).
    pub fn open_read_only(dir: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        Self::open_internal(dir.as_ref(), true, TailRecoveryMode::Bounded)
    }

    /// Opens read-write with an explicit [`TailRecoveryMode`]. [`TailRecoveryMode::Repair`]
    /// truncates at the first unreadable record wherever it is; use it only through
    /// [`repair_block_log`], which backs up the original files first.
    pub fn open_with_recovery(
        dir: impl AsRef<Path>,
        recovery: TailRecoveryMode,
    ) -> Result<Self, BlockLogError> {
        Self::open_internal(dir.as_ref(), false, recovery)
    }

    /// Returns `true` if startup completed via the `O(1)` fast path without a full-log scan.
    #[must_use]
    pub const fn used_o1_fast_open(&self) -> bool {
        self.used_o1_fast_open
    }

    /// Returns `true` if `blocks.index` was healed or rebuilt during startup.
    #[must_use]
    pub const fn rebuilt_index(&self) -> bool {
        self.rebuilt_index
    }

    #[allow(clippy::too_many_lines)]
    fn open_internal(
        dir: &Path,
        read_only: bool,
        recovery: TailRecoveryMode,
    ) -> Result<Self, BlockLogError> {
        let dir = dir.to_path_buf();
        let dir_lock = if read_only {
            None
        } else {
            fs::create_dir_all(&dir)?;
            let lock = DirLock::acquire(&dir).map_err(map_catalog_error)?;
            cleanup_orphan_v1_index_temps(&dir);
            Some(lock)
        };

        let log_path = dir.join("blocks.log");
        let index_path = dir.join("blocks.index");

        let mut log_file = if read_only {
            File::open(&log_path)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&log_path)?
        };
        let mut index_file = if read_only {
            File::open(&index_path)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&index_path)?
        };

        let orig_log_len = log_file.metadata()?.len();
        let orig_index_len = index_file.metadata()?.len();

        if orig_log_len == 0 {
            if read_only {
                return Ok(Self {
                    dir,
                    read_only,
                    _dir_lock: dir_lock,
                    log_file,
                    index_file,
                    first_block_num: 0,
                    block_count: 0,
                    log_bytes: 0,
                    truncated_tail_bytes: 0,
                    used_o1_fast_open: true,
                    rebuilt_index: false,
                });
            }
            write_log_header(&mut log_file, 0)?;
            index_file.set_len(0)?;
            index_file.sync_all()?;
            return Ok(Self {
                dir,
                read_only,
                _dir_lock: dir_lock,
                log_file,
                index_file,
                first_block_num: 0,
                block_count: 0,
                log_bytes: BLOCK_LOG_HEADER_BYTES,
                truncated_tail_bytes: 0,
                used_o1_fast_open: true,
                rebuilt_index: false,
            });
        }

        if orig_log_len < BLOCK_LOG_HEADER_BYTES {
            if read_only {
                return Err(BlockLogError::Corrupt(format!(
                    "torn NativeV1 blocks.log header ({orig_log_len} bytes) in read-only mode"
                )));
            }
            authorize_tail_truncation(
                &log_file,
                TornTail {
                    path: &log_path,
                    valid_end: 0,
                    file_len: orig_log_len,
                    declared_record_end: None,
                },
                recovery,
                BLOCK_LOG_REPAIR_HINT,
            )
            .map_err(map_tail_error)?;
            log_file.set_len(0)?;
            write_log_header(&mut log_file, 0)?;
            index_file.set_len(0)?;
            index_file.sync_all()?;
            return Ok(Self {
                dir,
                read_only,
                _dir_lock: dir_lock,
                log_file,
                index_file,
                first_block_num: 0,
                block_count: 0,
                log_bytes: BLOCK_LOG_HEADER_BYTES,
                truncated_tail_bytes: orig_log_len,
                used_o1_fast_open: true,
                rebuilt_index: orig_index_len > 0,
            });
        }

        let mut hdr = [0u8; 16];
        read_exact_at(&log_file, 0, &mut hdr)?;
        if hdr[0..8] != BLOCK_LOG_MAGIC {
            return Err(BlockLogError::Corrupt(
                "invalid blocks.log magic header".into(),
            ));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes"));
        if version != BLOCK_LOG_VERSION {
            return Err(BlockLogError::Corrupt(format!(
                "unsupported blocks.log version {version}"
            )));
        }
        let header_first_bn = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        // O(1) clean empty log check.
        if orig_log_len == BLOCK_LOG_HEADER_BYTES && orig_index_len == 0 && header_first_bn == 0 {
            return Ok(Self {
                dir,
                read_only,
                _dir_lock: dir_lock,
                log_file,
                index_file,
                first_block_num: 0,
                block_count: 0,
                log_bytes: BLOCK_LOG_HEADER_BYTES,
                truncated_tail_bytes: 0,
                used_o1_fast_open: true,
                rebuilt_index: false,
            });
        }

        // O(1) non-empty verification fast path:
        // Validate `blocks.index` alignment + entry 0 + tail entry record CRC-32. A torn index
        // (partial trailing entry from a crash mid-write) is trimmed to its aligned length and
        // still takes the O(1) path instead of a full rescan (PRR-057). An explicit repair
        // always takes the full verifying scan below, like Spring's `repair_log`.
        let aligned_index_len = orig_index_len - orig_index_len % (INDEX_ENTRY_BYTES as u64);
        let torn_index_bytes = orig_index_len - aligned_index_len;
        if recovery == TailRecoveryMode::Bounded
            && let Some((mut block_count, tail_end)) = verify_v1_o1_fast_path(
                &log_file,
                &index_file,
                orig_log_len,
                aligned_index_len,
                header_first_bn,
            )?
        {
            if tail_end == orig_log_len && torn_index_bytes == 0 {
                return Ok(Self {
                    dir,
                    read_only,
                    _dir_lock: dir_lock,
                    log_file,
                    index_file,
                    first_block_num: header_first_bn,
                    block_count,
                    log_bytes: orig_log_len,
                    truncated_tail_bytes: 0,
                    used_o1_fast_open: true,
                    rebuilt_index: false,
                });
            }

            // `tail_end < orig_log_len` and/or a torn index: inspect ONLY the unindexed/torn
            // suffix in O(1) without rescanning the entire archive!
            if read_only {
                return Err(BlockLogError::Corrupt(format!(
                    "NativeV1 blocks.log has {} trailing unindexed/torn byte(s) and blocks.index \
                     has {torn_index_bytes} torn byte(s) in read-only mode",
                    orig_log_len - tail_end
                )));
            }

            let mut cursor = tail_end;
            let mut suffix_entries: Vec<IndexEntry> = Vec::new();
            let mut next_bn = next_v1_block_num(header_first_bn, block_count);
            while cursor < orig_log_len {
                let Some(expected_bn) = next_bn else {
                    break;
                };
                match try_read_v1_record_at(&log_file, cursor, orig_log_len) {
                    Some((rec_bn, entry, rec_total)) if rec_bn == expected_bn => {
                        suffix_entries.push(entry);
                        block_count += 1;
                        cursor += rec_total;
                        next_bn = next_v1_block_num(header_first_bn, block_count);
                    }
                    _ => break,
                }
            }

            // Decide before touching anything: a deep defect fails closed.
            if cursor < orig_log_len {
                authorize_tail_truncation(
                    &log_file,
                    TornTail {
                        path: &log_path,
                        valid_end: cursor,
                        file_len: orig_log_len,
                        declared_record_end: next_bn.and_then(|bn| {
                            v1_declared_record_end(&log_file, cursor, orig_log_len, Some(bn))
                        }),
                    },
                    recovery,
                    BLOCK_LOG_REPAIR_HINT,
                )
                .map_err(map_tail_error)?;
            }

            if torn_index_bytes > 0 {
                tracing::warn!(
                    index = %index_path.display(),
                    torn_index_bytes,
                    "trimming {torn_index_bytes} torn trailing byte(s) from NativeV1 blocks.index"
                );
                index_file.set_len(aligned_index_len)?;
            }
            if !suffix_entries.is_empty() {
                let mut buf = Vec::with_capacity(suffix_entries.len() * INDEX_ENTRY_BYTES);
                for entry in &suffix_entries {
                    buf.extend_from_slice(&entry.encode());
                }
                index_file.seek(SeekFrom::Start(aligned_index_len))?;
                index_file.write_all(&buf)?;
            }
            let index_mutated = torn_index_bytes > 0 || !suffix_entries.is_empty();
            if index_mutated {
                index_file.sync_all()?;
            }
            let truncated_tail_bytes = orig_log_len - cursor;
            if truncated_tail_bytes > 0 {
                log_file.set_len(cursor)?;
                log_file.sync_all()?;
            }

            return Ok(Self {
                dir,
                read_only,
                _dir_lock: dir_lock,
                log_file,
                index_file,
                first_block_num: header_first_bn,
                block_count,
                log_bytes: cursor,
                truncated_tail_bytes,
                used_o1_fast_open: true,
                rebuilt_index: index_mutated,
            });
        }

        // Streaming zero-RAM fallback rebuild (ONLY when `blocks.index` is missing, mis-sized,
        // or first/tail verification failed).
        if read_only {
            return Err(BlockLogError::Corrupt(
                "NativeV1 blocks.index is missing, mis-sized, or out of sync in read-only mode"
                    .into(),
            ));
        }

        // Close existing index handle before atomic replacement (Windows-safe!).
        drop(index_file);

        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_index_path = dir.join(format!("blocks.index.rebuild.{}.{seq}", std::process::id()));
        let mut first_block_num = header_first_bn;
        let mut block_count = 0u64;
        let mut cursor = BLOCK_LOG_HEADER_BYTES;

        let rebuild_res = (|| -> Result<(), BlockLogError> {
            let tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_index_path)?;
            let mut writer = BufWriter::with_capacity(STREAMING_INDEX_WRITE_BUF_BYTES, tmp_file);

            while cursor < orig_log_len {
                let Some((rec_bn, entry, rec_total)) =
                    try_read_v1_record_at(&log_file, cursor, orig_log_len)
                else {
                    break;
                };
                if rec_bn == 0 {
                    break;
                }
                if block_count == 0 {
                    if first_block_num == 0 {
                        first_block_num = rec_bn;
                    } else if rec_bn != first_block_num {
                        break;
                    }
                } else {
                    let Some(expected) = next_v1_block_num(first_block_num, block_count) else {
                        break;
                    };
                    if rec_bn != expected {
                        break;
                    }
                }
                writer.write_all(&entry.encode())?;
                block_count += 1;
                cursor += rec_total;
            }

            writer.flush()?;
            let inner = writer.into_inner().map_err(|e| e.into_error())?;
            inner.sync_all()?;
            drop(inner);

            // Decide before replacing the index or truncating: a deep defect fails closed.
            if cursor < orig_log_len {
                let declared = if block_count == 0 && first_block_num == 0 {
                    v1_declared_record_end(&log_file, cursor, orig_log_len, None)
                } else {
                    next_v1_block_num(first_block_num, block_count).and_then(|bn| {
                        v1_declared_record_end(&log_file, cursor, orig_log_len, Some(bn))
                    })
                };
                authorize_tail_truncation(
                    &log_file,
                    TornTail {
                        path: &log_path,
                        valid_end: cursor,
                        file_len: orig_log_len,
                        declared_record_end: declared,
                    },
                    recovery,
                    BLOCK_LOG_REPAIR_HINT,
                )
                .map_err(map_tail_error)?;
            }

            fs::rename(&tmp_index_path, &index_path)?;
            sync_dir(&dir)?;
            Ok(())
        })();

        if let Err(err) = rebuild_res {
            let _ = fs::remove_file(&tmp_index_path);
            return Err(err);
        }

        let truncated_tail_bytes = orig_log_len - cursor;
        if truncated_tail_bytes > 0 {
            log_file.set_len(cursor)?;
            log_file.sync_all()?;
        }

        if block_count == 0 && first_block_num != 0 {
            first_block_num = 0;
            write_log_header(&mut log_file, 0)?;
        } else if block_count > 0 && header_first_bn == 0 {
            write_log_header(&mut log_file, first_block_num)?;
        }

        let index_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&index_path)?;

        Ok(Self {
            dir,
            read_only,
            _dir_lock: dir_lock,
            log_file,
            index_file,
            first_block_num,
            block_count,
            log_bytes: cursor,
            truncated_tail_bytes,
            used_o1_fast_open: false,
            rebuilt_index: true,
        })
    }

    fn index_offset(&self, block_num: u32) -> Option<u64> {
        let rel = u64::from(block_num.checked_sub(self.first_block_num)?);
        (rel < self.block_count).then_some(rel * INDEX_ENTRY_BYTES as u64)
    }

    fn read_index_entry(&self, block_num: u32) -> Result<Option<IndexEntry>, BlockLogError> {
        self.index_offset(block_num)
            .map(|offset| read_v1_index(&self.index_file, offset))
            .transpose()
    }

    fn read_and_verify_entry(
        &self,
        block_num: u32,
        entry: IndexEntry,
    ) -> Result<Vec<u8>, BlockLogError> {
        read_verified_v1_record(&self.log_file, block_num, entry)
    }
}

fn read_v1_index(index: &File, offset: u64) -> Result<IndexEntry, BlockLogError> {
    let mut buf = [0u8; INDEX_ENTRY_BYTES];
    read_exact_at(index, offset, &mut buf)?;
    Ok(IndexEntry::decode(&buf))
}

impl AppendOnlyBackend for NativeV1BlockLog {
    fn pin_block(&self, block_num: u32) -> Result<Option<BlockSource>, BlockLogError> {
        let Some(index_offset) = self.index_offset(block_num) else {
            return Ok(None);
        };
        Ok(Some(BlockSource::V1 {
            log: pin_active_file(&self.log_file, || self.dir.join("blocks.log"))?,
            index: pin_active_file(&self.index_file, || self.dir.join("blocks.index"))?,
            index_offset,
        }))
    }
}

impl BlockLogBackend for NativeV1BlockLog {
    fn format(&self) -> BlockLogFormat {
        BlockLogFormat::NativeV1
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.first_block_num)
        }
    }

    fn last_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(
                self.first_block_num
                    .saturating_add((self.block_count - 1) as u32),
            )
        }
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn stats(&self) -> BlockLogStats {
        BlockLogStats {
            first_block_num: self.first_block_num().unwrap_or(0),
            last_block_num: self.last_block_num().unwrap_or(0),
            block_count: self.block_count,
            log_bytes: self.log_bytes,
            index_bytes: self.block_count * (INDEX_ENTRY_BYTES as u64),
            truncated_tail_bytes: self.truncated_tail_bytes,
        }
    }

    fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        if self.read_only {
            return Err(BlockLogError::Corrupt(
                "NativeV1BlockLog is opened read-only".into(),
            ));
        }
        if block_num == 0 {
            return Err(BlockLogError::Corrupt(
                "block_num must be >= 1 in BlockLog".into(),
            ));
        }
        if raw_signed_block.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(BlockLogError::Corrupt(format!(
                "block payload {} bytes exceeds {} byte ceiling",
                raw_signed_block.len(),
                MAX_RECORD_PAYLOAD_BYTES
            )));
        }

        let is_first = self.block_count == 0;
        if !is_first {
            let delta = u32::try_from(self.block_count)
                .map_err(|_| BlockLogError::Corrupt("block_count exceeds u32".into()))?;
            let expected = self
                .first_block_num
                .checked_add(delta)
                .ok_or_else(|| BlockLogError::Corrupt("block_num overflow".into()))?;
            if block_num != expected {
                return Err(BlockLogError::NonContiguous {
                    expected,
                    actual: block_num,
                });
            }
        }

        let payload_len = u32::try_from(raw_signed_block.len())
            .map_err(|_| BlockLogError::Corrupt("block payload exceeds u32".into()))?;
        let offset = self.log_bytes;

        let mut record =
            Vec::with_capacity(RECORD_HEADER_BYTES + raw_signed_block.len() + RECORD_TRAILER_BYTES);
        record.extend_from_slice(&block_num.to_le_bytes());
        record.extend_from_slice(block_id.as_bytes());
        record.extend_from_slice(&payload_len.to_le_bytes());
        record.extend_from_slice(raw_signed_block);
        let checksum = crc32_ieee(&record);
        record.extend_from_slice(&checksum.to_le_bytes());

        if is_first {
            write_log_header(&mut self.log_file, block_num)?;
        }

        self.log_file.seek(SeekFrom::Start(offset))?;
        self.log_file.write_all(&record)?;
        if sync {
            self.log_file.sync_data()?;
        }

        let entry = IndexEntry {
            log_offset: offset,
            payload_len,
            block_id,
        };
        let idx_offset = self.block_count * (INDEX_ENTRY_BYTES as u64);
        self.index_file.seek(SeekFrom::Start(idx_offset))?;
        self.index_file.write_all(&entry.encode())?;
        if sync {
            self.index_file.sync_data()?;
        }

        if is_first {
            self.first_block_num = block_num;
        }
        self.log_bytes = offset + (record.len() as u64);
        self.block_count += 1;
        Ok(())
    }

    fn sync_all(&self) -> Result<(), BlockLogError> {
        if self.read_only {
            return Ok(());
        }
        self.log_file.sync_all()?;
        self.index_file.sync_all()?;
        Ok(())
    }

    fn rebuilt_index(&self) -> bool {
        self.rebuilt_index
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>, BlockLogError> {
        Ok(self.read_index_entry(block_num)?.map(|e| e.block_id))
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        self.read_and_verify_entry(block_num, entry).map(Some)
    }

    fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        let block_num = block_num_from_id(block_id);
        if block_num == 0 {
            return Ok(None);
        }
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        if entry.block_id != *block_id {
            return Ok(None);
        }
        self.read_and_verify_entry(block_num, entry).map(Some)
    }
}

/// Verifies `NativeV1` `blocks.index` + entry 0 + tail record CRC-32 in `O(1)` time.
///
/// Returns `Ok(Some((idx_count, tail_end_offset)))` when the index is aligned and both boundary
/// records verify cleanly, or `Ok(None)` when a streaming fallback rebuild is required.
fn verify_v1_o1_fast_path(
    log_file: &File,
    index_file: &File,
    orig_log_len: u64,
    orig_index_len: u64,
    header_first_bn: u32,
) -> Result<Option<(u64, u64)>, BlockLogError> {
    if header_first_bn == 0
        || orig_index_len == 0
        || !orig_index_len.is_multiple_of(INDEX_ENTRY_BYTES as u64)
    {
        return Ok(None);
    }

    let idx_count = orig_index_len / (INDEX_ENTRY_BYTES as u64);
    let Ok(last_delta) = u32::try_from(idx_count - 1) else {
        return Ok(None);
    };
    let Some(expected_tail_bn) = header_first_bn.checked_add(last_delta) else {
        return Ok(None);
    };

    // 1. Validate index entry 0 and record 0 (offset, header, and CRC-32).
    let mut first_buf = [0u8; INDEX_ENTRY_BYTES];
    read_exact_at(index_file, 0, &mut first_buf)?;
    let first_entry = IndexEntry::decode(&first_buf);
    if first_entry.log_offset != BLOCK_LOG_HEADER_BYTES {
        return Ok(None);
    }
    let Some(first_end) = v1_record_end_offset(first_entry, orig_log_len) else {
        return Ok(None);
    };
    if read_verified_v1_record(log_file, header_first_bn, first_entry).is_err() {
        return Ok(None);
    }

    if idx_count == 1 {
        return Ok(Some((1, first_end)));
    }

    // 2. Validate tail index entry and tail record (offset, header, and CRC-32).
    let mut tail_buf = [0u8; INDEX_ENTRY_BYTES];
    let tail_idx_off = (idx_count - 1) * (INDEX_ENTRY_BYTES as u64);
    read_exact_at(index_file, tail_idx_off, &mut tail_buf)?;
    let tail_entry = IndexEntry::decode(&tail_buf);
    if tail_entry.log_offset < first_end {
        return Ok(None);
    }
    let Some(tail_end) = v1_record_end_offset(tail_entry, orig_log_len) else {
        return Ok(None);
    };
    if read_verified_v1_record(log_file, expected_tail_bn, tail_entry).is_err() {
        return Ok(None);
    }

    Ok(Some((idx_count, tail_end)))
}

/// Block number expected at position `count` of a log starting at `first_block_num`.
fn next_v1_block_num(first_block_num: u32, count: u64) -> Option<u32> {
    u32::try_from(count)
        .ok()
        .and_then(|d| first_block_num.checked_add(d))
}

/// End offset declared by the record header at `offset` when the header is plausible
/// (non-zero block number equal to `expected_bn` when given, payload length within limits),
/// even if that end lies past EOF. Used to bound torn-tail truncation (PRR-057).
fn v1_declared_record_end(
    log_file: &File,
    offset: u64,
    file_len: u64,
    expected_bn: Option<u32>,
) -> Option<u64> {
    if offset.checked_add(RECORD_HEADER_BYTES as u64)? > file_len {
        return None;
    }
    let mut rec_hdr = [0u8; RECORD_HEADER_BYTES];
    read_exact_at(log_file, offset, &mut rec_hdr).ok()?;
    let block_num = u32::from_le_bytes(rec_hdr[0..4].try_into().expect("4 bytes"));
    let payload_len = u32::from_le_bytes(rec_hdr[36..40].try_into().expect("4 bytes"));
    if block_num == 0
        || expected_bn.is_some_and(|bn| bn != block_num)
        || (payload_len as usize) > MAX_RECORD_PAYLOAD_BYTES
    {
        return None;
    }
    offset.checked_add((RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES) as u64 + u64::from(payload_len))
}

fn v1_record_end_offset(entry: IndexEntry, file_len: u64) -> Option<u64> {
    if (entry.payload_len as usize) > MAX_RECORD_PAYLOAD_BYTES {
        return None;
    }
    let rec_total = (RECORD_HEADER_BYTES as u64)
        .checked_add(u64::from(entry.payload_len))?
        .checked_add(RECORD_TRAILER_BYTES as u64)?;
    let end = entry.log_offset.checked_add(rec_total)?;
    (end <= file_len).then_some(end)
}

fn try_read_v1_record_at(
    log_file: &File,
    offset: u64,
    file_len: u64,
) -> Option<(u32, IndexEntry, u64)> {
    let remaining = file_len.checked_sub(offset)?;
    if remaining < (RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES) as u64 {
        return None;
    }
    let mut rec_hdr = [0u8; RECORD_HEADER_BYTES];
    read_exact_at(log_file, offset, &mut rec_hdr).ok()?;
    let block_num = u32::from_le_bytes(rec_hdr[0..4].try_into().expect("4 bytes"));
    let block_id = Checksum256::from_bytes(rec_hdr[4..36].try_into().expect("32 bytes"));
    let payload_len = u32::from_le_bytes(rec_hdr[36..40].try_into().expect("4 bytes"));

    if (payload_len as usize) > MAX_RECORD_PAYLOAD_BYTES {
        return None;
    }
    let rec_total = (RECORD_HEADER_BYTES as u64)
        .checked_add(u64::from(payload_len))?
        .checked_add(RECORD_TRAILER_BYTES as u64)?;
    if offset.checked_add(rec_total)? > file_len {
        return None;
    }

    let mut full = vec![0u8; rec_total as usize];
    full[..RECORD_HEADER_BYTES].copy_from_slice(&rec_hdr);
    read_exact_at(
        log_file,
        offset + (RECORD_HEADER_BYTES as u64),
        &mut full[RECORD_HEADER_BYTES..],
    )
    .ok()?;
    let body_end = RECORD_HEADER_BYTES + (payload_len as usize);
    let stored_crc = u32::from_le_bytes(full[body_end..].try_into().expect("4 bytes"));
    if crc32_ieee(&full[..body_end]) != stored_crc {
        return None;
    }

    Some((
        block_num,
        IndexEntry {
            log_offset: offset,
            payload_len,
            block_id,
        },
        rec_total,
    ))
}

fn read_verified_v1_record(
    log_file: &File,
    block_num: u32,
    entry: IndexEntry,
) -> Result<Vec<u8>, BlockLogError> {
    if (entry.payload_len as usize) > MAX_RECORD_PAYLOAD_BYTES {
        return Err(BlockLogError::Corrupt(format!(
            "index payload length {} exceeds {} byte ceiling at block {block_num}",
            entry.payload_len, MAX_RECORD_PAYLOAD_BYTES
        )));
    }
    let total_len = RECORD_HEADER_BYTES + (entry.payload_len as usize) + RECORD_TRAILER_BYTES;
    let mut buf = vec![0u8; total_len];
    read_exact_at(log_file, entry.log_offset, &mut buf)?;

    let rec_bn = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
    let rec_id = Checksum256::from_bytes(buf[4..36].try_into().expect("32 bytes"));
    let rec_len = u32::from_le_bytes(buf[36..40].try_into().expect("4 bytes"));
    if rec_bn != block_num || rec_len != entry.payload_len {
        return Err(BlockLogError::Corrupt(format!(
            "index/log mismatch at block {block_num}"
        )));
    }
    if rec_id != entry.block_id {
        return Err(BlockLogError::BlockIdMismatch {
            expected: entry.block_id,
            actual: rec_id,
        });
    }
    let body_end = RECORD_HEADER_BYTES + (entry.payload_len as usize);
    let stored_crc = u32::from_le_bytes(buf[body_end..].try_into().expect("4 bytes"));
    if crc32_ieee(&buf[..body_end]) != stored_crc {
        return Err(BlockLogError::Corrupt(format!(
            "CRC-32 mismatch reading block {block_num}"
        )));
    }

    Ok(buf[RECORD_HEADER_BYTES..body_end].to_vec())
}

fn cleanup_orphan_v1_index_temps(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with("blocks.index.rebuild.")
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn write_log_header(file: &mut File, first_block_num: u32) -> Result<(), BlockLogError> {
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&BLOCK_LOG_MAGIC);
    hdr[8..12].copy_from_slice(&BLOCK_LOG_VERSION.to_le_bytes());
    hdr[12..16].copy_from_slice(&first_block_num.to_le_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&hdr)?;
    file.sync_all()?;
    Ok(())
}

// =============================================================================
// Backend 2: NativeV2 (`ANTBLKZ2` 64-block Columnar Zstd Stride Segments)
// =============================================================================

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SealedBytesCache {
    sealed_segment_count: usize,
    sealed_bytes_total: u64,
    first_block_num: u32,
    sealed_data_bytes: u64,
    sealed_zidx_bytes: u64,
}

/// Multi-segment 64-block columnar Zstd (`ANTBLKZ2`) block log backend backed by
/// [`ZstdSegmentStore`].
#[derive(Debug)]
pub struct NativeV2BlockLog {
    dir: PathBuf,
    retained_dir: PathBuf,
    read_only: bool,
    store: ZstdSegmentStore,
    sealed_bytes_cache: Mutex<SealedBytesCache>,
}

impl NativeV2BlockLog {
    /// Opens or creates an `ANTBLKZ2` columnar Zstd block log in `dir`.
    pub fn open(dir: impl AsRef<Path>, config: &BlockLogConfig) -> Result<Self, BlockLogError> {
        Self::open_with_writer_lock(dir.as_ref(), Self::segment_config(config), None)
    }

    fn segment_config(config: &BlockLogConfig) -> ZstdSegmentConfig {
        let mut zcfg = ZstdSegmentConfig::blocks_default();
        zcfg.retained_dir = config.retained_dir.clone();
        zcfg.archive_dir = config.archive_dir.clone();
        zcfg.stride = config.stride;
        zcfg.max_retained_files = config.max_retained_files;
        zcfg.retain_blocks = config.retain_blocks;
        zcfg.frame_blocks = config.frame_blocks;
        zcfg.compression_level = config.compression_level;
        zcfg.read_only = config.read_only;
        zcfg.tail_recovery = config.tail_recovery;
        zcfg.chunk_sync = config.chunk_sync;
        zcfg.page_cache = config.page_cache;
        zcfg
    }

    fn open_with_writer_lock(
        dir: &Path,
        zcfg: ZstdSegmentConfig,
        held_lock: Option<File>,
    ) -> Result<Self, BlockLogError> {
        let dir = dir.to_path_buf();
        let retained_dir = zcfg.resolved_retained_dir(&dir);
        let read_only = zcfg.read_only;

        let store = ZstdSegmentStore::open_with_writer_lock(&dir, zcfg, held_lock)
            .map_err(map_zstd_error)?;
        let initial_stats = store.stats();
        let initial_cache = compute_sealed_bytes_split(
            &retained_dir,
            initial_stats.sealed_segment_count,
            initial_stats.sealed_bytes,
            initial_stats.first_block_num,
            initial_stats.last_block_num,
        );

        Ok(Self {
            dir,
            retained_dir,
            read_only,
            store,
            sealed_bytes_cache: Mutex::new(initial_cache),
        })
    }

    /// Returns `true` if opened strictly read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn sealed_data_and_index_bytes(
        &self,
        sealed_segment_count: usize,
        sealed_bytes_total: u64,
        physical_first_bn: u32,
        last_bn: u32,
    ) -> (u64, u64) {
        if sealed_segment_count == 0 || sealed_bytes_total == 0 {
            return (0, 0);
        }
        let mut cache = self
            .sealed_bytes_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.sealed_segment_count == sealed_segment_count
            && cache.sealed_bytes_total == sealed_bytes_total
            && cache.first_block_num == physical_first_bn
        {
            return (cache.sealed_data_bytes, cache.sealed_zidx_bytes);
        }
        let refreshed = compute_sealed_bytes_split(
            &self.retained_dir,
            sealed_segment_count,
            sealed_bytes_total,
            physical_first_bn,
            last_bn,
        );
        *cache = refreshed;
        (refreshed.sealed_data_bytes, refreshed.sealed_zidx_bytes)
    }
}

fn compute_sealed_bytes_split(
    retained_dir: &Path,
    sealed_segment_count: usize,
    sealed_bytes_total: u64,
    physical_first_bn: u32,
    last_bn: u32,
) -> SealedBytesCache {
    if sealed_segment_count == 0 || sealed_bytes_total == 0 {
        return SealedBytesCache {
            sealed_segment_count,
            sealed_bytes_total,
            first_block_num: physical_first_bn,
            sealed_data_bytes: 0,
            sealed_zidx_bytes: 0,
        };
    }

    let mut data_bytes = 0u64;
    let mut zidx_bytes = 0u64;
    if let Ok(entries) = fs::read_dir(retained_dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some((start, end)) = parse_segment_filename(&name, "blocks", "zblk") {
                if start >= physical_first_bn
                    && end <= last_bn
                    && let Ok(meta) = entry.metadata()
                {
                    data_bytes = data_bytes.saturating_add(meta.len());
                }
            } else if let Some((start, end)) = parse_segment_filename(&name, "blocks", "zidx")
                && start >= physical_first_bn
                && end <= last_bn
                && let Ok(meta) = entry.metadata()
            {
                zidx_bytes = zidx_bytes.saturating_add(meta.len());
            }
        }
    }

    // Preserve the exact invariant `sealed_data_bytes + sealed_zidx_bytes == sealed_bytes_total`.
    let (sealed_data_bytes, sealed_zidx_bytes) =
        if data_bytes.saturating_add(zidx_bytes) == sealed_bytes_total {
            (data_bytes, zidx_bytes)
        } else {
            let clamped_idx = zidx_bytes.min(sealed_bytes_total);
            (sealed_bytes_total.saturating_sub(clamped_idx), clamped_idx)
        };

    SealedBytesCache {
        sealed_segment_count,
        sealed_bytes_total,
        first_block_num: physical_first_bn,
        sealed_data_bytes,
        sealed_zidx_bytes,
    }
}

impl AppendOnlyBackend for NativeV2BlockLog {
    fn pin_block(&self, block_num: u32) -> Result<Option<BlockSource>, BlockLogError> {
        self.store
            .pin_block(block_num)
            .map(|block| block.map(BlockSource::V2))
            .map_err(map_zstd_error)
    }

    fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        self.store.segment_boundary_heights()
    }
}

impl BlockLogBackend for NativeV2BlockLog {
    fn format(&self) -> BlockLogFormat {
        BlockLogFormat::NativeV2
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        let begin = self.store.begin_block();
        (begin > 0).then_some(begin)
    }

    fn last_block_num(&self) -> Option<u32> {
        self.store.last_block_num()
    }

    fn block_count(&self) -> u64 {
        self.store.stats().retained_block_count
    }

    fn stats(&self) -> BlockLogStats {
        let zstats = self.store.stats();
        let (sealed_data_bytes, sealed_zidx_bytes) = self.sealed_data_and_index_bytes(
            zstats.sealed_segment_count,
            zstats.sealed_bytes,
            zstats.first_block_num,
            zstats.last_block_num,
        );
        BlockLogStats {
            first_block_num: zstats.begin_block_num,
            last_block_num: zstats.last_block_num,
            block_count: zstats.retained_block_count,
            log_bytes: sealed_data_bytes
                .saturating_add(zstats.active_zseg_bytes)
                .saturating_add(zstats.tip_wal_bytes),
            index_bytes: sealed_zidx_bytes.saturating_add(zstats.active_zidx_bytes),
            truncated_tail_bytes: zstats.truncated_tail_bytes,
        }
    }

    fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        if self.read_only {
            return Err(BlockLogError::Corrupt(
                "NativeV2BlockLog is opened read-only".into(),
            ));
        }
        if block_num == 0 {
            return Err(BlockLogError::Corrupt(
                "block_num must be >= 1 in BlockLog".into(),
            ));
        }
        if raw_signed_block.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(BlockLogError::Corrupt(format!(
                "block payload {} bytes exceeds {} byte ceiling",
                raw_signed_block.len(),
                MAX_RECORD_PAYLOAD_BYTES
            )));
        }
        self.store
            .append_block(block_num, block_id, raw_signed_block, sync)
            .map_err(map_zstd_error)
    }

    fn sync_all(&self) -> Result<(), BlockLogError> {
        self.store.sync_all().map_err(map_zstd_error)
    }

    fn flush_pending_chunks(&mut self) -> Result<usize, BlockLogError> {
        self.store
            .flush_irreversible(u32::MAX)
            .map_err(map_zstd_error)
    }

    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        self.store.fsync_count()
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>, BlockLogError> {
        self.store.get_block_id(block_num).map_err(map_zstd_error)
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.store
            .get_raw_block_by_num(block_num)
            .map_err(map_zstd_error)
    }

    fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.store
            .get_raw_block_by_id(*block_id)
            .map_err(map_zstd_error)
    }
}

// =============================================================================
// Backend 3: Drop-In Spring (`AntelopeIO/spring` v1/v2/v3 + Pruned RO + Stride)
// =============================================================================

/// Drop-in `AntelopeIO/spring` `blocks.log`/`blocks.index` backend wrapping [`SpringBlockLog`].
#[derive(Debug)]
pub struct SpringBlockLogBackend {
    inner: SpringBlockLog,
}

impl SpringBlockLogBackend {
    /// Opens or creates a Spring `blocks/` directory according to `config`.
    pub fn open(dir: impl AsRef<Path>, config: &BlockLogConfig) -> Result<Self, BlockLogError> {
        let mut scfg = SpringBlockLogConfig::new(dir.as_ref());
        if let Some(ref ret) = config.retained_dir {
            scfg.retained_dir = ret.clone();
        }
        scfg.archive_dir = config.archive_dir.clone();
        scfg.stride = config.stride;
        scfg.max_retained_files = config.max_retained_files;
        scfg.chain_id = config.chain_id;
        scfg.genesis_bytes = config.genesis_bytes.clone();
        scfg.tail_recovery = config.tail_recovery;
        scfg.page_cache = config.page_cache;

        let inner = if config.read_only {
            SpringBlockLog::open_ro(scfg)?
        } else {
            SpringBlockLog::open_rw(scfg)?
        };
        Ok(Self { inner })
    }

    /// Returns a reference to the underlying [`SpringBlockLog`].
    #[must_use]
    pub const fn inner(&self) -> &SpringBlockLog {
        &self.inner
    }
}

impl AppendOnlyBackend for SpringBlockLogBackend {
    fn pin_block(&self, block_num: u32) -> Result<Option<BlockSource>, BlockLogError> {
        Ok(self.inner.pin_block(block_num)?.map(BlockSource::Spring))
    }

    fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        self.inner.segment_boundary_heights()
    }
}

impl BlockLogBackend for SpringBlockLogBackend {
    fn format(&self) -> BlockLogFormat {
        BlockLogFormat::Spring
    }

    fn dir(&self) -> &Path {
        self.inner.dir()
    }

    fn first_block_num(&self) -> Option<u32> {
        self.inner.first_block_num()
    }

    fn last_block_num(&self) -> Option<u32> {
        self.inner.last_block_num()
    }

    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn stats(&self) -> BlockLogStats {
        self.inner.stats()
    }

    fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        self.inner
            .append_raw_with_sync(block_num, block_id, raw_signed_block, sync)
    }

    fn sync_all(&self) -> Result<(), BlockLogError> {
        self.inner.sync_all()
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>, BlockLogError> {
        self.inner.get_block_id_by_num(block_num)
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.inner.get_raw_block_by_num(block_num)
    }

    fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.inner.get_raw_block_by_id(block_id)
    }
}

// =============================================================================
// Backend 4: Hybrid (Strictly RO Spring `<= cutoff` + RW NativeV2 `> cutoff`)
// =============================================================================

/// Zero-copy hybrid block log reading historical blocks `<= cutoff_block` from an existing Spring
/// `blocks/` directory (mounted strictly read-only) and writing all new blocks `> cutoff_block`
/// into `NativeV2` 64-block columnar Zstd stride segments.
#[derive(Debug)]
pub struct HybridBlockLog {
    dir: PathBuf,
    spring: SpringBlockLog,
    native: NativeV2BlockLog,
    manifest: HybridCutoffManifest,
    cutoff_block: u32,
    cutoff_block_id: Checksum256,
}

impl HybridBlockLog {
    /// Opens an existing `Hybrid` directory (validating `hybrid_cutoff.toml`) or initializes a new
    /// one against an existing Spring `blocks/` directory specified in `config.spring_dir`.
    pub fn open(
        dir: impl AsRef<Path>,
        config: &BlockLogConfig,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, BlockLogError> {
        let dir = dir.as_ref().to_path_buf();
        let cutoff_path = dir.join(HYBRID_CUTOFF_FILENAME);

        if cutoff_path.is_file() {
            Self::open_existing(dir, &cutoff_path, config, auto_adopt_frame_blocks)
        } else {
            Self::initialize_new(dir, &cutoff_path, config)
        }
    }

    fn open_existing(
        dir: PathBuf,
        cutoff_path: &Path,
        config: &BlockLogConfig,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, BlockLogError> {
        let text = fs::read_to_string(cutoff_path)?;
        let manifest: HybridCutoffManifest = toml::from_str(&text).map_err(|e| {
            BlockLogError::Corrupt(format!(
                "invalid {} in {}: {e}",
                HYBRID_CUTOFF_FILENAME,
                dir.display()
            ))
        })?;

        if manifest.version != HYBRID_CUTOFF_VERSION {
            return Err(BlockLogError::Corrupt(format!(
                "unsupported {} version {} (expected {HYBRID_CUTOFF_VERSION})",
                HYBRID_CUTOFF_FILENAME, manifest.version
            )));
        }
        if manifest.cutoff_block == 0 {
            return Err(BlockLogError::Corrupt(format!(
                "{} has invalid cutoff_block = 0",
                HYBRID_CUTOFF_FILENAME
            )));
        }
        let manifest_chain_id = parse_hex_checksum(&manifest.chain_id, "chain_id")?;
        let cutoff_block_id = parse_hex_checksum(&manifest.cutoff_block_id, "cutoff_block_id")?;
        if block_num_from_id(&cutoff_block_id) != manifest.cutoff_block {
            return Err(BlockLogError::Corrupt(format!(
                "{} cutoff_block_id height {} disagrees with cutoff_block {}",
                HYBRID_CUTOFF_FILENAME,
                block_num_from_id(&cutoff_block_id),
                manifest.cutoff_block
            )));
        }
        if let Some(cfg_cid) = config.chain_id
            && manifest_chain_id != Checksum256::ZERO
            && cfg_cid != manifest_chain_id
        {
            return Err(BlockLogError::IdentityMismatch(format!(
                "Hybrid chain_id mismatch: config {cfg_cid}, {} records {manifest_chain_id}",
                HYBRID_CUTOFF_FILENAME
            )));
        }
        if let Some(cfg_cutoff) = config.hybrid_cutoff_block
            && cfg_cutoff != manifest.cutoff_block
        {
            return Err(BlockLogError::Corrupt(format!(
                "Hybrid cutoff_block mismatch: config {cfg_cutoff}, {} records {}",
                HYBRID_CUTOFF_FILENAME, manifest.cutoff_block
            )));
        }

        let manifest_spring_dir = resolve_manifest_path(&dir, &manifest.spring_dir);
        if let Some(ref cfg_spring_dir) = config.spring_dir
            && !cfg_spring_dir.as_os_str().is_empty()
            && !paths_refer_to_same_location(&manifest_spring_dir, cfg_spring_dir)
        {
            return Err(BlockLogError::Corrupt(format!(
                "Hybrid spring_dir mismatch: config '{}', {} records '{}'",
                cfg_spring_dir.display(),
                HYBRID_CUTOFF_FILENAME,
                manifest_spring_dir.display()
            )));
        }
        if paths_refer_to_same_location(&dir, &manifest_spring_dir) {
            return Err(BlockLogError::Corrupt(
                "Hybrid dir and spring_dir must be distinct directories".into(),
            ));
        }

        let man_spring_retained_resolved = resolve_catalog_dir(
            &manifest_spring_dir,
            Path::new(manifest.spring_retained_dir.as_deref().unwrap_or("")),
        );
        if let Some(cfg_ret) = config
            .spring_retained_dir
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
        {
            let cfg_resolved = resolve_catalog_dir(&manifest_spring_dir, cfg_ret);
            if !paths_refer_to_same_location(&cfg_resolved, &man_spring_retained_resolved) {
                return Err(BlockLogError::Corrupt(format!(
                    "Hybrid spring_retained_dir mismatch: config '{}', {} records '{}'",
                    cfg_resolved.display(),
                    HYBRID_CUTOFF_FILENAME,
                    man_spring_retained_resolved.display()
                )));
            }
        }
        let effective_spring_retained = manifest
            .spring_retained_dir
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let mut scfg = SpringBlockLogConfig::new(&manifest_spring_dir);
        if let Some(ref ret) = effective_spring_retained {
            scfg.retained_dir = ret.clone();
        }
        scfg.chain_id = config
            .chain_id
            .or((manifest_chain_id != Checksum256::ZERO).then_some(manifest_chain_id));
        let spring = SpringBlockLog::open_ro(scfg)?;

        // Verify the RO Spring directory still holds the exact pinned cutoff block & ID.
        let observed_cutoff_id = spring.get_block_id_by_num(manifest.cutoff_block)?;
        match observed_cutoff_id {
            Some(actual) if actual == cutoff_block_id => {}
            Some(actual) => {
                return Err(BlockLogError::BlockIdMismatch {
                    expected: cutoff_block_id,
                    actual,
                });
            }
            None => {
                return Err(BlockLogError::Corrupt(format!(
                    "Hybrid RO Spring directory '{}' is missing pinned cutoff block #{}",
                    manifest_spring_dir.display(),
                    manifest.cutoff_block
                )));
            }
        }

        let mut native_cfg = config.clone();
        native_cfg.format = BlockLogFormat::NativeV2;
        match (
            config.retained_dir.as_deref(),
            manifest.native_retained_dir.as_deref(),
        ) {
            (Some(cfg_ret), Some(man_ret)) if !cfg_ret.as_os_str().is_empty() => {
                if cfg_ret != Path::new(man_ret) {
                    return Err(BlockLogError::Corrupt(format!(
                        "Hybrid retained_dir mismatch: config '{}', {} records '{}'",
                        cfg_ret.display(),
                        HYBRID_CUTOFF_FILENAME,
                        man_ret
                    )));
                }
            }
            (None, Some(man_ret)) if !man_ret.is_empty() => {
                native_cfg.retained_dir = Some(PathBuf::from(man_ret));
            }
            (Some(cfg_ret), Some(man_ret))
                if cfg_ret.as_os_str().is_empty() && !man_ret.is_empty() =>
            {
                native_cfg.retained_dir = Some(PathBuf::from(man_ret));
            }
            _ => {}
        }
        if auto_adopt_frame_blocks
            && let Some(fb) = detect_zstd_frame_blocks(&dir, native_cfg.retained_dir.as_deref())?
        {
            native_cfg.frame_blocks = fb;
        }

        let native = NativeV2BlockLog::open(&dir, &native_cfg)?;

        // Verify NativeV2 blocks sit strictly above `cutoff_block` (and contiguous when retention
        // is unlimited).
        if let Some(native_first) = native.first_block_num() {
            let expected_first = manifest.cutoff_block.saturating_add(1);
            if native_first <= manifest.cutoff_block {
                return Err(BlockLogError::Corrupt(format!(
                    "Hybrid NativeV2 starts at block #{native_first}, overlapping RO Spring cutoff #{}",
                    manifest.cutoff_block
                )));
            }
            let has_retention_eviction = native_cfg.max_retained_files.is_some()
                || native_cfg.retain_blocks.is_some_and(|r| r > 0);
            if !has_retention_eviction && native_first != expected_first {
                return Err(BlockLogError::Corrupt(format!(
                    "Hybrid gap between RO Spring cutoff #{} and NativeV2 first block #{native_first}",
                    manifest.cutoff_block
                )));
            }
        }

        let cutoff_block = manifest.cutoff_block;
        Ok(Self {
            dir,
            spring,
            native,
            manifest,
            cutoff_block,
            cutoff_block_id,
        })
    }

    fn initialize_new(
        dir: PathBuf,
        cutoff_path: &Path,
        config: &BlockLogConfig,
    ) -> Result<Self, BlockLogError> {
        if config.read_only {
            return Err(BlockLogError::Corrupt(format!(
                "Hybrid mode requires existing {} in read-only mode",
                HYBRID_CUTOFF_FILENAME
            )));
        }
        let spring_dir = config
            .spring_dir
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                BlockLogError::Corrupt(
                    "Hybrid mode requires spring_dir to be configured on initial mount".into(),
                )
            })?
            .clone();

        if !spring_dir.exists() {
            return Err(BlockLogError::Corrupt(format!(
                "Hybrid spring_dir '{}' does not exist",
                spring_dir.display()
            )));
        }
        if paths_refer_to_same_location(&dir, &spring_dir) {
            return Err(BlockLogError::Corrupt(
                "Hybrid dir and spring_dir must be distinct directories".into(),
            ));
        }

        let mut scfg = SpringBlockLogConfig::new(&spring_dir);
        if let Some(ref ret) = config.spring_retained_dir
            && !ret.as_os_str().is_empty()
        {
            scfg.retained_dir = ret.clone();
        }
        scfg.chain_id = config.chain_id;
        let spring = SpringBlockLog::open_ro(scfg)?;

        let (Some(spring_first), Some(spring_last)) =
            (spring.first_block_num(), spring.last_block_num())
        else {
            return Err(BlockLogError::Corrupt(format!(
                "Hybrid spring_dir '{}' contains no blocks",
                spring_dir.display()
            )));
        };

        let cutoff_block = match config.hybrid_cutoff_block {
            Some(req) => {
                if req < spring_first || req > spring_last {
                    return Err(BlockLogError::Corrupt(format!(
                        "Hybrid cutoff_block #{req} is outside RO Spring range #{spring_first}..=#{spring_last}"
                    )));
                }
                req
            }
            None => spring_last,
        };

        let cutoff_block_id = spring.get_block_id_by_num(cutoff_block)?.ok_or_else(|| {
            BlockLogError::Corrupt(format!(
                "Hybrid spring_dir '{}' missing cutoff block #{cutoff_block}",
                spring_dir.display()
            ))
        })?;
        let effective_chain_id = spring
            .chain_id()
            .or(config.chain_id)
            .unwrap_or(Checksum256::ZERO);

        let zcfg = NativeV2BlockLog::segment_config(config);
        zcfg.validate().map_err(map_zstd_error)?;

        let persisted_spring_dir = if spring_dir.is_absolute() {
            spring_dir.to_string_lossy().into_owned()
        } else {
            fs::canonicalize(&spring_dir)
                .unwrap_or(spring_dir)
                .to_string_lossy()
                .into_owned()
        };

        let manifest = HybridCutoffManifest {
            version: HYBRID_CUTOFF_VERSION,
            chain_id: hex::encode(effective_chain_id.as_bytes()),
            cutoff_block,
            cutoff_block_id: hex::encode(cutoff_block_id.as_bytes()),
            spring_dir: persisted_spring_dir,
            spring_retained_dir: config
                .spring_retained_dir
                .as_ref()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_string_lossy().into_owned()),
            native_retained_dir: config
                .retained_dir
                .as_ref()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_string_lossy().into_owned()),
        };

        // Hold one writer lock across format detection, durable manifest publication
        // and native WAL creation. A crash at any boundary leaves an identifiable store.
        fs::create_dir_all(&dir)?;
        let lock = crate::zstd_segment::acquire_dir_lock(&dir).map_err(map_zstd_error)?;
        if cutoff_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "hybrid store was initialized concurrently; reopen it",
            )
            .into());
        }
        // Reject silently converting a pre-existing NativeV2 directory into Hybrid.
        if has_native_v2_files(&dir, config.retained_dir.as_deref())? {
            return Err(BlockLogError::Corrupt(format!(
                "directory '{}' already contains standalone NativeV2 files without {}",
                dir.display(),
                HYBRID_CUTOFF_FILENAME
            )));
        }

        write_hybrid_manifest_atomic(&dir, cutoff_path, &manifest)?;
        let native = NativeV2BlockLog::open_with_writer_lock(&dir, zcfg, Some(lock))?;

        Ok(Self {
            dir,
            spring,
            native,
            manifest,
            cutoff_block,
            cutoff_block_id,
        })
    }

    /// Returns the inclusive highest block number served from the read-only Spring directory.
    #[must_use]
    pub const fn cutoff_block(&self) -> u32 {
        self.cutoff_block
    }

    /// Returns the pinned canonical block ID at [`Self::cutoff_block`].
    #[must_use]
    pub const fn cutoff_block_id(&self) -> Checksum256 {
        self.cutoff_block_id
    }

    /// Returns the persisted [`HybridCutoffManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &HybridCutoffManifest {
        &self.manifest
    }

    fn spring_visible_block_count(&self) -> u64 {
        match self.spring.first_block_num() {
            Some(sf) if sf <= self.cutoff_block => u64::from(self.cutoff_block - sf) + 1,
            _ => 0,
        }
    }
}

impl AppendOnlyBackend for HybridBlockLog {
    fn pin_block(&self, block_num: u32) -> Result<Option<BlockSource>, BlockLogError> {
        if block_num <= self.cutoff_block {
            Ok(self.spring.pin_block(block_num)?.map(BlockSource::Spring))
        } else {
            self.native.pin_block(block_num)
        }
    }

    fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = self
            .spring
            .segment_boundary_heights()
            .into_iter()
            .filter(|&(_, next)| next <= self.cutoff_block)
            .collect();
        if self.native.first_block_num() == Some(self.cutoff_block.saturating_add(1)) {
            out.push((self.cutoff_block, self.cutoff_block.saturating_add(1)));
        }
        out.extend(self.native.segment_boundary_heights());
        out
    }
}

impl BlockLogBackend for HybridBlockLog {
    fn format(&self) -> BlockLogFormat {
        BlockLogFormat::Hybrid
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        self.spring
            .first_block_num()
            .filter(|&sf| sf <= self.cutoff_block)
            .or_else(|| self.native.first_block_num())
    }

    fn last_block_num(&self) -> Option<u32> {
        self.native.last_block_num().or(Some(self.cutoff_block))
    }

    fn block_count(&self) -> u64 {
        self.spring_visible_block_count()
            .saturating_add(self.native.block_count())
    }

    fn stats(&self) -> BlockLogStats {
        let s = self.spring.stats();
        let n = self.native.stats();
        BlockLogStats {
            first_block_num: self.first_block_num().unwrap_or(0),
            last_block_num: self.last_block_num().unwrap_or(0),
            block_count: self.block_count(),
            log_bytes: s.log_bytes.saturating_add(n.log_bytes),
            index_bytes: s.index_bytes.saturating_add(n.index_bytes),
            truncated_tail_bytes: n.truncated_tail_bytes,
        }
    }

    fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        if self.native.is_read_only() {
            return Err(BlockLogError::Corrupt(
                "HybridBlockLog is opened read-only".into(),
            ));
        }
        if block_num == 0 {
            return Err(BlockLogError::Corrupt(
                "block_num must be >= 1 in BlockLog".into(),
            ));
        }
        let expected = match self.native.last_block_num() {
            Some(last) => last
                .checked_add(1)
                .ok_or_else(|| BlockLogError::Corrupt("block_num overflow".into()))?,
            None => self
                .cutoff_block
                .checked_add(1)
                .ok_or_else(|| BlockLogError::Corrupt("block_num overflow".into()))?,
        };
        if block_num != expected {
            return Err(BlockLogError::NonContiguous {
                expected,
                actual: block_num,
            });
        }
        self.native
            .append_raw_with_sync(block_num, block_id, raw_signed_block, sync)
    }

    fn sync_all(&self) -> Result<(), BlockLogError> {
        self.native.sync_all()
    }

    fn flush_pending_chunks(&mut self) -> Result<usize, BlockLogError> {
        self.native.flush_pending_chunks()
    }

    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        self.native.fsync_count()
    }

    fn get_block_id_by_num(&self, block_num: u32) -> Result<Option<Checksum256>, BlockLogError> {
        if block_num == 0 {
            return Ok(None);
        }
        if block_num <= self.cutoff_block {
            self.spring.get_block_id_by_num(block_num)
        } else {
            self.native.get_block_id_by_num(block_num)
        }
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        if block_num == 0 {
            return Ok(None);
        }
        if block_num <= self.cutoff_block {
            self.spring.get_raw_block_by_num(block_num)
        } else {
            self.native.get_raw_block_by_num(block_num)
        }
    }

    fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        let block_num = block_num_from_id(block_id);
        if block_num == 0 {
            return Ok(None);
        }
        if block_num <= self.cutoff_block {
            self.spring.get_raw_block_by_id(block_id)
        } else {
            self.native.get_raw_block_by_id(block_id)
        }
    }
}

fn write_hybrid_manifest_atomic(
    dir: &Path,
    cutoff_path: &Path,
    manifest: &HybridCutoffManifest,
) -> Result<(), BlockLogError> {
    let encoded = toml::to_string_pretty(manifest).map_err(|e| {
        BlockLogError::Corrupt(format!("failed serializing {HYBRID_CUTOFF_FILENAME}: {e}"))
    })?;
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(
        ".{HYBRID_CUTOFF_FILENAME}.tmp.{}.{seq}",
        std::process::id()
    ));

    let write_res = (|| -> Result<(), BlockLogError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(encoded.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, cutoff_path)?;
        sync_dir(dir)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

// =============================================================================
// Unified Zero-RAM `BlockLog` Facade
// =============================================================================

/// Outcome of a strictly read-only persisted-identity check on a `BlockLog` directory via
/// [`BlockLog::verify_identity_read_only`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockLogIdentityCheckOutcome {
    /// Directory already carried a valid `block_identity.bin` matching `expected`.
    Matched,
    /// Directory is empty / contains no block log artifacts yet; eligible to stamp on writable open.
    UnstampedEmpty,
    /// Directory holds an unstamped pre-Step-3 Spring (`beta.2`) block log that passed all
    /// Spring-only and manifest/preamble consistency checks; eligible to stamp on writable open.
    UnstampedSpringMigratable,
}

/// Unified crash-safe indexed append-only signed-block log supporting `NativeV1` (`ANTBLKLG`),
/// `NativeV2` (64-block columnar Zstd `ANTBLKZ2`), drop-in `Spring` (v1/v2/v3 + pruned RO +
/// stride), and zero-copy `Hybrid` storage with zero-RAM `O(1)` `block_id` lookups.
#[derive(Debug)]
pub struct BlockLog {
    backend: Box<dyn AppendOnlyBackend>,
    /// Verified or stamped canonical persisted identity (`block_identity.bin`).
    persisted_identity: Option<PersistedIdentity>,
}

impl BlockLog {
    /// Opens an existing block log directory (auto-detecting `Hybrid`, `NativeV2`, `Spring`, or
    /// legacy `NativeV1`) or creates a new legacy `NativeV1` (`ANTBLKLG`) log when `dir` is empty.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        Self::open_internal(
            dir.as_ref(),
            BlockLogConfig::default(),
            BlockLogFormat::NativeV1,
            false,
            true,
        )
    }

    /// Opens or creates a [`BlockLog`] using explicit [`BlockLogConfig`] settings.
    ///
    /// - When `config.format == BlockLogFormat::Auto`, auto-detects any existing on-disk format
    ///   (`Hybrid` -> `NativeV2` -> `NativeV1` -> `Spring`) and creates [`BlockLogFormat::NativeV2`]
    ///   on a fresh empty directory.
    /// - When `config.format` is explicit, fails fast if the directory already contains files
    ///   belonging to a different format.
    pub fn open_with_config(
        dir: impl AsRef<Path>,
        config: BlockLogConfig,
    ) -> Result<Self, BlockLogError> {
        Self::open_internal(dir.as_ref(), config, BlockLogFormat::NativeV2, false, true)
    }

    /// Internal opener allowing callers that already completed read-only segment-boundary
    /// verification or finalized-state anchor binding to avoid redundant boundary scans and emit
    /// accurate bound-vs-unbound migration warnings.
    pub(crate) fn open_with_config_and_options(
        dir: impl AsRef<Path>,
        config: BlockLogConfig,
        state_anchor_bound: bool,
        verify_boundaries: bool,
    ) -> Result<Self, BlockLogError> {
        Self::open_internal(
            dir.as_ref(),
            config,
            BlockLogFormat::NativeV2,
            state_anchor_bound,
            verify_boundaries,
        )
    }

    /// Strictly read-only inspection of `block_identity.bin` inside `dir`.
    ///
    /// Returns `Ok(None)` if `block_identity.bin` does not exist; fails closed with
    /// [`BlockLogError::Corrupt`] on truncation, bad magic/version, CRC-32 mismatch, trailing
    /// bytes, or invalid fields. Never creates directories or writes any file.
    pub fn read_persisted_identity(
        dir: impl AsRef<Path>,
    ) -> Result<Option<PersistedIdentity>, BlockLogError> {
        read_block_identity_file(dir.as_ref())
    }

    /// Strictly read-only inspection returning any non-zero `chain_id` recorded in `dir` across
    /// `block_identity.bin`, `hybrid_cutoff.toml` (and its RO Spring source), and Spring
    /// `blocks.log` / rotated segment preambles.
    ///
    /// Fails closed on corrupt files or conflicting chain IDs. Never writes.
    pub fn inspect_existing_chain_id_read_only(
        dir: impl AsRef<Path>,
        retained_dir: Option<&Path>,
    ) -> Result<Option<Checksum256>, BlockLogError> {
        let dir = dir.as_ref();
        if !dir.is_dir() {
            return Ok(None);
        }
        let persisted = read_block_identity_file(dir)?;
        let embedded = inspect_block_log_embedded_chain_id_ro(dir, retained_dir)?;
        if let (Some(id), Some(emb)) = (&persisted, embedded)
            && !emb.is_zero()
            && id.chain_id != emb
        {
            return Err(BlockLogError::IdentityMismatch(format!(
                "block log at {} has conflicting chain_id values ({} records {}, embedded manifest/preamble records {emb})",
                dir.display(),
                BLOCK_IDENTITY_FILENAME,
                id.chain_id
            )));
        }
        Ok(persisted.map(|id| id.chain_id).or(embedded))
    }

    /// Strictly read-only verification of a `BlockLog` directory against `expected` without ever
    /// writing `block_identity.bin`, cleaning temp files, acquiring locks, or creating files.
    pub fn verify_identity_read_only(
        dir: impl AsRef<Path>,
        expected: &PersistedIdentity,
        retained_dir: Option<&Path>,
    ) -> Result<BlockLogIdentityCheckOutcome, BlockLogError> {
        verify_block_log_identity_read_only_inner(dir.as_ref(), expected, retained_dir, true)
    }

    /// Strictly read-only metadata verification (`block_identity.bin`, Hybrid RO Spring source,
    /// Spring-only migration rule, and Spring/Hybrid embedded `chain_id`) without opening every
    /// rotated segment to scan boundary frames. Callers that subsequently open the log run
    /// boundary linkage once on the opened handle.
    pub(crate) fn verify_identity_metadata_read_only(
        dir: impl AsRef<Path>,
        expected: &PersistedIdentity,
        retained_dir: Option<&Path>,
    ) -> Result<BlockLogIdentityCheckOutcome, BlockLogError> {
        verify_block_log_identity_read_only_inner(dir.as_ref(), expected, retained_dir, false)
    }

    /// Verifies cryptographic `header.previous == prev_block_id` continuity across every visible
    /// segment boundary on an already-opened [`BlockLog`].
    pub(crate) fn verify_segment_boundaries(
        &self,
        strict_header_check: bool,
    ) -> Result<(), BlockLogError> {
        verify_segment_boundary_linkage(self.backend.as_ref(), strict_header_check)
    }

    /// Atomically writes `block_identity.bin` inside `dir` (temp file inside `dir`, `sync_all`,
    /// atomic rename, Unix parent-dir `sync_all`). Never writes to OS temp dirs or outside `dir`.
    pub(crate) fn write_persisted_identity_atomic(
        dir: &Path,
        identity: &PersistedIdentity,
    ) -> Result<(), BlockLogError> {
        cleanup_stale_block_identity_tmp_files(dir);
        write_block_identity_atomic(dir, identity)
    }

    /// Returns the verified or stamped canonical [`PersistedIdentity`] for this log, if any.
    #[must_use]
    pub fn persisted_identity(&self) -> Option<&PersistedIdentity> {
        self.persisted_identity.as_ref()
    }

    fn open_internal(
        dir: &Path,
        mut config: BlockLogConfig,
        empty_default: BlockLogFormat,
        state_anchor_bound: bool,
        verify_boundaries: bool,
    ) -> Result<Self, BlockLogError> {
        // Verify persisted identity metadata strictly BEFORE opening or creating any format files
        // so mismatched, corrupt, or non-Spring-migrated directories fail closed untouched.
        // Segment-boundary linkage runs ONCE on the opened backend below (before stamping) so we
        // never open the directory twice or double-scan rotated segments.
        let (identity_plan, active_identity) = if let Some(ref expected) = config.expected_identity
        {
            expected.validate().map_err(|e| {
                BlockLogError::IdentityMismatch(format!("invalid expected block log identity: {e}"))
            })?;
            if let Some(cfg_cid) = config.chain_id
                && !cfg_cid.is_zero()
                && cfg_cid != expected.chain_id
            {
                return Err(BlockLogError::IdentityMismatch(format!(
                    "configured block log chain_id {cfg_cid} conflicts with expected_identity chain_id {}",
                    expected.chain_id
                )));
            }
            config.chain_id = Some(expected.chain_id);
            let had_embedded_chain_id =
                inspect_block_log_embedded_chain_id_ro(dir, config.retained_dir.as_deref())?
                    .is_some();
            let outcome = Self::verify_identity_metadata_read_only(
                dir,
                expected,
                config.retained_dir.as_deref(),
            )?;
            // Also verify configured Hybrid RO Spring source (strictly read-only; NEVER stamp it).
            if let Some(ref spring_dir) = config.spring_dir
                && !spring_dir.as_os_str().is_empty()
                && spring_dir.is_dir()
            {
                verify_hybrid_spring_source_identity_ro(
                    spring_dir,
                    config.spring_retained_dir.as_deref(),
                    expected,
                )?;
            }
            (
                Some((expected.clone(), outcome, had_embedded_chain_id)),
                Some(expected.clone()),
            )
        } else {
            let existing = Self::read_persisted_identity(dir)?;
            if let (Some(found), Some(cfg_cid)) = (&existing, config.chain_id)
                && !cfg_cid.is_zero()
                && found.chain_id != cfg_cid
            {
                return Err(BlockLogError::IdentityMismatch(format!(
                    "block log at {} belongs to chain_id {}, refusing to open against configured chain_id {cfg_cid}",
                    dir.display(),
                    found.chain_id
                )));
            }
            (None, existing)
        };

        let auto_mode = config.format == BlockLogFormat::Auto;
        let detected = detect_on_disk_format(dir, config.retained_dir.as_deref())?;
        let effective = match (config.format, detected) {
            (BlockLogFormat::Auto, Some(found)) => found,
            (BlockLogFormat::Auto, None) => empty_default,
            (requested, Some(found)) if found != requested => {
                return Err(BlockLogError::Corrupt(format!(
                    "block log format mismatch in '{}': configured {requested:?}, but found {found:?} on disk",
                    dir.display()
                )));
            }
            (requested, _) => requested,
        };

        if effective != BlockLogFormat::Hybrid {
            if config
                .spring_dir
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty())
            {
                return Err(BlockLogError::Corrupt(format!(
                    "spring_dir is only valid with BlockLogFormat::Hybrid (resolved format: {effective:?})"
                )));
            }
            if config
                .spring_retained_dir
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty())
            {
                return Err(BlockLogError::Corrupt(format!(
                    "spring_retained_dir is only valid with BlockLogFormat::Hybrid (resolved format: {effective:?})"
                )));
            }
            if config.hybrid_cutoff_block.is_some() {
                return Err(BlockLogError::Corrupt(format!(
                    "hybrid_cutoff_block is only valid with BlockLogFormat::Hybrid (resolved format: {effective:?})"
                )));
            }
        }

        let backend: Box<dyn AppendOnlyBackend> = match effective {
            BlockLogFormat::Auto => unreachable!("resolved above"),
            BlockLogFormat::NativeV1 => {
                let inner = if config.read_only {
                    NativeV1BlockLog::open_read_only(dir)?
                } else {
                    NativeV1BlockLog::open_with_recovery(dir, config.tail_recovery)?
                };
                Box::new(inner)
            }
            BlockLogFormat::NativeV2 => {
                if auto_mode
                    && let Some(fb) = detect_zstd_frame_blocks(dir, config.retained_dir.as_deref())?
                {
                    config.frame_blocks = fb;
                }
                Box::new(NativeV2BlockLog::open(dir, &config)?)
            }
            BlockLogFormat::Spring => Box::new(SpringBlockLogBackend::open(dir, &config)?),
            BlockLogFormat::Hybrid => Box::new(HybridBlockLog::open(dir, &config, auto_mode)?),
        };

        // Verify cryptographic hash-chain continuity across every retained/active/Hybrid segment
        // boundary BEFORE stamping `block_identity.bin`. When an unstamped log is about to be
        // stamped, require decodable block headers matching their indexed block_id (failing closed
        // with `Corrupt` rather than silently stamping over corrupt boundary payloads).
        let strict_header_check = !config.read_only
            && matches!(
                identity_plan,
                Some((
                    _,
                    BlockLogIdentityCheckOutcome::UnstampedSpringMigratable,
                    _
                ))
            );
        if verify_boundaries {
            verify_segment_boundary_linkage(backend.as_ref(), strict_header_check)?;
        }

        if !config.read_only
            && let Some((expected, outcome, had_embedded_chain_id)) = identity_plan
            && matches!(
                outcome,
                BlockLogIdentityCheckOutcome::UnstampedEmpty
                    | BlockLogIdentityCheckOutcome::UnstampedSpringMigratable
            )
        {
            if outcome == BlockLogIdentityCheckOutcome::UnstampedSpringMigratable
                && !had_embedded_chain_id
            {
                if state_anchor_bound {
                    tracing::warn!(
                        dir = %dir.display(),
                        format = ?backend.format(),
                        chain_id = %expected.chain_id,
                        binding = "bound_to_finalized_state",
                        "stamping unstamped non-empty Spring BlockLog (no pre-existing Spring/Hybrid chain_id; bound to co-located finalized state by block ID)"
                    );
                } else {
                    tracing::warn!(
                        dir = %dir.display(),
                        format = ?backend.format(),
                        chain_id = %expected.chain_id,
                        binding = "unbound",
                        "stamping unstamped non-empty Spring BlockLog UNBOUND (no pre-existing Spring/Hybrid chain_id and no overlapping/adjacent finalized state block ID available); identity bound solely from configured chain_id"
                    );
                }
            }
            cleanup_stale_block_identity_tmp_files(dir);
            write_block_identity_atomic(dir, &expected)?;
        }

        Ok(Self {
            backend,
            persisted_identity: active_identity,
        })
    }

    /// Returns the active concrete storage backend format (`NativeV1`, `NativeV2`, `Spring`, or
    /// `Hybrid`).
    #[must_use]
    pub fn format(&self) -> BlockLogFormat {
        self.backend.format()
    }

    /// Returns the directory managed by this block log.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.backend.dir()
    }

    /// Returns the first block number stored in this log, or `None` if empty.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        self.backend.first_block_num()
    }

    /// Returns the highest block number stored in this log, or `None` if empty.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        self.backend.last_block_num()
    }

    pub(crate) fn pin_block(&self, block_num: u32) -> Result<Option<PinnedBlock>, BlockLogError> {
        if block_num == 0 {
            return Ok(None);
        }
        Ok(self
            .backend
            .pin_block(block_num)?
            .map(|source| PinnedBlock { block_num, source }))
    }

    /// Returns the number of blocks currently stored in this log.
    #[must_use]
    pub fn block_count(&self) -> u64 {
        self.backend.block_count()
    }

    /// Returns aggregated file sizes across all segments, block range, and any tail truncation
    /// count observed on open.
    #[must_use]
    pub fn stats(&self) -> BlockLogStats {
        self.backend.stats()
    }

    /// Appends a raw `fc::raw`-encoded signed block with explicit `(block_num, block_id)`,
    /// durably `fsync`ing both log and index files.
    pub fn append_raw(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
    ) -> Result<(), BlockLogError> {
        self.append_raw_with_sync(block_num, block_id, raw_signed_block, true)
    }

    /// Appends a raw `fc::raw`-encoded signed block, optionally skipping per-block `sync_data()`
    /// so callers can coalesce filesystem flushes with periodic durable checkpoints + shutdown.
    pub fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        self.backend
            .append_raw_with_sync(block_num, block_id, raw_signed_block, sync)
    }

    /// Durably flushes active log and index files to disk.
    pub fn sync_all(&self) -> Result<(), BlockLogError> {
        self.backend.sync_all()
    }

    /// Returns `true` if startup rebuilt or healed an index file.
    #[must_use]
    pub(crate) fn rebuilt_index(&self) -> bool {
        self.backend.rebuilt_index()
    }

    /// Flushes any batched pending chunks from `tip.wal` into committed columnar chunks
    /// (`NativeV2`/`Hybrid` in [`ZstdChunkSyncMode::Batched`]; returns `Ok(0)` otherwise).
    pub fn flush_pending_chunks(&mut self) -> Result<usize, BlockLogError> {
        self.backend.flush_pending_chunks()
    }

    /// Test-only counter of `fsync` calls performed by the backing store.
    #[cfg(test)]
    #[must_use]
    pub fn fsync_count(&self) -> u64 {
        self.backend.fsync_count()
    }

    /// Decodes a raw `fc::raw`-encoded [`SignedBlock`] to extract `(block_num, block_id)` and
    /// appends it durably to the log.
    pub fn append_signed_block(
        &mut self,
        raw_signed_block: &[u8],
    ) -> Result<(u32, Checksum256), BlockLogError> {
        let block = SignedBlock::from_fc_bytes(raw_signed_block)?;
        let block_num = block.block_num();
        let block_id = block.block_id()?;
        self.append_raw(block_num, block_id, raw_signed_block)?;
        Ok((block_num, block_id))
    }

    /// Returns the stored block ID for `block_num` in `O(1)` time.
    pub fn get_block_id_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, BlockLogError> {
        self.backend.get_block_id_by_num(block_num)
    }

    /// Reads and verifies raw `fc::raw`-encoded `SignedBlock` bytes by `block_num` in `O(1)` time.
    pub fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.backend.get_raw_block_by_num(block_num)
    }

    /// Reads raw `fc::raw`-encoded `SignedBlock` bytes by `block_id` in `O(1)` zero-RAM time.
    pub fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.backend.get_raw_block_by_id(block_id)
    }

    /// Reads and decodes a [`SignedBlock`] by `block_num`.
    pub fn get_signed_block_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<SignedBlock>, BlockLogError> {
        let Some(raw) = self.get_raw_block_by_num(block_num)? else {
            return Ok(None);
        };
        Ok(Some(SignedBlock::from_fc_bytes(&raw)?))
    }

    /// Reads and decodes a [`SignedBlock`] by `block_id`.
    pub fn get_signed_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<SignedBlock>, BlockLogError> {
        let Some(raw) = self.get_raw_block_by_id(block_id)? else {
            return Ok(None);
        };
        Ok(Some(SignedBlock::from_fc_bytes(&raw)?))
    }
}

// =============================================================================
// On-Disk Format Auto-Detection, Error Mapping & Path Helpers
// =============================================================================

#[inline]
fn block_num_from_id(block_id: &Checksum256) -> u32 {
    u32::from_be_bytes(block_id.as_bytes()[0..4].try_into().expect("4 bytes"))
}

fn map_catalog_error(err: SegmentCatalogError) -> BlockLogError {
    match err {
        SegmentCatalogError::Io(e) => BlockLogError::Io(e),
        SegmentCatalogError::LockHeld { path } => BlockLogError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("exclusive directory lock already held: {}", path.display()),
        )),
        other => BlockLogError::Corrupt(other.to_string()),
    }
}

fn map_zstd_error(err: ZstdSegmentError) -> BlockLogError {
    match err {
        ZstdSegmentError::Io(e) => BlockLogError::Io(e),
        ZstdSegmentError::Locked(path) => BlockLogError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("exclusive directory lock already held: {}", path.display()),
        )),
        ZstdSegmentError::NonContiguous { expected, actual } => {
            BlockLogError::NonContiguous { expected, actual }
        }
        ZstdSegmentError::BlockIdMismatch { expected, actual } => {
            BlockLogError::BlockIdMismatch { expected, actual }
        }
        ZstdSegmentError::Corrupt(msg) => BlockLogError::Corrupt(msg),
        ZstdSegmentError::InvalidConfig(msg) => {
            BlockLogError::Corrupt(format!("invalid NativeV2 block log config: {msg}"))
        }
        ZstdSegmentError::ReadOnly => {
            BlockLogError::Corrupt("NativeV2BlockLog is opened read-only".into())
        }
        err @ ZstdSegmentError::BulkChunkRejected { .. }
        | err @ ZstdSegmentError::RecordTooLarge { .. } => BlockLogError::Corrupt(err.to_string()),
    }
}

fn parse_hex_checksum(raw: &str, field_name: &str) -> Result<Checksum256, BlockLogError> {
    let bytes = hex::decode(raw).map_err(|e| {
        BlockLogError::Corrupt(format!(
            "invalid hex for {field_name} in {HYBRID_CUTOFF_FILENAME}: {e}"
        ))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        BlockLogError::Corrupt(format!(
            "{field_name} in {HYBRID_CUTOFF_FILENAME} must be 32 bytes (64 hex chars)"
        ))
    })?;
    Ok(Checksum256::from_bytes(arr))
}

fn resolve_manifest_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { base_dir.join(p) }
}

fn paths_refer_to_same_location(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn has_rotated_segments(dir: &Path, ext: &str) -> Result<bool, BlockLogError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(BlockLogError::Io(e)),
    };
    for entry_res in entries {
        let entry = entry_res?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && parse_segment_filename(name, "blocks", ext).is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_native_v2_files(dir: &Path, retained_dir: Option<&Path>) -> Result<bool, BlockLogError> {
    if dir.join("blocks_active.zblk").is_file()
        || dir.join("blocks_tip.wal").is_file()
        || dir.join("blocks_tip.wal.previous").is_file()
    {
        return Ok(true);
    }
    if has_rotated_segments(dir, "zblk")? {
        return Ok(true);
    }
    if let Some(ret) = retained_dir {
        let resolved = resolve_catalog_dir(dir, ret);
        if resolved != dir && has_rotated_segments(&resolved, "zblk")? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn classify_blocks_log_file(path: &Path) -> Result<Option<BlockLogFormat>, BlockLogError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(BlockLogError::Io(e)),
    };
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let to_read = usize::try_from(len.min(8)).unwrap_or(8);
    let mut prefix = [0u8; 8];
    file.read_exact(&mut prefix[..to_read])?;

    if to_read == 8 && prefix == BLOCK_LOG_MAGIC {
        return Ok(Some(BlockLogFormat::NativeV1));
    }
    if to_read == 8 && prefix == BLOCK_ZSEG_MAGIC {
        return Err(BlockLogError::Corrupt(format!(
            "found ANTBLKZ2 header inside '{}' (expected blocks_active.zblk)",
            path.display()
        )));
    }
    if to_read >= 4 {
        let raw_ver = u32::from_le_bytes(prefix[0..4].try_into().expect("4 bytes"));
        let eff_ver = raw_ver & !SPRING_PRUNED_VERSION_FLAG;
        if (SPRING_BLOCK_LOG_MIN_VERSION..=SPRING_BLOCK_LOG_MAX_VERSION).contains(&eff_ver) {
            return Ok(Some(BlockLogFormat::Spring));
        }
    }
    if len < BLOCK_LOG_HEADER_BYTES {
        // Torn header (< 16 bytes) on a legacy `NativeV1` `blocks.log`.
        return Ok(Some(BlockLogFormat::NativeV1));
    }

    Err(BlockLogError::Corrupt(format!(
        "unrecognized blocks.log magic header in '{}'",
        path.display()
    )))
}

/// Inspects `dir` (and optional `retained_dir`) read-only to detect any existing block log format.
///
/// Returns `Ok(None)` for an empty or non-existent directory, `Ok(Some(format))` when a single
/// unambiguous format is present, or `Err(BlockLogError::Corrupt)` when conflicting formats or
/// unrecognized `blocks.log` headers exist.
pub fn detect_on_disk_format(
    dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<BlockLogFormat>, BlockLogError> {
    if !dir.exists() {
        return Ok(None);
    }

    let has_hybrid = dir.join(HYBRID_CUTOFF_FILENAME).is_file();
    let has_v2 = has_native_v2_files(dir, retained_dir)?;

    let blocks_log_kind = classify_blocks_log_file(&dir.join("blocks.log"))?;
    let has_v1 = blocks_log_kind == Some(BlockLogFormat::NativeV1);
    let mut has_spring =
        blocks_log_kind == Some(BlockLogFormat::Spring) || has_rotated_segments(dir, "log")?;
    if !has_spring && let Some(ret) = retained_dir {
        let resolved = resolve_catalog_dir(dir, ret);
        if resolved != dir && has_rotated_segments(&resolved, "log")? {
            has_spring = true;
        }
    }

    if has_hybrid {
        if has_v1 || has_spring {
            return Err(BlockLogError::Corrupt(format!(
                "conflicting blocks.log files found alongside {} in '{}'",
                HYBRID_CUTOFF_FILENAME,
                dir.display()
            )));
        }
        return Ok(Some(BlockLogFormat::Hybrid));
    }

    let detected_count = usize::from(has_v1) + usize::from(has_v2) + usize::from(has_spring);
    if detected_count > 1 {
        return Err(BlockLogError::Corrupt(format!(
            "conflicting/mixed block log formats detected in '{}'",
            dir.display()
        )));
    }
    if has_v2 {
        Ok(Some(BlockLogFormat::NativeV2))
    } else if has_v1 {
        Ok(Some(BlockLogFormat::NativeV1))
    } else if has_spring {
        Ok(Some(BlockLogFormat::Spring))
    } else {
        Ok(None)
    }
}

fn read_zblk_frame_blocks(path: &Path) -> Result<Option<u32>, BlockLogError> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(BlockLogError::Io(e)),
    };
    if f.metadata()?.len() < ZSEG_FILE_HEADER_BYTES as u64 {
        return Ok(None);
    }
    let mut hdr = [0u8; ZSEG_FILE_HEADER_BYTES];
    f.read_exact(&mut hdr)?;
    if hdr[0..8] != BLOCK_ZSEG_MAGIC {
        return Ok(None);
    }
    let stored_crc = u32::from_le_bytes(hdr[28..32].try_into().expect("4 bytes"));
    if crc32_ieee(&hdr[0..28]) != stored_crc {
        return Ok(None);
    }
    let fb = u32::from_le_bytes(hdr[20..24].try_into().expect("4 bytes"));
    if fb > 0 && fb <= MAX_FRAME_BLOCKS && fb.is_power_of_two() {
        Ok(Some(fb))
    } else {
        Ok(None)
    }
}

fn detect_zstd_frame_blocks(
    dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<u32>, BlockLogError> {
    if let Some(fb) = read_zblk_frame_blocks(&dir.join("blocks_active.zblk"))? {
        return Ok(Some(fb));
    }
    let search_dir = match retained_dir {
        Some(ret) => resolve_catalog_dir(dir, ret),
        None => dir.to_path_buf(),
    };
    let entries = match fs::read_dir(&search_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(BlockLogError::Io(e)),
    };
    for entry_res in entries {
        let entry = entry_res?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && parse_segment_filename(name, "blocks", "zblk").is_some()
            && let Some(fb) = read_zblk_frame_blocks(&entry.path())?
        {
            return Ok(Some(fb));
        }
    }
    Ok(None)
}

// =============================================================================
// Persisted BlockLog Identity Sidecar (`block_identity.bin`) & Boundary Linkage
// =============================================================================

fn verify_segment_boundary_linkage(
    backend: &dyn AppendOnlyBackend,
    strict_header_check: bool,
) -> Result<(), BlockLogError> {
    for (prev_bn, next_bn) in backend.segment_boundary_heights() {
        let (Some(prev_id), Some(next_id), Some(next_raw)) = (
            backend.get_block_id_by_num(prev_bn)?,
            backend.get_block_id_by_num(next_bn)?,
            backend.get_raw_block_by_num(next_bn)?,
        ) else {
            continue;
        };
        let mut reader = FcReader::new(&next_raw);
        let header = match BlockHeader::fc_decode(&mut reader) {
            Ok(h) => h,
            Err(err) => {
                if strict_header_check {
                    return Err(BlockLogError::Corrupt(format!(
                        "corrupt block #{next_bn} header at segment boundary #{prev_bn}->#{next_bn} while verifying unstamped block log: {err}"
                    )));
                }
                tracing::warn!(
                    prev_bn,
                    next_bn,
                    indexed_id = %next_id,
                    error = %err,
                    "skipping cross-segment header.previous continuity check: block payload is not a decodable signed block header"
                );
                continue;
            }
        };
        let decoded_id = match header.block_id() {
            Ok(id) => id,
            Err(err) => {
                if strict_header_check {
                    return Err(BlockLogError::Corrupt(format!(
                        "corrupt block #{next_bn} header at segment boundary #{prev_bn}->#{next_bn}: failed computing block_id: {err}"
                    )));
                }
                tracing::warn!(
                    prev_bn,
                    next_bn,
                    indexed_id = %next_id,
                    error = %err,
                    "skipping cross-segment header.previous continuity check: failed computing header block_id"
                );
                continue;
            }
        };
        if decoded_id != next_id {
            if strict_header_check {
                return Err(BlockLogError::Corrupt(format!(
                    "corrupt block #{next_bn} at segment boundary #{prev_bn}->#{next_bn}: indexed block_id {next_id} disagrees with decoded header block_id {decoded_id}"
                )));
            }
            tracing::warn!(
                prev_bn,
                next_bn,
                indexed_id = %next_id,
                decoded_id = %decoded_id,
                "skipping cross-segment header.previous continuity check: indexed block_id disagrees with decoded header block_id"
            );
            continue;
        }
        if header.previous != prev_id {
            return Err(BlockLogError::IdentityMismatch(format!(
                "block log segment boundary continuity failure between block #{prev_bn} ({prev_id}) and block #{next_bn} ({next_id}, header.previous={}): retained or active segment belongs to a different chain or fork",
                header.previous
            )));
        }
    }
    Ok(())
}

fn read_block_identity_file(dir: &Path) -> Result<Option<PersistedIdentity>, BlockLogError> {
    let path = dir.join(BLOCK_IDENTITY_FILENAME);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BlockLogError::Io(err)),
    };
    let max_read = (MAX_PERSISTED_IDENTITY_ENCODED_BYTES + 1) as u64;
    let mut buf = Vec::with_capacity(MAX_PERSISTED_IDENTITY_ENCODED_BYTES.min(512));
    file.take(max_read).read_to_end(&mut buf)?;
    PersistedIdentity::decode_exact(&buf)
        .map(Some)
        .map_err(|err| {
            BlockLogError::Corrupt(format!(
                "corrupt block log identity sidecar {}: {err}",
                path.display()
            ))
        })
}

fn read_hybrid_cutoff_manifest_ro(
    dir: &Path,
) -> Result<Option<(HybridCutoffManifest, Option<Checksum256>)>, BlockLogError> {
    let cutoff_path = dir.join(HYBRID_CUTOFF_FILENAME);
    let raw = match fs::read_to_string(&cutoff_path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BlockLogError::Io(err)),
    };
    let manifest: HybridCutoffManifest = toml::from_str(&raw).map_err(|err| {
        BlockLogError::Corrupt(format!("failed parsing {}: {err}", cutoff_path.display()))
    })?;
    if manifest.version != HYBRID_CUTOFF_VERSION {
        return Err(BlockLogError::Corrupt(format!(
            "unsupported {} version {} in {} (expected {HYBRID_CUTOFF_VERSION})",
            HYBRID_CUTOFF_FILENAME,
            manifest.version,
            cutoff_path.display()
        )));
    }
    let trimmed = manifest.chain_id.trim();
    let cid = if trimmed.is_empty() {
        None
    } else {
        let parsed = Checksum256::from_str(trimmed).map_err(|err| {
            BlockLogError::Corrupt(format!(
                "invalid chain_id '{}' in {}: {err}",
                manifest.chain_id,
                cutoff_path.display()
            ))
        })?;
        (!parsed.is_zero()).then_some(parsed)
    };
    Ok(Some((manifest, cid)))
}

fn dir_has_rotated_spring_blocks(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.path().is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| parse_segment_filename(name, "blocks", "log").is_some())
    })
}

fn build_spring_ro_config_for_inspection(
    spring_dir: &Path,
    retained_dir: Option<&Path>,
) -> SpringBlockLogConfig {
    let mut cfg = SpringBlockLogConfig::new(spring_dir);
    if let Some(ret) = retained_dir {
        cfg.retained_dir = ret.to_path_buf();
    } else if !dir_has_rotated_spring_blocks(&spring_dir.join("retained"))
        && dir_has_rotated_spring_blocks(spring_dir)
    {
        cfg.retained_dir = PathBuf::new();
    }
    cfg
}

fn inspect_spring_block_log_chain_id_ro(
    spring_dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<Checksum256>, BlockLogError> {
    if !spring_dir.is_dir() {
        return Ok(None);
    }
    let cfg = build_spring_ro_config_for_inspection(spring_dir, retained_dir);
    match SpringBlockLog::open_ro(cfg) {
        Ok(spring) => Ok(spring.chain_id().filter(|c| !c.is_zero())),
        Err(BlockLogError::ReadOnlyRecoveryRequired(_)) => {
            // Active `blocks.log` has a torn tail awaiting writable bounded recovery, so still
            // verify its preamble `chain_id` directly read-only.
            let active_path = spring_dir.join("blocks.log");
            let file = File::open(&active_path)?;
            let len = file.metadata()?.len();
            let preamble = crate::block_log_spring::parse_spring_preamble(&file, len)?;
            Ok((!preamble.chain_id.is_zero()).then_some(preamble.chain_id))
        }
        Err(err) => Err(err),
    }
}

fn inspect_block_log_embedded_chain_id_ro(
    dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<Checksum256>, BlockLogError> {
    if !dir.is_dir() {
        return Ok(None);
    }
    if let Some((manifest, manifest_cid)) = read_hybrid_cutoff_manifest_ro(dir)? {
        let spring_dir = resolve_manifest_path(dir, &manifest.spring_dir);
        let spring_cid = if spring_dir.is_dir() {
            let spring_ret = manifest
                .spring_retained_dir
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(Path::new);
            inspect_spring_block_log_chain_id_ro(&spring_dir, spring_ret)?
        } else {
            None
        };
        if let (Some(m_cid), Some(s_cid)) = (manifest_cid, spring_cid)
            && m_cid != s_cid
        {
            return Err(BlockLogError::IdentityMismatch(format!(
                "block log {} records chain_id {m_cid}, conflicting with read-only Spring source {} ({s_cid})",
                dir.join(HYBRID_CUTOFF_FILENAME).display(),
                spring_dir.display()
            )));
        }
        return Ok(manifest_cid.or(spring_cid));
    }

    if detect_on_disk_format(dir, retained_dir)? == Some(BlockLogFormat::Spring) {
        return inspect_spring_block_log_chain_id_ro(dir, retained_dir);
    }
    Ok(None)
}

fn verify_hybrid_spring_source_identity_ro(
    spring_dir: &Path,
    retained_dir: Option<&Path>,
    expected: &PersistedIdentity,
) -> Result<(), BlockLogError> {
    if !spring_dir.is_dir() {
        return Ok(());
    }
    if let Some(found) = read_block_identity_file(spring_dir)?
        && let Some(mismatch) = expected.describe_mismatch(&found)
    {
        return Err(BlockLogError::IdentityMismatch(format!(
            "Hybrid read-only Spring block log at {} persisted identity mismatch: {mismatch} (found: {found}; expected: {expected})",
            spring_dir.display()
        )));
    }
    if let Some(found_cid) = inspect_spring_block_log_chain_id_ro(spring_dir, retained_dir)?
        && found_cid != expected.chain_id
    {
        return Err(BlockLogError::IdentityMismatch(format!(
            "Hybrid read-only Spring block log at {} belongs to chain_id {found_cid}, refusing to open against expected chain_id {}",
            spring_dir.display(),
            expected.chain_id
        )));
    }
    Ok(())
}

fn verify_segment_boundaries_read_only_if_readable(
    dir: &Path,
    detected: Option<BlockLogFormat>,
    retained_dir: Option<&Path>,
    expected_chain_id: Checksum256,
    strict_header_check: bool,
) -> Result<(), BlockLogError> {
    match detected {
        Some(BlockLogFormat::NativeV2) => {
            let mut ro_cfg = BlockLogConfig::native_v2().with_read_only(true);
            ro_cfg.retained_dir = retained_dir.map(Path::to_path_buf);
            if let Some(fb) = detect_zstd_frame_blocks(dir, retained_dir)? {
                ro_cfg.frame_blocks = fb;
            }
            let backend = match NativeV2BlockLog::open(dir, &ro_cfg) {
                Ok(v2) => v2,
                Err(BlockLogError::IdentityMismatch(msg)) => {
                    return Err(BlockLogError::IdentityMismatch(msg));
                }
                // Torn tail / pending writable recovery in RO mode is deferred to writable open.
                Err(_) => return Ok(()),
            };
            verify_segment_boundary_linkage(&backend, strict_header_check)
        }
        Some(BlockLogFormat::Spring) => {
            let mut scfg = build_spring_ro_config_for_inspection(dir, retained_dir);
            scfg.chain_id = Some(expected_chain_id);
            let spring = match SpringBlockLog::open_ro(scfg) {
                Ok(spring) => spring,
                Err(BlockLogError::IdentityMismatch(msg)) => {
                    return Err(BlockLogError::IdentityMismatch(msg));
                }
                Err(BlockLogError::ReadOnlyRecoveryRequired(_)) => return Ok(()),
                Err(_) => return Ok(()),
            };
            let backend = SpringBlockLogBackend { inner: spring };
            verify_segment_boundary_linkage(&backend, strict_header_check)
        }
        Some(BlockLogFormat::Hybrid) => {
            let mut ro_cfg = BlockLogConfig::default()
                .with_read_only(true)
                .with_chain_id(expected_chain_id);
            ro_cfg.format = BlockLogFormat::Hybrid;
            ro_cfg.retained_dir = retained_dir.map(Path::to_path_buf);
            let hy = match HybridBlockLog::open(dir, &ro_cfg, true) {
                Ok(hy) => hy,
                Err(BlockLogError::IdentityMismatch(msg)) => {
                    return Err(BlockLogError::IdentityMismatch(msg));
                }
                Err(BlockLogError::ReadOnlyRecoveryRequired(_)) => return Ok(()),
                Err(_) => return Ok(()),
            };
            verify_segment_boundary_linkage(&hy, strict_header_check)
        }
        Some(BlockLogFormat::NativeV1 | BlockLogFormat::Auto) | None => Ok(()),
    }
}

fn verify_block_log_identity_read_only_inner(
    dir: &Path,
    expected: &PersistedIdentity,
    retained_dir: Option<&Path>,
    verify_boundaries: bool,
) -> Result<BlockLogIdentityCheckOutcome, BlockLogError> {
    expected.validate().map_err(|e| {
        BlockLogError::IdentityMismatch(format!("invalid expected block log identity: {e}"))
    })?;

    if !dir.exists() {
        return Ok(BlockLogIdentityCheckOutcome::UnstampedEmpty);
    }

    let persisted = read_block_identity_file(dir)?;
    let hybrid_info = read_hybrid_cutoff_manifest_ro(dir)?;
    if let Some((ref manifest, _)) = hybrid_info {
        let spring_dir = resolve_manifest_path(dir, &manifest.spring_dir);
        let spring_ret = manifest
            .spring_retained_dir
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(Path::new);
        verify_hybrid_spring_source_identity_ro(&spring_dir, spring_ret, expected)?;
    }

    let detected = detect_on_disk_format(dir, retained_dir)?;
    let embedded_cid = inspect_block_log_embedded_chain_id_ro(dir, retained_dir)?;

    if let Some(found) = persisted {
        if let Some(mismatch) = expected.describe_mismatch(&found) {
            return Err(BlockLogError::IdentityMismatch(format!(
                "block log persisted identity mismatch at {}: {mismatch} (found: {found}; expected: {expected})",
                dir.display()
            )));
        }
        if let Some(cid) = embedded_cid
            && !cid.is_zero()
            && cid != expected.chain_id
        {
            return Err(BlockLogError::IdentityMismatch(format!(
                "block log at {} belongs to chain_id {cid}, contradicting expected chain_id {}",
                dir.display(),
                expected.chain_id
            )));
        }
        if verify_boundaries {
            verify_segment_boundaries_read_only_if_readable(
                dir,
                detected,
                retained_dir,
                expected.chain_id,
                false,
            )?;
        }
        return Ok(BlockLogIdentityCheckOutcome::Matched);
    }

    let has_existing_artifacts = detected.is_some()
        || dir.join("blocks.index").is_file()
        || dir.join("blocks_active.zidx").is_file();
    if !has_existing_artifacts {
        return Ok(BlockLogIdentityCheckOutcome::UnstampedEmpty);
    }

    // Existing non-empty unstamped block log (`beta.2`): strictly Spring-only migration.
    if !expected.is_builtin_spring() {
        return Err(BlockLogError::IdentityMismatch(format!(
            "refusing to migrate unstamped non-empty block log at {} for non-Spring identity ({expected}): only built-in Spring may migrate unstamped block logs",
            dir.display()
        )));
    }

    if let Some(cid) = embedded_cid
        && !cid.is_zero()
        && cid != expected.chain_id
    {
        return Err(BlockLogError::IdentityMismatch(format!(
            "unstamped block log at {} belongs to chain_id {cid}, refusing to open against expected chain_id {}",
            dir.display(),
            expected.chain_id
        )));
    }

    if verify_boundaries {
        verify_segment_boundaries_read_only_if_readable(
            dir,
            detected,
            retained_dir,
            expected.chain_id,
            true,
        )?;
    }

    Ok(BlockLogIdentityCheckOutcome::UnstampedSpringMigratable)
}

fn cleanup_stale_block_identity_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with(BLOCK_IDENTITY_TMP_PREFIX)
            && name.ends_with(".tmp")
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_block_identity_atomic(
    dir: &Path,
    identity: &PersistedIdentity,
) -> Result<(), BlockLogError> {
    let encoded = identity.encode().map_err(|err| {
        BlockLogError::IdentityMismatch(format!("invalid block log persisted identity: {err}"))
    })?;
    let seq = BLOCK_IDENTITY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!("{BLOCK_IDENTITY_TMP_PREFIX}{pid}.{seq}.tmp"));
    let dst_path = dir.join(BLOCK_IDENTITY_FILENAME);
    let write_res = (|| -> Result<(), BlockLogError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &dst_path)?;
        sync_dir(dir)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

// =============================================================================
// Explicit Offline Repair (PRR-057)
// =============================================================================

/// Options for [`repair_block_log`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockLogRepairOptions {
    /// Block log directory to repair (the node uses `<data-dir>/blocks`).
    pub dir: PathBuf,
    /// Expected on-disk format (`Auto` accepts whatever is detected).
    pub format: BlockLogFormat,
    /// Optional retained-segment directory, as configured for the node.
    pub retained_dir: Option<PathBuf>,
    /// Stride the node is configured with (used when reopening `NativeV2` / `Spring` logs).
    pub stride: u32,
    /// Directory that receives copies of the original files. Defaults to a sibling directory
    /// `<dir-name>-repair-<unix_ms>`; it must not exist yet.
    pub backup_dir: Option<PathBuf>,
    /// Optional expected canonical [`PersistedIdentity`] verified strictly BEFORE creating any
    /// backup or truncating any block log file. Even when `None`, an existing corrupt
    /// `block_identity.bin` fails closed before any file is touched.
    pub expected_identity: Option<PersistedIdentity>,
}

impl BlockLogRepairOptions {
    /// Repair options for `dir` with auto-detected format and default stride.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            format: BlockLogFormat::Auto,
            retained_dir: None,
            stride: DEFAULT_STRIDE,
            backup_dir: None,
            expected_identity: None,
        }
    }

    /// Sets [`Self::expected_identity`] to fail closed on identity mismatch before touching disk.
    #[must_use]
    pub fn with_expected_identity(mut self, identity: PersistedIdentity) -> Self {
        self.expected_identity = Some(identity);
        self
    }
}

/// Outcome of [`repair_block_log`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockLogRepairReport {
    /// Detected storage format (`NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    pub format: String,
    /// Repaired block log directory.
    pub dir: PathBuf,
    /// Directory holding byte-for-byte copies of the original files.
    pub backup_dir: PathBuf,
    /// Original files copied into `backup_dir`.
    pub backed_up_files: Vec<PathBuf>,
    /// First block kept after the repair (`None` when empty).
    pub first_block_num: Option<u32>,
    /// Last block kept after the repair (`None` when empty).
    pub last_block_num: Option<u32>,
    /// Number of blocks kept after the repair.
    pub block_count: u64,
    /// Bytes removed from the active files by the repair.
    pub truncated_bytes: u64,
}

/// Explicit offline repair for a block log that failed to open because of corruption deeper
/// than a torn tail (the counterpart of Spring's `block_log::repair_log`).
///
/// Holding the directory's `.antelope.lock` (so it refuses to run against a live node), it
/// first copies the active files (`blocks.log`/`blocks.index`, or the `NativeV2` active segment,
/// its `.zidx` and `blocks_tip.wal`) into a fresh backup directory and makes the copies durable.
/// Only then does it reopen the log with [`TailRecoveryMode::Repair`], which skips the `O(1)`
/// index fast paths, re-verifies every record of the active files (`NativeV1` CRC-32 scan,
/// `Spring` full block decode, `NativeV2` chunk and `tip.wal` CRC-32 scans), truncates at the
/// first unreadable record and rebuilds the index. Sealed/rotated segments are verified as on a
/// normal open and never truncated.
pub fn repair_block_log(
    opts: &BlockLogRepairOptions,
) -> Result<BlockLogRepairReport, BlockLogError> {
    let dir = opts.dir.as_path();
    if !dir.is_dir() {
        return Err(BlockLogError::Corrupt(format!(
            "block log directory '{}' does not exist",
            dir.display()
        )));
    }
    let detected = detect_on_disk_format(dir, opts.retained_dir.as_deref())?.ok_or_else(|| {
        BlockLogError::Corrupt(format!("no block log found in '{}'", dir.display()))
    })?;
    if opts.format != BlockLogFormat::Auto && opts.format != detected {
        return Err(BlockLogError::Corrupt(format!(
            "block log format mismatch in '{}': requested {:?}, found {detected:?} on disk",
            dir.display(),
            opts.format
        )));
    }
    // Fail closed on corrupt `block_identity.bin` or mismatched expected identity BEFORE creating
    // any backup directory or mutating/truncating any file. Never stamps an unstamped log.
    // Metadata-only verification avoids rejecting the very corrupt active block record that
    // `repair_block_log` is being asked to repair.
    let _ = BlockLog::read_persisted_identity(dir)?;
    if let Some(ref expected) = opts.expected_identity {
        let _ = BlockLog::verify_identity_metadata_read_only(
            dir,
            expected,
            opts.retained_dir.as_deref(),
        )?;
    }

    let candidates: &[&str] = match detected {
        BlockLogFormat::NativeV1 | BlockLogFormat::Spring => {
            &["blocks.log", "blocks.index", BLOCK_IDENTITY_FILENAME]
        }
        BlockLogFormat::NativeV2 | BlockLogFormat::Hybrid => &[
            "blocks_active.zblk",
            "blocks_active.zidx",
            "blocks_tip.wal",
            "blocks_tip.wal.previous",
            BLOCK_IDENTITY_FILENAME,
        ],
        BlockLogFormat::Auto => unreachable!("detect_on_disk_format never returns Auto"),
    };

    let backup_dir = match &opts.backup_dir {
        Some(p) => p.clone(),
        None => default_repair_backup_dir(dir)?,
    };
    if backup_dir.exists() {
        return Err(BlockLogError::Corrupt(format!(
            "repair backup directory '{}' already exists",
            backup_dir.display()
        )));
    }

    // Back up under the writer lock so a running node cannot change the files mid-copy.
    let mut backed_up_files = Vec::new();
    let mut original_bytes = 0u64;
    {
        let _lock = DirLock::acquire(dir).map_err(map_catalog_error)?;
        fs::create_dir_all(&backup_dir)?;
        for name in candidates {
            let src = dir.join(name);
            if !src.is_file() {
                continue;
            }
            let dst = backup_dir.join(name);
            let copied = fs::copy(&src, &dst)?;
            OpenOptions::new().write(true).open(&dst)?.sync_all()?;
            original_bytes += copied;
            backed_up_files.push(dst);
        }
        sync_dir(&backup_dir)?;
        if let Some(parent) = backup_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            sync_dir(parent)?;
        }
    }
    tracing::warn!(
        dir = %dir.display(),
        backup_dir = %backup_dir.display(),
        files = backed_up_files.len(),
        bytes = original_bytes,
        "block log repair: copied the original active files to the backup directory"
    );

    let config = BlockLogConfig {
        format: BlockLogFormat::Auto,
        retained_dir: opts.retained_dir.clone(),
        stride: opts.stride,
        tail_recovery: TailRecoveryMode::Repair,
        ..BlockLogConfig::default()
    };
    let log = BlockLog::open_with_config(dir, config)?;
    log.sync_all()?;

    let report = BlockLogRepairReport {
        format: format!("{detected:?}"),
        dir: dir.to_path_buf(),
        backup_dir,
        backed_up_files,
        first_block_num: log.first_block_num(),
        last_block_num: log.last_block_num(),
        block_count: log.block_count(),
        truncated_bytes: log.stats().truncated_tail_bytes,
    };
    tracing::warn!(
        dir = %report.dir.display(),
        first_block_num = ?report.first_block_num,
        last_block_num = ?report.last_block_num,
        block_count = report.block_count,
        truncated_bytes = report.truncated_bytes,
        "block log repair finished"
    );
    Ok(report)
}

fn default_repair_backup_dir(dir: &Path) -> Result<PathBuf, BlockLogError> {
    let base = if dir.file_name().is_some() {
        dir.to_path_buf()
    } else {
        fs::canonicalize(dir)?
    };
    let name = base
        .file_name()
        .map_or_else(|| "blocks".to_owned(), |n| n.to_string_lossy().into_owned());
    let parent = base.parent().unwrap_or_else(|| Path::new(""));
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    Ok(parent.join(format!("{name}-repair-{unix_ms}")))
}

/// Compact `(block_num, block_id, previous_id)` header extracted read-only from `fork_db.dat`.
pub(crate) type ForkDbEntryHeader = (u32, Checksum256, Checksum256);

/// Single reversible branch block stored inside [`ForkDbStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkDbEntry {
    /// Block height.
    pub block_num: u32,
    /// Canonical 32-byte block ID.
    pub block_id: Checksum256,
    /// Parent block ID (`header.previous`).
    pub previous_id: Checksum256,
    /// Raw `fc::raw`-encoded `SignedBlock` bytes.
    pub raw_signed_block: Vec<u8>,
}

/// Outcome of a strictly read-only persisted-identity verification on `fork_db.dat` via
/// [`ForkDbStore::verify_identity_read_only`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForkDbIdentityCheckOutcome {
    /// `fork_db.dat` does not exist yet.
    Missing,
    /// Valid `ANTFRKDB` v2 file whose embedded [`PersistedIdentity`] matches `expected`.
    Matched,
    /// Valid legacy `ANTFRKDB` v1 (`beta.2`) file eligible for Spring-only migration after
    /// co-located state/block-log root linkage verification.
    UnstampedV1SpringMigratable,
    /// Genuinely torn, zero-filled, truncated, bad-magic, or outer-CRC-failing file that
    /// [`ForkDbStore::open_or_recover_with_identity`] is permitted to quarantine.
    CorruptTornRecoverable(String),
}

/// Atomic crash-safe on-disk persistence store for reversible fork-database blocks across restarts.
#[derive(Debug)]
pub struct ForkDbStore {
    path: PathBuf,
    entries: BTreeMap<Checksum256, Arc<ForkDbEntry>>,
    /// Bound canonical persisted identity (`Some` => persists `ANTFRKDB` v2; `None` => legacy v1).
    identity: Option<PersistedIdentity>,
}

impl ForkDbStore {
    /// Opens an existing `fork_db.dat` file (accepting valid `ANTFRKDB` v1 or v2) or initializes
    /// an empty store bound to `path` without binding a [`PersistedIdentity`].
    ///
    /// Legacy/test helper: if an existing v2 file is opened, its identity is preserved on
    /// subsequent [`Self::persist`] calls. Production node startup MUST use
    /// [`Self::open_with_identity`] or [`Self::open_or_recover_with_identity`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        let path = path.as_ref().to_path_buf();
        match fs::read(&path) {
            Ok(bytes) => {
                let decoded = decode_fork_db_file(&bytes, None)?;
                Ok(Self {
                    path,
                    entries: decoded.entries,
                    identity: decoded.identity,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path,
                entries: BTreeMap::new(),
                identity: None,
            }),
            Err(e) => Err(BlockLogError::Io(e)),
        }
    }

    /// Opens `fork_db.dat` with fail-closed canonical [`PersistedIdentity`] verification and
    /// atomic v2 stamping/migration:
    /// - Missing file: immediately creates and atomically stamps an empty v2 `fork_db.dat` with
    ///   `expected` (before any entry is inserted).
    /// - Existing v2 file: requires exact [`PersistedIdentity`] match, else fails closed with
    ///   [`BlockLogError::IdentityMismatch`] without modifying disk.
    /// - Existing v1 (`beta.2`) file: refuses non-Spring identities with
    ///   [`BlockLogError::IdentityMismatch`] without modifying disk; for built-in Spring,
    ///   loads entries, binds `expected`, and atomically upgrades `fork_db.dat` to v2 in-dir.
    /// - Future format version (`version > 2`) or intact-CRC invalid embedded identity: fails
    ///   closed with [`BlockLogError::IdentityMismatch`] without modifying disk.
    pub fn open_with_identity(
        path: impl AsRef<Path>,
        expected: &PersistedIdentity,
    ) -> Result<Self, BlockLogError> {
        expected.validate().map_err(|e| {
            BlockLogError::IdentityMismatch(format!("invalid expected fork_db identity: {e}"))
        })?;
        let path = path.as_ref().to_path_buf();
        match fs::read(&path) {
            Ok(bytes) => {
                let decoded = decode_fork_db_file(&bytes, Some(expected))?;
                let needs_v1_upgrade = decoded.version == FORK_DB_VERSION_V1;
                let store = Self {
                    path,
                    entries: decoded.entries,
                    identity: Some(expected.clone()),
                };
                if needs_v1_upgrade {
                    store.persist()?;
                }
                Ok(store)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let store = Self {
                    path,
                    entries: BTreeMap::new(),
                    identity: Some(expected.clone()),
                };
                store.persist()?;
                Ok(store)
            }
            Err(e) => Err(BlockLogError::Io(e)),
        }
    }

    /// Crash-resilient opener for `fork_db.dat` (legacy no-identity helper).
    ///
    /// Quarantines ONLY [`BlockLogError::Corrupt`] (torn/zero-filled/CRC-corrupt files).
    /// NEVER quarantines [`BlockLogError::IdentityMismatch`].
    pub fn open_or_recover(
        path: impl AsRef<Path>,
    ) -> Result<(Self, Option<String>), BlockLogError> {
        let path = path.as_ref().to_path_buf();
        cleanup_orphan_fork_db_temps(&path);
        match Self::open(&path) {
            Ok(store) => Ok((store, None)),
            Err(BlockLogError::Corrupt(reason)) => {
                let corrupt_path = path.with_extension("dat.corrupt");
                if fs::rename(&path, &corrupt_path).is_err() {
                    let _ = fs::remove_file(&path);
                }
                Ok((
                    Self {
                        path,
                        entries: BTreeMap::new(),
                        identity: None,
                    },
                    Some(reason),
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Crash-resilient opener for `fork_db.dat` during full-node startup with fail-closed
    /// [`PersistedIdentity`] enforcement.
    ///
    /// First validates `expected`, cleans orphan `fork_db.dat.tmp.*` files in the same directory,
    /// and opens via [`Self::open_with_identity`]:
    /// - ONLY [`BlockLogError::Corrupt`] (torn/truncated/bad-magic/outer-CRC-failing files) is
    ///   quarantined to `<name>.dat.corrupt`, followed by immediately stamping a fresh empty v2
    ///   `fork_db.dat` bound to `expected`.
    /// - [`BlockLogError::IdentityMismatch`] (wrong chain/profile/module/schema v2, future
    ///   version `> 2`, intact-CRC corrupt embedded identity, or non-Spring v1) is **NEVER**
    ///   quarantined: the file is left untouched on disk and startup refuses.
    pub fn open_or_recover_with_identity(
        path: impl AsRef<Path>,
        expected: &PersistedIdentity,
    ) -> Result<(Self, Option<String>), BlockLogError> {
        expected.validate().map_err(|e| {
            BlockLogError::IdentityMismatch(format!("invalid expected fork_db identity: {e}"))
        })?;
        let path = path.as_ref().to_path_buf();
        cleanup_orphan_fork_db_temps(&path);
        match Self::open_with_identity(&path, expected) {
            Ok(store) => Ok((store, None)),
            Err(BlockLogError::Corrupt(reason)) => {
                let corrupt_path = path.with_extension("dat.corrupt");
                if fs::rename(&path, &corrupt_path).is_err() {
                    let _ = fs::remove_file(&path);
                }
                let store = Self {
                    path,
                    entries: BTreeMap::new(),
                    identity: Some(expected.clone()),
                };
                store.persist()?;
                Ok((store, Some(reason)))
            }
            Err(e) => Err(e),
        }
    }

    /// Strictly read-only inspection of the embedded [`PersistedIdentity`] inside `fork_db.dat`.
    ///
    /// Returns `Ok(None)` if `path` does not exist or is a valid legacy v1 file, `Ok(Some(id))`
    /// for a valid v2 file, `Err(BlockLogError::IdentityMismatch)` for future version `> 2` or
    /// valid-CRC invalid embedded identity, and `Err(BlockLogError::Corrupt)` for torn/CRC-corrupt
    /// files. Never creates, cleans, quarantines, or writes any file.
    pub fn read_persisted_identity(
        path: impl AsRef<Path>,
    ) -> Result<Option<PersistedIdentity>, BlockLogError> {
        let path = path.as_ref();
        match fs::read(path) {
            Ok(bytes) => Ok(decode_fork_db_file(&bytes, None)?.identity),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(BlockLogError::Io(e)),
        }
    }

    /// Strictly read-only verification of `fork_db.dat` against `expected`.
    ///
    /// Never creates files, cleans orphan temps, quarantines, or upgrades v1 -> v2.
    /// - Refuses with `Err(BlockLogError::IdentityMismatch)` on wrong-chain/wrong-profile v2,
    ///   future version `> 2`, intact-CRC corrupt embedded identity, or v1 under non-Spring.
    /// - Returns `Ok(ForkDbIdentityCheckOutcome::CorruptTornRecoverable(reason))` for genuinely
    ///   torn/zero-filled/bad-magic/CRC-failing files so [`Self::open_or_recover_with_identity`]
    ///   can quarantine them on writable startup.
    pub fn verify_identity_read_only(
        path: impl AsRef<Path>,
        expected: &PersistedIdentity,
    ) -> Result<ForkDbIdentityCheckOutcome, BlockLogError> {
        expected.validate().map_err(|e| {
            BlockLogError::IdentityMismatch(format!("invalid expected fork_db identity: {e}"))
        })?;
        let path = path.as_ref();
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(ForkDbIdentityCheckOutcome::Missing);
            }
            Err(e) => return Err(BlockLogError::Io(e)),
        };
        match decode_fork_db_file(&bytes, Some(expected)) {
            Ok(decoded) if decoded.version == FORK_DB_VERSION_V1 => {
                Ok(ForkDbIdentityCheckOutcome::UnstampedV1SpringMigratable)
            }
            Ok(_) => Ok(ForkDbIdentityCheckOutcome::Matched),
            Err(BlockLogError::Corrupt(reason)) => {
                Ok(ForkDbIdentityCheckOutcome::CorruptTornRecoverable(reason))
            }
            Err(err) => Err(err),
        }
    }

    /// Strictly read-only extraction of `(block_num, block_id, previous_id)` headers from a valid
    /// legacy `ANTFRKDB` v1 file for pre-migration root-vs-state/block-log linkage checks.
    ///
    /// Returns `Ok(None)` if `path` is missing or already v2. Never mutates disk.
    pub(crate) fn read_v1_entry_headers_read_only(
        path: &Path,
    ) -> Result<Option<Vec<ForkDbEntryHeader>>, BlockLogError> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(BlockLogError::Io(e)),
        };
        let decoded = decode_fork_db_file(&bytes, None)?;
        if decoded.version != FORK_DB_VERSION_V1 {
            return Ok(None);
        }
        let mut headers: Vec<(u32, Checksum256, Checksum256)> = decoded
            .entries
            .values()
            .map(|e| (e.block_num, e.block_id, e.previous_id))
            .collect();
        headers.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(Some(headers))
    }

    /// Returns the filesystem path managed by this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the canonical [`PersistedIdentity`] bound to this store, if any.
    #[must_use]
    pub fn persisted_identity(&self) -> Option<&PersistedIdentity> {
        self.identity.as_ref()
    }

    /// Inserts or replaces a reversible fork-db block entry in memory.
    pub fn insert(&mut self, entry: ForkDbEntry) -> Result<(), BlockLogError> {
        if entry.raw_signed_block.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(BlockLogError::Corrupt(
                "fork_db entry payload exceeds size limit".into(),
            ));
        }
        self.entries.insert(entry.block_id, Arc::new(entry));
        Ok(())
    }

    /// The canonical read index may borrow, but must not prolong, fork-db retention.
    pub(crate) fn shared_entry(&self, id: &Checksum256) -> Option<&Arc<ForkDbEntry>> {
        self.entries.get(id)
    }

    /// Looks up a reversible block entry by `block_id`.
    #[must_use]
    pub fn get_by_id(&self, block_id: &Checksum256) -> Option<&ForkDbEntry> {
        self.shared_entry(block_id).map(Arc::as_ref)
    }

    /// Returns all reversible fork entries at height `block_num` (supporting competing forks).
    #[must_use]
    pub fn get_by_num(&self, block_num: u32) -> Vec<&ForkDbEntry> {
        self.entries()
            .filter(|e| e.block_num == block_num)
            .collect()
    }

    /// Removes a specific block entry by `block_id` (e.g., abandoned blocks popped during a fork
    /// switch), returning `true` iff an entry was removed.
    pub fn remove(&mut self, block_id: &Checksum256) -> bool {
        self.entries.remove(block_id).is_some()
    }

    /// Removes all entries with `block_num <= lib_block_num`, returning the number pruned.
    pub fn prune_irreversible(&mut self, lib_block_num: u32) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.block_num > lib_block_num);
        before - self.entries.len()
    }

    /// Returns the number of reversible entries currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no reversible entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over all stored reversible entries.
    pub fn entries(&self) -> impl Iterator<Item = &ForkDbEntry> {
        self.entries.values().map(Arc::as_ref)
    }

    /// Atomically persists all entries to disk via write-temp -> `sync_all` -> `rename`
    /// (+ Unix parent-directory `fsync`).
    pub fn persist(&self) -> Result<(), BlockLogError> {
        self.persist_with_sync(true)
    }

    /// Atomically persists all entries to disk via write-temp -> `rename`, optionally skipping
    /// `file.sync_all()` and parent-directory `fsync` when `sync == false` (used during live
    /// sync under `durability = "none"`; clean shutdown always calls [`Self::persist`]).
    pub fn persist_with_sync(&self, sync: bool) -> Result<(), BlockLogError> {
        let encoded = encode_fork_db_file(&self.entries, self.identity.as_ref())?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fork_db.dat");
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!("{base_name}.tmp.{}.{seq}", std::process::id()));

        let write_res = (|| -> Result<(), BlockLogError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&encoded)?;
            if sync {
                file.sync_all()?;
            }
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            #[cfg(unix)]
            if sync {
                let dir_handle = File::open(parent)?;
                dir_handle.sync_all()?;
            }
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }
}

fn cleanup_orphan_fork_db_temps(path: &Path) {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Some(base_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let tmp_prefix = format!("{base_name}.tmp.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with(&tmp_prefix)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

struct DecodedForkDb {
    version: u32,
    identity: Option<PersistedIdentity>,
    entries: BTreeMap<Checksum256, Arc<ForkDbEntry>>,
}

fn encode_fork_db_file(
    entries: &BTreeMap<Checksum256, Arc<ForkDbEntry>>,
    identity: Option<&PersistedIdentity>,
) -> Result<Vec<u8>, BlockLogError> {
    let mut ordered: Vec<&ForkDbEntry> = entries.values().map(Arc::as_ref).collect();
    ordered.sort_by(|a, b| {
        a.block_num
            .cmp(&b.block_num)
            .then_with(|| a.block_id.cmp(&b.block_id))
    });

    let count = u32::try_from(ordered.len())
        .map_err(|_| BlockLogError::Corrupt("fork_db entry count overflow".into()))?;
    let identity_bytes = match identity {
        Some(id) => Some(id.encode().map_err(|err| {
            BlockLogError::IdentityMismatch(format!("invalid fork_db persisted identity: {err}"))
        })?),
        None => None,
    };
    let header_extra = identity_bytes.as_ref().map_or(0, |b| 4 + b.len());
    let mut out = Vec::with_capacity(20 + header_extra + ordered.len() * 80);
    out.extend_from_slice(&FORK_DB_MAGIC);
    if let Some(ref id_bytes) = identity_bytes {
        let id_len = u32::try_from(id_bytes.len()).map_err(|_| {
            BlockLogError::IdentityMismatch("fork_db identity length overflow".into())
        })?;
        out.extend_from_slice(&FORK_DB_VERSION.to_le_bytes());
        out.extend_from_slice(&id_len.to_le_bytes());
        out.extend_from_slice(id_bytes);
    } else {
        out.extend_from_slice(&FORK_DB_VERSION_V1.to_le_bytes());
    }
    out.extend_from_slice(&count.to_le_bytes());

    for e in ordered {
        let len = u32::try_from(e.raw_signed_block.len())
            .map_err(|_| BlockLogError::Corrupt("fork_db payload length overflow".into()))?;
        out.extend_from_slice(&e.block_num.to_le_bytes());
        out.extend_from_slice(e.block_id.as_bytes());
        out.extend_from_slice(e.previous_id.as_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&e.raw_signed_block);
    }

    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn decode_fork_db_file(
    bytes: &[u8],
    expected: Option<&PersistedIdentity>,
) -> Result<DecodedForkDb, BlockLogError> {
    // Check order (fail-closed invariant):
    // 1. Minimum length & magic
    // 2. Version == 0 -> Corrupt
    // 3. Outer CRC-32 -> Corrupt on mismatch (torn write)
    // 4. Version > 2 (with valid magic + outer CRC) -> IdentityMismatch (NEVER quarantine!)
    // 5. v2 embedded PersistedIdentity decode & match -> IdentityMismatch (NEVER quarantine!)
    //    or v1 Spring-only check -> IdentityMismatch (NEVER quarantine!)
    // 6. Pre-allocation entry count bound -> entries -> exact trailing-byte consumption.
    if bytes.len() < 16 {
        return Err(BlockLogError::Corrupt("truncated fork_db file".into()));
    }
    let split = bytes.len() - 4;
    let body = &bytes[..split];
    if body[0..8] != FORK_DB_MAGIC {
        return Err(BlockLogError::Corrupt("invalid fork_db magic".into()));
    }
    let version = u32::from_le_bytes(body[8..12].try_into().expect("4 bytes"));
    if version == 0 {
        return Err(BlockLogError::Corrupt(
            "unsupported fork_db version 0".into(),
        ));
    }
    let expected_crc = u32::from_le_bytes(bytes[split..].try_into().expect("4 bytes"));
    if crc32_ieee(body) != expected_crc {
        return Err(BlockLogError::Corrupt("fork_db CRC-32 mismatch".into()));
    }
    if version > FORK_DB_VERSION {
        return Err(BlockLogError::IdentityMismatch(format!(
            "unsupported future fork_db version {version} (supported: 1..={FORK_DB_VERSION}); refusing to quarantine newer format"
        )));
    }

    let (identity, count, mut pos) = match version {
        FORK_DB_VERSION_V1 => {
            if body.len() < 16 {
                return Err(BlockLogError::Corrupt("truncated fork_db v1 header".into()));
            }
            if let Some(exp) = expected
                && !exp.is_builtin_spring()
            {
                return Err(BlockLogError::IdentityMismatch(format!(
                    "refusing to open or migrate unstamped v1 fork_db.dat for non-Spring identity ({exp}): only built-in Spring may migrate v1 fork databases"
                )));
            }
            let count = u32::from_le_bytes(body[12..16].try_into().expect("4 bytes")) as usize;
            (None, count, 16usize)
        }
        FORK_DB_VERSION => {
            if body.len() < 16 {
                return Err(BlockLogError::IdentityMismatch(
                    "fork_db v2 missing identity length field".into(),
                ));
            }
            let identity_len =
                u32::from_le_bytes(body[12..16].try_into().expect("4 bytes")) as usize;
            if identity_len == 0
                || identity_len > MAX_PERSISTED_IDENTITY_ENCODED_BYTES
                || identity_len > body.len().saturating_sub(16)
            {
                return Err(BlockLogError::IdentityMismatch(format!(
                    "invalid embedded identity length {identity_len} in fork_db v2 (max {MAX_PERSISTED_IDENTITY_ENCODED_BYTES})"
                )));
            }
            let id_end = 16 + identity_len;
            let found = PersistedIdentity::decode_exact(&body[16..id_end]).map_err(|err| {
                BlockLogError::IdentityMismatch(format!(
                    "invalid embedded persisted identity in fork_db v2: {err}"
                ))
            })?;
            if let Some(exp) = expected
                && let Some(mismatch) = exp.describe_mismatch(&found)
            {
                return Err(BlockLogError::IdentityMismatch(format!(
                    "fork_db persisted identity mismatch: {mismatch} (found: {found}; expected: {exp})"
                )));
            }
            if body.len().saturating_sub(id_end) < 4 {
                return Err(BlockLogError::Corrupt(
                    "truncated fork_db v2 entry count".into(),
                ));
            }
            let count =
                u32::from_le_bytes(body[id_end..id_end + 4].try_into().expect("4 bytes")) as usize;
            (Some(found), count, id_end + 4)
        }
        _ => unreachable!("version validated above"),
    };

    // Bound `count` against remaining payload bytes BEFORE allocating any entry structures.
    let max_entries = (body.len() - pos) / FORK_DB_ENTRY_HEADER_BYTES;
    if count > max_entries {
        return Err(BlockLogError::Corrupt(format!(
            "fork_db declared entry count {count} exceeds maximum {max_entries} for {} remaining bytes",
            body.len() - pos
        )));
    }

    let mut entries = BTreeMap::new();
    for _ in 0..count {
        if pos + FORK_DB_ENTRY_HEADER_BYTES > body.len() {
            return Err(BlockLogError::Corrupt(
                "truncated fork_db entry header".into(),
            ));
        }
        let block_num = u32::from_le_bytes(body[pos..pos + 4].try_into().expect("4 bytes"));
        let block_id =
            Checksum256::from_bytes(body[pos + 4..pos + 36].try_into().expect("32 bytes"));
        let previous_id =
            Checksum256::from_bytes(body[pos + 36..pos + 68].try_into().expect("32 bytes"));
        let raw_len =
            u32::from_le_bytes(body[pos + 68..pos + 72].try_into().expect("4 bytes")) as usize;
        pos += FORK_DB_ENTRY_HEADER_BYTES;
        if raw_len > MAX_RECORD_PAYLOAD_BYTES || raw_len > body.len() - pos {
            return Err(BlockLogError::Corrupt(
                "truncated fork_db entry payload".into(),
            ));
        }
        let raw_signed_block = body[pos..pos + raw_len].to_vec();
        pos += raw_len;
        entries.insert(
            block_id,
            Arc::new(ForkDbEntry {
                block_num,
                block_id,
                previous_id,
                raw_signed_block,
            }),
        );
    }

    if pos != body.len() {
        return Err(BlockLogError::Corrupt(
            "unexpected trailing bytes in fork_db file".into(),
        ));
    }

    Ok(DecodedForkDb {
        version,
        identity,
        entries,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn fake_block_id(num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    #[test]
    fn block_log_append_o1_lookup_reopen_and_torn_tail_recovery() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let id10 = fake_block_id(10, 0xA1);
        let id11 = fake_block_id(11, 0xB2);
        let id12 = fake_block_id(12, 0xC3);

        {
            let mut log = BlockLog::open(tmp.path()).expect("open fresh");
            assert_eq!(log.first_block_num(), None);
            log.append_raw(10, id10, b"block-10-payload").unwrap();
            log.append_raw(11, id11, b"block-11-payload").unwrap();
            log.append_raw(12, id12, b"block-12-payload").unwrap();

            // Non-contiguous append must fail cleanly.
            assert!(matches!(
                log.append_raw(14, fake_block_id(14, 1), b"gap"),
                Err(BlockLogError::NonContiguous {
                    expected: 13,
                    actual: 14
                })
            ));

            assert_eq!(log.first_block_num(), Some(10));
            assert_eq!(log.last_block_num(), Some(12));
            assert_eq!(log.get_block_id_by_num(11).unwrap(), Some(id11));
            assert_eq!(
                log.get_raw_block_by_num(10).unwrap().as_deref(),
                Some(b"block-10-payload".as_slice())
            );
            assert_eq!(
                log.get_raw_block_by_id(&id12).unwrap().as_deref(),
                Some(b"block-12-payload".as_slice())
            );
        }

        // Inject torn garbage bytes at the tail of `blocks.log` AND corrupt `blocks.index`.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(tmp.path().join("blocks.log"))
                .unwrap();
            f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03])
                .unwrap();
            let mut idx = OpenOptions::new()
                .append(true)
                .open(tmp.path().join("blocks.index"))
                .unwrap();
            idx.write_all(&[0xFF; 13]).unwrap();
        }

        // Cold reopen MUST cleanly truncate the 7 torn tail bytes and heal `blocks.index`!
        let reopened = BlockLog::open(tmp.path()).expect("reopen after torn tail");
        assert_eq!(reopened.stats().truncated_tail_bytes, 7);
        assert_eq!(reopened.block_count(), 3);
        assert_eq!(reopened.first_block_num(), Some(10));
        assert_eq!(reopened.last_block_num(), Some(12));
        assert_eq!(
            reopened.get_raw_block_by_id(&id11).unwrap().as_deref(),
            Some(b"block-11-payload".as_slice())
        );
    }

    #[test]
    fn fork_db_store_persists_competing_forks_prunes_lib_and_reopens() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("fork_db.dat");
        let id10 = fake_block_id(10, 1);
        let id11a = fake_block_id(11, 2);
        let id11b = fake_block_id(11, 3);

        {
            let mut store = ForkDbStore::open(&path).unwrap();
            store
                .insert(ForkDbEntry {
                    block_num: 10,
                    block_id: id10,
                    previous_id: fake_block_id(9, 0),
                    raw_signed_block: b"blk10".to_vec(),
                })
                .unwrap();
            store
                .insert(ForkDbEntry {
                    block_num: 11,
                    block_id: id11a,
                    previous_id: id10,
                    raw_signed_block: b"blk11a".to_vec(),
                })
                .unwrap();
            store
                .insert(ForkDbEntry {
                    block_num: 11,
                    block_id: id11b,
                    previous_id: id10,
                    raw_signed_block: b"blk11b".to_vec(),
                })
                .unwrap();
            store.persist().unwrap();
        }

        let mut reloaded = ForkDbStore::open(&path).unwrap();
        assert_eq!(reloaded.len(), 3);
        assert_eq!(reloaded.get_by_num(11).len(), 2);
        assert_eq!(
            reloaded.get_by_id(&id11b).unwrap().raw_signed_block,
            b"blk11b"
        );
        assert_eq!(reloaded.prune_irreversible(10), 1);
        assert_eq!(reloaded.len(), 2);
        reloaded.persist().unwrap();

        let reloaded2 = ForkDbStore::open(&path).unwrap();
        assert_eq!(reloaded2.len(), 2);
        assert!(reloaded2.get_by_id(&id10).is_none());
    }

    #[test]
    fn block_log_concurrent_readers_and_deleted_index_rebuild() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut log = BlockLog::open(tmp.path()).unwrap();
            for bn in 500u32..564u32 {
                let id = fake_block_id(bn, (bn & 0xFF) as u8);
                let payload = format!("block-payload-{bn:06}-data").into_bytes();
                log.append_raw(bn, id, &payload).unwrap();
            }
        }

        // Delete `blocks.index` completely and verify cold open heals it transparently.
        fs::remove_file(tmp.path().join("blocks.index")).unwrap();
        let log = std::sync::Arc::new(BlockLog::open(tmp.path()).unwrap());
        assert_eq!(log.block_count(), 64);
        assert_eq!(log.first_block_num(), Some(500));
        assert_eq!(log.last_block_num(), Some(563));

        // 8 concurrent threads hammering positioned `O(1)` lookups on the shared `&BlockLog`.
        let mut handles = Vec::new();
        for t in 0..8u32 {
            let log = std::sync::Arc::clone(&log);
            handles.push(std::thread::spawn(move || {
                for iter in 0..64u32 {
                    let bn = 500 + ((iter + t * 7) % 64);
                    let expected = format!("block-payload-{bn:06}-data").into_bytes();
                    let got = log.get_raw_block_by_num(bn).unwrap().expect("present");
                    assert_eq!(got, expected);
                    let id = fake_block_id(bn, (bn & 0xFF) as u8);
                    let got_id = log.get_raw_block_by_id(&id).unwrap().expect("by id");
                    assert_eq!(got_id, expected);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn fork_db_open_or_recover_quarantines_corrupt_file_and_cleans_orphan_temps() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("fork_db.dat");
        let orphan_tmp = tmp.path().join("fork_db.dat.tmp.9999.0");
        fs::write(&path, vec![0u8; 64]).unwrap();
        fs::write(&orphan_tmp, b"partial-write").unwrap();

        // Strict `open` still rejects corruption.
        assert!(matches!(
            ForkDbStore::open(&path),
            Err(BlockLogError::Corrupt(_))
        ));

        // Crash-resilient `open_or_recover` quarantines the corrupt file, removes orphan temps,
        // and returns a usable empty store.
        let (mut store, recovered) = ForkDbStore::open_or_recover(&path).unwrap();
        assert!(recovered.is_some());
        assert!(store.is_empty());
        assert!(!orphan_tmp.exists());
        assert!(tmp.path().join("fork_db.dat.corrupt").exists());

        store
            .insert(ForkDbEntry {
                block_num: 42,
                block_id: fake_block_id(42, 1),
                previous_id: fake_block_id(41, 1),
                raw_signed_block: b"recovered".to_vec(),
            })
            .unwrap();
        store.persist().unwrap();
        let (reloaded, recovered2) = ForkDbStore::open_or_recover(&path).unwrap();
        assert!(recovered2.is_none());
        assert_eq!(reloaded.len(), 1);
    }

    fn make_valid_signed_block(
        block_num: u32,
        prev_id: Checksum256,
        salt: u8,
    ) -> (u32, Checksum256, Vec<u8>) {
        use antelope_primitives::{
            BlockHeader, BlockSlot, FcEncode, Name, SignedBlockHeader, WireSignature,
        };
        use std::str::FromStr;

        assert!(block_num >= 1);
        let mut prev = prev_id;
        if block_num > 1 {
            prev.0[0..4].copy_from_slice(&(block_num - 1).to_be_bytes());
        } else {
            prev = Checksum256::ZERO;
        }
        let header = BlockHeader {
            timestamp: BlockSlot(2000 + block_num),
            producer: Name::from_str("eosio").expect("valid name"),
            confirmed: 0,
            previous: prev,
            transaction_mroot: Checksum256([salt; 32]),
            action_mroot: Checksum256([salt.wrapping_add(7); 32]),
            schedule_version: 1,
            new_producers: None,
            header_extensions: Vec::new(),
        };
        let block = SignedBlock {
            signed_header: SignedBlockHeader {
                header,
                producer_signature: WireSignature::K1([0x1f; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let id = block.block_id().expect("block_id");
        let raw = block.to_fc_bytes().expect("fc_encode");
        assert_eq!(block_num_from_id(&id), block_num);
        (block_num, id, raw)
    }

    pub(crate) fn make_valid_chain(
        start: u32,
        count: u32,
        base_salt: u8,
    ) -> Vec<(u32, Checksum256, Vec<u8>)> {
        let mut prev = Checksum256([base_salt; 32]);
        if start > 1 {
            prev.0[0..4].copy_from_slice(&(start - 1).to_be_bytes());
        } else {
            prev = Checksum256::ZERO;
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let bn = start + i;
            let (_, id, raw) =
                make_valid_signed_block(bn, prev, base_salt.wrapping_add((i & 0xFF) as u8));
            prev = id;
            out.push((bn, id, raw));
        }
        out
    }

    fn snapshot_dir_entries(dir: &Path) -> Vec<(String, u64)> {
        let mut entries: Vec<(String, u64)> = fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let name = e.file_name().to_string_lossy().into_owned();
                let len = e.metadata().unwrap().len();
                (name, len)
            })
            .collect();
        entries.sort();
        entries
    }

    #[test]
    fn native_v1_zero_ram_id_lookup_o1_startup_unindexed_tail_and_corrupt_tail_fallback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("v1");

        let mut ids = Vec::new();
        {
            let mut log = BlockLog::open(&dir).expect("open fresh NativeV1");
            assert_eq!(log.format(), BlockLogFormat::NativeV1);
            for bn in 1000u32..1200u32 {
                let id = fake_block_id(bn, ((bn - 1000) & 0xFF) as u8);
                let payload = format!("v1-block-{bn:06}-payload").into_bytes();
                log.append_raw_with_sync(bn, id, &payload, false).unwrap();
                ids.push((bn, id, payload));
            }
            log.sync_all().unwrap();
        }

        // 1. Clean reopen MUST take the O(1) fast path and resolve IDs with zero RAM map.
        {
            let v1 = NativeV1BlockLog::open(&dir).expect("o1 reopen");
            assert!(v1.used_o1_fast_open(), "clean reopen must use O(1) path");
            assert!(!v1.rebuilt_index());
            assert_eq!(v1.block_count(), 200);
            assert_eq!(v1.first_block_num(), Some(1000));
            assert_eq!(v1.last_block_num(), Some(1199));

            for &(bn, id, ref payload) in [&ids[0], &ids[100], &ids[199]] {
                assert_eq!(
                    v1.get_raw_block_by_id(&id).unwrap().as_deref(),
                    Some(payload.as_slice())
                );
                // Forged ID with same BE block_num prefix but different digest MUST return None.
                let forged = fake_block_id(bn, 0xFE);
                assert_ne!(forged, id);
                assert_eq!(v1.get_raw_block_by_id(&forged).unwrap(), None);
            }
            assert_eq!(v1.get_raw_block_by_id(&Checksum256::ZERO).unwrap(), None);
            assert_eq!(
                v1.get_raw_block_by_id(&fake_block_id(999, 1)).unwrap(),
                None
            );
            assert_eq!(
                v1.get_raw_block_by_id(&fake_block_id(1200, 1)).unwrap(),
                None
            );

            // Exclusive `.antelope.lock` blocks a second RW writer while RO open succeeds.
            let lock_err = NativeV1BlockLog::open(&dir).expect_err("second RW writer must fail");
            assert!(
                matches!(lock_err, BlockLogError::Io(ref e) if e.kind() == io::ErrorKind::WouldBlock),
                "expected WouldBlock lock error, got {lock_err:?}"
            );
            let ro = NativeV1BlockLog::open_read_only(&dir).expect("RO open while RW locked");
            assert_eq!(ro.block_count(), 200);
            assert_eq!(
                ro.get_raw_block_by_id(&ids[50].1).unwrap().as_deref(),
                Some(ids[50].2.as_slice())
            );
        }

        // 2. Prove O(1) startup does NOT scan middle blocks: flip 1 byte in block #1100 payload.
        let mid_idx_entry = {
            let idx_raw = fs::read(dir.join("blocks.index")).unwrap();
            let start = 100 * INDEX_ENTRY_BYTES;
            let chunk: &[u8; INDEX_ENTRY_BYTES] = idx_raw[start..start + INDEX_ENTRY_BYTES]
                .try_into()
                .unwrap();
            IndexEntry::decode(chunk)
        };
        let flip_off = mid_idx_entry.log_offset + (RECORD_HEADER_BYTES as u64) + 3;
        let orig_byte = {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.join("blocks.log"))
                .unwrap();
            let mut b = [0u8; 1];
            f.seek(SeekFrom::Start(flip_off)).unwrap();
            f.read_exact(&mut b).unwrap();
            f.seek(SeekFrom::Start(flip_off)).unwrap();
            f.write_all(&[b[0] ^ 0xFF]).unwrap();
            f.sync_all().unwrap();
            b[0]
        };
        {
            let v1 = NativeV1BlockLog::open(&dir).expect("o1 open skips middle blocks");
            assert!(
                v1.used_o1_fast_open(),
                "O(1) startup must validate header/first/tail without scanning middle block #1100"
            );
            assert_eq!(v1.block_count(), 200);
            assert_eq!(v1.stats().truncated_tail_bytes, 0);
            // Reading the corrupted middle block still fails CRC-32 honestly!
            assert!(matches!(
                v1.get_raw_block_by_num(1100),
                Err(BlockLogError::Corrupt(_))
            ));
            assert!(matches!(
                v1.get_raw_block_by_id(&ids[100].1),
                Err(BlockLogError::Corrupt(_))
            ));
            // Uncorrupted first and last blocks remain readable.
            assert_eq!(
                v1.get_raw_block_by_id(&ids[0].1).unwrap().as_deref(),
                Some(ids[0].2.as_slice())
            );
            assert_eq!(
                v1.get_raw_block_by_id(&ids[199].1).unwrap().as_deref(),
                Some(ids[199].2.as_slice())
            );
        }
        // Restore middle byte cleanly.
        {
            let mut f = OpenOptions::new()
                .write(true)
                .open(dir.join("blocks.log"))
                .unwrap();
            f.seek(SeekFrom::Start(flip_off)).unwrap();
            f.write_all(&[orig_byte]).unwrap();
            f.sync_all().unwrap();
        }

        // 3. O(1) suffix recovery: append one complete valid record (#1200) directly to `blocks.log`
        //    (without updating `blocks.index`) PLUS 11 torn garbage bytes!
        let id1200 = fake_block_id(1200, 0x77);
        let payload1200 = b"recovered-unindexed-tail-1200";
        let mut rec1200 =
            Vec::with_capacity(RECORD_HEADER_BYTES + payload1200.len() + RECORD_TRAILER_BYTES);
        rec1200.extend_from_slice(&1200u32.to_le_bytes());
        rec1200.extend_from_slice(id1200.as_bytes());
        rec1200.extend_from_slice(&(payload1200.len() as u32).to_le_bytes());
        rec1200.extend_from_slice(payload1200);
        let crc1200 = crc32_ieee(&rec1200);
        rec1200.extend_from_slice(&crc1200.to_le_bytes());
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.join("blocks.log"))
                .unwrap();
            f.write_all(&rec1200).unwrap();
            f.write_all(&[0xBA; 11]).unwrap();
            f.sync_all().unwrap();
        }
        {
            let v1 = NativeV1BlockLog::open(&dir).expect("o1 suffix heal");
            assert!(
                v1.used_o1_fast_open(),
                "unindexed suffix + torn tail must heal via O(1) suffix scan"
            );
            assert!(v1.rebuilt_index());
            assert_eq!(v1.block_count(), 201);
            assert_eq!(v1.last_block_num(), Some(1200));
            assert_eq!(v1.stats().truncated_tail_bytes, 11);
            assert_eq!(
                v1.get_raw_block_by_id(&id1200).unwrap().as_deref(),
                Some(payload1200.as_slice())
            );
        }

        // 4. Corrupt the tail record's CRC -> O(1) check fails -> triggers streaming fallback
        //    rebuild which truncates the corrupt tail record and heals `blocks.index`!
        {
            let log_len = fs::metadata(dir.join("blocks.log")).unwrap().len();
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.join("blocks.log"))
                .unwrap();
            let mut last_b = [0u8; 1];
            f.seek(SeekFrom::Start(log_len - 1)).unwrap();
            f.read_exact(&mut last_b).unwrap();
            f.seek(SeekFrom::Start(log_len - 1)).unwrap();
            f.write_all(&[last_b[0] ^ 0x01]).unwrap();
            f.sync_all().unwrap();
        }
        {
            let v1 = NativeV1BlockLog::open(&dir).expect("fallback rebuild on corrupt tail");
            assert!(
                !v1.used_o1_fast_open(),
                "corrupt tail CRC must trigger streaming fallback rebuild"
            );
            assert!(v1.rebuilt_index());
            assert_eq!(v1.block_count(), 200);
            assert_eq!(v1.last_block_num(), Some(1199));
            assert_eq!(v1.stats().truncated_tail_bytes, rec1200.len() as u64);
            assert_eq!(v1.get_raw_block_by_num(1200).unwrap(), None);
            assert_eq!(
                v1.get_raw_block_by_id(&ids[199].1).unwrap().as_deref(),
                Some(ids[199].2.as_slice())
            );
        }
    }

    #[test]
    fn native_v2_stride_rotation_archival_multi_segment_stats_and_auto_reopen() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("v2-blocks");
        let archive_dir = tmp.path().join("v2-archive");

        let blocks: Vec<(u32, Checksum256, Vec<u8>)> = (1u32..=60u32)
            .map(|bn| {
                let id = fake_block_id(bn, (bn & 0xFF) as u8);
                let mut payload = format!("native-v2-block-{bn:06}-").into_bytes();
                payload.extend_from_slice(&[0x5Au8; 128]);
                (bn, id, payload)
            })
            .collect();

        {
            let cfg = BlockLogConfig::native_v2()
                .with_frame_blocks(8)
                .with_stride(16)
                .with_max_retained_files(Some(2))
                .with_archive_dir(Some(archive_dir.clone()));
            let mut log = BlockLog::open_with_config(&dir, cfg).expect("open NativeV2");
            assert_eq!(log.format(), BlockLogFormat::NativeV2);
            assert_eq!(log.first_block_num(), None);
            assert_eq!(log.last_block_num(), None);

            for (bn, id, payload) in &blocks {
                log.append_raw_with_sync(*bn, *id, payload, false).unwrap();
            }
            log.sync_all().unwrap();

            // 3 rotations occurred: 1-16 (archived), 17-32 (retained), 33-48 (retained),
            // plus active chunk 49-56 + tip.wal 57-60.
            assert_eq!(log.first_block_num(), Some(17));
            assert_eq!(log.last_block_num(), Some(60));
            assert_eq!(log.block_count(), 44);

            // Archived segment `1-16` moved cleanly to `archive_dir`.
            assert!(archive_dir.join("blocks-1-16.zblk").is_file());
            assert!(archive_dir.join("blocks-1-16.zidx").is_file());
            assert!(!dir.join("blocks-1-16.zblk").is_file());
            assert!(dir.join("blocks-17-32.zblk").is_file());
            assert!(dir.join("blocks-33-48.zblk").is_file());

            // Exact multi-segment `log_bytes` and `index_bytes` verification against filesystem!
            let stats = log.stats();
            let expected_log_bytes = fs::metadata(dir.join("blocks-17-32.zblk")).unwrap().len()
                + fs::metadata(dir.join("blocks-33-48.zblk")).unwrap().len()
                + fs::metadata(dir.join("blocks_active.zblk")).unwrap().len()
                + fs::metadata(dir.join("blocks_tip.wal")).unwrap().len();
            let expected_index_bytes = fs::metadata(dir.join("blocks-17-32.zidx")).unwrap().len()
                + fs::metadata(dir.join("blocks-33-48.zidx")).unwrap().len()
                + fs::metadata(dir.join("blocks_active.zidx")).unwrap().len();
            assert_eq!(stats.log_bytes, expected_log_bytes);
            assert_eq!(stats.index_bytes, expected_index_bytes);
            assert!(stats.index_bytes > 0);
            assert_eq!(stats.first_block_num, 17);
            assert_eq!(stats.last_block_num, 60);
            assert_eq!(stats.block_count, 44);

            // Evicted blocks return None; all retained/active/tip blocks roundtrip by num & ID.
            assert_eq!(log.get_raw_block_by_num(1).unwrap(), None);
            assert_eq!(log.get_raw_block_by_id(&blocks[0].1).unwrap(), None);
            for (bn, id, payload) in &blocks[16..] {
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(payload.as_slice())
                );
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(payload.as_slice())
                );
            }
            assert_eq!(
                log.get_raw_block_by_id(&fake_block_id(25, 0xFF)).unwrap(),
                None
            );
        }

        // Cold reopen via legacy `BlockLog::open(&dir)` (Auto) MUST detect NativeV2 and adopt
        // on-disk `frame_blocks = 8` automatically!
        let reopened = std::sync::Arc::new(BlockLog::open(&dir).expect("auto reopen NativeV2"));
        assert_eq!(reopened.format(), BlockLogFormat::NativeV2);
        assert_eq!(reopened.first_block_num(), Some(17));
        assert_eq!(reopened.last_block_num(), Some(60));
        assert_eq!(reopened.block_count(), 44);

        // Concurrent multi-thread reads on shared `Arc<BlockLog>`.
        let mut threads = Vec::new();
        for t in 0..4u32 {
            let log = std::sync::Arc::clone(&reopened);
            let sample = blocks[16..].to_vec();
            threads.push(std::thread::spawn(move || {
                for i in 0..sample.len() {
                    let (bn, id, ref expected) = sample[(i + (t as usize) * 5) % sample.len()];
                    assert_eq!(log.get_raw_block_by_num(bn).unwrap().unwrap(), *expected);
                    assert_eq!(log.get_raw_block_by_id(&id).unwrap().unwrap(), *expected);
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
    }

    #[test]
    fn spring_drop_in_stride_roundtrip_and_auto_detect() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("spring-blocks");
        let chain_id = Checksum256::from_bytes([0x42; 32]);
        let chain = make_valid_chain(501, 30, 0x10);

        {
            let cfg = BlockLogConfig::spring()
                .with_chain_id(chain_id)
                .with_stride(10);
            let mut log = BlockLog::open_with_config(&dir, cfg).expect("open Spring");
            assert_eq!(log.format(), BlockLogFormat::Spring);

            // Append first 25 blocks (501..=525): rotates 501-510 & 511-520, active 521-525.
            let (bn0, id0) = log.append_signed_block(&chain[0].2).unwrap();
            assert_eq!((bn0, id0), (chain[0].0, chain[0].1));
            for (bn, id, raw) in &chain[1..25] {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();

            assert!(dir.join("blocks-501-510.log").is_file());
            assert!(dir.join("blocks-511-520.log").is_file());
            assert!(dir.join("blocks.log").is_file());

            let stats = log.stats();
            assert_eq!(stats.first_block_num, 501);
            assert_eq!(stats.last_block_num, 525);
            assert_eq!(stats.block_count, 25);
            let expected_log_bytes = fs::metadata(dir.join("blocks-501-510.log")).unwrap().len()
                + fs::metadata(dir.join("blocks-511-520.log")).unwrap().len()
                + fs::metadata(dir.join("blocks.log")).unwrap().len();
            let expected_idx_bytes = fs::metadata(dir.join("blocks-501-510.index"))
                .unwrap()
                .len()
                + fs::metadata(dir.join("blocks-511-520.index"))
                    .unwrap()
                    .len()
                + fs::metadata(dir.join("blocks.index")).unwrap().len();
            assert_eq!(stats.log_bytes, expected_log_bytes);
            assert_eq!(stats.index_bytes, expected_idx_bytes);

            for (bn, id, raw) in &chain[..25] {
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
            assert_eq!(
                log.get_raw_block_by_id(&fake_block_id(505, 0xFF)).unwrap(),
                None
            );
        }

        // Reopen via `Auto`, continue appending 526..=530 (rotates 521-530!).
        {
            let cfg = BlockLogConfig::default()
                .with_chain_id(chain_id)
                .with_stride(10);
            let mut log = BlockLog::open_with_config(&dir, cfg).expect("auto reopen Spring");
            assert_eq!(log.format(), BlockLogFormat::Spring);
            for (bn, id, raw) in &chain[25..] {
                log.append_raw(*bn, *id, raw).unwrap();
            }
            assert!(dir.join("blocks-521-530.log").is_file());
            assert_eq!(log.first_block_num(), Some(501));
            assert_eq!(log.last_block_num(), Some(530));
            assert_eq!(log.block_count(), 30);
        }

        // Read-only reopen works even when directory only has rotated `.log` segments!
        {
            let mut ro =
                BlockLog::open_with_config(&dir, BlockLogConfig::default().with_read_only(true))
                    .expect("auto RO reopen rotated-only Spring");
            assert_eq!(ro.format(), BlockLogFormat::Spring);
            assert_eq!(ro.block_count(), 30);
            for (bn, id, raw) in &chain {
                assert_eq!(
                    ro.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(ro.get_block_id_by_num(*bn).unwrap(), Some(*id));
            }
            assert!(ro.append_raw(531, fake_block_id(531, 1), b"x").is_err());
        }
    }

    #[test]
    fn hybrid_seamless_cross_cutoff_reads_writes_reopen_and_fail_fast_guards() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let spring_dir = tmp.path().join("spring-history");
        let hybrid_dir = tmp.path().join("hybrid-blocks");
        let chain_id = Checksum256::from_bytes([0x77; 32]);

        // Seed Spring directory with blocks 101..=120 (stride 10 => rotated 101-110 + active 111-120).
        let spring_chain = make_valid_chain(101, 20, 0x20);
        {
            let mut sp = BlockLog::open_with_config(
                &spring_dir,
                BlockLogConfig::spring()
                    .with_chain_id(chain_id)
                    .with_stride(10),
            )
            .expect("seed Spring");
            for (bn, id, raw) in &spring_chain {
                sp.append_raw(*bn, *id, raw).unwrap();
            }
        }
        // Remove `.antelope.lock` from `spring_dir` so we can prove Hybrid NEVER recreates it!
        let _ = fs::remove_file(spring_dir.join(".antelope.lock"));
        let spring_snapshot_before = snapshot_dir_entries(&spring_dir);

        // Build distinct post-cutoff blocks 116..=140 chained onto Spring block #115.
        let cutoff_bn = 115u32;
        let cutoff_id = spring_chain[(cutoff_bn - 101) as usize].1;
        let mut native_chain = Vec::new();
        let mut prev = cutoff_id;
        for i in 0..25u32 {
            let bn = cutoff_bn + 1 + i;
            let (_, id, raw) = make_valid_signed_block(bn, prev, 0xA0u8.wrapping_add(i as u8));
            prev = id;
            native_chain.push((bn, id, raw));
        }
        assert_ne!(
            native_chain[0].1, spring_chain[15].1,
            "post-cutoff native #116 must differ from unpinned Spring #116"
        );

        // Fail the first native WAL open after the manifest has reached disk. Auto
        // must recover the pinned hybrid format on restart, even without mount flags.
        let interrupted = tmp.path().join("interrupted-hybrid");
        fs::create_dir_all(interrupted.join("blocks_tip.wal")).unwrap();
        let cfg = BlockLogConfig::hybrid(&spring_dir)
            .with_chain_id(chain_id)
            .with_hybrid_cutoff_block(cutoff_bn);
        assert!(BlockLog::open_with_config(&interrupted, cfg).is_err());
        assert!(interrupted.join(HYBRID_CUTOFF_FILENAME).is_file());
        fs::remove_dir(interrupted.join("blocks_tip.wal")).unwrap();
        let recovered = BlockLog::open(&interrupted).unwrap();
        assert_eq!(recovered.format(), BlockLogFormat::Hybrid);
        assert_eq!(recovered.last_block_num(), Some(cutoff_bn));
        drop(recovered);

        // 1. Mount Hybrid with explicit `hybrid_cutoff_block = 115` (< Spring last 120).
        {
            let cfg = BlockLogConfig::hybrid(&spring_dir)
                .with_chain_id(chain_id)
                .with_hybrid_cutoff_block(cutoff_bn)
                .with_frame_blocks(4)
                .with_stride(8);
            let mut log = BlockLog::open_with_config(&hybrid_dir, cfg).expect("open Hybrid");
            assert_eq!(log.format(), BlockLogFormat::Hybrid);
            assert!(hybrid_dir.join(HYBRID_CUTOFF_FILENAME).is_file());
            assert_eq!(log.first_block_num(), Some(101));
            assert_eq!(log.last_block_num(), Some(115));
            assert_eq!(log.block_count(), 15);
            // Spring blocks > cutoff_block MUST NOT leak!
            assert_eq!(log.get_raw_block_by_num(116).unwrap(), None);
            assert_eq!(log.get_raw_block_by_id(&spring_chain[15].1).unwrap(), None);

            // Non-contiguous appends at <= cutoff or skipping 116 MUST fail cleanly.
            assert!(matches!(
                log.append_raw(115, cutoff_id, &spring_chain[14].2),
                Err(BlockLogError::NonContiguous {
                    expected: 116,
                    actual: 115
                })
            ));
            assert!(matches!(
                log.append_raw(117, native_chain[1].1, &native_chain[1].2),
                Err(BlockLogError::NonContiguous {
                    expected: 116,
                    actual: 117
                })
            ));

            // Append 20 new blocks (116..=135) into NativeV2 Zstd stride segments!
            for (bn, id, raw) in &native_chain[..20] {
                log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
            }
            log.sync_all().unwrap();

            assert_eq!(log.first_block_num(), Some(101));
            assert_eq!(log.last_block_num(), Some(135));
            assert_eq!(log.block_count(), 35);

            // Seamless reads across cutoff boundary (101..=115 from Spring, 116..=135 from NativeV2).
            for (bn, id, raw) in &spring_chain[..15] {
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
            for (bn, id, raw) in &native_chain[..20] {
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
            // Old Spring #116 ID still returns None!
            assert_eq!(log.get_raw_block_by_id(&spring_chain[15].1).unwrap(), None);

            // Multi-segment stats reflect BOTH Spring and NativeV2 byte totals!
            let stats = log.stats();
            let spring_ro =
                SpringBlockLog::open_ro(SpringBlockLogConfig::new(&spring_dir)).unwrap();
            assert!(stats.log_bytes > spring_ro.stats().log_bytes);
            assert!(stats.index_bytes > spring_ro.stats().index_bytes);
        }

        // Verify `spring_dir` was NEVER mutated (not even `.antelope.lock` created!).
        assert!(!spring_dir.join(".antelope.lock").exists());
        assert_eq!(snapshot_dir_entries(&spring_dir), spring_snapshot_before);

        // 2. Cold reopen via `BlockLog::open` (`Auto`) -> detects Hybrid, adopts `frame_blocks=4`,
        //    reads all 35 blocks, and appends 136..=140!
        {
            let mut reopened = BlockLog::open(&hybrid_dir).expect("auto reopen Hybrid");
            assert_eq!(reopened.format(), BlockLogFormat::Hybrid);
            assert_eq!(reopened.first_block_num(), Some(101));
            assert_eq!(reopened.last_block_num(), Some(135));
            assert_eq!(reopened.block_count(), 35);
            for (bn, id, raw) in &native_chain[20..] {
                reopened.append_raw(*bn, *id, raw).unwrap();
            }
            assert_eq!(reopened.last_block_num(), Some(140));
            assert_eq!(reopened.block_count(), 40);
            assert_eq!(
                reopened
                    .get_signed_block_by_id(&spring_chain[0].1)
                    .unwrap()
                    .unwrap()
                    .block_num(),
                101
            );
            assert_eq!(
                reopened
                    .get_signed_block_by_id(&native_chain[24].1)
                    .unwrap()
                    .unwrap()
                    .block_num(),
                140
            );
        }
        assert_eq!(snapshot_dir_entries(&spring_dir), spring_snapshot_before);

        // 3. Fail-fast config/on-disk disagreement guards!
        let other_spring = tmp.path().join("other-spring");
        fs::create_dir_all(&other_spring).unwrap();
        assert!(
            BlockLog::open_with_config(
                &hybrid_dir,
                BlockLogConfig::hybrid(&other_spring).with_frame_blocks(4)
            )
            .is_err(),
            "changing spring_dir on existing Hybrid dir must fail fast"
        );
        assert!(
            BlockLog::open_with_config(
                &hybrid_dir,
                BlockLogConfig::hybrid(&spring_dir)
                    .with_frame_blocks(4)
                    .with_chain_id(Checksum256::from_bytes([0x99; 32]))
            )
            .is_err(),
            "mismatched chain_id on existing Hybrid dir must fail fast"
        );
        assert!(
            BlockLog::open_with_config(
                &hybrid_dir,
                BlockLogConfig::hybrid(&spring_dir)
                    .with_frame_blocks(4)
                    .with_hybrid_cutoff_block(114)
            )
            .is_err(),
            "mismatched hybrid_cutoff_block must fail fast"
        );
        assert!(
            BlockLog::open_with_config(&hybrid_dir, BlockLogConfig::native_v2()).is_err(),
            "opening Hybrid dir as NativeV2 must fail fast"
        );
        assert!(
            BlockLog::open_with_config(&hybrid_dir, BlockLogConfig::spring()).is_err(),
            "opening Hybrid dir as Spring must fail fast"
        );
        assert!(
            BlockLog::open_with_config(&hybrid_dir, BlockLogConfig::native_v1()).is_err(),
            "opening Hybrid dir as NativeV1 must fail fast"
        );
        assert!(
            BlockLog::open_with_config(&spring_dir, BlockLogConfig::hybrid(&spring_dir)).is_err(),
            "Hybrid dir == spring_dir must fail fast"
        );
        assert!(
            BlockLog::open_with_config(
                tmp.path().join("missing-spring-dir"),
                BlockLogConfig {
                    format: BlockLogFormat::Hybrid,
                    ..BlockLogConfig::default()
                }
            )
            .is_err(),
            "Hybrid without spring_dir on fresh dir must fail fast"
        );

        // Tampering `cutoff_block_id` in `hybrid_cutoff.toml` MUST fail with BlockIdMismatch!
        let cutoff_path = hybrid_dir.join(HYBRID_CUTOFF_FILENAME);
        let mut tampered_manifest: HybridCutoffManifest =
            toml::from_str(&fs::read_to_string(&cutoff_path).unwrap()).unwrap();
        let bad_cutoff_id = fake_block_id(cutoff_bn, 0xEE);
        tampered_manifest.cutoff_block_id = hex::encode(bad_cutoff_id.as_bytes());
        fs::write(
            &cutoff_path,
            toml::to_string_pretty(&tampered_manifest).unwrap(),
        )
        .unwrap();
        let err = BlockLog::open(&hybrid_dir).expect_err("tampered cutoff_block_id must fail");
        assert!(
            matches!(err, BlockLogError::BlockIdMismatch { .. }),
            "expected BlockIdMismatch, got {err:?}"
        );
    }

    #[test]
    fn auto_format_detection_and_mismatch_fail_fast_matrix() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. Empty dir defaults: `BlockLog::open` -> NativeV1; `open_with_config(Auto)` -> NativeV2.
        let d_v1 = tmp.path().join("auto-v1");
        {
            let mut log = BlockLog::open(&d_v1).unwrap();
            assert_eq!(log.format(), BlockLogFormat::NativeV1);
            log.append_raw(1, fake_block_id(1, 1), b"v1").unwrap();
        }
        let d_v2 = tmp.path().join("auto-v2");
        {
            let mut log = BlockLog::open_with_config(&d_v2, BlockLogConfig::default()).unwrap();
            assert_eq!(log.format(), BlockLogFormat::NativeV2);
            log.append_raw(1, fake_block_id(1, 2), b"v2").unwrap();
        }
        let d_sp = tmp.path().join("auto-spring");
        let sp_chain = make_valid_chain(10, 3, 0x33);
        {
            let mut log = BlockLog::open_with_config(&d_sp, BlockLogConfig::spring()).unwrap();
            assert_eq!(log.format(), BlockLogFormat::Spring);
            for (bn, id, raw) in &sp_chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }
        let d_hy = tmp.path().join("auto-hybrid");
        {
            let log = BlockLog::open_with_config(&d_hy, BlockLogConfig::hybrid(&d_sp)).unwrap();
            assert_eq!(log.format(), BlockLogFormat::Hybrid);
            assert_eq!(log.last_block_num(), Some(12));
        }

        // 2. `Auto` detects all 4 layouts unambiguously.
        assert_eq!(
            BlockLog::open_with_config(&d_v1, BlockLogConfig::default())
                .unwrap()
                .format(),
            BlockLogFormat::NativeV1
        );
        assert_eq!(
            BlockLog::open(&d_v2).unwrap().format(),
            BlockLogFormat::NativeV2
        );
        assert_eq!(
            BlockLog::open(&d_sp).unwrap().format(),
            BlockLogFormat::Spring
        );
        assert_eq!(
            BlockLog::open(&d_hy).unwrap().format(),
            BlockLogFormat::Hybrid
        );

        // 3. Every cross-format mismatch fails fast!
        assert!(BlockLog::open_with_config(&d_v1, BlockLogConfig::native_v2()).is_err());
        assert!(BlockLog::open_with_config(&d_v1, BlockLogConfig::spring()).is_err());
        assert!(BlockLog::open_with_config(&d_v1, BlockLogConfig::hybrid(&d_sp)).is_err());

        assert!(BlockLog::open_with_config(&d_v2, BlockLogConfig::native_v1()).is_err());
        assert!(BlockLog::open_with_config(&d_v2, BlockLogConfig::spring()).is_err());
        assert!(BlockLog::open_with_config(&d_v2, BlockLogConfig::hybrid(&d_sp)).is_err());

        assert!(BlockLog::open_with_config(&d_sp, BlockLogConfig::native_v1()).is_err());
        assert!(BlockLog::open_with_config(&d_sp, BlockLogConfig::native_v2()).is_err());
        assert!(BlockLog::open_with_config(&d_sp, BlockLogConfig::hybrid(&d_sp)).is_err());

        assert!(BlockLog::open_with_config(&d_hy, BlockLogConfig::native_v1()).is_err());
        assert!(BlockLog::open_with_config(&d_hy, BlockLogConfig::native_v2()).is_err());
        assert!(BlockLog::open_with_config(&d_hy, BlockLogConfig::spring()).is_err());

        // 4. Conflicting mixed files (`ANTBLKLG` + `blocks_active.zblk`) fail fast!
        let mixed = tmp.path().join("mixed");
        fs::create_dir_all(&mixed).unwrap();
        fs::copy(d_v1.join("blocks.log"), mixed.join("blocks.log")).unwrap();
        fs::copy(
            d_v2.join("blocks_active.zblk"),
            mixed.join("blocks_active.zblk"),
        )
        .unwrap();
        assert!(matches!(
            BlockLog::open(&mixed),
            Err(BlockLogError::Corrupt(_))
        ));
    }

    #[test]
    fn hybrid_only_options_fail_fast_for_auto_and_explicit_non_hybrid_formats() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Seed existing NativeV1, NativeV2, Spring, and Hybrid directories.
        let d_v1 = tmp.path().join("existing-v1");
        {
            let mut log = BlockLog::open(&d_v1).unwrap();
            log.append_raw(1, fake_block_id(1, 1), b"v1").unwrap();
        }
        let d_v2 = tmp.path().join("existing-v2");
        {
            let mut log = BlockLog::open_with_config(&d_v2, BlockLogConfig::native_v2()).unwrap();
            log.append_raw(1, fake_block_id(1, 2), b"v2").unwrap();
        }
        let d_sp = tmp.path().join("existing-spring");
        let sp_chain = make_valid_chain(20, 3, 0x44);
        {
            let mut log = BlockLog::open_with_config(&d_sp, BlockLogConfig::spring()).unwrap();
            for (bn, id, raw) in &sp_chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }
        let d_hy = tmp.path().join("existing-hybrid");
        {
            let log = BlockLog::open_with_config(&d_hy, BlockLogConfig::hybrid(&d_sp)).unwrap();
            assert_eq!(log.format(), BlockLogFormat::Hybrid);
        }

        // 1. `Auto` + Hybrid-only options on an EMPTY directory MUST fail fast without creating files!
        let empty_dir = tmp.path().join("empty-auto-guard");
        let auto_with_spring_dir = BlockLogConfig {
            spring_dir: Some(d_sp.clone()),
            ..BlockLogConfig::default()
        };
        assert!(matches!(
            BlockLog::open_with_config(&empty_dir, auto_with_spring_dir.clone()),
            Err(BlockLogError::Corrupt(_))
        ));
        assert!(
            !empty_dir.exists(),
            "failed Auto + spring_dir open must not create or initialize directory"
        );
        assert!(matches!(
            BlockLog::open_with_config(
                &empty_dir,
                BlockLogConfig::default().with_spring_retained_dir(Some(PathBuf::from("retained")))
            ),
            Err(BlockLogError::Corrupt(_))
        ));
        assert!(matches!(
            BlockLog::open_with_config(
                &empty_dir,
                BlockLogConfig::default().with_hybrid_cutoff_block(21)
            ),
            Err(BlockLogError::Corrupt(_))
        ));

        // 2. `Auto` + Hybrid-only options on existing NON-Hybrid dirs (V1, V2, Spring) MUST fail fast!
        for non_hybrid_dir in [&d_v1, &d_v2, &d_sp] {
            assert!(matches!(
                BlockLog::open_with_config(non_hybrid_dir, auto_with_spring_dir.clone()),
                Err(BlockLogError::Corrupt(_))
            ));
            assert!(matches!(
                BlockLog::open_with_config(
                    non_hybrid_dir,
                    BlockLogConfig::default()
                        .with_spring_retained_dir(Some(PathBuf::from("retained")))
                ),
                Err(BlockLogError::Corrupt(_))
            ));
            assert!(matches!(
                BlockLog::open_with_config(
                    non_hybrid_dir,
                    BlockLogConfig::default().with_hybrid_cutoff_block(21)
                ),
                Err(BlockLogError::Corrupt(_))
            ));
        }

        // 3. Explicit non-Hybrid formats (`NativeV1`, `NativeV2`, `Spring`) with Hybrid-only options
        //    (`spring_dir`, `spring_retained_dir`, `hybrid_cutoff_block`) MUST fail fast!
        let fresh = tmp.path().join("fresh-explicit-guard");
        for fmt in [
            BlockLogFormat::NativeV1,
            BlockLogFormat::NativeV2,
            BlockLogFormat::Spring,
        ] {
            let with_sd = BlockLogConfig {
                format: fmt,
                spring_dir: Some(d_sp.clone()),
                ..BlockLogConfig::default()
            };
            assert!(matches!(
                BlockLog::open_with_config(&fresh, with_sd),
                Err(BlockLogError::Corrupt(_))
            ));

            let with_srd = BlockLogConfig {
                format: fmt,
                spring_retained_dir: Some(PathBuf::from("retained")),
                ..BlockLogConfig::default()
            };
            assert!(matches!(
                BlockLog::open_with_config(&fresh, with_srd),
                Err(BlockLogError::Corrupt(_))
            ));

            let with_cut = BlockLogConfig {
                format: fmt,
                hybrid_cutoff_block: Some(21),
                ..BlockLogConfig::default()
            };
            assert!(matches!(
                BlockLog::open_with_config(&fresh, with_cut),
                Err(BlockLogError::Corrupt(_))
            ));
        }
        assert!(!fresh.exists());

        // 4. `Auto` + matching Hybrid options on an EXISTING `Hybrid` directory succeeds cleanly,
        //    while contradicting `spring_retained_dir` fails fast!
        let auto_matching = BlockLogConfig {
            format: BlockLogFormat::Auto,
            spring_dir: Some(d_sp.clone()),
            hybrid_cutoff_block: Some(22),
            ..BlockLogConfig::default()
        };
        let reopened = BlockLog::open_with_config(&d_hy, auto_matching)
            .expect("Auto + matching Hybrid options on existing Hybrid dir must succeed");
        assert_eq!(reopened.format(), BlockLogFormat::Hybrid);
        assert_eq!(reopened.last_block_num(), Some(22));
        drop(reopened);

        assert!(matches!(
            BlockLog::open_with_config(
                &d_hy,
                BlockLogConfig::hybrid(&d_sp)
                    .with_spring_retained_dir(Some(PathBuf::from("different-retained")))
            ),
            Err(BlockLogError::Corrupt(_))
        ));
    }
}

#[cfg(test)]
mod prr057_tests {
    use super::*;
    use crate::tail_recovery::{TORN_TAIL_BACKUP_INFIX, TORN_TAIL_WINDOW_BYTES};

    fn id(bn: u32) -> Checksum256 {
        let mut bytes = [0x6B; 32];
        bytes[0..4].copy_from_slice(&bn.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    /// Deterministic incompressible payload (xorshift), never all-zero.
    fn payload(bn: u32, len: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(bn);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x as u8) | 1
            })
            .collect()
    }

    fn tail_backups(dir: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(TORN_TAIL_BACKUP_INFIX))
            })
            .collect();
        out.sort();
        out
    }

    fn flip_byte(path: &Path, offset: u64) {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let mut b = [0u8; 1];
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.read_exact(&mut b).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.write_all(&[b[0] ^ 0xFF]).unwrap();
        f.sync_all().unwrap();
    }

    fn find(haystack: &[u8], needle: &[u8]) -> u64 {
        haystack
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle present") as u64
    }

    fn v1_record_len(payload_len: usize) -> u64 {
        (RECORD_HEADER_BYTES + payload_len + RECORD_TRAILER_BYTES) as u64
    }

    #[test]
    fn prr057_native_v1_torn_tail_and_torn_index_use_o1_path_with_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        {
            let mut log = BlockLog::open(dir).unwrap();
            for bn in 1..=3 {
                log.append_raw(bn, id(bn), &payload(bn, 64)).unwrap();
            }
        }
        let clean_len = fs::metadata(dir.join("blocks.log")).unwrap().len();

        // Crash mid-append of block 4: its header (declaring 1000 payload bytes) and 100 bytes
        // of payload reached blocks.log, and a partial 20-byte entry reached blocks.index.
        let mut torn = Vec::new();
        torn.extend_from_slice(&4u32.to_le_bytes());
        torn.extend_from_slice(id(4).as_bytes());
        torn.extend_from_slice(&1000u32.to_le_bytes());
        torn.extend_from_slice(&payload(4, 100));
        {
            let mut lf = OpenOptions::new()
                .append(true)
                .open(dir.join("blocks.log"))
                .unwrap();
            lf.write_all(&torn).unwrap();
            let mut xf = OpenOptions::new()
                .append(true)
                .open(dir.join("blocks.index"))
                .unwrap();
            xf.write_all(&[0xEE; 20]).unwrap();
        }

        {
            let v1 = NativeV1BlockLog::open(dir).unwrap();
            // The torn index is trimmed and the O(1) suffix path is reused (no full rescan).
            assert!(v1.used_o1_fast_open());
            assert!(v1.rebuilt_index());
            assert_eq!(v1.block_count(), 3);
            assert_eq!(v1.stats().truncated_tail_bytes, torn.len() as u64);
        }
        assert_eq!(
            fs::metadata(dir.join("blocks.log")).unwrap().len(),
            clean_len
        );
        assert_eq!(
            fs::metadata(dir.join("blocks.index")).unwrap().len(),
            3 * INDEX_ENTRY_BYTES as u64
        );
        let backups = tail_backups(dir);
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert_eq!(fs::read(&backups[0]).unwrap(), torn);

        // The node continues from the last good block.
        let mut log = BlockLog::open(dir).unwrap();
        log.append_raw(4, id(4), &payload(4, 64)).unwrap();
        drop(log);
        let log = BlockLog::open(dir).unwrap();
        assert_eq!(log.last_block_num(), Some(4));
        assert_eq!(
            log.get_raw_block_by_num(2).unwrap(),
            Some(payload(2, 64)),
            "earlier blocks intact"
        );
    }

    #[test]
    fn prr057_native_v1_deep_corruption_fails_closed_then_repair_backs_up_and_truncates() {
        const LEN: usize = 512 * 1024;
        const COUNT: u32 = 11;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("blocks");
        {
            let mut log = BlockLog::open(&dir).unwrap();
            for bn in 1..=COUNT {
                log.append_raw_with_sync(bn, id(bn), &payload(bn, LEN), false)
                    .unwrap();
            }
            log.sync_all().unwrap();
        }
        let log_path = dir.join("blocks.log");
        let index_path = dir.join("blocks.index");
        // Bit rot inside block 3's payload; more than the torn-tail window of valid blocks
        // follow it.
        let rec3 = BLOCK_LOG_HEADER_BYTES + 2 * v1_record_len(LEN);
        flip_byte(&log_path, rec3 + RECORD_HEADER_BYTES as u64 + 1000);
        let corrupted = fs::read(&log_path).unwrap();
        assert!(corrupted.len() as u64 - rec3 > TORN_TAIL_WINDOW_BYTES);

        // (a) blocks.index lags (crash before index sync): the O(1) suffix scan hits block 3.
        {
            let f = OpenOptions::new().write(true).open(&index_path).unwrap();
            f.set_len(2 * INDEX_ENTRY_BYTES as u64).unwrap();
        }
        let err = BlockLog::open(&dir).expect_err("deep corruption must fail closed");
        let msg = err.to_string();
        assert!(matches!(err, BlockLogError::Corrupt(_)), "{msg}");
        assert!(msg.contains("blocks repair"), "{msg}");
        assert!(msg.contains(&format!("offset {rec3}")), "{msg}");
        assert_eq!(fs::read(&log_path).unwrap(), corrupted, "log untouched");
        assert_eq!(
            fs::metadata(&index_path).unwrap().len(),
            2 * INDEX_ENTRY_BYTES as u64,
            "index untouched"
        );
        assert!(tail_backups(&dir).is_empty());

        // (b) blocks.index missing: the full streaming rebuild hits block 3 as well.
        fs::remove_file(&index_path).unwrap();
        let err = BlockLog::open(&dir).expect_err("deep corruption must fail closed");
        assert!(matches!(err, BlockLogError::Corrupt(_)), "{err}");
        assert_eq!(fs::read(&log_path).unwrap(), corrupted, "log untouched");
        assert!(tail_backups(&dir).is_empty());
        assert!(
            !fs::read_dir(&dir).unwrap().flatten().any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("blocks.index.rebuild.")),
            "no rebuild temp left behind"
        );

        // Explicit repair: originals are copied to the backup dir first, then truncated.
        let backup_dir = tmp.path().join("blocks-backup");
        let mut opts = BlockLogRepairOptions::new(&dir);
        opts.backup_dir = Some(backup_dir.clone());
        let report = repair_block_log(&opts).expect("repair");
        assert_eq!(report.format, "NativeV1");
        assert_eq!(report.block_count, 2);
        assert_eq!(report.last_block_num, Some(2));
        assert_eq!(report.truncated_bytes, corrupted.len() as u64 - rec3);
        assert_eq!(report.backup_dir, backup_dir);
        assert_eq!(fs::read(backup_dir.join("blocks.log")).unwrap(), corrupted);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), rec3);

        // A second repair refuses to overwrite an existing backup directory.
        assert!(repair_block_log(&opts).is_err());

        let mut log = BlockLog::open(&dir).expect("repaired log opens cleanly");
        assert_eq!(log.last_block_num(), Some(2));
        assert_eq!(log.get_raw_block_by_num(2).unwrap(), Some(payload(2, LEN)));
        log.append_raw(3, id(3), &payload(3, 64)).unwrap();
    }

    #[test]
    fn repair_backs_up_previous_wal_before_restoring_the_only_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("blocks");
        let mut log = BlockLog::open_with_config(&dir, BlockLogConfig::native_v2()).unwrap();
        log.append_raw(1, id(1), &[42]).unwrap();
        drop(log);
        let previous = "blocks_tip.wal.previous";
        fs::rename(dir.join("blocks_tip.wal"), dir.join(previous)).unwrap();
        let before = fs::read(dir.join(previous)).unwrap();
        let report = repair_block_log(&BlockLogRepairOptions::new(&dir)).unwrap();
        assert_eq!(fs::read(report.backup_dir.join(previous)).unwrap(), before);
        assert_eq!(report.last_block_num, Some(1));
        assert_eq!(
            BlockLog::open(&dir)
                .unwrap()
                .get_raw_block_by_num(1)
                .unwrap(),
            Some(vec![42])
        );
    }

    #[test]
    fn prr057_native_v2_deep_tip_wal_corruption_fails_closed_then_repairs() {
        const LEN: usize = 256 * 1024;
        const COUNT: u32 = 20;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("blocks");
        let cfg = BlockLogConfig {
            format: BlockLogFormat::NativeV2,
            stride: 0,
            ..BlockLogConfig::default()
        };
        {
            // Fewer blocks than one 64-block chunk: everything stays in blocks_tip.wal.
            let mut log = BlockLog::open_with_config(&dir, cfg.clone()).unwrap();
            for bn in 1..=COUNT {
                log.append_raw_with_sync(bn, id(bn), &payload(bn, LEN), false)
                    .unwrap();
            }
            log.sync_all().unwrap();
        }
        let wal_path = dir.join("blocks_tip.wal");
        let wal = fs::read(&wal_path).unwrap();
        let at = find(&wal, &payload(3, LEN)[..64]) + 4096;
        flip_byte(&wal_path, at);
        let corrupted = fs::read(&wal_path).unwrap();

        let err = BlockLog::open_with_config(&dir, cfg.clone())
            .expect_err("deep tip.wal corruption must fail closed");
        assert!(matches!(err, BlockLogError::Corrupt(_)), "{err}");
        assert!(err.to_string().contains("blocks repair"), "{err}");
        assert_eq!(fs::read(&wal_path).unwrap(), corrupted, "tip.wal untouched");
        assert!(tail_backups(&dir).is_empty());

        let mut opts = BlockLogRepairOptions::new(&dir);
        opts.stride = 0;
        let report = repair_block_log(&opts).expect("repair");
        assert_eq!(report.format, "NativeV2");
        assert_eq!(report.last_block_num, Some(2));
        assert!(report.backup_dir.starts_with(tmp.path()));
        assert!(
            report
                .backup_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("blocks-repair-")
        );
        assert_eq!(
            fs::read(report.backup_dir.join("blocks_tip.wal")).unwrap(),
            corrupted
        );

        let log = BlockLog::open_with_config(&dir, cfg).expect("repaired log opens");
        assert_eq!(log.last_block_num(), Some(2));
        assert_eq!(log.get_raw_block_by_num(2).unwrap(), Some(payload(2, LEN)));
    }
}
