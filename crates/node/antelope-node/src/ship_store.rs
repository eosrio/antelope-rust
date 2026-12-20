//! Unified, crash-safe, zero-`unsafe`, multi-format on-disk archive ([`ShipDiskStore`]) for
//! Spring `state_history_plugin` (SHiP) v1 block history records.
//!
//! # Supported On-Disk Storage Formats ([`ShipStorageFormat`])
//! 1. **[`ShipStorageFormat::NativeV1`] (`ship_history.log` `ANTSHIPL` + `ship_history.index`):**
//!    - Monolithic append-only log with 16-byte header, 128-byte fixed record headers, per-record
//!      RFC 1950 zlib compression (`FLAG_COMPRESSED_ZLIB`), trailing IEEE 802.3 CRC-32 per record,
//!      fixed 80-byte binary index, crash-safe torn-tail truncation + index rebuild, fork rewinds,
//!      and atomic `*.compact.tmp` physical compaction when `retain_blocks` is exceeded.
//!    - Default for empty directories opened via legacy [`ShipDiskStore::open`] /
//!      [`ShipDiskStore::open_with_config`] to guarantee 100% backward compatibility.
//! 2. **[`ShipStorageFormat::NativeV2`] (`ANTSHPZ2` columnar Zstd stride segments + `ship_tip.wal`):**
//!    - Powered by [`crate::zstd_segment::ZstdSegmentStore`]: 64-block columnar RFC 8878 Zstd
//!      chunks with independent per-stream frames (`[meta][raw][traces][deltas][finality]`),
//!      16-byte `.zidx` chunk index, hot reversible `ship_tip.wal`, `O(1)` stride segment eviction
//!      / archival for `retain_blocks`, and selective-stream decompression via
//!      [`ShipDiskStore::get_block_filtered`].
//!    - Default for empty directories opened via [`ShipDiskStore::open_with_options`] with
//!      [`ShipStorageFormat::Auto`].
//! 3. **[`ShipStorageFormat::Spring`] (Drop-in `AntelopeIO/spring` 3-catalog `state-history/`):**
//!    - Powered by [`crate::ship_store_spring::SpringShipStore`]: independent `trace_history`,
//!      `chain_state_history`, and `finality_data_history` catalogs (`raw_block` is always `None`),
//!      all 3 Spring/Leap/EOSIO payload sub-header generations, configurable RFC 1950 zlib `0..=9`,
//!      stride rotation + cross-segment fork rewind, and `O(1)` recovery.
//! 4. **[`ShipStorageFormat::Hybrid`] (Read-Only Spring `<= cutoff` + Read-Write `NativeV2` `> cutoff`):**
//!    - Mounts an existing Spring `state-history/` directory strictly read-only for historical
//!      blocks `<= cutoff_block` (persisted atomically in `hybrid_cutoff.toml`) and writes all new
//!      blocks `> cutoff_block` to `NativeV2` columnar Zstd stride segments with zero-copy migration.
//!    - Rejects any fork rewind targeting `<= cutoff_block` cleanly with
//!      [`ShipStoreError::RewindBelowCutoff`] before mutating either side.
//! 5. **[`ShipStorageFormat::Auto`] (Startup Format Detection & Fail-Fast Mismatch Guard):**
//!    - Automatically inspects `<dir>` for `hybrid_cutoff.toml` (`Hybrid`), `ANTSHPZ2` /
//!      `ship_tip.wal` (`NativeV2`), Spring `trace_history.log` / `chain_state_history.log` /
//!      `finality_data_history.log` / `<stream>-<start>-<end>.log` (`Spring`), or
//!      `ship_history.log` (`NativeV1`), and fails fast with [`ShipStoreError::FormatMismatch`]
//!      whenever an explicit non-`Auto` format contradicts on-disk artifacts.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
#[cfg(not(unix))]
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use antelope_finality::crc32_ieee;
use antelope_primitives::{Checksum256, MAX_PERSISTED_IDENTITY_ENCODED_BYTES, PersistedIdentity};
use flate2::Compression;
use flate2::bufread::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::durability::ZstdChunkSyncMode;
use crate::page_cache::SealedPageCachePolicy;
use crate::ship_initial_state::{
    self as initial_state, ShipInitialState, ShipInitialStateLocation,
};
use crate::ship_server::{BlockPosition, ShipBlockRecord};
use crate::ship_store_spring::{
    DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES, DEFAULT_SPRING_RETAINED_DIR,
    DEFAULT_SPRING_ZLIB_LEVEL, MAX_SPRING_ZLIB_LEVEL, SpringEntrySources, SpringFramedBlock,
    SpringFramedPayloads, SpringReconcileReport, SpringShipCatalogConfig, SpringShipStore,
    SpringShipStoreConfig, SpringShipStream, SpringStreamMask, block_num_from_id,
    parse_segment_filename,
};
use crate::tail_recovery::{
    TailRecoveryError, TailRecoveryMode, TornTail, authorize_tail_truncation,
};
use crate::zstd_segment::{
    DEFAULT_FRAME_BLOCKS, DEFAULT_STRIDE, MAX_FRAME_BLOCKS, SHIP_ZSEG_MAGIC, SegmentKind,
    StreamMask, ZSEG_FILE_HEADER_BYTES, ZstdReadMetrics, ZstdSegmentConfig, ZstdSegmentError,
    ZstdSegmentStore, verify_sealed_segment,
};

/// 8-byte file header magic for `ship_history.log`.
pub const SHIP_LOG_MAGIC: [u8; 8] = *b"ANTSHIPL";

/// Current on-disk format version for `ship_history.log` and `ship_history.index`.
pub const SHIP_LOG_VERSION: u32 = 1;

/// Filename of the append-only SHiP history data log.
pub const SHIP_LOG_FILENAME: &str = "ship_history.log";

/// Filename of the fixed-size binary SHiP history index.
pub const SHIP_INDEX_FILENAME: &str = "ship_history.index";

/// Filename of the persisted cutoff manifest inside a [`ShipStorageFormat::Hybrid`] directory.
pub const HYBRID_CUTOFF_FILENAME: &str = "hybrid_cutoff.toml";

/// Current schema version for `hybrid_cutoff.toml`.
pub const HYBRID_CUTOFF_MANIFEST_VERSION: u32 = 1;

/// Filename of the crash-atomic canonical [`PersistedIdentity`] sidecar inside a SHiP directory.
///
/// Works uniformly across `NativeV1` (`Monolithic`), `NativeV2`, `Spring`, and `Hybrid` formats
/// without altering `ship_history.log` or segment headers.
pub const SHIP_IDENTITY_FILENAME: &str = "ship_identity.bin";

const SHIP_IDENTITY_TMP_PREFIX: &str = ".tmp.ship_identity.";

static HYBRID_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static IDENTITY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Staging filename used during crash-safe log compaction.
const SHIP_LOG_COMPACT_TMP_FILENAME: &str = "ship_history.log.compact.tmp";

/// Staging filename used during crash-safe index compaction.
const SHIP_INDEX_COMPACT_TMP_FILENAME: &str = "ship_history.index.compact.tmp";

/// Staging filename of the log copy built by the background compactor (PRR-081). Distinct from
/// the inline names, so an explicit [`ShipDiskStore::compact_retained`] never clobbers it.
const SHIP_LOG_BG_COMPACT_TMP_FILENAME: &str = "ship_history.log.bgcompact.tmp";

/// Staging filename of the index copy built by the background compactor (PRR-081).
const SHIP_INDEX_BG_COMPACT_TMP_FILENAME: &str = "ship_history.index.bgcompact.tmp";

/// Minimum extra expired blocks tolerated before automatic physical compaction when
/// `retain_blocks` is active (adaptive slack is `max(retain_blocks / 4, 2048)`).
const DEFAULT_COMPACTION_MIN_SLACK_BLOCKS: u64 = 2_048;

/// Fixed streaming copy buffer size (`64 KiB`) used during physical log compaction.
const COMPACTION_COPY_BUF_BYTES: usize = 64 * 1024;

const SHIP_LOG_HEADER_BYTES: u64 = 16;
const RECORD_HEADER_BYTES: usize = 128;
const RECORD_TRAILER_BYTES: usize = 4;
const INDEX_ENTRY_BYTES: usize = 8 + 4 + 4 + 32 + 32; // 80 bytes

/// Hard upper bound on combined payload bytes for a single SHiP block record (`256 MiB`).
const MAX_SHIP_RECORD_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MIN_RECORD_BYTES: usize = RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES;
const MAX_RECORD_BYTES: usize =
    RECORD_HEADER_BYTES + MAX_SHIP_RECORD_PAYLOAD_BYTES + RECORD_TRAILER_BYTES;

/// Number of most recent `NativeV1` records whose CRC-32 is re-verified on an index-anchored
/// open; older records are trusted from a consistent `ship_history.index` and verified lazily
/// on read.
const NATIVE_V1_VERIFY_SUFFIX_RECORDS: usize = 64;

/// Operator guidance appended to errors when a SHiP history file has corruption deeper than a
/// torn tail.
pub(crate) const SHIP_REPAIR_HINT: &str = "Stop the node and run `antelope-node ship repair      --ship-dir <SHIP_DIR>` (it copies the original files to a backup directory, then truncates      the SHiP history at the first unreadable record), or restore the SHiP history from a      backup.";

pub(crate) fn map_ship_tail_error(err: TailRecoveryError) -> ShipStoreError {
    match err {
        TailRecoveryError::Io(e) => ShipStoreError::Io(e),
        TailRecoveryError::Refused(msg) => ShipStoreError::Corrupt(msg),
    }
}

#[cfg(test)]
thread_local! {
    /// Bytes CRC-32-verified by the last `NativeV1` open on this thread (test instrumentation).
    static NATIVE_V1_OPEN_VERIFIED_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, Copy, Default)]
struct StreamRanges {
    raw_block: Option<(u32, u32)>,
    trace: Option<(u32, u32)>,
    delta: Option<(u32, u32)>,
    finality: Option<(u32, u32)>,
}

const FLAG_HAS_PREV_BLOCK_ID: u32 = 1 << 0;
const FLAG_HAS_RAW_BLOCK: u32 = 1 << 1;
const FLAG_HAS_TRACES: u32 = 1 << 2;
const FLAG_HAS_DELTAS: u32 = 1 << 3;
const FLAG_HAS_FINALITY_DATA: u32 = 1 << 4;
const FLAG_COMPRESSED_ZLIB: u32 = 1 << 5;
const ALL_KNOWN_FLAGS: u32 = FLAG_HAS_PREV_BLOCK_ID
    | FLAG_HAS_RAW_BLOCK
    | FLAG_HAS_TRACES
    | FLAG_HAS_DELTAS
    | FLAG_HAS_FINALITY_DATA
    | FLAG_COMPRESSED_ZLIB;

/// On-disk SHiP storage format selector for [`ShipDiskStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShipStorageFormat {
    /// Detect existing on-disk format from directory contents; on an empty directory defaults to
    /// [`Self::NativeV2`] in [`ShipDiskStore::open_with_options`] and [`Self::NativeV1`] in legacy
    /// [`ShipDiskStore::open`] / [`ShipDiskStore::open_with_config`].
    #[default]
    Auto,
    /// Legacy monolithic `ship_history.log` (`ANTSHIPL`) + `ship_history.index` with per-record
    /// Zlib compression, IEEE CRC-32, and atomic physical compaction.
    NativeV1,
    /// Multi-segment 64-block columnar Zstd stride format (`ANTSHPZ2` `.zseg`/`.zidx` + `ship_tip.wal`).
    NativeV2,
    /// Drop-in `AntelopeIO/spring` 3-catalog `state-history/` format (`trace_history`,
    /// `chain_state_history`, `finality_data_history`; `raw_block` is always `None`).
    Spring,
    /// Hybrid read-only Spring historical archive (`<= cutoff_block`, persisted in
    /// `hybrid_cutoff.toml`) + read-write `NativeV2` Zstd stride segments (`> cutoff_block`).
    Hybrid,
}

/// Per-stream selection mask for storage configuration and selective reads via
/// [`ShipDiskStore::get_block_filtered`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShipStreamMask {
    /// Include or store `raw_block` (`signed_block`).
    pub raw_block: bool,
    /// Include or store transaction & action `traces` (`trace_history`).
    pub traces: bool,
    /// Include or store table `deltas` (`chain_state_history`).
    pub deltas: bool,
    /// Include or store Savanna `finality_data` (`finality_data_history`).
    pub finality_data: bool,
}

impl ShipStreamMask {
    /// Empty mask (metadata / block IDs only; decompresses zero payload streams).
    pub const NONE: Self = Self {
        raw_block: false,
        traces: false,
        deltas: false,
        finality_data: false,
    };

    /// All four SHiP block streams (`raw_block`, `traces`, `deltas`, `finality_data`).
    pub const ALL: Self = Self {
        raw_block: true,
        traces: true,
        deltas: true,
        finality_data: true,
    };

    /// Standard SHiP streams excluding duplicate `raw_block` (`traces`, `deltas`, `finality_data`).
    pub const SHIP_DEFAULT: Self = Self {
        raw_block: false,
        traces: true,
        deltas: true,
        finality_data: true,
    };

    /// Traces-only mask (skips reading/decompressing deltas, finality data, and raw blocks).
    pub const TRACES_ONLY: Self = Self {
        raw_block: false,
        traces: true,
        deltas: false,
        finality_data: false,
    };

    /// Constructs a [`ShipStreamMask`] from individual boolean flags.
    #[must_use]
    pub const fn from_flags(
        raw_block: bool,
        traces: bool,
        deltas: bool,
        finality_data: bool,
    ) -> Self {
        Self {
            raw_block,
            traces,
            deltas,
            finality_data,
        }
    }

    /// Returns `true` if no streams are selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.raw_block && !self.traces && !self.deltas && !self.finality_data
    }

    /// Returns `true` if at least one of the three Spring SHiP streams is selected.
    #[must_use]
    pub const fn any_ship_stream(self) -> bool {
        self.traces || self.deltas || self.finality_data
    }

    /// Converts this mask to a [`crate::zstd_segment::StreamMask`].
    #[must_use]
    pub const fn to_zstd_mask(self) -> StreamMask {
        StreamMask::from_flags(self.raw_block, self.traces, self.deltas, self.finality_data)
    }

    /// Converts this mask to a [`crate::ship_store_spring::SpringStreamMask`] (ignoring `raw_block`).
    #[must_use]
    pub const fn to_spring_mask(self) -> SpringStreamMask {
        let mut mask = SpringStreamMask::NONE;
        if self.traces {
            mask = mask.union(SpringStreamMask::TRACES);
        }
        if self.deltas {
            mask = mask.union(SpringStreamMask::DELTAS);
        }
        if self.finality_data {
            mask = mask.union(SpringStreamMask::FINALITY_DATA);
        }
        mask
    }
}

impl Default for ShipStreamMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl From<ShipStreamMask> for StreamMask {
    fn from(value: ShipStreamMask) -> Self {
        value.to_zstd_mask()
    }
}

impl From<StreamMask> for ShipStreamMask {
    fn from(value: StreamMask) -> Self {
        Self {
            raw_block: value.contains(StreamMask::RAW_BLOCK),
            traces: value.contains(StreamMask::TRACES),
            deltas: value.contains(StreamMask::DELTAS),
            finality_data: value.contains(StreamMask::FINALITY_DATA),
        }
    }
}

impl From<ShipStreamMask> for SpringStreamMask {
    fn from(value: ShipStreamMask) -> Self {
        value.to_spring_mask()
    }
}

/// Errors raised by [`ShipDiskStore`].
#[derive(Debug, Error)]
pub enum ShipStoreError {
    /// Filesystem I/O failure.
    #[error("SHiP disk store I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Header, checksum, or on-disk record corruption.
    #[error("corrupt SHiP disk store data: {0}")]
    Corrupt(String),
    /// Attempted to append a non-contiguous block number.
    #[error("non-contiguous SHiP block append: expected block {expected}, got {actual}")]
    NonContiguous {
        /// Expected next sequential block number.
        expected: u32,
        /// Supplied block number.
        actual: u32,
    },
    /// Decoded block ID did not match expected index entry.
    #[error("SHiP block ID mismatch: expected {expected}, got {actual}")]
    BlockIdMismatch {
        /// Expected block ID from index.
        expected: Checksum256,
        /// Observed block ID in log record.
        actual: Checksum256,
    },
    /// Configured non-`Auto` storage format contradicts existing on-disk magic/files.
    #[error("SHiP storage format mismatch: configured {configured:?}, found {detected:?} on disk")]
    FormatMismatch {
        /// Explicitly requested storage format.
        configured: ShipStorageFormat,
        /// Format detected on disk.
        detected: ShipStorageFormat,
    },
    /// Attempted to rewind or replace at or below a [`ShipStorageFormat::Hybrid`] read-only cutoff.
    #[error(
        "cannot rewind SHiP hybrid store to block {requested} at or below read-only cutoff {cutoff}"
    )]
    RewindBelowCutoff {
        /// Requested truncation/replacement block number.
        requested: u32,
        /// Immutable Spring/NativeV2 hybrid cutoff block number.
        cutoff: u32,
    },
    /// Invalid storage configuration option.
    #[error("invalid SHiP disk store configuration: {0}")]
    InvalidConfig(String),
    /// The record's `prev_block_id` does not link to the stored block below it (PRR-074,
    /// Spring `pack_and_write_entry` "missed a fork change"): the caller skipped a fork switch.
    #[error(
        "SHiP block #{block_num} does not link to the stored block #{}: stored id {expected}, record prev_block_id {actual} (missed a fork change)",
        block_num.saturating_sub(1)
    )]
    ForkMismatch {
        /// Block number of the rejected record.
        block_num: u32,
        /// Stored id of `block_num - 1`.
        expected: Checksum256,
        /// The record's `prev_block_id`.
        actual: Checksum256,
    },
    /// A truncate would remove the initial full-state `chain_state_history` entry (PRR-061).
    /// Fork rewinds stay above LIB and never reach it; only `--delete-state-history` removes it.
    #[error(
        "cannot truncate the SHiP history from block {requested}: it would remove the initial full-state chain_state entry at block {initial_state_block}; pass --delete-state-history to delete the SHiP history"
    )]
    WouldRemoveInitialState {
        /// Requested first block to remove.
        requested: u32,
        /// Block of the initial full-state entry.
        initial_state_block: u32,
    },
    /// A stored entry is larger than the inline-materialization limit (PRR-061). It is valid
    /// and is served through [`ShipDiskStore::open_entry_sources`] as a streamed payload.
    #[error(
        "SHiP entry at block {block_num} ({len} bytes or more) exceeds the inline limit of {limit} bytes and must be streamed"
    )]
    EntryTooLargeForInline {
        /// Block number of the entry.
        block_num: u32,
        /// Uncompressed length, or a lower bound when it is not recorded.
        len: u64,
        /// Inline limit in force.
        limit: u64,
    },
    /// An existing stored block with the same ID is missing one or more required SHiP streams.
    /// Existing history is never rewound or truncated on a missing stream; fails closed instead.
    #[error("existing SHiP history at block #{block_num} is missing required streams: {missing}")]
    MissingStreams {
        /// Block number of the incomplete stored record.
        block_num: u32,
        /// Comma-separated names of the missing required streams.
        missing: String,
    },
}

/// Outcome of a disk write through [`ShipDiskStore::replace_or_append_with_lib_outcome`] or
/// [`ShipDiskStore::commit_prepared_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShipDiskWriteOutcome {
    /// Appended a new block past the previous tip.
    Appended,
    /// Truncated an existing suffix (fork switch or partial Spring tip) and wrote the block.
    Rewound,
    /// Existing stored block already held the exact block ID and all required streams;
    /// no disk writes were performed.
    AlreadyHeld,
}

impl From<ZstdSegmentError> for ShipStoreError {
    fn from(err: ZstdSegmentError) -> Self {
        match err {
            ZstdSegmentError::Io(e) => Self::Io(e),
            ZstdSegmentError::Corrupt(msg) => Self::Corrupt(msg),
            ZstdSegmentError::InvalidConfig(msg) => Self::InvalidConfig(msg),
            ZstdSegmentError::NonContiguous { expected, actual } => {
                Self::NonContiguous { expected, actual }
            }
            ZstdSegmentError::BlockIdMismatch { expected, actual } => {
                Self::BlockIdMismatch { expected, actual }
            }
            ZstdSegmentError::Locked(path) => Self::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!("SHiP directory lock already held: {}", path.display()),
            )),
            ZstdSegmentError::ReadOnly => Self::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SHiP Zstd segment store is read-only",
            )),
            err @ ZstdSegmentError::BulkChunkRejected { .. }
            | err @ ZstdSegmentError::RecordTooLarge { .. } => Self::Corrupt(err.to_string()),
        }
    }
}

/// Legacy configuration options for [`ShipDiskStore::open_with_config`].
///
/// Kept 100% struct-literal compatible (`retain_blocks`, `sync_on_append`). For multi-format
/// configuration (`NativeV2`, `Spring`, `Hybrid`, stride, archival, stream masks), use
/// [`ShipDiskStoreOptions`] with [`ShipDiskStore::open_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShipDiskStoreConfig {
    /// Optional sliding retention window in blocks (`None` or `Some(0)` retains all blocks).
    pub retain_blocks: Option<u32>,
    /// Whether every append durably calls `sync_data()` on active log/index files (default: `true`).
    pub sync_on_append: bool,
}

impl Default for ShipDiskStoreConfig {
    fn default() -> Self {
        Self {
            retain_blocks: None,
            sync_on_append: true,
        }
    }
}

/// Extended multi-format configuration options for [`ShipDiskStore::open_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipDiskStoreOptions {
    /// Storage format (`Auto`, `NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    ///
    /// On an empty directory, `Auto` defaults to [`ShipStorageFormat::NativeV2`].
    pub format: ShipStorageFormat,
    /// Optional sliding retention window in blocks (`None` or `Some(0)` retains all blocks).
    pub retain_blocks: Option<u32>,
    /// Whether every append durably calls `sync_data()` on active files (default: `true`).
    pub sync_on_append: bool,
    /// Stride boundary in blocks for segmented formats (`NativeV2`, `Spring`, `Hybrid`).
    /// `0` disables rotation. Default: `1_000_000`.
    pub stride: u32,
    /// Maximum number of sealed rotated segments kept in `retained_dir` (`None` = unlimited).
    pub max_retained_files: Option<u32>,
    /// Optional directory for rotated sealed segments (relative to `dir` or absolute).
    /// When `None`, defaults to `"retained"`.
    pub retained_dir: Option<PathBuf>,
    /// Optional cold archival directory for evicted segments (`None` => `O(1)` `unlink()`).
    pub archive_dir: Option<PathBuf>,
    /// RFC 1950 zlib compression level (`0..=9`) for `Spring` format (default: `1`).
    pub zlib_level: u32,
    /// RFC 8878 Zstd compression level (`0..=19`) for `NativeV2` and `Hybrid` tail (default: `3`).
    pub zstd_level: u8,
    /// Columnar Zstd chunk block count (power of 2 in `1..=1024`, default: `64`).
    pub frame_blocks: u32,
    /// Path to an existing read-only Spring `state-history/` directory (required on first mount
    /// when `format == ShipStorageFormat::Hybrid`).
    pub spring_dir: Option<PathBuf>,
    /// Optional Spring `retained_dir` override when mounting the read-only Spring layer of
    /// [`ShipStorageFormat::Hybrid`] (default: `"retained"`).
    pub spring_retained_dir: Option<PathBuf>,
    /// Optional explicit inclusive cutoff block (`<= Spring last_block_num`) on first `Hybrid`
    /// mount. When `None`, defaults to the Spring archive's highest stored block number.
    pub hybrid_cutoff_block: Option<u32>,
    /// Optional chain ID recorded in `hybrid_cutoff.toml` on first `Hybrid` mount.
    pub chain_id: Option<Checksum256>,
    /// Per-stream persistence mask (`raw_block`, `traces`, `deltas`, `finality_data`).
    /// Defaults to [`ShipStreamMask::ALL`].
    pub streams: ShipStreamMask,
    /// How far crash recovery on open may truncate the active files (default
    /// [`TailRecoveryMode::Bounded`]: only a backed-up torn tail; deeper corruption fails
    /// closed). [`TailRecoveryMode::Repair`] is reserved for [`repair_ship_store`].
    pub tail_recovery: TailRecoveryMode,
    /// Largest uncompressed Spring-format entry (`Spring`, and the read-only Spring side of
    /// `Hybrid`) a read materializes in memory (default
    /// [`DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES`], 256 MiB). Larger entries, such as Spring's
    /// initial full-state entry, are streamed to SHiP clients (PRR-061). Must be `>= 1`.
    pub max_inline_payload_bytes: usize,
    /// Columnar Zstd chunk-sealing and `tip.wal` trim durability strategy (`NativeV2`/`Hybrid`;
    /// default [`ZstdChunkSyncMode::Strict`]).
    pub chunk_sync: ZstdChunkSyncMode,
    /// Optional canonical persisted chain/profile identity verified on open and stamped atomically
    /// to [`SHIP_IDENTITY_FILENAME`] on newly created or eligible unstamped Spring stores.
    pub expected_identity: Option<PersistedIdentity>,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl ShipDiskStoreOptions {
    /// Sets [`Self::expected_identity`] (and matching [`Self::chain_id`]) for fail-closed SHiP
    /// identity verification and stamping on open.
    #[must_use]
    pub fn with_expected_identity(mut self, identity: PersistedIdentity) -> Self {
        self.chain_id = Some(identity.chain_id);
        self.expected_identity = Some(identity);
        self
    }
}

impl Default for ShipDiskStoreOptions {
    fn default() -> Self {
        Self {
            format: ShipStorageFormat::Auto,
            retain_blocks: None,
            sync_on_append: true,
            stride: DEFAULT_STRIDE,
            max_retained_files: None,
            retained_dir: None,
            archive_dir: None,
            zlib_level: u32::from(DEFAULT_SPRING_ZLIB_LEVEL),
            zstd_level: 3,
            frame_blocks: DEFAULT_FRAME_BLOCKS,
            spring_dir: None,
            spring_retained_dir: None,
            hybrid_cutoff_block: None,
            chain_id: None,
            streams: ShipStreamMask::ALL,
            tail_recovery: TailRecoveryMode::Bounded,
            max_inline_payload_bytes: DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES,
            chunk_sync: ZstdChunkSyncMode::Strict,
            expected_identity: None,
            page_cache: SealedPageCachePolicy::default(),
        }
    }
}

impl From<ShipDiskStoreConfig> for ShipDiskStoreOptions {
    fn from(cfg: ShipDiskStoreConfig) -> Self {
        Self {
            retain_blocks: cfg.retain_blocks,
            sync_on_append: cfg.sync_on_append,
            ..Self::default()
        }
    }
}

/// Persisted TOML cutoff manifest (`hybrid_cutoff.toml`) for [`ShipStorageFormat::Hybrid`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCutoffManifest {
    /// Manifest schema version (`1`).
    pub version: u32,
    /// Optional lowercase 64-hex chain ID (empty string when unspecified).
    #[serde(default)]
    pub chain_id: String,
    /// Inclusive highest block served from the read-only Spring directory.
    /// All blocks `> cutoff_block` are written to and read from `NativeV2`.
    pub cutoff_block: u32,
    /// Lowercase 64-hex canonical block ID of `cutoff_block`.
    pub cutoff_block_id: String,
    /// Path to the read-only Spring `state-history/` directory.
    pub spring_dir: PathBuf,
    /// Optional Spring `retained_dir` (defaults to `"retained"` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spring_retained_dir: Option<PathBuf>,
}

/// Summary metrics reported by [`ShipDiskStore::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShipStoreStats {
    /// First physical block number stored (`0` when empty).
    pub first_block_num: u32,
    /// Inclusive first block number visible within the active retention window (`0` when empty).
    pub begin_block_num: u32,
    /// Exclusive one-past-last block number visible within the active retention window (`0` when empty).
    pub end_block_num: u32,
    /// Highest block number stored (`0` when empty).
    pub last_block_num: u32,
    /// Total number of physical blocks stored across all segments.
    pub total_block_count: u64,
    /// Number of blocks currently visible inside `[begin_block_num, end_block_num)`.
    pub retained_block_count: u64,
    /// Configured sliding retention window (`None` = unlimited).
    pub retain_blocks: Option<u32>,
    /// Total data-log size in bytes across all active, sealed, and WAL files.
    pub log_bytes: u64,
    /// Total index size in bytes across all active and sealed `.index` / `.zidx` files.
    pub index_bytes: u64,
    /// Bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
    /// `true` if any index file was missing or out of sync on open and was rebuilt.
    pub index_rebuilt: bool,
    /// Highest block held by any single stream catalog (`0` when empty).
    ///
    /// Equals `last_block_num` except for the `Spring` format after a crash or failed append
    /// left one catalog ahead of the others; `last_block_num` is then the common tip
    /// (PRR-082). Diagnostics only.
    pub max_catalog_last_block_num: u32,
}

/// Alias for [`ShipStoreStats`].
pub type ShipDiskStats = ShipStoreStats;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShipIndexEntry {
    log_offset: u64,
    record_len: u32,
    flags: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
}

impl ShipIndexEntry {
    fn encode(self) -> [u8; INDEX_ENTRY_BYTES] {
        let mut buf = [0u8; INDEX_ENTRY_BYTES];
        buf[0..8].copy_from_slice(&self.log_offset.to_le_bytes());
        buf[8..12].copy_from_slice(&self.record_len.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..48].copy_from_slice(self.block_id.as_bytes());
        buf[48..80].copy_from_slice(self.prev_block_id.as_bytes());
        buf
    }

    fn decode(buf: &[u8; INDEX_ENTRY_BYTES]) -> Self {
        let log_offset = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let record_len = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        let flags = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
        let block_id_bytes: [u8; 32] = buf[16..48].try_into().expect("32 bytes");
        let prev_id_bytes: [u8; 32] = buf[48..80].try_into().expect("32 bytes");
        Self {
            log_offset,
            record_len,
            flags,
            block_id: Checksum256::from_bytes(block_id_bytes),
            prev_block_id: Checksum256::from_bytes(prev_id_bytes),
        }
    }

    const fn has_flag(self, flag: u32) -> bool {
        (self.flags & flag) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ValidatedPayloadSizes {
    /// Total uncompressed `[raw_block][traces][deltas][finality_data]` byte length.
    uncompressed: usize,
    /// Exact on-disk payload byte length stored between the 128-byte header and 4-byte CRC-32.
    on_disk: usize,
}

#[derive(Debug, Clone, Copy)]
struct DecodedRecordHeader {
    block_num: u32,
    flags: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    last_irreversible: BlockPosition,
    raw_block_len: u32,
    traces_len: u32,
    deltas_len: u32,
    finality_data_len: u32,
    compressed_payload_len: u32,
}

impl DecodedRecordHeader {
    fn decode(hdr: &[u8; RECORD_HEADER_BYTES]) -> Self {
        let block_num = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
        let flags = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes"));
        let block_id = Checksum256::from_bytes(hdr[8..40].try_into().expect("32 bytes"));
        let prev_block_id = Checksum256::from_bytes(hdr[40..72].try_into().expect("32 bytes"));
        let lib_block_num = u32::from_le_bytes(hdr[72..76].try_into().expect("4 bytes"));
        let lib_block_id = Checksum256::from_bytes(hdr[76..108].try_into().expect("32 bytes"));
        let raw_block_len = u32::from_le_bytes(hdr[108..112].try_into().expect("4 bytes"));
        let traces_len = u32::from_le_bytes(hdr[112..116].try_into().expect("4 bytes"));
        let deltas_len = u32::from_le_bytes(hdr[116..120].try_into().expect("4 bytes"));
        let finality_data_len = u32::from_le_bytes(hdr[120..124].try_into().expect("4 bytes"));
        let compressed_payload_len = u32::from_le_bytes(hdr[124..128].try_into().expect("4 bytes"));
        Self {
            block_num,
            flags,
            block_id,
            prev_block_id,
            last_irreversible: BlockPosition {
                block_num: lib_block_num,
                block_id: lib_block_id,
            },
            raw_block_len,
            traces_len,
            deltas_len,
            finality_data_len,
            compressed_payload_len,
        }
    }

    fn validated_payload_sizes(&self) -> Option<ValidatedPayloadSizes> {
        if self.block_num == 0 || (self.flags & !ALL_KNOWN_FLAGS) != 0 {
            return None;
        }
        if (self.flags & FLAG_HAS_RAW_BLOCK) == 0 && self.raw_block_len != 0 {
            return None;
        }
        if (self.flags & FLAG_HAS_TRACES) == 0 && self.traces_len != 0 {
            return None;
        }
        if (self.flags & FLAG_HAS_DELTAS) == 0 && self.deltas_len != 0 {
            return None;
        }
        if (self.flags & FLAG_HAS_FINALITY_DATA) == 0 && self.finality_data_len != 0 {
            return None;
        }
        let total = u64::from(self.raw_block_len)
            .checked_add(u64::from(self.traces_len))?
            .checked_add(u64::from(self.deltas_len))?
            .checked_add(u64::from(self.finality_data_len))?;
        let uncompressed = usize::try_from(total).ok()?;
        if uncompressed > MAX_SHIP_RECORD_PAYLOAD_BYTES {
            return None;
        }
        if (self.flags & FLAG_COMPRESSED_ZLIB) != 0 {
            if self.compressed_payload_len == 0 {
                return None;
            }
            let on_disk = usize::try_from(self.compressed_payload_len).ok()?;
            if on_disk > MAX_SHIP_RECORD_PAYLOAD_BYTES {
                return None;
            }
            Some(ValidatedPayloadSizes {
                uncompressed,
                on_disk,
            })
        } else {
            if self.compressed_payload_len != 0 {
                return None;
            }
            Some(ValidatedPayloadSizes {
                uncompressed,
                on_disk: uncompressed,
            })
        }
    }
}

/// Legacy monolithic `ANTSHIPL` SHiP v1 on-disk store (`ship_history.log` + `ship_history.index`).
#[derive(Debug)]
struct NativeV1ShipStore {
    dir: PathBuf,
    log_file: Option<File>,
    index_file: Option<File>,
    #[cfg(not(unix))]
    read_lock: Mutex<()>,
    first_block_num: u32,
    block_count: u64,
    log_bytes: u64,
    retain_blocks: Option<u32>,
    compaction_slack_override: Option<u64>,
    sync_on_append: bool,
    enabled_streams: ShipStreamMask,
    head: BlockPosition,
    last_irreversible: BlockPosition,
    /// Inclusive `(first, last)` block numbers with inline raw blocks inside `[begin_block, end_block)`.
    raw_block_range: Option<(u32, u32)>,
    /// Inclusive `(first, last)` block numbers with traces inside `[begin_block, end_block)`.
    trace_range: Option<(u32, u32)>,
    /// Inclusive `(first, last)` block numbers with deltas inside `[begin_block, end_block)`.
    delta_range: Option<(u32, u32)>,
    /// Inclusive `(first, last)` block numbers with finality data inside `[begin_block, end_block)`.
    finality_range: Option<(u32, u32)>,
    truncated_tail_bytes: u64,
    index_rebuilt: bool,
    /// Bumped by every change that moves or rewrites existing records (truncate, fork rewind,
    /// compaction, retention change), so a background compaction copy that raced with one is
    /// discarded (PRR-081).
    store_epoch: u64,
    /// `true` once a background compactor owns retention compaction: appends and retention
    /// changes then never compact inline (PRR-081).
    background_compaction: bool,
    /// Set when a background compaction swap failed part way: the in-memory offsets may no
    /// longer match the files, so every later write fails (PRR-081).
    poisoned: Option<String>,
}

/// Forward verification state for opening a `NativeV1` `ship_history.log`.
struct V1OpenScan {
    /// Index entries of the records verified (or trusted from the index) so far.
    entries: Vec<ShipIndexEntry>,
    first_block_num: u32,
    header_needs_sync: bool,
    /// Offset just past the last verified record.
    cursor: u64,
    head: BlockPosition,
    last_irreversible: BlockPosition,
    /// Record bytes CRC-32-verified by this scan.
    verified_bytes: u64,
}

impl V1OpenScan {
    fn new(first_block_num: u32, cursor: u64) -> Self {
        Self {
            entries: Vec::new(),
            first_block_num,
            header_needs_sync: false,
            cursor,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            verified_bytes: 0,
        }
    }

    /// Block number the next record must carry (`None` when the log is empty and its header
    /// does not pin a first block yet, so any non-zero block number is acceptable).
    fn expected_block_num(&self) -> Option<u32> {
        if self.entries.is_empty() {
            (self.first_block_num != 0).then_some(self.first_block_num)
        } else {
            let offset = u32::try_from(self.entries.len()).ok()?;
            self.first_block_num.checked_add(offset)
        }
    }

    /// Verifies records from `self.cursor` forward (header, length bounds, contiguity and
    /// CRC-32) and stops at the first record that does not read back cleanly.
    fn run(&mut self, log_file: &mut File, file_len: u64) -> Result<(), ShipStoreError> {
        let mut scratch: Vec<u8> = Vec::new();
        while self.cursor < file_len {
            let cursor = self.cursor;
            let remaining = file_len - cursor;
            if remaining < (RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES) as u64 {
                break;
            }
            log_file.seek(SeekFrom::Start(cursor))?;
            let mut rec_hdr_bytes = [0u8; RECORD_HEADER_BYTES];
            if log_file.read_exact(&mut rec_hdr_bytes).is_err() {
                break;
            }
            let rec_hdr = DecodedRecordHeader::decode(&rec_hdr_bytes);
            let Some(payload_sizes) = rec_hdr.validated_payload_sizes() else {
                break;
            };
            let Some(rec_total_usize) = RECORD_HEADER_BYTES
                .checked_add(payload_sizes.on_disk)
                .and_then(|v| v.checked_add(RECORD_TRAILER_BYTES))
            else {
                break;
            };
            let Ok(rec_total_u32) = u32::try_from(rec_total_usize) else {
                break;
            };
            let rec_total = u64::from(rec_total_u32);
            if cursor
                .checked_add(rec_total)
                .is_none_or(|end| end > file_len)
            {
                break;
            }

            if self.entries.is_empty() && self.first_block_num == 0 {
                self.first_block_num = rec_hdr.block_num;
                self.header_needs_sync = true;
            } else if self.expected_block_num() != Some(rec_hdr.block_num) {
                break;
            }

            scratch.resize(rec_total_usize, 0);
            scratch[..RECORD_HEADER_BYTES].copy_from_slice(&rec_hdr_bytes);
            if log_file
                .read_exact(&mut scratch[RECORD_HEADER_BYTES..])
                .is_err()
            {
                break;
            }
            let body_end = RECORD_HEADER_BYTES + payload_sizes.on_disk;
            let stored_crc = u32::from_le_bytes(
                scratch[body_end..rec_total_usize]
                    .try_into()
                    .expect("4 bytes"),
            );
            self.verified_bytes += rec_total;
            if crc32_ieee(&scratch[..body_end]) != stored_crc {
                break;
            }

            self.entries.push(ShipIndexEntry {
                log_offset: cursor,
                record_len: rec_total_u32,
                flags: rec_hdr.flags,
                block_id: rec_hdr.block_id,
                prev_block_id: rec_hdr.prev_block_id,
            });
            self.head = BlockPosition {
                block_num: rec_hdr.block_num,
                block_id: rec_hdr.block_id,
            };
            self.last_irreversible = rec_hdr.last_irreversible;
            self.cursor = cursor + rec_total;
        }
        Ok(())
    }

    /// End offset declared by the record header at `self.cursor` when it is plausibly the
    /// final, partially written record: it carries the expected block number and payload sizes
    /// within the format limits.
    fn declared_record_end(&self, log_file: &mut File, file_len: u64) -> Option<u64> {
        if self
            .cursor
            .checked_add(RECORD_HEADER_BYTES as u64)
            .is_none_or(|end| end > file_len)
        {
            return None;
        }
        let mut rec_hdr_bytes = [0u8; RECORD_HEADER_BYTES];
        log_file.seek(SeekFrom::Start(self.cursor)).ok()?;
        log_file.read_exact(&mut rec_hdr_bytes).ok()?;
        let rec_hdr = DecodedRecordHeader::decode(&rec_hdr_bytes);
        let sizes = rec_hdr.validated_payload_sizes()?;
        if self
            .expected_block_num()
            .is_some_and(|bn| bn != rec_hdr.block_num)
        {
            return None;
        }
        self.cursor
            .checked_add((RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES) as u64 + sizes.on_disk as u64)
    }
}

/// Reads `ship_history.index` when it is structurally consistent with a log of `log_len` bytes:
/// whole entries only, the first record right after the log header, each record length within
/// the format limits, and every record starting where the previous one ends. Returns `None`
/// (forcing a full verifying scan) otherwise.
fn read_consistent_v1_index(
    index_file: &mut File,
    index_len: u64,
    log_len: u64,
) -> Result<Option<Vec<ShipIndexEntry>>, ShipStoreError> {
    if index_len == 0 || !index_len.is_multiple_of(INDEX_ENTRY_BYTES as u64) {
        return Ok(None);
    }
    let Ok(index_len_usize) = usize::try_from(index_len) else {
        return Ok(None);
    };
    let count = index_len_usize / INDEX_ENTRY_BYTES;
    if u32::try_from(count).is_err() {
        return Ok(None);
    }
    let mut raw = vec![0u8; index_len_usize];
    index_file.seek(SeekFrom::Start(0))?;
    if index_file.read_exact(&mut raw).is_err() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(count);
    let mut expected_offset = SHIP_LOG_HEADER_BYTES;
    for chunk in raw.as_chunks::<INDEX_ENTRY_BYTES>().0 {
        let entry = ShipIndexEntry::decode(chunk);
        if entry.log_offset != expected_offset
            || !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&(entry.record_len as usize))
        {
            return Ok(None);
        }
        let Some(end) = entry
            .log_offset
            .checked_add(u64::from(entry.record_len))
            .filter(|&end| end <= log_len)
        else {
            return Ok(None);
        };
        expected_offset = end;
        entries.push(entry);
    }
    Ok(Some(entries))
}

impl NativeV1ShipStore {
    fn open(
        dir: impl AsRef<Path>,
        retain_blocks: Option<u32>,
        sync_on_append: bool,
        enabled_streams: ShipStreamMask,
        tail_recovery: TailRecoveryMode,
    ) -> Result<Self, ShipStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        cleanup_compact_tmp_files(&dir)?;
        cleanup_bg_compact_tmp_files(&dir)?;
        #[cfg(test)]
        NATIVE_V1_OPEN_VERIFIED_BYTES.with(|c| c.set(0));

        let retain_blocks = retain_blocks.filter(|&n| n > 0);
        let log_path = dir.join(SHIP_LOG_FILENAME);
        let index_path = dir.join(SHIP_INDEX_FILENAME);

        let mut log_file = open_rw_file(&log_path)?;
        let mut index_file = open_rw_file(&index_path)?;

        let orig_log_len = log_file.metadata()?.len();
        let orig_index_len = index_file.metadata()?.len();

        if orig_log_len == 0 {
            write_log_header(&mut log_file, 0)?;
            let index_rebuilt = orig_index_len != 0;
            if index_rebuilt {
                index_file.set_len(0)?;
                index_file.sync_all()?;
            }
            return Ok(Self::empty(
                dir,
                log_file,
                index_file,
                retain_blocks,
                sync_on_append,
                enabled_streams,
                0,
                index_rebuilt,
            ));
        }

        if orig_log_len < SHIP_LOG_HEADER_BYTES {
            // Torn header on brand-new log: reset cleanly (after backing up the stray bytes).
            authorize_tail_truncation(
                &log_file,
                TornTail {
                    path: &log_path,
                    valid_end: 0,
                    file_len: orig_log_len,
                    declared_record_end: None,
                },
                tail_recovery,
                SHIP_REPAIR_HINT,
            )
            .map_err(map_ship_tail_error)?;
            log_file.set_len(0)?;
            write_log_header(&mut log_file, 0)?;
            let index_rebuilt = orig_index_len != 0;
            index_file.set_len(0)?;
            index_file.sync_all()?;
            return Ok(Self::empty(
                dir,
                log_file,
                index_file,
                retain_blocks,
                sync_on_append,
                enabled_streams,
                orig_log_len,
                index_rebuilt,
            ));
        }

        let mut hdr = [0u8; 16];
        log_file.seek(SeekFrom::Start(0))?;
        log_file.read_exact(&mut hdr)?;
        if hdr[0..8] != SHIP_LOG_MAGIC {
            return Err(ShipStoreError::Corrupt(
                "invalid ship_history.log magic header".into(),
            ));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes"));
        if version != SHIP_LOG_VERSION {
            return Err(ShipStoreError::Corrupt(format!(
                "unsupported ship_history.log version {version}"
            )));
        }
        let first_block_num = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        // Index-anchored open: when `ship_history.index` is structurally consistent with the log,
        // trust it for all but the last NATIVE_V1_VERIFY_SUFFIX_RECORDS records and CRC-verify
        // only that suffix plus anything appended past the indexed end. Older records are still
        // CRC-checked on every read. Any mismatch inside the indexed suffix falls back to the
        // full verifying scan, which an explicit repair always uses.
        let mut scan = None;
        if tail_recovery == TailRecoveryMode::Bounded
            && first_block_num != 0
            && let Some(indexed) =
                read_consistent_v1_index(&mut index_file, orig_index_len, orig_log_len)?
        {
            let anchor = indexed
                .len()
                .saturating_sub(NATIVE_V1_VERIFY_SUFFIX_RECORDS);
            let mut anchored = V1OpenScan::new(first_block_num, indexed[anchor].log_offset);
            anchored.entries.extend_from_slice(&indexed[..anchor]);
            anchored.run(&mut log_file, orig_log_len)?;
            if anchored.entries.len() >= indexed.len()
                && anchored.entries[anchor..indexed.len()] == indexed[anchor..]
            {
                scan = Some(anchored);
            }
        }
        // Full scan: sequentially verify every record without retaining or decompressing
        // payloads in RAM.
        let scan = match scan {
            Some(scan) => scan,
            None => {
                let mut full = V1OpenScan::new(first_block_num, SHIP_LOG_HEADER_BYTES);
                full.run(&mut log_file, orig_log_len)?;
                full
            }
        };
        #[cfg(test)]
        NATIVE_V1_OPEN_VERIFIED_BYTES.with(|c| c.set(scan.verified_bytes));

        let cursor = scan.cursor;
        // Decide before touching anything: only a bounded torn tail is truncated (after a
        // backup); corruption deeper in the file fails closed and leaves both files untouched.
        if cursor < orig_log_len {
            let declared_record_end = scan.declared_record_end(&mut log_file, orig_log_len);
            authorize_tail_truncation(
                &log_file,
                TornTail {
                    path: &log_path,
                    valid_end: cursor,
                    file_len: orig_log_len,
                    declared_record_end,
                },
                tail_recovery,
                SHIP_REPAIR_HINT,
            )
            .map_err(map_ship_tail_error)?;
        }

        let V1OpenScan {
            entries: valid_entries,
            mut first_block_num,
            header_needs_sync,
            head,
            last_irreversible,
            ..
        } = scan;

        let mut truncated_tail_bytes = 0u64;
        if cursor < orig_log_len {
            truncated_tail_bytes = orig_log_len - cursor;
            log_file.set_len(cursor)?;
            log_file.sync_all()?;
        }

        if valid_entries.is_empty() {
            if first_block_num != 0 {
                first_block_num = 0;
                write_log_header(&mut log_file, 0)?;
            }
        } else if header_needs_sync {
            write_log_header(&mut log_file, first_block_num)?;
        }

        // Reconcile `ship_history.index` against the exact verified log records.
        let expected_index_bytes = (valid_entries.len() as u64) * (INDEX_ENTRY_BYTES as u64);
        let mut index_matches = orig_index_len == expected_index_bytes;
        if index_matches && !valid_entries.is_empty() {
            index_file.seek(SeekFrom::Start(0))?;
            let mut raw_idx = vec![0u8; expected_index_bytes as usize];
            if index_file.read_exact(&mut raw_idx).is_ok() {
                for (i, expected) in valid_entries.iter().enumerate() {
                    let start = i * INDEX_ENTRY_BYTES;
                    let chunk: &[u8; INDEX_ENTRY_BYTES] = raw_idx[start..start + INDEX_ENTRY_BYTES]
                        .try_into()
                        .expect("80 bytes");
                    let got = ShipIndexEntry::decode(chunk);
                    if got != *expected {
                        index_matches = false;
                        break;
                    }
                }
            } else {
                index_matches = false;
            }
        }

        let index_rebuilt = !index_matches;
        if index_rebuilt {
            index_file.set_len(0)?;
            index_file.seek(SeekFrom::Start(0))?;
            if !valid_entries.is_empty() {
                let mut rebuilt = Vec::with_capacity(expected_index_bytes as usize);
                for entry in &valid_entries {
                    rebuilt.extend_from_slice(&entry.encode());
                }
                index_file.write_all(&rebuilt)?;
            }
            index_file.sync_all()?;
        }

        let block_count = valid_entries.len() as u64;
        let ranges = compute_ranges_from_entries(&valid_entries, first_block_num, retain_blocks);

        let mut store = Self {
            dir,
            log_file: Some(log_file),
            index_file: Some(index_file),
            #[cfg(not(unix))]
            read_lock: Mutex::new(()),
            first_block_num,
            block_count,
            log_bytes: cursor,
            retain_blocks,
            compaction_slack_override: None,
            sync_on_append,
            enabled_streams,
            head,
            last_irreversible,
            raw_block_range: ranges.raw_block,
            trace_range: ranges.trace,
            delta_range: ranges.delta,
            finality_range: ranges.finality,
            truncated_tail_bytes,
            index_rebuilt,
            store_epoch: 0,
            background_compaction: false,
            poisoned: None,
        };
        store.maybe_compact_retained()?;
        Ok(store)
    }

    #[allow(clippy::too_many_arguments)]
    fn empty(
        dir: PathBuf,
        log_file: File,
        index_file: File,
        retain_blocks: Option<u32>,
        sync_on_append: bool,
        enabled_streams: ShipStreamMask,
        truncated_tail_bytes: u64,
        index_rebuilt: bool,
    ) -> Self {
        Self {
            dir,
            log_file: Some(log_file),
            index_file: Some(index_file),
            #[cfg(not(unix))]
            read_lock: Mutex::new(()),
            first_block_num: 0,
            block_count: 0,
            log_bytes: SHIP_LOG_HEADER_BYTES,
            retain_blocks,
            compaction_slack_override: None,
            sync_on_append,
            enabled_streams,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            raw_block_range: None,
            trace_range: None,
            delta_range: None,
            finality_range: None,
            truncated_tail_bytes,
            index_rebuilt,
            store_epoch: 0,
            background_compaction: false,
            poisoned: None,
        }
    }

    /// Returns the directory containing `ship_history.log` and `ship_history.index`.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the first physical block number stored in `ship_history.log`, or `None` if empty.
    #[must_use]
    pub const fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.first_block_num)
        }
    }

    /// Returns the highest block number stored, or `None` if empty.
    #[must_use]
    pub const fn last_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(
                self.first_block_num
                    .saturating_add((self.block_count - 1) as u32),
            )
        }
    }

    /// Returns the inclusive first block number visible inside the active retention window,
    /// or `0` if the store is empty.
    #[must_use]
    pub const fn begin_block(&self) -> u32 {
        compute_begin_block(self.first_block_num, self.block_count, self.retain_blocks)
    }

    /// Returns the exclusive one-past-last block number visible inside the active retention
    /// window, or `0` if the store is empty.
    #[must_use]
    pub const fn end_block(&self) -> u32 {
        match self.last_block_num() {
            Some(last) => last.saturating_add(1),
            None => 0,
        }
    }

    /// Returns the total physical number of blocks stored in `ship_history.log`.
    #[must_use]
    pub const fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Returns the number of blocks currently visible inside `[begin_block, end_block)`.
    #[must_use]
    pub const fn retained_block_count(&self) -> u64 {
        if self.block_count == 0 {
            return 0;
        }
        let begin = self.begin_block();
        let Some(last) = self.last_block_num() else {
            return 0;
        };
        if last < begin {
            0
        } else {
            (last - begin) as u64 + 1
        }
    }

    /// Returns the configured sliding retention window (`None` = unlimited).
    #[must_use]
    pub const fn retain_blocks(&self) -> Option<u32> {
        self.retain_blocks
    }

    /// Updates the sliding `retain_blocks` window (`None` or `Some(0)` = unlimited),
    /// recomputes per-stream block ranges from `ship_history.index`, and triggers physical
    /// disk compaction if expired blocks already exceed the compaction threshold.
    pub fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        self.retain_blocks = retain_blocks.filter(|&n| n > 0);
        self.store_epoch = self.store_epoch.wrapping_add(1);
        self.recompute_all_ranges_from_index()?;
        if !self.background_compaction {
            self.maybe_compact_retained()?;
        }
        Ok(())
    }

    /// Updates or resets the compaction slack override (`None` restores the default adaptive
    /// slack `max(retain_blocks / 4, 2048)`).
    fn set_compaction_slack(&mut self, slack_blocks: Option<u64>) {
        self.compaction_slack_override = slack_blocks.map(|s| s.max(1));
    }

    /// Physically compacts `ship_history.log` and `ship_history.index` to discard blocks
    /// older than [`Self::begin_block`], reclaiming disk space atomically without
    /// re-compressing existing payloads.
    ///
    /// Returns the number of expired physical blocks reclaimed (`0` when no expired blocks exist).
    pub fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        if self.block_count == 0 {
            return Ok(0);
        }
        let begin = self.begin_block();
        if begin <= self.first_block_num {
            return Ok(0);
        }
        let skip_count = u64::from(begin - self.first_block_num);
        if skip_count >= self.block_count {
            return Ok(0);
        }
        let keep_count = self.block_count - skip_count;

        let tmp_log_path = self.dir.join(SHIP_LOG_COMPACT_TMP_FILENAME);
        let tmp_index_path = self.dir.join(SHIP_INDEX_COMPACT_TMP_FILENAME);

        let build_result = self.write_compacted_temp_files(
            &tmp_log_path,
            &tmp_index_path,
            begin,
            skip_count,
            keep_count,
        );
        let (new_log_bytes, new_ranges) = match build_result {
            Ok(res) => res,
            Err(err) => {
                let _ = cleanup_compact_tmp_files(&self.dir);
                return Err(err);
            }
        };

        self.swap_compacted_files(&tmp_log_path, &tmp_index_path)?;

        self.first_block_num = begin;
        self.block_count = keep_count;
        self.log_bytes = new_log_bytes;
        self.raw_block_range = new_ranges.raw_block;
        self.trace_range = new_ranges.trace;
        self.delta_range = new_ranges.delta;
        self.finality_range = new_ranges.finality;
        self.store_epoch = self.store_epoch.wrapping_add(1);

        Ok(skip_count)
    }

    /// Captures what the background compactor needs to copy the kept range `[begin, last]`
    /// without holding the SHiP archive lock (PRR-081): the offsets, the store epoch and
    /// separate read-only handles to the current files. `None` when nothing is due.
    fn begin_background_compaction(
        &self,
    ) -> Result<Option<ShipCompactionSnapshot>, ShipStoreError> {
        if !self.should_compact_retained() {
            return Ok(None);
        }
        let begin = self.begin_block();
        let skip_count = u64::from(begin - self.first_block_num);
        if skip_count == 0 || skip_count >= self.block_count {
            return Ok(None);
        }
        // Separate handles (not `try_clone`, which shares the file position on Windows with the
        // store's own seek-then-read/write handles).
        let log = File::open(self.dir.join(SHIP_LOG_FILENAME))?;
        let index = File::open(self.dir.join(SHIP_INDEX_FILENAME))?;
        Ok(Some(ShipCompactionSnapshot {
            dir: self.dir.clone(),
            epoch: self.store_epoch,
            first_block_num: self.first_block_num,
            begin,
            skip_count,
            snap_block_count: self.block_count,
            snap_log_bytes: self.log_bytes,
            log,
            index,
        }))
    }

    /// Swaps in a staged background compaction (PRR-081), run under the SHiP archive write
    /// lock. Discards the copy when the store was truncated, rewound, compacted or re-windowed
    /// since the snapshot; otherwise copies the records appended since then and swaps files.
    fn finish_background_compaction(
        &mut self,
        mut staged: StagedShipCompaction,
    ) -> Result<ShipCompactionOutcome, ShipCompactionError> {
        let stale = self.store_epoch != staged.epoch
            || self.dir != staged.dir
            || self.first_block_num != staged.first_block_num
            || self.block_count < staged.snap_block_count
            || self.begin_block() < staged.begin;
        if stale {
            staged.discard();
            return Ok(ShipCompactionOutcome::Aborted);
        }
        let carried = self.block_count - staged.snap_block_count;
        let tail = (|| -> Result<(), ShipStoreError> {
            let log_file = self.log_file_ref()?;
            for rel in staged.snap_block_count..self.block_count {
                let entry = self.read_raw_index_entry(rel)?;
                staged
                    .writer
                    .copy_record(entry, self.log_bytes, &mut |offset, buf| {
                        self.read_exact_at_offset(log_file, offset, buf)
                    })?;
            }
            Ok(())
        })();
        if let Err(err) = tail {
            staged.discard();
            return Err(ShipCompactionError::Retryable(err));
        }
        let keep_count = self.block_count - staged.skip_count;
        let (dir, writer) = (staged.dir, staged.writer);
        let (new_log_bytes, _ranges, copied) = match writer.finish() {
            Ok(done) => done,
            Err(err) => {
                let _ = cleanup_bg_compact_tmp_files(&dir);
                return Err(ShipCompactionError::Retryable(err));
            }
        };
        if copied != keep_count {
            let _ = cleanup_bg_compact_tmp_files(&dir);
            return Err(ShipCompactionError::Retryable(ShipStoreError::Corrupt(
                format!(
                    "background SHiP compaction copied {copied} records, expected {keep_count}"
                ),
            )));
        }
        if let Err(err) = self.swap_compacted_files(
            &dir.join(SHIP_LOG_BG_COMPACT_TMP_FILENAME),
            &dir.join(SHIP_INDEX_BG_COMPACT_TMP_FILENAME),
        ) {
            self.poisoned = Some(format!("background compaction swap failed: {err}"));
            return Err(ShipCompactionError::Fatal(err));
        }
        // The visible window is unchanged (only blocks below `begin_block` were dropped), so
        // the per-stream ranges stay valid.
        self.first_block_num = staged.begin;
        self.block_count = keep_count;
        self.log_bytes = new_log_bytes;
        self.store_epoch = self.store_epoch.wrapping_add(1);
        Ok(ShipCompactionOutcome::Swapped {
            reclaimed_blocks: staged.skip_count,
            carried_tail_blocks: carried,
        })
    }

    /// Returns the current head [`BlockPosition`] (default zero position when empty).
    #[must_use]
    pub const fn head(&self) -> BlockPosition {
        self.head
    }

    /// Returns the persisted last-irreversible [`BlockPosition`] from the tip record
    /// (default zero position when empty or unset).
    #[must_use]
    pub const fn last_irreversible(&self) -> BlockPosition {
        self.last_irreversible
    }

    /// Returns `(trace_begin_block, trace_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub const fn trace_block_range(&self) -> (u32, u32) {
        range_to_half_open(self.trace_range)
    }

    /// Returns `(chain_state_begin_block, chain_state_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub const fn delta_block_range(&self) -> (u32, u32) {
        range_to_half_open(self.delta_range)
    }

    /// Returns `(finality_data_begin_block, finality_data_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub const fn finality_data_block_range(&self) -> (u32, u32) {
        range_to_half_open(self.finality_range)
    }

    /// Returns summary metrics including block window, file sizes, and recovery counters.
    #[must_use]
    pub const fn stats(&self) -> ShipStoreStats {
        ShipStoreStats {
            first_block_num: if self.block_count == 0 {
                0
            } else {
                self.first_block_num
            },
            begin_block_num: self.begin_block(),
            end_block_num: self.end_block(),
            last_block_num: match self.last_block_num() {
                Some(n) => n,
                None => 0,
            },
            total_block_count: self.block_count,
            retained_block_count: self.retained_block_count(),
            retain_blocks: self.retain_blocks,
            log_bytes: self.log_bytes,
            index_bytes: self.block_count * (INDEX_ENTRY_BYTES as u64),
            truncated_tail_bytes: self.truncated_tail_bytes,
            index_rebuilt: self.index_rebuilt,
            max_catalog_last_block_num: match self.last_block_num() {
                Some(n) => n,
                None => 0,
            },
        }
    }

    /// Validates that `record` satisfies `ShipDiskStore` invariants (`block_num >= 1` and
    /// payload sizes within [`MAX_SHIP_RECORD_PAYLOAD_BYTES`] / `u32` bounds) without mutating
    /// any on-disk files.
    pub fn validate_record(record: &ShipBlockRecord) -> Result<(), ShipStoreError> {
        if record.block_num == 0 {
            return Err(ShipStoreError::Corrupt(
                "block_num must be >= 1 in ShipDiskStore".into(),
            ));
        }

        let raw_len_u64 = record.raw_block.as_deref().map_or(0u64, |b| b.len() as u64);
        let traces_len_u64 = record.traces.as_deref().map_or(0u64, |b| b.len() as u64);
        let deltas_len_u64 = record.deltas.as_deref().map_or(0u64, |b| b.len() as u64);
        let finality_len_u64 = record
            .finality_data
            .as_deref()
            .map_or(0u64, |b| b.len() as u64);

        let payload_total_u64 = raw_len_u64
            .saturating_add(traces_len_u64)
            .saturating_add(deltas_len_u64)
            .saturating_add(finality_len_u64);
        if payload_total_u64 > MAX_SHIP_RECORD_PAYLOAD_BYTES as u64 {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP record payload {payload_total_u64} bytes exceeds {MAX_SHIP_RECORD_PAYLOAD_BYTES} byte ceiling"
            )));
        }

        let _ = u32::try_from(raw_len_u64)
            .map_err(|_| ShipStoreError::Corrupt("raw_block payload exceeds u32".into()))?;
        let _ = u32::try_from(traces_len_u64)
            .map_err(|_| ShipStoreError::Corrupt("traces payload exceeds u32".into()))?;
        let _ = u32::try_from(deltas_len_u64)
            .map_err(|_| ShipStoreError::Corrupt("deltas payload exceeds u32".into()))?;
        let _ = u32::try_from(finality_len_u64)
            .map_err(|_| ShipStoreError::Corrupt("finality_data payload exceeds u32".into()))?;
        let record_len_u64 = (RECORD_HEADER_BYTES as u64)
            .saturating_add(payload_total_u64)
            .saturating_add(RECORD_TRAILER_BYTES as u64);
        let _ = u32::try_from(record_len_u64)
            .map_err(|_| ShipStoreError::Corrupt("record length exceeds u32".into()))?;
        Ok(())
    }

    /// Validates `record` first, then atomically truncates any reversible suffix `>= record.block_num`
    /// if `record.block_num <= last_block_num` before appending `record` with `last_irreversible`.
    ///
    /// Because validation runs strictly before truncation, an invalid `record` (e.g. `block_num == 0`
    /// or oversized payload) returns `Err` without truncating or mutating on-disk state.
    ///
    /// Returns `Ok(true)` if an existing suffix was truncated (fork rewind), or `Ok(false)` on a
    /// normal forward append.
    pub fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        let prepared = Self::prepare_record(self.enabled_streams, record, last_irreversible)?;
        self.replace_or_append_prepared(&prepared)
    }

    /// [`Self::replace_or_append_with_lib`] for a record already encoded by
    /// [`Self::prepare_record`] (PRR-081): only the file writes run here.
    fn replace_or_append_prepared(
        &mut self,
        prepared: &NativeV1PreparedRecord,
    ) -> Result<bool, ShipStoreError> {
        let rewound = if self
            .last_block_num()
            .is_some_and(|last| prepared.block_num <= last)
        {
            self.truncate_from(prepared.block_num)?;
            true
        } else {
            false
        };
        self.commit_prepared_record(prepared, self.sync_on_append)?;
        Ok(rewound)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with explicit `last_irreversible` and `sync` control.
    ///
    /// Every record is compressed with RFC 1950 zlib (`Compression::fast()`) whenever doing so
    /// reduces payload bytes, and protected by an IEEE 802.3 CRC-32 trailer. Even with
    /// `sync = false`, crash consistency is guaranteed by torn-tail truncation + index rebuild on
    /// [`ShipDiskStore::open`]. When `retain_blocks` is set and expired blocks cross the
    /// compaction slack threshold, physical compaction runs automatically (unless a background
    /// compactor owns it, PRR-081).
    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        let prepared = Self::prepare_record(self.enabled_streams, record, last_irreversible)?;
        self.commit_prepared_record(&prepared, sync)
    }

    /// Encodes `record` into its exact on-disk bytes (128-byte header, zlib payload when it is
    /// smaller, CRC-32 trailer) without touching the store (PRR-081): it needs only the
    /// enabled-stream configuration, so the SHiP writer runs it before taking the archive
    /// write lock.
    fn prepare_record(
        enabled_streams: ShipStreamMask,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<NativeV1PreparedRecord, ShipStoreError> {
        Self::validate_record(record)?;
        let block_num = record.block_num;

        let raw_block = enabled_streams
            .raw_block
            .then_some(record.raw_block.as_deref())
            .flatten();
        let traces = enabled_streams
            .traces
            .then_some(record.traces.as_deref())
            .flatten();
        let deltas = enabled_streams
            .deltas
            .then_some(record.deltas.as_deref())
            .flatten();
        let finality_data = enabled_streams
            .finality_data
            .then_some(record.finality_data.as_deref())
            .flatten();

        let raw_len = raw_block.map_or(0u32, |b| b.len() as u32);
        let traces_len = traces.map_or(0u32, |b| b.len() as u32);
        let deltas_len = deltas.map_or(0u32, |b| b.len() as u32);
        let finality_len = finality_data.map_or(0u32, |b| b.len() as u32);
        let payload_total_u64 = u64::from(raw_len)
            + u64::from(traces_len)
            + u64::from(deltas_len)
            + u64::from(finality_len);

        let mut flags = 0u32;
        if record.prev_block_id.is_some() {
            flags |= FLAG_HAS_PREV_BLOCK_ID;
        }
        if raw_block.is_some() {
            flags |= FLAG_HAS_RAW_BLOCK;
        }
        if traces.is_some() {
            flags |= FLAG_HAS_TRACES;
        }
        if deltas.is_some() {
            flags |= FLAG_HAS_DELTAS;
        }
        if finality_data.is_some() {
            flags |= FLAG_HAS_FINALITY_DATA;
        }

        let prev_block_id = record.prev_block_id.unwrap_or_default();
        let payload_total = payload_total_u64 as usize;

        let mut compressed_payload: Option<Vec<u8>> = None;
        let mut compressed_payload_len = 0u32;
        if payload_total > 0 {
            let compressed = zlib_compress_parts(raw_block, traces, deltas, finality_data)?;
            if !compressed.is_empty() && compressed.len() < payload_total {
                compressed_payload_len = u32::try_from(compressed.len()).map_err(|_| {
                    ShipStoreError::Corrupt("compressed payload length exceeds u32".into())
                })?;
                flags |= FLAG_COMPRESSED_ZLIB;
                compressed_payload = Some(compressed);
            }
        }
        let on_disk_payload_len = compressed_payload.as_ref().map_or(payload_total, Vec::len);

        let record_len_usize = RECORD_HEADER_BYTES + on_disk_payload_len + RECORD_TRAILER_BYTES;
        let record_len = u32::try_from(record_len_usize)
            .map_err(|_| ShipStoreError::Corrupt("record length exceeds u32".into()))?;

        let mut buf = Vec::with_capacity(record_len_usize);
        buf.extend_from_slice(&block_num.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(record.block_id.as_bytes());
        buf.extend_from_slice(prev_block_id.as_bytes());
        buf.extend_from_slice(&last_irreversible.block_num.to_le_bytes());
        buf.extend_from_slice(last_irreversible.block_id.as_bytes());
        buf.extend_from_slice(&raw_len.to_le_bytes());
        buf.extend_from_slice(&traces_len.to_le_bytes());
        buf.extend_from_slice(&deltas_len.to_le_bytes());
        buf.extend_from_slice(&finality_len.to_le_bytes());
        buf.extend_from_slice(&compressed_payload_len.to_le_bytes());
        debug_assert_eq!(buf.len(), RECORD_HEADER_BYTES);

        if let Some(compressed) = compressed_payload.as_deref() {
            buf.extend_from_slice(compressed);
        } else {
            if let Some(b) = raw_block {
                buf.extend_from_slice(b);
            }
            if let Some(b) = traces {
                buf.extend_from_slice(b);
            }
            if let Some(b) = deltas {
                buf.extend_from_slice(b);
            }
            if let Some(b) = finality_data {
                buf.extend_from_slice(b);
            }
        }

        let checksum = crc32_ieee(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        debug_assert_eq!(buf.len(), record_len_usize);

        Ok(NativeV1PreparedRecord {
            block_num,
            block_id: record.block_id,
            prev_block_id,
            flags,
            record_len,
            last_irreversible,
            bytes: buf,
        })
    }

    /// Writes a prepared record at the tip: contiguity check, log write, index write and the
    /// in-memory metadata updates. Compacts inline only without a background compactor.
    fn commit_prepared_record(
        &mut self,
        prepared: &NativeV1PreparedRecord,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        self.ensure_not_poisoned()?;
        let _ = self.log_file_ref()?;
        let _ = self.index_file_ref()?;
        let block_num = prepared.block_num;

        if self.block_count == 0 {
            self.first_block_num = block_num;
            let log_file = self.log_file_mut()?;
            write_log_header(log_file, block_num)?;
        } else {
            let offset_u32 = u32::try_from(self.block_count)
                .map_err(|_| ShipStoreError::Corrupt("block_count exceeds u32".into()))?;
            let expected = self
                .first_block_num
                .checked_add(offset_u32)
                .ok_or_else(|| ShipStoreError::Corrupt("block_num overflow".into()))?;
            if block_num != expected {
                return Err(ShipStoreError::NonContiguous {
                    expected,
                    actual: block_num,
                });
            }
        }

        let log_offset = self.log_bytes;
        {
            let log_file = self.log_file_mut()?;
            log_file.seek(SeekFrom::Start(log_offset))?;
            log_file.write_all(&prepared.bytes)?;
            if sync {
                log_file.sync_data()?;
            }
        }

        let flags = prepared.flags;
        let entry = ShipIndexEntry {
            log_offset,
            record_len: prepared.record_len,
            flags,
            block_id: prepared.block_id,
            prev_block_id: prepared.prev_block_id,
        };
        let idx_offset = self.block_count * (INDEX_ENTRY_BYTES as u64);
        {
            let index_file = self.index_file_mut()?;
            index_file.seek(SeekFrom::Start(idx_offset))?;
            index_file.write_all(&entry.encode())?;
            if sync {
                index_file.sync_data()?;
            }
        }

        self.log_bytes = log_offset + u64::from(prepared.record_len);
        self.block_count += 1;
        self.head = BlockPosition {
            block_num,
            block_id: prepared.block_id,
        };
        self.last_irreversible = prepared.last_irreversible;

        // Update per-stream ranges incrementally and advance past expired retention window.
        if (flags & FLAG_HAS_RAW_BLOCK) != 0 {
            self.raw_block_range = Some(match self.raw_block_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        if (flags & FLAG_HAS_TRACES) != 0 {
            self.trace_range = Some(match self.trace_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        if (flags & FLAG_HAS_DELTAS) != 0 {
            self.delta_range = Some(match self.delta_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        if (flags & FLAG_HAS_FINALITY_DATA) != 0 {
            self.finality_range = Some(match self.finality_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        self.advance_ranges_for_retention()?;
        if !self.background_compaction {
            self.maybe_compact_retained()?;
        }

        Ok(())
    }

    /// Cleanly truncates all stored blocks `>= from_block_num` (reversible fork rewind).
    ///
    /// Truncates `ship_history.log` first and `ship_history.index` second (both durably synced)
    /// so an abrupt crash mid-rewind still recovers cleanly on reopen. Restores `head`,
    /// `last_irreversible`, and per-stream block ranges from the surviving tip.
    ///
    /// Returns the number of physical blocks removed.
    pub fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        let Some(last) = self.last_block_num() else {
            return Ok(0);
        };
        if from_block_num > last {
            return Ok(0);
        }
        self.ensure_not_poisoned()?;
        // Bumped before any file changes, so even a failed truncate invalidates a background
        // compaction copy taken earlier (PRR-081).
        self.store_epoch = self.store_epoch.wrapping_add(1);

        if from_block_num <= self.first_block_num {
            let removed = self.block_count;
            {
                let log_file = self.log_file_mut()?;
                log_file.set_len(SHIP_LOG_HEADER_BYTES)?;
                write_log_header(log_file, 0)?;
            }
            {
                let index_file = self.index_file_mut()?;
                index_file.set_len(0)?;
                index_file.sync_all()?;
            }

            self.first_block_num = 0;
            self.block_count = 0;
            self.log_bytes = SHIP_LOG_HEADER_BYTES;
            self.head = BlockPosition::default();
            self.last_irreversible = BlockPosition::default();
            self.raw_block_range = None;
            self.trace_range = None;
            self.delta_range = None;
            self.finality_range = None;
            return Ok(removed);
        }

        let keep_count = u64::from(from_block_num - self.first_block_num);
        let removed = self.block_count - keep_count;

        let cut_entry = self.read_raw_index_entry(keep_count)?;
        let prev_entry = self.read_raw_index_entry(keep_count - 1)?;
        let expected_cut_offset = prev_entry
            .log_offset
            .checked_add(u64::from(prev_entry.record_len))
            .ok_or_else(|| ShipStoreError::Corrupt("log offset overflow on truncate".into()))?;
        if cut_entry.log_offset != expected_cut_offset {
            return Err(ShipStoreError::Corrupt(format!(
                "index continuity mismatch at block {from_block_num}: prev end {expected_cut_offset} != cut offset {}",
                cut_entry.log_offset
            )));
        }

        // Read surviving tip's LIB from its 128-byte record header before updating metadata.
        let mut tip_hdr_bytes = [0u8; RECORD_HEADER_BYTES];
        self.read_exact_at_offset(
            self.log_file_ref()?,
            prev_entry.log_offset,
            &mut tip_hdr_bytes,
        )?;
        let tip_hdr = DecodedRecordHeader::decode(&tip_hdr_bytes);
        let new_last_block = from_block_num - 1;
        if tip_hdr.block_num != new_last_block || tip_hdr.block_id != prev_entry.block_id {
            return Err(ShipStoreError::Corrupt(format!(
                "surviving tip mismatch at block {new_last_block}"
            )));
        }

        // Crash-safe truncation order: log first (source of truth), then index.
        {
            let log_file = self.log_file_mut()?;
            log_file.set_len(cut_entry.log_offset)?;
            log_file.sync_all()?;
        }
        {
            let index_file = self.index_file_mut()?;
            index_file.set_len(keep_count * (INDEX_ENTRY_BYTES as u64))?;
            index_file.sync_all()?;
        }

        self.block_count = keep_count;
        self.log_bytes = cut_entry.log_offset;
        self.head = BlockPosition {
            block_num: new_last_block,
            block_id: prev_entry.block_id,
        };
        self.last_irreversible = tip_hdr.last_irreversible;
        self.recompute_all_ranges_from_index()?;

        Ok(removed)
    }

    /// Durably flushes both `ship_history.log` and `ship_history.index` to disk.
    pub fn sync_all(&self) -> Result<(), ShipStoreError> {
        self.log_file_ref()?.sync_all()?;
        self.index_file_ref()?.sync_all()?;
        Ok(())
    }

    /// Looks up the canonical `block_id` for `block_num` in `O(1)` time from `ship_history.index`
    /// without reading record payloads.
    ///
    /// Also resolves `begin_block - 1` via `begin_block`'s stored `prev_block_id` when present,
    /// matching Spring SHiP `have_positions` boundary reconciliation.
    pub fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        if let Some(entry) = self.read_retained_index_entry(block_num)? {
            return Ok(Some(entry.block_id));
        }
        let begin = self.begin_block();
        if begin > 1
            && block_num == begin - 1
            && let Some(first_entry) = self.read_retained_index_entry(begin)?
            && first_entry.has_flag(FLAG_HAS_PREV_BLOCK_ID)
        {
            return Ok(Some(first_entry.prev_block_id));
        }
        Ok(None)
    }

    /// Looks up the stored `prev_block_id` for `block_num` in `O(1)` time from `ship_history.index`.
    pub fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        let Some(entry) = self.read_retained_index_entry(block_num)? else {
            return Ok(None);
        };
        if entry.has_flag(FLAG_HAS_PREV_BLOCK_ID) {
            Ok(Some(entry.prev_block_id))
        } else {
            Ok(None)
        }
    }

    /// Reads and IEEE CRC-32-verifies only the streams selected by `mask` for `block_num` in `O(1)`.
    ///
    /// When `mask != ShipStreamMask::ALL` and none of the requested streams are present in the
    /// record's index flags, returns metadata directly from `ship_history.index` without reading
    /// or decompressing `ship_history.log`.
    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        self.read_block_raw(block_num, mask)?
            .map(RawShipRead::decode)
            .transpose()
    }

    /// Reads the index entry and the whole on-disk record for `block_num` without checking its
    /// CRC or decompressing it (PRR-081): [`RawShipRead::decode`] does that after the caller
    /// releases the SHiP archive lock.
    fn read_block_raw(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<RawShipRead>, ShipStoreError> {
        let Some(entry) = self.read_retained_index_entry(block_num)? else {
            return Ok(None);
        };
        if mask != ShipStreamMask::ALL {
            let needs_payload = (mask.raw_block && entry.has_flag(FLAG_HAS_RAW_BLOCK))
                || (mask.traces && entry.has_flag(FLAG_HAS_TRACES))
                || (mask.deltas && entry.has_flag(FLAG_HAS_DELTAS))
                || (mask.finality_data && entry.has_flag(FLAG_HAS_FINALITY_DATA));
            if !needs_payload {
                return Ok(Some(RawShipRead::decoded(ShipBlockRecord {
                    block_num,
                    block_id: entry.block_id,
                    prev_block_id: entry
                        .has_flag(FLAG_HAS_PREV_BLOCK_ID)
                        .then_some(entry.prev_block_id),
                    raw_block: None,
                    traces: None,
                    deltas: None,
                    finality_data: None,
                })));
            }
        }

        let total_len = entry.record_len as usize;
        if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&total_len) {
            return Err(ShipStoreError::Corrupt(format!(
                "invalid index record_len {total_len} at block {block_num}"
            )));
        }
        if entry
            .log_offset
            .checked_add(u64::from(entry.record_len))
            .is_none_or(|end| end > self.log_bytes)
        {
            return Err(ShipStoreError::Corrupt(format!(
                "index entry for block {block_num} points past end of ship_history.log"
            )));
        }

        let mut buf = vec![0u8; total_len];
        self.read_exact_at_offset(self.log_file_ref()?, entry.log_offset, &mut buf)?;
        Ok(Some(RawShipRead {
            kind: RawShipReadKind::NativeV1 {
                block_num,
                entry,
                buf,
                mask,
            },
        }))
    }

    /// CRC-checks, validates and decompresses a record read by [`Self::read_block_raw`].
    fn decode_raw_record(
        block_num: u32,
        entry: ShipIndexEntry,
        buf: &[u8],
        mask: ShipStreamMask,
    ) -> Result<ShipBlockRecord, ShipStoreError> {
        let total_len = buf.len();
        let body_end = total_len - RECORD_TRAILER_BYTES;
        let stored_crc = u32::from_le_bytes(buf[body_end..].try_into().expect("4 bytes"));
        if crc32_ieee(&buf[..body_end]) != stored_crc {
            return Err(ShipStoreError::Corrupt(format!(
                "CRC-32 mismatch reading SHiP block {block_num}"
            )));
        }

        let hdr_bytes: &[u8; RECORD_HEADER_BYTES] =
            buf[..RECORD_HEADER_BYTES].try_into().expect("128 bytes");
        let hdr = DecodedRecordHeader::decode(hdr_bytes);
        let Some(payload_sizes) = hdr.validated_payload_sizes() else {
            return Err(ShipStoreError::Corrupt(format!(
                "invalid record header at block {block_num}"
            )));
        };
        if hdr.block_num != block_num
            || hdr.flags != entry.flags
            || RECORD_HEADER_BYTES + payload_sizes.on_disk + RECORD_TRAILER_BYTES != total_len
        {
            return Err(ShipStoreError::Corrupt(format!(
                "index/log header mismatch at block {block_num}"
            )));
        }
        if hdr.block_id != entry.block_id {
            return Err(ShipStoreError::BlockIdMismatch {
                expected: entry.block_id,
                actual: hdr.block_id,
            });
        }
        if (hdr.flags & FLAG_HAS_PREV_BLOCK_ID) != 0 && hdr.prev_block_id != entry.prev_block_id {
            return Err(ShipStoreError::Corrupt(format!(
                "prev_block_id mismatch between index and log at block {block_num}"
            )));
        }

        let decompressed_buf: Vec<u8>;
        let payload: &[u8] = if (hdr.flags & FLAG_COMPRESSED_ZLIB) != 0 {
            decompressed_buf = zlib_decompress_exact(
                &buf[RECORD_HEADER_BYTES..body_end],
                payload_sizes.uncompressed,
                block_num,
            )?;
            &decompressed_buf
        } else {
            &buf[RECORD_HEADER_BYTES..body_end]
        };

        let mut pos = 0usize;
        let raw_block = if (hdr.flags & FLAG_HAS_RAW_BLOCK) != 0 {
            let end = pos + hdr.raw_block_len as usize;
            let v = mask.raw_block.then(|| payload[pos..end].to_vec());
            pos = end;
            v
        } else {
            None
        };
        let traces = if (hdr.flags & FLAG_HAS_TRACES) != 0 {
            let end = pos + hdr.traces_len as usize;
            let v = mask.traces.then(|| payload[pos..end].to_vec());
            pos = end;
            v
        } else {
            None
        };
        let deltas = if (hdr.flags & FLAG_HAS_DELTAS) != 0 {
            let end = pos + hdr.deltas_len as usize;
            let v = mask.deltas.then(|| payload[pos..end].to_vec());
            pos = end;
            v
        } else {
            None
        };
        let finality_data = if (hdr.flags & FLAG_HAS_FINALITY_DATA) != 0 {
            let end = pos + hdr.finality_data_len as usize;
            let v = mask.finality_data.then(|| payload[pos..end].to_vec());
            pos = end;
            v
        } else {
            None
        };
        debug_assert_eq!(pos, payload.len());

        Ok(ShipBlockRecord {
            block_num,
            block_id: hdr.block_id,
            prev_block_id: ((hdr.flags & FLAG_HAS_PREV_BLOCK_ID) != 0).then_some(hdr.prev_block_id),
            raw_block,
            traces,
            deltas,
            finality_data,
        })
    }

    fn ensure_not_poisoned(&self) -> Result<(), ShipStoreError> {
        match self.poisoned.as_deref() {
            Some(reason) => Err(ShipStoreError::Corrupt(format!(
                "SHiP history is unusable until restart: {reason}"
            ))),
            None => Ok(()),
        }
    }

    fn log_file_ref(&self) -> Result<&File, ShipStoreError> {
        self.log_file
            .as_ref()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("SHiP log file is closed")))
    }

    fn log_file_mut(&mut self) -> Result<&mut File, ShipStoreError> {
        self.log_file
            .as_mut()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("SHiP log file is closed")))
    }

    fn index_file_ref(&self) -> Result<&File, ShipStoreError> {
        self.index_file
            .as_ref()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("SHiP index file is closed")))
    }

    fn index_file_mut(&mut self) -> Result<&mut File, ShipStoreError> {
        self.index_file
            .as_mut()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("SHiP index file is closed")))
    }

    fn compaction_slack_for(&self, window: u32) -> u64 {
        self.compaction_slack_override
            .unwrap_or_else(|| default_compaction_slack(window))
            .max(1)
    }

    fn should_compact_retained(&self) -> bool {
        let Some(window) = self.retain_blocks else {
            return false;
        };
        if window == 0 || self.block_count == 0 {
            return false;
        }
        let threshold = u64::from(window).saturating_add(self.compaction_slack_for(window));
        self.block_count >= threshold && self.begin_block() > self.first_block_num
    }

    fn maybe_compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        if self.should_compact_retained() {
            self.compact_retained()
        } else {
            Ok(0)
        }
    }

    fn write_compacted_temp_files(
        &self,
        tmp_log_path: &Path,
        tmp_index_path: &Path,
        begin: u32,
        skip_count: u64,
        keep_count: u64,
    ) -> Result<(u64, StreamRanges), ShipStoreError> {
        cleanup_compact_tmp_files(&self.dir)?;

        let mut writer = V1CompactionWriter::create(tmp_log_path, tmp_index_path, begin)?;
        let log_file = self.log_file_ref()?;
        for rel_new in 0..keep_count {
            let entry = self.read_raw_index_entry(skip_count + rel_new)?;
            writer.copy_record(entry, self.log_bytes, &mut |offset, buf| {
                self.read_exact_at_offset(log_file, offset, buf)
            })?;
        }
        let (new_log_offset, ranges, _copied) = writer.finish()?;
        Ok((new_log_offset, ranges))
    }

    fn swap_compacted_files(
        &mut self,
        tmp_log_path: &Path,
        tmp_index_path: &Path,
    ) -> Result<(), ShipStoreError> {
        let log_path = self.dir.join(SHIP_LOG_FILENAME);
        let index_path = self.dir.join(SHIP_INDEX_FILENAME);

        #[cfg(unix)]
        {
            // Crash-safe rename order: log first (source of truth), then index.
            // If a crash happens between the two renames, `open` cleans up the leftover
            // `index.compact.tmp` and rebuilds `ship_history.index` from the compacted log.
            fs::rename(tmp_log_path, &log_path)?;
            fs::rename(tmp_index_path, &index_path)?;
            sync_dir(&self.dir)?;
            let new_log = open_rw_file(&log_path)?;
            let new_index = open_rw_file(&index_path)?;
            self.log_file = Some(new_log);
            self.index_file = Some(new_index);
            Ok(())
        }

        #[cfg(not(unix))]
        {
            // Windows requires open handles to the target files to be closed before atomic rename.
            self.log_file = None;
            self.index_file = None;

            let swap_res = (|| -> std::io::Result<()> {
                fs::rename(tmp_log_path, &log_path)?;
                fs::rename(tmp_index_path, &index_path)?;
                Ok(())
            })();

            match swap_res {
                Ok(()) => {
                    self.log_file = Some(open_rw_file(&log_path)?);
                    self.index_file = Some(open_rw_file(&index_path)?);
                    Ok(())
                }
                Err(err) => {
                    if let Ok(f) = open_rw_file(&log_path) {
                        self.log_file = Some(f);
                    }
                    if let Ok(f) = open_rw_file(&index_path) {
                        self.index_file = Some(f);
                    }
                    // Inline (`*.compact.tmp`) or background (`*.bgcompact.tmp`) staging.
                    let _ = fs::remove_file(tmp_log_path);
                    let _ = fs::remove_file(tmp_index_path);
                    Err(ShipStoreError::Io(err))
                }
            }
        }
    }

    fn read_exact_at_offset(
        &self,
        file: &File,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), ShipStoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            file.read_exact_at(buf, offset)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .read_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut reader = file;
            reader.seek(SeekFrom::Start(offset))?;
            reader.read_exact(buf)?;
            Ok(())
        }
    }

    fn read_raw_index_entry(&self, rel: u64) -> Result<ShipIndexEntry, ShipStoreError> {
        if rel >= self.block_count {
            return Err(ShipStoreError::Corrupt(format!(
                "index slot {rel} out of bounds (block_count={})",
                self.block_count
            )));
        }
        let mut buf = [0u8; INDEX_ENTRY_BYTES];
        self.read_exact_at_offset(
            self.index_file_ref()?,
            rel * (INDEX_ENTRY_BYTES as u64),
            &mut buf,
        )?;
        Ok(ShipIndexEntry::decode(&buf))
    }

    /// Checks whether the stored block at `block_num` has id `block_id` and returns the names
    /// of any required streams in `streams` that this store keeps but are absent from the
    /// stored index entry. Returns `Ok(None)` when `block_num` is absent or holds a different id.
    fn missing_streams(
        &self,
        block_num: u32,
        block_id: Checksum256,
        streams: ShipStreamMask,
    ) -> Result<Option<Vec<&'static str>>, ShipStoreError> {
        let Some(entry) = self.read_retained_index_entry(block_num)? else {
            return Ok(None);
        };
        if entry.block_id != block_id {
            return Ok(None);
        }
        let mut missing = Vec::new();
        if streams.raw_block
            && self.enabled_streams.raw_block
            && !entry.has_flag(FLAG_HAS_RAW_BLOCK)
        {
            missing.push("raw_block");
        }
        if streams.traces && self.enabled_streams.traces && !entry.has_flag(FLAG_HAS_TRACES) {
            missing.push("traces");
        }
        if streams.deltas && self.enabled_streams.deltas && !entry.has_flag(FLAG_HAS_DELTAS) {
            missing.push("deltas");
        }
        if streams.finality_data
            && self.enabled_streams.finality_data
            && !entry.has_flag(FLAG_HAS_FINALITY_DATA)
        {
            missing.push("finality_data");
        }
        Ok(Some(missing))
    }

    fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        self.block_count > 0
            && self
                .raw_block_range
                .is_none_or(|(first_raw, _)| block_num < first_raw)
    }

    fn read_retained_index_entry(
        &self,
        block_num: u32,
    ) -> Result<Option<ShipIndexEntry>, ShipStoreError> {
        if self.block_count == 0 {
            return Ok(None);
        }
        let begin = self.begin_block();
        if block_num < begin {
            return Ok(None);
        }
        let rel = u64::from(block_num - self.first_block_num);
        if rel >= self.block_count {
            return Ok(None);
        }
        Ok(Some(self.read_raw_index_entry(rel)?))
    }

    fn advance_ranges_for_retention(&mut self) -> Result<(), ShipStoreError> {
        let begin = self.begin_block();
        if begin == 0 {
            self.raw_block_range = None;
            self.trace_range = None;
            self.delta_range = None;
            self.finality_range = None;
            return Ok(());
        }
        self.raw_block_range =
            self.clamp_range_lower_bound(self.raw_block_range, begin, FLAG_HAS_RAW_BLOCK)?;
        self.trace_range =
            self.clamp_range_lower_bound(self.trace_range, begin, FLAG_HAS_TRACES)?;
        self.delta_range =
            self.clamp_range_lower_bound(self.delta_range, begin, FLAG_HAS_DELTAS)?;
        self.finality_range =
            self.clamp_range_lower_bound(self.finality_range, begin, FLAG_HAS_FINALITY_DATA)?;
        Ok(())
    }

    fn clamp_range_lower_bound(
        &self,
        range: Option<(u32, u32)>,
        min_block: u32,
        flag: u32,
    ) -> Result<Option<(u32, u32)>, ShipStoreError> {
        let Some((cur_begin, cur_last)) = range else {
            return Ok(None);
        };
        if cur_begin >= min_block {
            return Ok(Some((cur_begin, cur_last)));
        }
        if cur_last < min_block {
            return Ok(None);
        }
        for bn in min_block..=cur_last {
            let rel = u64::from(bn - self.first_block_num);
            let entry = self.read_raw_index_entry(rel)?;
            if entry.has_flag(flag) {
                return Ok(Some((bn, cur_last)));
            }
        }
        Ok(None)
    }

    fn recompute_all_ranges_from_index(&mut self) -> Result<(), ShipStoreError> {
        if self.block_count == 0 {
            self.raw_block_range = None;
            self.trace_range = None;
            self.delta_range = None;
            self.finality_range = None;
            return Ok(());
        }
        let begin = self.begin_block();
        let last = self.last_block_num().expect("non-empty store");
        self.raw_block_range = self.find_flag_range_in_index(begin, last, FLAG_HAS_RAW_BLOCK)?;
        self.trace_range = self.find_flag_range_in_index(begin, last, FLAG_HAS_TRACES)?;
        self.delta_range = self.find_flag_range_in_index(begin, last, FLAG_HAS_DELTAS)?;
        self.finality_range = self.find_flag_range_in_index(begin, last, FLAG_HAS_FINALITY_DATA)?;
        Ok(())
    }

    fn find_flag_range_in_index(
        &self,
        begin: u32,
        last: u32,
        flag: u32,
    ) -> Result<Option<(u32, u32)>, ShipStoreError> {
        let mut first_hit = None;
        for bn in begin..=last {
            let rel = u64::from(bn - self.first_block_num);
            if self.read_raw_index_entry(rel)?.has_flag(flag) {
                first_hit = Some(bn);
                break;
            }
        }
        let Some(first_bn) = first_hit else {
            return Ok(None);
        };
        let mut last_bn = first_bn;
        for bn in (first_bn..=last).rev() {
            let rel = u64::from(bn - self.first_block_num);
            if self.read_raw_index_entry(rel)?.has_flag(flag) {
                last_bn = bn;
                break;
            }
        }
        Ok(Some((first_bn, last_bn)))
    }
}

/// A `NativeV1` record encoded by `NativeV1ShipStore::prepare_record` (PRR-081).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NativeV1PreparedRecord {
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    flags: u32,
    record_len: u32,
    last_irreversible: BlockPosition,
    /// Exact on-disk record bytes: header, payload and CRC-32 trailer.
    bytes: Vec<u8>,
}

/// Reads `buf.len()` bytes at the given offset of a `NativeV1` log.
type PositionalRead<'a> = dyn FnMut(u64, &mut [u8]) -> Result<(), ShipStoreError> + 'a;

/// Streams verbatim `NativeV1` records into compaction staging files, checking each record's
/// index continuity and header on the way (shared by inline and background compaction).
struct V1CompactionWriter {
    log: BufWriter<File>,
    index: BufWriter<File>,
    new_log_offset: u64,
    next_block: u32,
    copied: u64,
    expected_old_offset: Option<u64>,
    ranges: StreamRanges,
    copy_buf: Vec<u8>,
}

impl V1CompactionWriter {
    fn create(
        tmp_log_path: &Path,
        tmp_index_path: &Path,
        begin: u32,
    ) -> Result<Self, ShipStoreError> {
        let mut tmp_log = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp_log_path)?;
        let tmp_index = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp_index_path)?;

        let mut file_hdr = [0u8; 16];
        file_hdr[0..8].copy_from_slice(&SHIP_LOG_MAGIC);
        file_hdr[8..12].copy_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        file_hdr[12..16].copy_from_slice(&begin.to_le_bytes());
        tmp_log.write_all(&file_hdr)?;

        Ok(Self {
            log: BufWriter::with_capacity(256 * 1024, tmp_log),
            index: BufWriter::with_capacity(64 * 1024, tmp_index),
            new_log_offset: SHIP_LOG_HEADER_BYTES,
            next_block: begin,
            copied: 0,
            expected_old_offset: None,
            ranges: StreamRanges::default(),
            copy_buf: vec![0u8; COMPACTION_COPY_BUF_BYTES],
        })
    }

    /// Copies the record of `entry` (the next block in order) verbatim, without decompressing
    /// or re-compressing it, in bounded 64 KiB chunks read through `read_at`.
    fn copy_record(
        &mut self,
        entry: ShipIndexEntry,
        old_log_bytes: u64,
        read_at: &mut PositionalRead<'_>,
    ) -> Result<(), ShipStoreError> {
        let block_num = self.next_block;
        let rec_len_usize = entry.record_len as usize;
        if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&rec_len_usize) {
            return Err(ShipStoreError::Corrupt(format!(
                "invalid index record_len {rec_len_usize} at block {block_num} during compaction"
            )));
        }
        if let Some(exp_off) = self.expected_old_offset
            && entry.log_offset != exp_off
        {
            return Err(ShipStoreError::Corrupt(format!(
                "index continuity mismatch at block {block_num} during compaction: expected offset {exp_off}, got {}",
                entry.log_offset
            )));
        }
        let rec_end = entry
            .log_offset
            .checked_add(u64::from(entry.record_len))
            .ok_or_else(|| {
                ShipStoreError::Corrupt("log offset overflow during compaction".into())
            })?;
        if rec_end > old_log_bytes {
            return Err(ShipStoreError::Corrupt(format!(
                "index entry for block {block_num} points past end of ship_history.log during compaction"
            )));
        }
        self.expected_old_offset = Some(rec_end);

        let mut remaining = rec_len_usize;
        let mut src_offset = entry.log_offset;
        let mut checked_header = false;
        while remaining > 0 {
            let chunk_len = remaining.min(self.copy_buf.len());
            read_at(src_offset, &mut self.copy_buf[..chunk_len])?;
            if !checked_header {
                let hdr_block_num =
                    u32::from_le_bytes(self.copy_buf[0..4].try_into().expect("4 bytes"));
                if hdr_block_num != block_num || &self.copy_buf[8..40] != entry.block_id.as_bytes()
                {
                    return Err(ShipStoreError::Corrupt(format!(
                        "record header mismatch during compaction at block {block_num}"
                    )));
                }
                checked_header = true;
            }
            self.log.write_all(&self.copy_buf[..chunk_len])?;
            src_offset += chunk_len as u64;
            remaining -= chunk_len;
        }

        let new_entry = ShipIndexEntry {
            log_offset: self.new_log_offset,
            ..entry
        };
        self.index.write_all(&new_entry.encode())?;
        self.new_log_offset = self
            .new_log_offset
            .checked_add(u64::from(entry.record_len))
            .ok_or_else(|| ShipStoreError::Corrupt("compacted log offset overflow".into()))?;

        for (flag, range) in [
            (FLAG_HAS_RAW_BLOCK, &mut self.ranges.raw_block),
            (FLAG_HAS_TRACES, &mut self.ranges.trace),
            (FLAG_HAS_DELTAS, &mut self.ranges.delta),
            (FLAG_HAS_FINALITY_DATA, &mut self.ranges.finality),
        ] {
            if new_entry.has_flag(flag) {
                *range = Some(match *range {
                    Some((first, _)) => (first, block_num),
                    None => (block_num, block_num),
                });
            }
        }
        self.next_block = block_num.checked_add(1).ok_or_else(|| {
            ShipStoreError::Corrupt("block_num overflow during compaction".into())
        })?;
        self.copied += 1;
        Ok(())
    }

    /// Flushes and fsyncs both staging files, keeping them open for more records.
    fn sync(&mut self) -> Result<(), ShipStoreError> {
        self.log.flush()?;
        self.log.get_ref().sync_all()?;
        self.index.flush()?;
        self.index.get_ref().sync_all()?;
        Ok(())
    }

    /// Flushes, fsyncs and closes both staging files; returns the new log length, the stream
    /// ranges of the copied records and the number of records copied.
    fn finish(self) -> Result<(u64, StreamRanges, u64), ShipStoreError> {
        let tmp_log = self
            .log
            .into_inner()
            .map_err(|e| ShipStoreError::Io(e.into_error()))?;
        tmp_log.sync_all()?;
        drop(tmp_log);
        let tmp_index = self
            .index
            .into_inner()
            .map_err(|e| ShipStoreError::Io(e.into_error()))?;
        tmp_index.sync_all()?;
        drop(tmp_index);
        Ok((self.new_log_offset, self.ranges, self.copied))
    }
}

/// Positional read on a handle owned by the background compactor (PRR-081).
fn pread_exact_owned(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), ShipStoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.read_exact_at(buf, offset)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        let mut done = 0usize;
        while done < buf.len() {
            match file.seek_read(&mut buf[done..], offset + done as u64) {
                Ok(0) => {
                    return Err(ShipStoreError::Io(std::io::Error::from(
                        std::io::ErrorKind::UnexpectedEof,
                    )));
                }
                Ok(n) => done += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(ShipStoreError::Io(err)),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        // The handle is owned by the compactor alone, so moving its cursor is harmless.
        let mut reader = file;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(buf)?;
        Ok(())
    }
}

/// Point-in-time view of a `NativeV1` store taken by
/// [`ShipDiskStore::begin_background_compaction`] under a brief read lock (PRR-081).
#[derive(Debug)]
pub struct ShipCompactionSnapshot {
    dir: PathBuf,
    epoch: u64,
    first_block_num: u32,
    begin: u32,
    skip_count: u64,
    snap_block_count: u64,
    snap_log_bytes: u64,
    log: File,
    index: File,
}

impl ShipCompactionSnapshot {
    /// First block the compacted store keeps.
    #[must_use]
    pub const fn begin_block(&self) -> u32 {
        self.begin
    }

    /// Store epoch the snapshot was taken at; compare it with
    /// [`ShipDiskStore::compaction_epoch`] to tell a copy that raced a truncate from a real
    /// failure.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Copies the kept records of the snapshot into staging files with no lock held. The
    /// append-only region below the snapshot's end is immutable unless the store is truncated,
    /// which bumps the epoch and makes [`ShipDiskStore::finish_background_compaction`] discard
    /// the copy. Returns `Ok(None)` (and removes the staging files) once `stop` is set.
    pub fn copy(self, stop: &AtomicBool) -> Result<Option<StagedShipCompaction>, ShipStoreError> {
        let Self {
            dir,
            epoch,
            first_block_num,
            begin,
            skip_count,
            snap_block_count,
            snap_log_bytes,
            log,
            index,
        } = self;
        cleanup_bg_compact_tmp_files(&dir)?;
        let copied = (|| -> Result<Option<V1CompactionWriter>, ShipStoreError> {
            let mut writer = V1CompactionWriter::create(
                &dir.join(SHIP_LOG_BG_COMPACT_TMP_FILENAME),
                &dir.join(SHIP_INDEX_BG_COMPACT_TMP_FILENAME),
                begin,
            )?;
            let mut idx_buf = [0u8; INDEX_ENTRY_BYTES];
            for rel in skip_count..snap_block_count {
                if stop.load(Ordering::Acquire) {
                    return Ok(None);
                }
                pread_exact_owned(&index, rel * (INDEX_ENTRY_BYTES as u64), &mut idx_buf)?;
                let entry = ShipIndexEntry::decode(&idx_buf);
                writer.copy_record(entry, snap_log_bytes, &mut |offset, buf| {
                    pread_exact_owned(&log, offset, buf)
                })?;
            }
            // Fsync the bulk now, so the swap under the write lock only syncs the short tail.
            writer.sync()?;
            Ok(Some(writer))
        })();
        // Close the source handles before any later rename of the files they point to.
        drop(log);
        drop(index);
        match copied {
            Ok(Some(writer)) => Ok(Some(StagedShipCompaction {
                dir,
                epoch,
                first_block_num,
                begin,
                skip_count,
                snap_block_count,
                writer,
            })),
            Ok(None) => {
                cleanup_bg_compact_tmp_files(&dir)?;
                Ok(None)
            }
            Err(err) => {
                let _ = cleanup_bg_compact_tmp_files(&dir);
                Err(err)
            }
        }
    }
}

/// Staging files holding the kept range of a background compaction, waiting for
/// [`ShipDiskStore::finish_background_compaction`] (PRR-081).
pub struct StagedShipCompaction {
    dir: PathBuf,
    epoch: u64,
    first_block_num: u32,
    begin: u32,
    skip_count: u64,
    snap_block_count: u64,
    writer: V1CompactionWriter,
}

impl std::fmt::Debug for StagedShipCompaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedShipCompaction")
            .field("dir", &self.dir)
            .field("epoch", &self.epoch)
            .field("begin", &self.begin)
            .field("snap_block_count", &self.snap_block_count)
            .finish_non_exhaustive()
    }
}

impl StagedShipCompaction {
    /// Drops the staging files without touching the store.
    pub fn discard(self) {
        let dir = self.dir;
        drop(self.writer);
        let _ = cleanup_bg_compact_tmp_files(&dir);
    }
}

/// Result of [`ShipDiskStore::finish_background_compaction`] (PRR-081).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipCompactionOutcome {
    /// The compacted files replaced the store's files.
    Swapped {
        /// Expired blocks removed from disk.
        reclaimed_blocks: u64,
        /// Blocks appended while the copy ran, carried over under the write lock.
        carried_tail_blocks: u64,
    },
    /// The store changed underneath the copy (truncate, fork rewind, compaction or retention
    /// change); the copy was discarded and the store is untouched.
    Aborted,
}

/// Failure of [`ShipDiskStore::finish_background_compaction`] (PRR-081).
#[derive(Debug, Error)]
pub enum ShipCompactionError {
    /// The store is untouched; the compaction can be retried later.
    #[error("background SHiP compaction failed (store untouched): {0}")]
    Retryable(#[source] ShipStoreError),
    /// Swapping the files failed part way: the store may no longer match its files.
    #[error("background SHiP compaction swap failed: {0}")]
    Fatal(#[source] ShipStoreError),
}

/// Format-specific inputs for [`ShipPrepareContext::prepare`], captured once from a
/// [`ShipDiskStore`] (PRR-081). They never change after open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShipPrepareContext {
    kind: ShipPrepareKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShipPrepareKind {
    NativeV1 {
        streams: ShipStreamMask,
    },
    Spring {
        level: u8,
        streams: SpringStreamMask,
    },
    /// Formats that compress at seal time (`NativeV2`, `Hybrid`) keep their inline path.
    Inline,
}

impl ShipPrepareContext {
    /// Compresses and frames `record` with no store access, so it can run before the caller
    /// takes the SHiP archive write lock (PRR-081). The result is committed by
    /// [`ShipDiskStore::commit_prepared`] and is byte-identical on disk to
    /// [`ShipDiskStore::replace_or_append_with_lib`].
    pub fn prepare(
        &self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<PreparedShipRecord, ShipStoreError> {
        ShipDiskStore::validate_record(record)?;
        let payload = match self.kind {
            ShipPrepareKind::NativeV1 { streams } => PreparedShipPayload::NativeV1(
                NativeV1ShipStore::prepare_record(streams, record, last_irreversible)?,
            ),
            ShipPrepareKind::Spring { level, streams } => {
                PreparedShipPayload::Spring(SpringFramedPayloads::encode(record, level, streams)?)
            }
            ShipPrepareKind::Inline => PreparedShipPayload::Inline,
        };
        Ok(PreparedShipRecord {
            block_num: record.block_num,
            block_id: record.block_id,
            last_irreversible,
            payload,
        })
    }
}

/// A SHiP record compressed and framed by [`ShipPrepareContext::prepare`] (PRR-081).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedShipRecord {
    block_num: u32,
    block_id: Checksum256,
    last_irreversible: BlockPosition,
    payload: PreparedShipPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreparedShipPayload {
    NativeV1(NativeV1PreparedRecord),
    Spring(SpringFramedPayloads),
    Inline,
}

/// One record read from disk by [`ShipDiskStore::read_block_raw`] but not yet CRC-checked or
/// decompressed (PRR-081).
#[derive(Debug)]
pub struct RawShipRead {
    kind: RawShipReadKind,
}

#[derive(Debug)]
enum RawShipReadKind {
    /// Formats without a split read path, or metadata-only reads.
    Decoded(ShipBlockRecord),
    NativeV1 {
        block_num: u32,
        entry: ShipIndexEntry,
        buf: Vec<u8>,
        mask: ShipStreamMask,
    },
    Spring(SpringFramedBlock),
    /// The initial full-state sidecar entry (PRR-061), inflated by `decode`.
    InitialState {
        state: Box<ShipInitialState>,
        mask: ShipStreamMask,
        limit: usize,
    },
}

impl RawShipRead {
    const fn decoded(record: ShipBlockRecord) -> Self {
        Self {
            kind: RawShipReadKind::Decoded(record),
        }
    }

    /// CRC-checks (`NativeV1`) and decompresses the record; run it without any lock held.
    pub fn decode(self) -> Result<ShipBlockRecord, ShipStoreError> {
        match self.kind {
            RawShipReadKind::Decoded(record) => Ok(record),
            RawShipReadKind::NativeV1 {
                block_num,
                entry,
                buf,
                mask,
            } => NativeV1ShipStore::decode_raw_record(block_num, entry, &buf, mask),
            RawShipReadKind::Spring(framed) => Ok(framed.decode()?),
            RawShipReadKind::InitialState { state, mask, limit } => {
                initial_state_record(&state, mask, limit)
            }
        }
    }
}

/// The record a SHiP read returns for the block of an initial-state sidecar (PRR-061): its
/// ids and, when requested, the full-state `deltas`. Traces and finality data start at the
/// next block, as in Spring's logs.
fn initial_state_record(
    state: &ShipInitialState,
    mask: ShipStreamMask,
    limit: usize,
) -> Result<ShipBlockRecord, ShipStoreError> {
    let deltas = if mask.deltas {
        Some(initial_state::read_sidecar_inline(state, limit)?)
    } else {
        None
    };
    Ok(ShipBlockRecord {
        block_num: state.block_num,
        block_id: state.block_id,
        prev_block_id: Some(state.prev_block_id),
        raw_block: None,
        traces: None,
        deltas,
        finality_data: None,
    })
}

// ============================================================================
// Unified Multi-Format Backend Trait & Implementations
// ============================================================================

/// Streams a record carries, for the PRR-074 dedupe completeness check.
const fn record_stream_mask(record: &ShipBlockRecord) -> ShipStreamMask {
    ShipStreamMask {
        raw_block: record.raw_block.is_some(),
        traces: record.traces.is_some(),
        deltas: record.deltas.is_some(),
        finality_data: record.finality_data.is_some(),
    }
}

/// Generic PRR-074 dedupe check: reads the stored block with `streams` and returns `Ok(None)`
/// if the block is absent or holds a different id, or `Ok(Some(missing))` naming every
/// required stream absent from the stored block (`NativeV2` and the `Hybrid` native side).
fn backend_missing_streams(
    backend: &dyn ShipHistoryBackend,
    block_num: u32,
    block_id: Checksum256,
    streams: ShipStreamMask,
) -> Result<Option<Vec<&'static str>>, ShipStoreError> {
    if backend.get_block_id(block_num)? != Some(block_id) {
        return Ok(None);
    }
    let Some(stored) = backend.get_block_filtered(block_num, streams)? else {
        return Ok(None);
    };
    if stored.block_id != block_id {
        return Ok(None);
    }
    let mut missing = Vec::new();
    if streams.raw_block && stored.raw_block.is_none() {
        missing.push("raw_block");
    }
    if streams.traces && stored.traces.is_none() {
        missing.push("traces");
    }
    if streams.deltas && stored.deltas.is_none() {
        missing.push("deltas");
    }
    if streams.finality_data && stored.finality_data.is_none() {
        missing.push("finality_data");
    }
    Ok(Some(missing))
}

/// Spring PRR-074 dedupe check, per catalog: returns `Ok(None)` if the store does not hold
/// `block_num` with `block_id`, or `Ok(Some(missing))` naming every open required catalog
/// lacking `block_num` with `block_id`.
fn spring_store_missing_streams(
    store: &SpringShipStore,
    block_num: u32,
    block_id: Checksum256,
    streams: ShipStreamMask,
) -> Result<Option<Vec<&'static str>>, ShipStoreError> {
    if store.get_block_id(block_num)? != Some(block_id) {
        return Ok(None);
    }
    let wanted = [
        (SpringShipStream::TraceHistory, "traces", streams.traces),
        (
            SpringShipStream::ChainStateHistory,
            "deltas",
            streams.deltas,
        ),
        (
            SpringShipStream::FinalityDataHistory,
            "finality_data",
            streams.finality_data,
        ),
    ];
    let mut missing = Vec::new();
    for (stream, name, want) in wanted {
        if !want {
            continue;
        }
        let Some(cat) = store.catalog(stream) else {
            continue;
        };
        if cat.get_block_id(block_num)? != Some(block_id) {
            missing.push(name);
        }
    }
    Ok(Some(missing))
}

trait ShipHistoryBackend: Send + Sync + std::fmt::Debug {
    fn format(&self) -> ShipStorageFormat;
    fn dir(&self) -> &Path;
    fn first_block_num(&self) -> Option<u32>;
    fn last_block_num(&self) -> Option<u32>;
    fn begin_block(&self) -> u32;
    fn end_block(&self) -> u32;
    fn block_count(&self) -> u64;
    fn retained_block_count(&self) -> u64;
    fn retain_blocks(&self) -> Option<u32>;
    fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError>;
    fn set_compaction_slack(&mut self, slack_blocks: Option<u64>);
    fn compact_retained(&mut self) -> Result<u64, ShipStoreError>;
    fn head(&self) -> BlockPosition;
    fn last_irreversible(&self) -> BlockPosition;
    fn trace_block_range(&self) -> (u32, u32);
    fn delta_block_range(&self) -> (u32, u32);
    fn finality_data_block_range(&self) -> (u32, u32);
    fn archive_omits_raw_block_at(&self, block_num: u32) -> bool;
    fn stats(&self) -> ShipStoreStats;
    fn sync_on_append(&self) -> bool;
    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError>;
    fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError>;
    fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError>;
    fn sync_all(&self) -> Result<(), ShipStoreError>;
    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        0
    }
    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError>;
    fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError>;
    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError>;
}

impl ShipHistoryBackend for NativeV1ShipStore {
    fn format(&self) -> ShipStorageFormat {
        ShipStorageFormat::NativeV1
    }

    fn dir(&self) -> &Path {
        Self::dir(self)
    }

    fn first_block_num(&self) -> Option<u32> {
        Self::first_block_num(self)
    }

    fn last_block_num(&self) -> Option<u32> {
        Self::last_block_num(self)
    }

    fn begin_block(&self) -> u32 {
        Self::begin_block(self)
    }

    fn end_block(&self) -> u32 {
        Self::end_block(self)
    }

    fn block_count(&self) -> u64 {
        Self::block_count(self)
    }

    fn retained_block_count(&self) -> u64 {
        Self::retained_block_count(self)
    }

    fn retain_blocks(&self) -> Option<u32> {
        Self::retain_blocks(self)
    }

    fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        Self::set_retain_blocks(self, retain_blocks)
    }

    fn set_compaction_slack(&mut self, slack_blocks: Option<u64>) {
        Self::set_compaction_slack(self, slack_blocks);
    }

    fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        Self::compact_retained(self)
    }

    fn head(&self) -> BlockPosition {
        Self::head(self)
    }

    fn last_irreversible(&self) -> BlockPosition {
        Self::last_irreversible(self)
    }

    fn trace_block_range(&self) -> (u32, u32) {
        Self::trace_block_range(self)
    }

    fn delta_block_range(&self) -> (u32, u32) {
        Self::delta_block_range(self)
    }

    fn finality_data_block_range(&self) -> (u32, u32) {
        Self::finality_data_block_range(self)
    }

    fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        Self::archive_omits_raw_block_at(self, block_num)
    }

    fn stats(&self) -> ShipStoreStats {
        Self::stats(self)
    }

    fn sync_on_append(&self) -> bool {
        self.sync_on_append
    }

    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        Self::append_with_sync(self, record, last_irreversible, sync)
    }

    fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        Self::replace_or_append_with_lib(self, record, last_irreversible)
    }

    fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        Self::truncate_from(self, from_block_num)
    }

    fn sync_all(&self) -> Result<(), ShipStoreError> {
        Self::sync_all(self)
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        Self::get_block_id(self, block_num)
    }

    fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        Self::get_prev_block_id(self, block_num)
    }

    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        Self::get_block_filtered(self, block_num, mask)
    }
}

/// Columnar Zstd stride-segmented SHiP v2 backend (`ANTSHPZ2` `.zseg`/`.zidx` + `ship_tip.wal`).
#[derive(Debug)]
struct NativeV2ShipStore {
    dir: PathBuf,
    resolved_retained_dir: PathBuf,
    options: ShipDiskStoreOptions,
    inner: Option<RwLock<ZstdSegmentStore>>,
    cached_sealed_key: (usize, u64, u32),
    cached_sealed_zidx_bytes: u64,
}

impl NativeV2ShipStore {
    fn open(
        dir: impl AsRef<Path>,
        mut options: ShipDiskStoreOptions,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, ShipStoreError> {
        let dir = dir.as_ref().to_path_buf();
        let retained_dir_cfg = resolve_v2_retained_dir_opt(&dir, options.retained_dir.as_deref());
        let resolved_retained_dir = resolve_subdir(&dir, &retained_dir_cfg);

        if auto_adopt_frame_blocks
            && let Some(on_disk_fb) = probe_zstd_frame_blocks(&dir, &resolved_retained_dir)
        {
            options.frame_blocks = on_disk_fb;
        }
        options.retain_blocks = options.retain_blocks.filter(|&n| n > 0);
        options.retained_dir = Some(retained_dir_cfg);

        let cfg = build_zstd_ship_config(&options);
        let zstd = ZstdSegmentStore::open(&dir, cfg)?;
        let zs = zstd.stats();
        let sealed_key = (zs.sealed_segment_count, zs.sealed_bytes, zs.first_block_num);
        let sealed_zidx_bytes = scan_sealed_zidx_bytes(&resolved_retained_dir);

        Ok(Self {
            dir,
            resolved_retained_dir,
            options,
            inner: Some(RwLock::new(zstd)),
            cached_sealed_key: sealed_key,
            cached_sealed_zidx_bytes: sealed_zidx_bytes,
        })
    }

    fn inner_lock(&self) -> Result<&RwLock<ZstdSegmentStore>, ShipStoreError> {
        self.inner.as_ref().ok_or_else(|| {
            ShipStoreError::Io(std::io::Error::other("NativeV2 SHiP store is closed"))
        })
    }

    fn inner_mut(&mut self) -> Result<&mut ZstdSegmentStore, ShipStoreError> {
        let lock = self.inner.as_mut().ok_or_else(|| {
            ShipStoreError::Io(std::io::Error::other("NativeV2 SHiP store is closed"))
        })?;
        Ok(lock
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    fn with_read<R>(&self, f: impl FnOnce(&ZstdSegmentStore) -> R) -> R {
        let lock = self.inner.as_ref().expect("NativeV2 SHiP store open");
        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard)
    }

    fn genesis_deltas_cover(&self, state: &ShipInitialState) -> Result<bool, ShipStoreError> {
        self.with_read(|store| {
            // The physical segment proves the genesis start. Only blocks inside the
            // retention window are readable, and stream ranges can hide gaps.
            if store.first_block_num() != Some(1) || state.block_num <= 1 {
                return Ok(false);
            }
            for n in store.begin_block()..=state.block_num {
                let Some(record) = store.get_ship_block_streams(n, StreamMask::DELTAS)? else {
                    return Ok(false);
                };
                if record.deltas.is_none() {
                    return Ok(false);
                }
                if n == state.block_num {
                    return Ok(record.block_id == state.block_id
                        && record.prev_block_id == Some(state.prev_block_id));
                }
            }
            Ok(false)
        })
    }

    fn refresh_sealed_zidx_cache(&mut self, force: bool) {
        let cur_key = self.with_read(|z| {
            let zs = z.stats();
            (zs.sealed_segment_count, zs.sealed_bytes, zs.first_block_num)
        });
        if force || cur_key != self.cached_sealed_key {
            self.cached_sealed_zidx_bytes = scan_sealed_zidx_bytes(&self.resolved_retained_dir);
            self.cached_sealed_key = cur_key;
        }
    }

    fn read_metrics(&self) -> ZstdReadMetrics {
        self.with_read(ZstdSegmentStore::read_metrics)
    }

    fn reset_read_metrics(&self) {
        self.with_read(ZstdSegmentStore::reset_read_metrics);
    }

    fn flush_irreversible(&mut self, up_to_block_num: u32) -> Result<usize, ShipStoreError> {
        let flushed = self.inner_mut()?.flush_irreversible(up_to_block_num)?;
        self.refresh_sealed_zidx_cache(false);
        Ok(flushed)
    }
}

impl ShipHistoryBackend for NativeV2ShipStore {
    fn format(&self) -> ShipStorageFormat {
        ShipStorageFormat::NativeV2
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        self.with_read(ZstdSegmentStore::first_block_num)
    }

    fn last_block_num(&self) -> Option<u32> {
        self.with_read(ZstdSegmentStore::last_block_num)
    }

    fn begin_block(&self) -> u32 {
        self.with_read(ZstdSegmentStore::begin_block)
    }

    fn end_block(&self) -> u32 {
        self.with_read(ZstdSegmentStore::end_block)
    }

    fn block_count(&self) -> u64 {
        self.with_read(|z| z.stats().total_block_count)
    }

    fn retained_block_count(&self) -> u64 {
        self.with_read(|z| z.stats().retained_block_count)
    }

    fn retain_blocks(&self) -> Option<u32> {
        self.options.retain_blocks
    }

    fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        let normalized = retain_blocks.filter(|&n| n > 0);
        if self.options.retain_blocks == normalized {
            return Ok(());
        }
        self.sync_all()?;
        let prev_options = self.options.clone();
        self.options.retain_blocks = normalized;
        // Close handles and `.antelope.lock` before reopening so Windows locks release cleanly.
        self.inner = None;
        match ZstdSegmentStore::open(&self.dir, build_zstd_ship_config(&self.options)) {
            Ok(reopened) => {
                self.inner = Some(RwLock::new(reopened));
                self.refresh_sealed_zidx_cache(true);
                Ok(())
            }
            Err(err) => {
                self.options = prev_options;
                if let Ok(restored) =
                    ZstdSegmentStore::open(&self.dir, build_zstd_ship_config(&self.options))
                {
                    self.inner = Some(RwLock::new(restored));
                    self.refresh_sealed_zidx_cache(true);
                }
                Err(err.into())
            }
        }
    }

    fn set_compaction_slack(&mut self, _slack_blocks: Option<u64>) {
        // NativeV2 reclaims expired blocks in O(1) via stride-segment eviction.
    }

    fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        // NativeV2 reclaims expired sealed segments automatically in O(1) on append/open.
        Ok(0)
    }

    fn head(&self) -> BlockPosition {
        self.with_read(ZstdSegmentStore::head)
    }

    fn last_irreversible(&self) -> BlockPosition {
        self.with_read(ZstdSegmentStore::last_irreversible)
    }

    fn trace_block_range(&self) -> (u32, u32) {
        self.with_read(ZstdSegmentStore::trace_block_range)
    }

    fn delta_block_range(&self) -> (u32, u32) {
        self.with_read(ZstdSegmentStore::delta_block_range)
    }

    fn finality_data_block_range(&self) -> (u32, u32) {
        self.with_read(ZstdSegmentStore::finality_data_block_range)
    }

    fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        self.with_read(|z| z.archive_omits_raw_block_at(block_num))
    }

    fn stats(&self) -> ShipStoreStats {
        let zs = self.with_read(ZstdSegmentStore::stats);
        let sealed_zidx = self.cached_sealed_zidx_bytes.min(zs.sealed_bytes);
        let sealed_zseg = zs.sealed_bytes.saturating_sub(sealed_zidx);
        let log_bytes = sealed_zseg
            .saturating_add(zs.active_zseg_bytes)
            .saturating_add(zs.tip_wal_bytes);
        let index_bytes = sealed_zidx.saturating_add(zs.active_zidx_bytes);
        ShipStoreStats {
            first_block_num: zs.first_block_num,
            begin_block_num: zs.begin_block_num,
            end_block_num: zs.end_block_num,
            last_block_num: zs.last_block_num,
            total_block_count: zs.total_block_count,
            retained_block_count: zs.retained_block_count,
            retain_blocks: self.options.retain_blocks,
            log_bytes,
            index_bytes,
            truncated_tail_bytes: zs.truncated_tail_bytes,
            index_rebuilt: zs.rebuilt_index_count > 0,
            max_catalog_last_block_num: zs.last_block_num,
        }
    }

    fn sync_on_append(&self) -> bool {
        self.options.sync_on_append
    }

    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        NativeV1ShipStore::validate_record(record)?;
        self.inner_mut()?
            .append_ship_record(record, last_irreversible, sync)?;
        self.refresh_sealed_zidx_cache(false);
        Ok(())
    }

    fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        NativeV1ShipStore::validate_record(record)?;
        let sync = self.options.sync_on_append;
        let rewound = {
            let zstd = self.inner_mut()?;
            let rewound = zstd
                .last_block_num()
                .is_some_and(|last| record.block_num <= last);
            if rewound {
                zstd.truncate_from(record.block_num)?;
            }
            zstd.append_ship_record(record, last_irreversible, sync)?;
            rewound
        };
        self.refresh_sealed_zidx_cache(rewound);
        Ok(rewound)
    }

    fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        let removed = self.inner_mut()?.truncate_from(from_block_num.max(1))?;
        self.refresh_sealed_zidx_cache(true);
        Ok(removed)
    }

    fn sync_all(&self) -> Result<(), ShipStoreError> {
        let lock = self.inner_lock()?;
        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_all()?;
        Ok(())
    }

    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        self.inner_lock().map_or(0, |lock| {
            lock.read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .fsync_count()
        })
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        let lock = self.inner_lock()?;
        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(id) = guard.get_block_id(block_num)? {
            return Ok(Some(id));
        }
        let begin = guard.begin_block();
        if begin > 1 && block_num == begin - 1 {
            return Ok(guard.get_prev_block_id(begin)?);
        }
        Ok(None)
    }

    fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        let lock = self.inner_lock()?;
        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get_prev_block_id(block_num)?)
    }

    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        let lock = self.inner_lock()?;
        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get_ship_block_streams(block_num, mask.to_zstd_mask())?)
    }
}

/// Drop-in `AntelopeIO/spring` 3-catalog `state-history/` backend (`trace_history`,
/// `chain_state_history`, `finality_data_history`; `raw_block: None`).
#[derive(Debug)]
struct SpringShipBackend {
    dir: PathBuf,
    options: ShipDiskStoreOptions,
    inner: Option<SpringShipStore>,
    /// Preserves in-memory `last_irreversible` across `set_retain_blocks` reopens.
    preserved_lib: Option<BlockPosition>,
}

impl SpringShipBackend {
    fn open(
        dir: impl AsRef<Path>,
        mut options: ShipDiskStoreOptions,
    ) -> Result<Self, ShipStoreError> {
        if options.zlib_level > u32::from(MAX_SPRING_ZLIB_LEVEL) {
            return Err(ShipStoreError::InvalidConfig(format!(
                "Spring zlib_level {} exceeds maximum {MAX_SPRING_ZLIB_LEVEL}",
                options.zlib_level
            )));
        }
        let dir = dir.as_ref().to_path_buf();
        options.retain_blocks = options.retain_blocks.filter(|&n| n > 0);
        let retained_dir = resolve_spring_retained_dir_opt(&dir, options.retained_dir.as_deref());
        options.retained_dir = Some(retained_dir);

        let cfg = build_spring_ship_config(&options);
        let inner = SpringShipStore::open_rw(&dir, cfg)?;
        Ok(Self {
            dir,
            options,
            inner: Some(inner),
            preserved_lib: None,
        })
    }

    fn inner_ref(&self) -> Result<&SpringShipStore, ShipStoreError> {
        self.inner
            .as_ref()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("Spring SHiP store is closed")))
    }

    fn inner_mut(&mut self) -> Result<&mut SpringShipStore, ShipStoreError> {
        self.inner
            .as_mut()
            .ok_or_else(|| ShipStoreError::Io(std::io::Error::other("Spring SHiP store is closed")))
    }
}

impl ShipHistoryBackend for SpringShipBackend {
    fn format(&self) -> ShipStorageFormat {
        ShipStorageFormat::Spring
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        self.inner
            .as_ref()
            .and_then(SpringShipStore::first_block_num)
    }

    fn last_block_num(&self) -> Option<u32> {
        self.inner
            .as_ref()
            .and_then(SpringShipStore::last_block_num)
    }

    fn begin_block(&self) -> u32 {
        self.inner.as_ref().map_or(0, SpringShipStore::begin_block)
    }

    fn end_block(&self) -> u32 {
        self.inner.as_ref().map_or(0, SpringShipStore::end_block)
    }

    fn block_count(&self) -> u64 {
        match (self.first_block_num(), self.last_block_num()) {
            (Some(first), Some(last)) if last >= first => u64::from(last - first) + 1,
            _ => 0,
        }
    }

    fn retained_block_count(&self) -> u64 {
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 || end <= begin {
            0
        } else {
            u64::from(end - begin)
        }
    }

    fn retain_blocks(&self) -> Option<u32> {
        self.options.retain_blocks
    }

    fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        let normalized = retain_blocks.filter(|&n| n > 0);
        if self.options.retain_blocks == normalized {
            return Ok(());
        }
        self.sync_all()?;
        let saved_lib = self.last_irreversible();
        let prev_options = self.options.clone();
        self.options.retain_blocks = normalized;
        self.inner = None;
        match SpringShipStore::open_rw(&self.dir, build_spring_ship_config(&self.options)) {
            Ok(reopened) => {
                self.inner = Some(reopened);
                self.preserved_lib = (saved_lib.block_num > 0).then_some(saved_lib);
                Ok(())
            }
            Err(err) => {
                self.options = prev_options;
                if let Ok(restored) =
                    SpringShipStore::open_rw(&self.dir, build_spring_ship_config(&self.options))
                {
                    self.inner = Some(restored);
                    self.preserved_lib = (saved_lib.block_num > 0).then_some(saved_lib);
                }
                Err(err.into())
            }
        }
    }

    fn set_compaction_slack(&mut self, _slack_blocks: Option<u64>) {
        // Spring reclaims expired sealed segments in O(1) via stride rotation.
    }

    fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        Ok(0)
    }

    fn head(&self) -> BlockPosition {
        self.inner
            .as_ref()
            .map_or_else(BlockPosition::default, SpringShipStore::head)
    }

    fn last_irreversible(&self) -> BlockPosition {
        let inner_lib = self
            .inner
            .as_ref()
            .map_or_else(BlockPosition::default, SpringShipStore::last_irreversible);
        if inner_lib.block_num > 0 {
            inner_lib
        } else {
            self.preserved_lib.unwrap_or_default()
        }
    }

    fn trace_block_range(&self) -> (u32, u32) {
        self.inner
            .as_ref()
            .map_or((0, 0), SpringShipStore::trace_block_range)
    }

    fn delta_block_range(&self) -> (u32, u32) {
        self.inner
            .as_ref()
            .map_or((0, 0), SpringShipStore::delta_block_range)
    }

    fn finality_data_block_range(&self) -> (u32, u32) {
        self.inner
            .as_ref()
            .map_or((0, 0), SpringShipStore::finality_data_block_range)
    }

    fn archive_omits_raw_block_at(&self, _block_num: u32) -> bool {
        true
    }

    fn stats(&self) -> ShipStoreStats {
        let Some(inner) = self.inner.as_ref() else {
            return ShipStoreStats {
                first_block_num: 0,
                begin_block_num: 0,
                end_block_num: 0,
                last_block_num: 0,
                total_block_count: 0,
                retained_block_count: 0,
                retain_blocks: self.options.retain_blocks,
                log_bytes: 0,
                index_bytes: 0,
                truncated_tail_bytes: 0,
                index_rebuilt: false,
                max_catalog_last_block_num: 0,
            };
        };
        let st = inner.stats();
        let first_block_num = inner.first_block_num().unwrap_or(0);
        let last_block_num = inner.last_block_num().unwrap_or(0);
        let begin_block_num = inner.begin_block();
        let end_block_num = inner.end_block();
        let total_block_count = if first_block_num == 0 || last_block_num < first_block_num {
            0
        } else {
            u64::from(last_block_num - first_block_num) + 1
        };
        let retained_block_count = if begin_block_num == 0 || end_block_num <= begin_block_num {
            0
        } else {
            u64::from(end_block_num - begin_block_num)
        };
        let truncated_tail_bytes: u64 = [st.trace, st.delta, st.finality]
            .into_iter()
            .flatten()
            .map(|c| c.truncated_tail_bytes)
            .sum();
        let index_rebuilt = [st.trace, st.delta, st.finality]
            .into_iter()
            .flatten()
            .any(|c| c.index_rebuilt);

        ShipStoreStats {
            first_block_num,
            begin_block_num,
            end_block_num,
            last_block_num,
            total_block_count,
            retained_block_count,
            retain_blocks: self.options.retain_blocks,
            log_bytes: st.total_log_bytes,
            index_bytes: st.total_index_bytes,
            truncated_tail_bytes,
            index_rebuilt,
            max_catalog_last_block_num: inner.max_catalog_tip().unwrap_or(0),
        }
    }

    fn sync_on_append(&self) -> bool {
        self.options.sync_on_append
    }

    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        self.inner_mut()?
            .append_with_sync(record, last_irreversible, sync)?;
        self.preserved_lib = None;
        Ok(())
    }

    fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        let rewound = self
            .inner_mut()?
            .replace_or_append_with_lib(record, last_irreversible)?;
        self.preserved_lib = None;
        Ok(rewound)
    }

    fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        let removed = self.inner_mut()?.truncate_from(from_block_num)?;
        if self
            .preserved_lib
            .is_some_and(|lib| lib.block_num >= from_block_num)
        {
            self.preserved_lib = None;
        }
        Ok(removed)
    }

    fn sync_all(&self) -> Result<(), ShipStoreError> {
        self.inner_ref()?.sync_all()?;
        Ok(())
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        let inner = self.inner_ref()?;
        if let Some(id) = inner.get_block_id(block_num)? {
            return Ok(Some(id));
        }
        let begin = inner.begin_block();
        if begin > 1 && block_num == begin - 1 {
            return Ok(inner.get_prev_block_id(begin)?);
        }
        Ok(None)
    }

    fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        Ok(self.inner_ref()?.get_prev_block_id(block_num)?)
    }

    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        Ok(self
            .inner_ref()?
            .get_block_streams(block_num, mask.to_spring_mask())?)
    }
}

/// Hybrid SHiP store: reads historical blocks `<= cutoff_block` from a strictly read-only
/// Spring `state-history/` directory (persisted in `hybrid_cutoff.toml`) and writes all new
/// blocks `> cutoff_block` into `NativeV2` columnar Zstd stride segments.
#[derive(Debug)]
struct HybridShipStore {
    dir: PathBuf,
    manifest: HybridCutoffManifest,
    cutoff_block: u32,
    cutoff_block_id: Checksum256,
    retain_blocks: Option<u32>,
    spring: SpringShipStore,
    native: NativeV2ShipStore,
}

impl HybridShipStore {
    fn open(
        dir: impl AsRef<Path>,
        options: ShipDiskStoreOptions,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, ShipStoreError> {
        let dir = dir.as_ref().to_path_buf();
        let manifest_path = dir.join(HYBRID_CUTOFF_FILENAME);
        let retain_blocks = options.retain_blocks.filter(|&n| n > 0);

        if manifest_path.is_file() {
            // Reopen existing Hybrid directory from persisted `hybrid_cutoff.toml`.
            cleanup_stale_hybrid_tmp_files(&dir);
            let raw = fs::read_to_string(&manifest_path)?;
            let manifest: HybridCutoffManifest = toml::from_str(&raw).map_err(|err| {
                ShipStoreError::Corrupt(format!(
                    "failed to parse {}: {err}",
                    manifest_path.display()
                ))
            })?;
            if manifest.version != HYBRID_CUTOFF_MANIFEST_VERSION {
                return Err(ShipStoreError::Corrupt(format!(
                    "unsupported {} version {} (expected {HYBRID_CUTOFF_MANIFEST_VERSION})",
                    manifest_path.display(),
                    manifest.version
                )));
            }
            if manifest.cutoff_block == 0 {
                return Err(ShipStoreError::Corrupt(format!(
                    "{} has invalid cutoff_block == 0",
                    manifest_path.display()
                )));
            }
            let cutoff_block_id =
                Checksum256::from_str(manifest.cutoff_block_id.trim()).map_err(|err| {
                    ShipStoreError::Corrupt(format!(
                        "invalid cutoff_block_id in {}: {err}",
                        manifest_path.display()
                    ))
                })?;
            if block_num_from_id(&cutoff_block_id) != manifest.cutoff_block {
                return Err(ShipStoreError::Corrupt(format!(
                    "cutoff_block_id block_num {} disagrees with cutoff_block {} in {}",
                    block_num_from_id(&cutoff_block_id),
                    manifest.cutoff_block,
                    manifest_path.display()
                )));
            }
            if let Some(req_spring_dir) = options
                .spring_dir
                .as_deref()
                .filter(|p| !p.as_os_str().is_empty())
                && !paths_refer_to_same_dir(req_spring_dir, &manifest.spring_dir)
            {
                return Err(ShipStoreError::Corrupt(format!(
                    "configured spring_dir {} contradicts {} ({})",
                    req_spring_dir.display(),
                    manifest_path.display(),
                    manifest.spring_dir.display()
                )));
            }
            if let Some(req_cutoff) = options.hybrid_cutoff_block
                && req_cutoff != manifest.cutoff_block
            {
                return Err(ShipStoreError::Corrupt(format!(
                    "configured hybrid_cutoff_block {req_cutoff} contradicts {} ({})",
                    manifest_path.display(),
                    manifest.cutoff_block
                )));
            }
            if let Some(req_chain_id) = options.chain_id
                && !manifest.chain_id.is_empty()
            {
                let stored_cid =
                    Checksum256::from_str(manifest.chain_id.trim()).map_err(|err| {
                        ShipStoreError::Corrupt(format!(
                            "invalid chain_id in {}: {err}",
                            manifest_path.display()
                        ))
                    })?;
                if stored_cid != req_chain_id {
                    return Err(ShipStoreError::Corrupt(format!(
                        "configured chain_id {req_chain_id} contradicts {} ({stored_cid})",
                        manifest_path.display()
                    )));
                }
            }
            if paths_refer_to_same_dir(&dir, &manifest.spring_dir) {
                return Err(ShipStoreError::InvalidConfig(
                    "hybrid dir must be distinct from read-only spring_dir".into(),
                ));
            }

            let spring_retained = resolve_spring_retained_dir_opt(
                &manifest.spring_dir,
                manifest.spring_retained_dir.as_deref(),
            );
            if let Some(req_retained) = options.spring_retained_dir.as_deref() {
                let manifest_resolved = resolve_subdir(&manifest.spring_dir, &spring_retained);
                let req_resolved = resolve_subdir(&manifest.spring_dir, req_retained);
                if !paths_refer_to_same_dir(&req_resolved, &manifest_resolved) {
                    return Err(ShipStoreError::Corrupt(format!(
                        "configured spring_retained_dir {} contradicts {} ({})",
                        req_resolved.display(),
                        manifest_path.display(),
                        manifest_resolved.display()
                    )));
                }
            }
            let spring_cfg = SpringShipStoreConfig {
                catalog: SpringShipCatalogConfig {
                    retained_dir: spring_retained,
                    retain_blocks: None,
                    max_inline_payload_bytes: options.max_inline_payload_bytes,
                    ..SpringShipCatalogConfig::default()
                },
                store_traces: true,
                store_deltas: true,
                store_finality_data: true,
            };
            let spring = SpringShipStore::open_ro(&manifest.spring_dir, spring_cfg)?;
            let observed_cutoff_id =
                spring.get_block_id(manifest.cutoff_block)?.ok_or_else(|| {
                    ShipStoreError::Corrupt(format!(
                        "read-only Spring archive {} is missing hybrid cutoff block {}",
                        manifest.spring_dir.display(),
                        manifest.cutoff_block
                    ))
                })?;
            if observed_cutoff_id != cutoff_block_id {
                return Err(ShipStoreError::BlockIdMismatch {
                    expected: cutoff_block_id,
                    actual: observed_cutoff_id,
                });
            }

            let native = NativeV2ShipStore::open(&dir, options, auto_adopt_frame_blocks)?;
            if let Some(nf) = native.first_block_num()
                && nf <= manifest.cutoff_block
            {
                return Err(ShipStoreError::Corrupt(format!(
                    "Hybrid NativeV2 tail starts at block {nf} <= cutoff_block {}",
                    manifest.cutoff_block
                )));
            }

            return Ok(Self {
                dir,
                cutoff_block: manifest.cutoff_block,
                cutoff_block_id,
                manifest,
                retain_blocks,
                spring,
                native,
            });
        }

        // First mount of a brand-new Hybrid directory.
        let spring_dir = options
            .spring_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                ShipStoreError::InvalidConfig(
                    "Hybrid SHiP format requires `spring_dir` pointing to an existing Spring state-history directory"
                        .into(),
                )
            })?;
        if !spring_dir.is_dir() {
            return Err(ShipStoreError::InvalidConfig(format!(
                "Hybrid `spring_dir` does not exist or is not a directory: {}",
                spring_dir.display()
            )));
        }
        if paths_refer_to_same_dir(&dir, &spring_dir) {
            return Err(ShipStoreError::InvalidConfig(
                "hybrid dir must be distinct from read-only spring_dir".into(),
            ));
        }

        let spring_retained =
            resolve_spring_retained_dir_opt(&spring_dir, options.spring_retained_dir.as_deref());
        let spring_cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                retained_dir: spring_retained.clone(),
                retain_blocks: None,
                max_inline_payload_bytes: options.max_inline_payload_bytes,
                ..SpringShipCatalogConfig::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        };
        let spring = SpringShipStore::open_ro(&spring_dir, spring_cfg)?;
        let spring_first = spring.first_block_num().ok_or_else(|| {
            ShipStoreError::InvalidConfig(format!(
                "Hybrid `spring_dir` {} contains no SHiP blocks",
                spring_dir.display()
            ))
        })?;
        // The read-only Spring side is never appended to, so its default cutoff stays the
        // highest block of any catalog (the pre-PRR-082 meaning of `last_block_num`).
        let spring_last = spring.max_catalog_tip().ok_or_else(|| {
            ShipStoreError::InvalidConfig(format!(
                "Hybrid `spring_dir` {} contains no SHiP blocks",
                spring_dir.display()
            ))
        })?;

        let cutoff_block = match options.hybrid_cutoff_block {
            Some(req) => {
                if req == 0 || req < spring_first || req > spring_last {
                    return Err(ShipStoreError::InvalidConfig(format!(
                        "Hybrid cutoff block {req} is outside Spring archive range {spring_first}..={spring_last}"
                    )));
                }
                req
            }
            None => spring_last,
        };
        let cutoff_block_id = spring.get_block_id(cutoff_block)?.ok_or_else(|| {
            ShipStoreError::Corrupt(format!(
                "Spring archive {} has no block ID for hybrid cutoff block {cutoff_block}",
                spring_dir.display()
            ))
        })?;
        if block_num_from_id(&cutoff_block_id) != cutoff_block {
            return Err(ShipStoreError::Corrupt(format!(
                "Spring cutoff block_id encodes block {} != {cutoff_block}",
                block_num_from_id(&cutoff_block_id)
            )));
        }

        let chain_id_hex = options
            .chain_id
            .map(|cid| hex::encode(cid.as_bytes()))
            .unwrap_or_default();
        let persisted_spring_dir = fs::canonicalize(&spring_dir).unwrap_or(spring_dir);
        let manifest = HybridCutoffManifest {
            version: HYBRID_CUTOFF_MANIFEST_VERSION,
            chain_id: chain_id_hex,
            cutoff_block,
            cutoff_block_id: hex::encode(cutoff_block_id.as_bytes()),
            spring_dir: persisted_spring_dir,
            spring_retained_dir: Some(spring_retained),
        };

        // Open writable NativeV2 first (creates `dir` and acquires `.antelope.lock`).
        let native = NativeV2ShipStore::open(&dir, options, auto_adopt_frame_blocks)?;
        if let Some(nf) = native.first_block_num()
            && nf <= cutoff_block
        {
            return Err(ShipStoreError::Corrupt(format!(
                "Hybrid NativeV2 directory already contains block {nf} <= cutoff_block {cutoff_block}"
            )));
        }

        write_hybrid_manifest_atomic(&dir, &manifest)?;

        Ok(Self {
            dir,
            manifest,
            cutoff_block,
            cutoff_block_id,
            retain_blocks,
            spring,
            native,
        })
    }

    fn native_evicted_past_cutoff(&self) -> bool {
        self.native
            .first_block_num()
            .is_some_and(|nf| nf > self.cutoff_block.saturating_add(1))
    }

    fn is_visible_block(&self, block_num: u32) -> bool {
        let begin = self.begin_block();
        let end = self.end_block();
        begin > 0 && block_num >= begin && block_num < end
    }

    fn zstd_read_metrics(&self) -> ZstdReadMetrics {
        self.native.read_metrics()
    }

    fn reset_zstd_read_metrics(&self) {
        self.native.reset_read_metrics();
    }

    fn flush_irreversible(&mut self, up_to_block_num: u32) -> Result<usize, ShipStoreError> {
        self.native.flush_irreversible(up_to_block_num)
    }

    fn merged_stream_range(
        &self,
        spring_range: (u32, u32),
        native_range: (u32, u32),
    ) -> (u32, u32) {
        let h_begin = self.begin_block();
        let h_end = self.end_block();
        if h_begin == 0 || h_end <= h_begin {
            return (0, 0);
        }
        let spring_upper = h_end.min(self.cutoff_block.saturating_add(1));
        let clamped_spring = if self.native_evicted_past_cutoff() {
            (0, 0)
        } else {
            clamp_half_open_range(spring_range, h_begin, spring_upper)
        };
        let clamped_native = clamp_half_open_range(native_range, h_begin, h_end);
        merge_half_open_ranges(clamped_spring, clamped_native)
    }
}

impl ShipHistoryBackend for HybridShipStore {
    fn format(&self) -> ShipStorageFormat {
        ShipStorageFormat::Hybrid
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn first_block_num(&self) -> Option<u32> {
        if self.native_evicted_past_cutoff() {
            return self.native.first_block_num();
        }
        self.spring
            .first_block_num()
            .filter(|&f| f <= self.cutoff_block)
            .or_else(|| self.native.first_block_num())
    }

    fn last_block_num(&self) -> Option<u32> {
        self.native.last_block_num().or(Some(self.cutoff_block))
    }

    fn begin_block(&self) -> u32 {
        if self.native_evicted_past_cutoff() {
            return self.native.begin_block();
        }
        let (Some(first), Some(last)) = (self.first_block_num(), self.last_block_num()) else {
            return 0;
        };
        if last < first {
            return 0;
        }
        let total = u64::from(last - first) + 1;
        let win_begin = compute_begin_block(first, total, self.retain_blocks);
        if win_begin > self.cutoff_block {
            win_begin.max(self.native.begin_block())
        } else {
            win_begin
        }
    }

    fn end_block(&self) -> u32 {
        self.last_block_num()
            .map_or(0, |last| last.saturating_add(1))
    }

    fn block_count(&self) -> u64 {
        match (self.first_block_num(), self.last_block_num()) {
            (Some(first), Some(last)) if last >= first => u64::from(last - first) + 1,
            _ => 0,
        }
    }

    fn retained_block_count(&self) -> u64 {
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 || end <= begin {
            0
        } else {
            u64::from(end - begin)
        }
    }

    fn retain_blocks(&self) -> Option<u32> {
        self.retain_blocks
    }

    fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        let normalized = retain_blocks.filter(|&n| n > 0);
        self.native.set_retain_blocks(normalized)?;
        self.retain_blocks = normalized;
        Ok(())
    }

    fn set_compaction_slack(&mut self, _slack_blocks: Option<u64>) {
        // Hybrid uses O(1) segment eviction on the NativeV2 tail and never mutates RO Spring.
    }

    fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        Ok(0)
    }

    fn head(&self) -> BlockPosition {
        if self.native.last_block_num().is_some() {
            self.native.head()
        } else {
            BlockPosition {
                block_num: self.cutoff_block,
                block_id: self.cutoff_block_id,
            }
        }
    }

    fn last_irreversible(&self) -> BlockPosition {
        if self.native.last_block_num().is_some() {
            let native_lib = self.native.last_irreversible();
            if native_lib.block_num > 0 {
                return native_lib;
            }
        }
        BlockPosition {
            block_num: self.cutoff_block,
            block_id: self.cutoff_block_id,
        }
    }

    fn trace_block_range(&self) -> (u32, u32) {
        self.merged_stream_range(
            self.spring.trace_block_range(),
            self.native.trace_block_range(),
        )
    }

    fn delta_block_range(&self) -> (u32, u32) {
        self.merged_stream_range(
            self.spring.delta_block_range(),
            self.native.delta_block_range(),
        )
    }

    fn finality_data_block_range(&self) -> (u32, u32) {
        self.merged_stream_range(
            self.spring.finality_data_block_range(),
            self.native.finality_data_block_range(),
        )
    }

    fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        if block_num <= self.cutoff_block {
            true
        } else {
            self.native.archive_omits_raw_block_at(block_num)
        }
    }

    fn stats(&self) -> ShipStoreStats {
        let spring_st = self.spring.stats();
        let native_st = self.native.stats();
        let first_block_num = self.first_block_num().unwrap_or(0);
        let last_block_num = self.last_block_num().unwrap_or(0);
        let begin_block_num = self.begin_block();
        let end_block_num = self.end_block();
        let spring_truncated: u64 = [spring_st.trace, spring_st.delta, spring_st.finality]
            .into_iter()
            .flatten()
            .map(|c| c.truncated_tail_bytes)
            .sum();
        let spring_rebuilt = [spring_st.trace, spring_st.delta, spring_st.finality]
            .into_iter()
            .flatten()
            .any(|c| c.index_rebuilt);

        ShipStoreStats {
            first_block_num,
            begin_block_num,
            end_block_num,
            last_block_num,
            total_block_count: self.block_count(),
            retained_block_count: self.retained_block_count(),
            retain_blocks: self.retain_blocks,
            log_bytes: spring_st
                .total_log_bytes
                .saturating_add(native_st.log_bytes),
            index_bytes: spring_st
                .total_index_bytes
                .saturating_add(native_st.index_bytes),
            truncated_tail_bytes: spring_truncated.saturating_add(native_st.truncated_tail_bytes),
            index_rebuilt: spring_rebuilt || native_st.index_rebuilt,
            max_catalog_last_block_num: last_block_num,
        }
    }

    fn sync_on_append(&self) -> bool {
        self.native.sync_on_append()
    }

    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        NativeV1ShipStore::validate_record(record)?;
        if self.native.last_block_num().is_none() {
            let expected = self
                .cutoff_block
                .checked_add(1)
                .ok_or_else(|| ShipStoreError::Corrupt("hybrid cutoff_block overflow".into()))?;
            if record.block_num != expected {
                return Err(ShipStoreError::NonContiguous {
                    expected,
                    actual: record.block_num,
                });
            }
        }
        self.native
            .append_with_sync(record, last_irreversible, sync)
    }

    fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        NativeV1ShipStore::validate_record(record)?;
        if record.block_num <= self.cutoff_block {
            return Err(ShipStoreError::RewindBelowCutoff {
                requested: record.block_num,
                cutoff: self.cutoff_block,
            });
        }
        if self.native.last_block_num().is_none() {
            let expected = self
                .cutoff_block
                .checked_add(1)
                .ok_or_else(|| ShipStoreError::Corrupt("hybrid cutoff_block overflow".into()))?;
            if record.block_num != expected {
                return Err(ShipStoreError::NonContiguous {
                    expected,
                    actual: record.block_num,
                });
            }
        }
        self.native
            .replace_or_append_with_lib(record, last_irreversible)
    }

    fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        if from_block_num <= self.cutoff_block {
            return Err(ShipStoreError::RewindBelowCutoff {
                requested: from_block_num,
                cutoff: self.cutoff_block,
            });
        }
        self.native.truncate_from(from_block_num)
    }

    fn sync_all(&self) -> Result<(), ShipStoreError> {
        self.native.sync_all()
    }

    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        self.native.fsync_count()
    }

    fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 || block_num >= end {
            return Ok(None);
        }
        if block_num < begin {
            // Spring SHiP `have_positions` boundary reconciliation for `begin_block - 1`.
            if begin > 1 && block_num == begin - 1 {
                if block_num == self.cutoff_block {
                    return Ok(Some(self.cutoff_block_id));
                }
                if block_num < self.cutoff_block {
                    return Ok(self.spring.get_block_id(block_num)?);
                }
                return self.native.get_prev_block_id(begin);
            }
            return Ok(None);
        }
        if block_num == self.cutoff_block {
            return Ok(Some(self.cutoff_block_id));
        }
        if block_num < self.cutoff_block {
            return Ok(self.spring.get_block_id(block_num)?);
        }
        self.native.get_block_id(block_num)
    }

    fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if block_num <= self.cutoff_block {
            return Ok(self.spring.get_prev_block_id(block_num)?);
        }
        if let Some(prev) = self.native.get_prev_block_id(block_num)? {
            return Ok(Some(prev));
        }
        if block_num == self.cutoff_block.saturating_add(1) {
            return Ok(Some(self.cutoff_block_id));
        }
        Ok(None)
    }

    fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if block_num <= self.cutoff_block {
            return Ok(self
                .spring
                .get_block_streams(block_num, mask.to_spring_mask())?);
        }
        let mut rec = self.native.get_block_filtered(block_num, mask)?;
        if block_num == self.cutoff_block.saturating_add(1)
            && let Some(r) = rec.as_mut()
            && r.prev_block_id.is_none()
        {
            r.prev_block_id = Some(self.cutoff_block_id);
        }
        Ok(rec)
    }
}

// ============================================================================
// Unified Public `ShipDiskStore` Facade & Format Auto-Detection
// ============================================================================

#[derive(Debug)]
enum ShipBackend {
    NativeV1(Box<NativeV1ShipStore>),
    NativeV2(Box<NativeV2ShipStore>),
    Spring(Box<SpringShipBackend>),
    Hybrid(Box<HybridShipStore>),
}

/// Inspects `dir` for existing on-disk SHiP storage format markers.
///
/// Detection priority & conflict rules:
/// 1. `hybrid_cutoff.toml` -> [`ShipStorageFormat::Hybrid`] (rejects mixing with `NativeV1` or `Spring`).
/// 2. `ANTSHPZ2` (`ship_active.zseg`, `ship_active.zidx`, `ship_tip.wal`, or rotated `ship-*.zseg`) -> [`ShipStorageFormat::NativeV2`].
/// 3. Spring `trace_history.log` / `chain_state_history.log` / `finality_data_history.log` or
///    rotated `<stream>-<start>-<end>.log` -> [`ShipStorageFormat::Spring`].
/// 4. `ship_history.log` (`ANTSHIPL`) / `ship_history.index` -> [`ShipStorageFormat::NativeV1`].
///
/// Returns `Ok(None)` when `dir` does not exist or contains no SHiP storage files.
/// Returns `Err(ShipStoreError::Corrupt(_))` if files from multiple incompatible formats coexist.
pub fn detect_ship_storage_format(
    dir: impl AsRef<Path>,
) -> Result<Option<ShipStorageFormat>, ShipStoreError> {
    detect_ship_storage_format_with_retained(dir.as_ref(), None)
}

/// Outcome of a read-only persisted-identity check on a SHiP directory via
/// [`ShipDiskStore::verify_identity_read_only`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipIdentityCheckOutcome {
    /// Directory already carried a valid `ship_identity.bin` matching `expected`.
    Matched,
    /// Directory is empty / contains no SHiP artifacts yet; eligible to stamp on writable open.
    UnstampedEmpty,
    /// Directory holds an unstamped pre-Step-3 Spring (`beta.2`) SHiP archive that passed all
    /// Spring-only and manifest consistency checks; eligible to stamp on writable open.
    UnstampedSpringMigratable,
}

/// Unified, crash-safe, zero-`unsafe`, multi-format on-disk archive for SHiP v1 block records.
///
/// Supports [`ShipStorageFormat::NativeV1`], [`ShipStorageFormat::NativeV2`] (64-block columnar
/// Zstd stride segments), [`ShipStorageFormat::Spring`] (3-catalog drop-in Spring `state-history/`),
/// and [`ShipStorageFormat::Hybrid`] (RO Spring `<= cutoff` + RW `NativeV2` `> cutoff`), plus
/// [`ShipStorageFormat::Auto`] startup detection with fail-fast format-mismatch protection.
#[derive(Debug)]
pub struct ShipDiskStore {
    backend: ShipBackend,
    /// Initial full-state `chain_state_history` entry, when the store holds one (PRR-061).
    initial_state: Option<ShipInitialState>,
    /// Largest uncompressed initial-state sidecar a read materializes in memory (PRR-061).
    max_inline_payload_bytes: usize,
    /// zlib level of new initial-state sidecars (PRR-061).
    zlib_level: u32,
    /// Chain id recorded in the initial-state manifest (PRR-061).
    chain_id: Option<Checksum256>,
    /// Verified or stamped canonical persisted identity (`ship_identity.bin`).
    persisted_identity: Option<PersistedIdentity>,
}

impl ShipDiskStore {
    /// Opens an existing SHiP history directory (auto-detecting `Hybrid`, `NativeV2`, `Spring`, or
    /// `NativeV1`) or creates a new [`ShipStorageFormat::NativeV1`] store on an empty directory
    /// with default configuration (unlimited retention, durable sync on append).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, ShipStoreError> {
        Self::open_with_config(dir, ShipDiskStoreConfig::default())
    }

    /// Opens or creates a [`ShipDiskStore`] with an optional sliding `retain_blocks` window
    /// (`None` or `Some(0)` retains all blocks) and durable per-append syncing.
    pub fn open_with_retention(
        dir: impl AsRef<Path>,
        retain_blocks: Option<u32>,
    ) -> Result<Self, ShipStoreError> {
        Self::open_with_config(
            dir,
            ShipDiskStoreConfig {
                retain_blocks,
                sync_on_append: true,
            },
        )
    }

    /// Opens or creates a [`ShipDiskStore`] with legacy [`ShipDiskStoreConfig`].
    ///
    /// Auto-detects existing on-disk formats (`Hybrid`, `NativeV2`, `Spring`, `NativeV1`) and
    /// defaults to [`ShipStorageFormat::NativeV1`] on an empty directory for full backward
    /// compatibility with existing `ship_history.log` / `ship_history.index` callers.
    pub fn open_with_config(
        dir: impl AsRef<Path>,
        config: ShipDiskStoreConfig,
    ) -> Result<Self, ShipStoreError> {
        let options = ShipDiskStoreOptions {
            format: ShipStorageFormat::Auto,
            retain_blocks: config.retain_blocks,
            sync_on_append: config.sync_on_append,
            ..ShipDiskStoreOptions::default()
        };
        Self::open_internal(dir.as_ref(), options, ShipStorageFormat::NativeV1, true)
    }

    /// Opens or creates a [`ShipDiskStore`] with full multi-format [`ShipDiskStoreOptions`].
    ///
    /// - When `options.format == ShipStorageFormat::Auto`, auto-detects any existing on-disk
    ///   format and defaults to [`ShipStorageFormat::NativeV2`] on an empty directory.
    /// - When `options.format` is an explicit concrete format (`NativeV1`, `NativeV2`, `Spring`,
    ///   or `Hybrid`), fails fast with [`ShipStoreError::FormatMismatch`] if existing on-disk
    ///   artifacts belong to a different format.
    pub fn open_with_options(
        dir: impl AsRef<Path>,
        options: ShipDiskStoreOptions,
    ) -> Result<Self, ShipStoreError> {
        let auto_adopt_frame_blocks = options.format == ShipStorageFormat::Auto
            && options.frame_blocks == DEFAULT_FRAME_BLOCKS;
        Self::open_internal(
            dir.as_ref(),
            options,
            ShipStorageFormat::NativeV2,
            auto_adopt_frame_blocks,
        )
    }

    /// Strictly read-only inspection of `ship_identity.bin` inside `dir`.
    ///
    /// Returns `Ok(None)` if `ship_identity.bin` does not exist; fails closed with
    /// [`ShipStoreError::Corrupt`] on truncation, bad magic/version, CRC-32 mismatch, trailing
    /// bytes, or invalid fields. Never creates directories or writes any file.
    pub fn read_persisted_identity(
        dir: impl AsRef<Path>,
    ) -> Result<Option<PersistedIdentity>, ShipStoreError> {
        read_ship_identity_file(dir.as_ref())
    }

    /// Strictly read-only inspection returning any non-zero `chain_id` recorded in `dir` across
    /// `ship_identity.bin`, `hybrid_cutoff.toml`, and `ship_initial_state.toml`.
    ///
    /// Fails closed on corrupt files or conflicting chain IDs between manifests. Never writes.
    pub fn inspect_existing_chain_id(
        dir: impl AsRef<Path>,
    ) -> Result<Option<Checksum256>, ShipStoreError> {
        inspect_existing_ship_chain_id(dir.as_ref(), false)
    }

    /// Strictly read-only verification of a SHiP directory against `expected` without ever writing
    /// `ship_identity.bin` or creating files.
    pub fn verify_identity_read_only(
        dir: impl AsRef<Path>,
        expected: &PersistedIdentity,
        retained_dir_hint: Option<&Path>,
    ) -> Result<ShipIdentityCheckOutcome, ShipStoreError> {
        verify_ship_identity_read_only_inner(dir.as_ref(), expected, retained_dir_hint, false)
    }

    /// Internal read-only verification allowing `--delete-state-history` to tolerate a damaged
    /// `ship_initial_state.toml` (which is deleted before reopen) while still enforcing strict
    /// fail-closed validation on `ship_identity.bin` and `hybrid_cutoff.toml`.
    pub(crate) fn verify_identity_read_only_with_opts(
        dir: &Path,
        expected: &PersistedIdentity,
        retained_dir_hint: Option<&Path>,
        skip_initial_state_manifest: bool,
    ) -> Result<ShipIdentityCheckOutcome, ShipStoreError> {
        verify_ship_identity_read_only_inner(
            dir,
            expected,
            retained_dir_hint,
            skip_initial_state_manifest,
        )
    }

    /// Atomically writes `ship_identity.bin` inside `dir` (temp file inside `dir`, `sync_all`,
    /// atomic rename, Unix parent-dir `sync_all`). Used when preserving identity across `repack`.
    pub(crate) fn write_persisted_identity_atomic(
        dir: &Path,
        identity: &PersistedIdentity,
    ) -> Result<(), ShipStoreError> {
        cleanup_stale_identity_tmp_files(dir);
        write_ship_identity_atomic(dir, identity)
    }

    /// Returns the verified or stamped canonical [`PersistedIdentity`] for this store, if any.
    #[must_use]
    pub fn persisted_identity(&self) -> Option<&PersistedIdentity> {
        self.persisted_identity.as_ref()
    }

    fn open_internal(
        dir: &Path,
        mut options: ShipDiskStoreOptions,
        empty_default: ShipStorageFormat,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, ShipStoreError> {
        // Verify persisted identity strictly BEFORE opening or creating any format files so
        // mismatched, corrupt, or non-Spring-migrated directories fail closed untouched.
        let (identity_plan, active_identity) = if let Some(ref expected) = options.expected_identity
        {
            expected.validate().map_err(|e| {
                ShipStoreError::InvalidConfig(format!("invalid expected SHiP identity: {e}"))
            })?;
            if let Some(opt_cid) = options.chain_id
                && opt_cid != expected.chain_id
            {
                return Err(ShipStoreError::InvalidConfig(format!(
                    "configured SHiP chain_id {opt_cid} conflicts with expected_identity chain_id {}",
                    expected.chain_id
                )));
            }
            options.chain_id = Some(expected.chain_id);
            let had_manifest_chain_id = Self::inspect_existing_chain_id(dir)?.is_some();
            let outcome =
                Self::verify_identity_read_only(dir, expected, options.retained_dir.as_deref())?;
            (
                Some((expected.clone(), outcome, had_manifest_chain_id)),
                Some(expected.clone()),
            )
        } else {
            let existing = Self::read_persisted_identity(dir)?;
            if let (Some(found), Some(opt_cid)) = (&existing, options.chain_id)
                && found.chain_id != opt_cid
            {
                return Err(ShipStoreError::Corrupt(format!(
                    "SHiP store at {} belongs to chain_id {}, refusing to open against configured chain_id {opt_cid}",
                    dir.display(),
                    found.chain_id
                )));
            }
            (None, existing)
        };

        let detected =
            detect_ship_storage_format_with_retained(dir, options.retained_dir.as_deref())?;
        let chosen = match (options.format, detected) {
            (ShipStorageFormat::Auto, Some(fmt)) => fmt,
            (ShipStorageFormat::Auto, None) => empty_default,
            (explicit, Some(fmt)) if explicit != fmt => {
                return Err(ShipStoreError::FormatMismatch {
                    configured: explicit,
                    detected: fmt,
                });
            }
            (explicit, _) => explicit,
        };

        if chosen != ShipStorageFormat::Hybrid {
            if options
                .spring_dir
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty())
            {
                return Err(ShipStoreError::InvalidConfig(format!(
                    "`spring_dir` is only valid with ShipStorageFormat::Hybrid (resolved format: {chosen:?})"
                )));
            }
            if options
                .spring_retained_dir
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty())
            {
                return Err(ShipStoreError::InvalidConfig(format!(
                    "`spring_retained_dir` is only valid with ShipStorageFormat::Hybrid (resolved format: {chosen:?})"
                )));
            }
            if options.hybrid_cutoff_block.is_some() {
                return Err(ShipStoreError::InvalidConfig(format!(
                    "`hybrid_cutoff_block` is only valid with ShipStorageFormat::Hybrid (resolved format: {chosen:?})"
                )));
            }
        }

        if chosen == ShipStorageFormat::Spring {
            discard_pending_spring_initial_state(dir, &options)?;
        }
        let max_inline_payload_bytes = options.max_inline_payload_bytes.max(1);
        let zlib_level = options.zlib_level.min(u32::from(MAX_SPRING_ZLIB_LEVEL));
        let chain_id = options.chain_id;
        let backend = match chosen {
            ShipStorageFormat::NativeV1 => {
                ShipBackend::NativeV1(Box::new(NativeV1ShipStore::open(
                    dir,
                    options.retain_blocks,
                    options.sync_on_append,
                    options.streams,
                    options.tail_recovery,
                )?))
            }
            ShipStorageFormat::NativeV2 => ShipBackend::NativeV2(Box::new(
                NativeV2ShipStore::open(dir, options, auto_adopt_frame_blocks)?,
            )),
            ShipStorageFormat::Spring => {
                ShipBackend::Spring(Box::new(SpringShipBackend::open(dir, options)?))
            }
            ShipStorageFormat::Hybrid => ShipBackend::Hybrid(Box::new(HybridShipStore::open(
                dir,
                options,
                auto_adopt_frame_blocks,
            )?)),
            ShipStorageFormat::Auto => unreachable!("Auto always resolves to a concrete format"),
        };

        let mut store = Self {
            backend,
            initial_state: None,
            max_inline_payload_bytes,
            zlib_level,
            chain_id,
            persisted_identity: active_identity,
        };
        store.load_initial_state()?;
        if let Some((expected, outcome, had_manifest_chain_id)) = identity_plan
            && matches!(
                outcome,
                ShipIdentityCheckOutcome::UnstampedEmpty
                    | ShipIdentityCheckOutcome::UnstampedSpringMigratable
            )
        {
            if outcome == ShipIdentityCheckOutcome::UnstampedSpringMigratable
                && !had_manifest_chain_id
            {
                tracing::warn!(
                    dir = %dir.display(),
                    chain_id = %expected.chain_id,
                    "stamping unstamped non-empty Spring SHiP store without a pre-existing SHiP manifest chain_id (`hybrid_cutoff.toml` or `ship_initial_state.toml`); identity bound from configured chain_id"
                );
            }
            cleanup_stale_identity_tmp_files(dir);
            write_ship_identity_atomic(dir, &expected)?;
        }
        Ok(store)
    }

    fn backend(&self) -> &dyn ShipHistoryBackend {
        match &self.backend {
            ShipBackend::NativeV1(b) => b.as_ref(),
            ShipBackend::NativeV2(b) => b.as_ref(),
            ShipBackend::Spring(b) => b.as_ref(),
            ShipBackend::Hybrid(b) => b.as_ref(),
        }
    }

    fn backend_mut(&mut self) -> &mut dyn ShipHistoryBackend {
        match &mut self.backend {
            ShipBackend::NativeV1(b) => b.as_mut(),
            ShipBackend::NativeV2(b) => b.as_mut(),
            ShipBackend::Spring(b) => b.as_mut(),
            ShipBackend::Hybrid(b) => b.as_mut(),
        }
    }

    /// Returns the concrete active storage format (`NativeV1`, `NativeV2`, `Spring`, or `Hybrid`).
    #[must_use]
    pub fn format(&self) -> ShipStorageFormat {
        self.backend().format()
    }

    /// Returns the persisted [`HybridCutoffManifest`] when opened in [`ShipStorageFormat::Hybrid`].
    #[must_use]
    pub fn hybrid_cutoff(&self) -> Option<&HybridCutoffManifest> {
        match &self.backend {
            ShipBackend::Hybrid(h) => Some(&h.manifest),
            _ => None,
        }
    }

    /// Returns read-path Zstd LRU cache & selective per-stream decompression counters for
    /// `NativeV2` and `Hybrid` stores (`None` for `NativeV1` and `Spring`).
    #[must_use]
    pub fn zstd_read_metrics(&self) -> Option<ZstdReadMetrics> {
        match &self.backend {
            ShipBackend::NativeV2(v2) => Some(v2.read_metrics()),
            ShipBackend::Hybrid(h) => Some(h.zstd_read_metrics()),
            _ => None,
        }
    }

    /// Resets read-path Zstd cache & decompression counters (no-op for `NativeV1` and `Spring`).
    pub fn reset_zstd_read_metrics(&self) {
        match &self.backend {
            ShipBackend::NativeV2(v2) => v2.reset_read_metrics(),
            ShipBackend::Hybrid(h) => h.reset_zstd_read_metrics(),
            _ => {}
        }
    }

    /// Flushes ready irreversible columnar Zstd chunks up to `up_to_block_num` for `NativeV2` and
    /// `Hybrid` stores (returns `Ok(0)` for `NativeV1` and `Spring`).
    pub fn flush_irreversible(&mut self, up_to_block_num: u32) -> Result<usize, ShipStoreError> {
        let result = match &mut self.backend {
            ShipBackend::NativeV2(v2) => v2.flush_irreversible(up_to_block_num),
            ShipBackend::Hybrid(h) => h.flush_irreversible(up_to_block_num),
            _ => Ok(0),
        };
        self.evict_initial_state_if_expired();
        result
    }

    /// Returns the root directory of this SHiP disk store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.backend().dir()
    }

    /// Returns the first physical block number stored, or `None` if empty. An initial-state
    /// sidecar counts as the first block (PRR-061).
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        match self.sidecar() {
            Some(sidecar) => Some(sidecar.block_num),
            None => self.backend().first_block_num(),
        }
    }

    /// Returns the highest block number stored, or `None` if empty.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        let last = self.backend().last_block_num();
        last.or_else(|| self.sidecar().map(|s| s.block_num))
    }

    /// Returns the inclusive first block number visible inside the active retention window,
    /// or `0` if the store is empty.
    #[must_use]
    pub fn begin_block(&self) -> u32 {
        match self.sidecar() {
            Some(sidecar) => sidecar.block_num,
            None => self.backend().begin_block(),
        }
    }

    /// Returns the exclusive one-past-last block number visible inside the active retention
    /// window, or `0` if the store is empty.
    #[must_use]
    pub fn end_block(&self) -> u32 {
        let end = self.backend().end_block();
        match self.sidecar() {
            Some(sidecar) if end == 0 => sidecar.block_num.saturating_add(1),
            _ => end,
        }
    }

    /// Returns the total physical number of blocks stored.
    #[must_use]
    pub fn block_count(&self) -> u64 {
        self.backend().block_count() + u64::from(self.sidecar().is_some())
    }

    /// Returns the number of blocks currently visible inside `[begin_block, end_block)`.
    #[must_use]
    pub fn retained_block_count(&self) -> u64 {
        self.backend().retained_block_count() + u64::from(self.sidecar().is_some())
    }

    /// Returns the configured sliding retention window (`None` = unlimited).
    #[must_use]
    pub fn retain_blocks(&self) -> Option<u32> {
        self.backend().retain_blocks()
    }

    /// Updates the sliding `retain_blocks` window (`None` or `Some(0)` = unlimited) and reclaims
    /// expired segments / triggers compaction as appropriate for the active backend.
    pub fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        let result = self.backend_mut().set_retain_blocks(retain_blocks);
        self.evict_initial_state_if_expired();
        result
    }

    /// Configures an explicit compaction slack threshold (extra expired blocks above
    /// `retain_blocks` before `NativeV1` physical compaction runs automatically), returning `self`
    /// for ergonomic builder-style configuration and testing.
    #[must_use]
    pub fn with_compaction_slack(mut self, slack_blocks: u64) -> Self {
        self.backend_mut()
            .set_compaction_slack(Some(slack_blocks.max(1)));
        self
    }

    /// Updates or resets the `NativeV1` compaction slack override (`None` restores default adaptive
    /// slack `max(retain_blocks / 4, 2048)`).
    pub fn set_compaction_slack(&mut self, slack_blocks: Option<u64>) {
        self.backend_mut().set_compaction_slack(slack_blocks);
    }

    /// Physically compacts expired blocks older than [`Self::begin_block`] (`NativeV1`), returning
    /// the number of expired physical blocks reclaimed (`0` for stride-segmented backends that
    /// evict segments in `O(1)` automatically).
    pub fn compact_retained(&mut self) -> Result<u64, ShipStoreError> {
        let result = self.backend_mut().compact_retained();
        self.evict_initial_state_if_expired();
        result
    }

    /// Returns the current head [`BlockPosition`] (default zero position when empty).
    #[must_use]
    pub fn head(&self) -> BlockPosition {
        match self.sidecar() {
            Some(sidecar) if self.backend().last_block_num().is_none() => BlockPosition {
                block_num: sidecar.block_num,
                block_id: sidecar.block_id,
            },
            _ => self.backend().head(),
        }
    }

    /// Returns the persisted last-irreversible [`BlockPosition`] from the tip record
    /// (default zero position when empty or unset).
    #[must_use]
    pub fn last_irreversible(&self) -> BlockPosition {
        self.backend().last_irreversible()
    }

    /// Returns `(trace_begin_block, trace_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn trace_block_range(&self) -> (u32, u32) {
        self.backend().trace_block_range()
    }

    /// Returns `(chain_state_begin_block, chain_state_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    /// An initial-state sidecar begins the range (PRR-061).
    #[must_use]
    pub fn delta_block_range(&self) -> (u32, u32) {
        let (begin, end) = self.backend().delta_block_range();
        match self.sidecar() {
            Some(sidecar) => (
                sidecar.block_num,
                end.max(sidecar.block_num.saturating_add(1)),
            ),
            None => (begin, end),
        }
    }

    /// Returns `(finality_data_begin_block, finality_data_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn finality_data_block_range(&self) -> (u32, u32) {
        self.backend().finality_data_block_range()
    }

    /// Returns `true` when the on-disk archive was written without inline `raw_block` payloads
    /// at `block_num` (Spring format, the Spring half of a Hybrid store, or a `NativeV2`/`NativeV1`
    /// archive or pre-`raw_block` prefix created without raw blocks, such as from `ship repack`).
    #[must_use]
    pub fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        self.backend().archive_omits_raw_block_at(block_num)
    }

    /// Returns summary metrics including block window, accurate multi-segment file sizes, and
    /// crash-recovery counters.
    #[must_use]
    pub fn stats(&self) -> ShipStoreStats {
        let mut stats = self.backend().stats();
        if let Some(sidecar) = self.sidecar() {
            let block = sidecar.block_num;
            stats.first_block_num = block;
            stats.begin_block_num = block;
            if stats.end_block_num == 0 {
                stats.end_block_num = block.saturating_add(1);
            }
            stats.last_block_num = stats.last_block_num.max(block);
            stats.max_catalog_last_block_num = stats.max_catalog_last_block_num.max(block);
            stats.total_block_count += 1;
            stats.retained_block_count += 1;
            stats.log_bytes += sidecar.stored_len;
        }
        stats
    }

    /// Validates that `record` satisfies `ShipDiskStore` invariants (`block_num >= 1` and
    /// payload sizes within [`MAX_SHIP_RECORD_PAYLOAD_BYTES`] / `u32` bounds) without mutating
    /// any on-disk files.
    pub fn validate_record(record: &ShipBlockRecord) -> Result<(), ShipStoreError> {
        NativeV1ShipStore::validate_record(record)
    }

    /// Validates `record` first, then atomically truncates any reversible suffix `>= record.block_num`
    /// if `record.block_num <= last_block_num` before appending `record` with `last_irreversible`.
    ///
    /// Returns `Ok(true)` if an existing suffix was truncated (fork rewind), or `Ok(false)` on a
    /// normal forward append (or identical replay no-op). In [`ShipStorageFormat::Hybrid`], returns
    /// [`ShipStoreError::RewindBelowCutoff`] without mutating either side if `record.block_num <= cutoff`.
    /// Never rewinds existing same-ID history when a required stream is missing; returns
    /// [`ShipStoreError::MissingStreams`] instead.
    pub fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        Ok(matches!(
            self.replace_or_append_with_lib_outcome(record, last_irreversible)?,
            ShipDiskWriteOutcome::Rewound
        ))
    }

    /// Same as [`Self::replace_or_append_with_lib`], distinguishing an identical-replay no-op
    /// ([`ShipDiskWriteOutcome::AlreadyHeld`]) from a forward append or fork rewind.
    pub(crate) fn replace_or_append_with_lib_outcome(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<ShipDiskWriteOutcome, ShipStoreError> {
        Self::validate_record(record)?;
        if self.already_holds_or_check_link(record)? {
            return Ok(ShipDiskWriteOutcome::AlreadyHeld);
        }
        let rewound = self
            .backend_mut()
            .replace_or_append_with_lib(record, last_irreversible)?;
        self.evict_initial_state_if_expired();
        Ok(if rewound {
            ShipDiskWriteOutcome::Rewound
        } else {
            ShipDiskWriteOutcome::Appended
        })
    }

    /// Spring `pack_and_write_entry` append rules (PRR-074), run before a rewind or append:
    ///
    /// - Returns `Ok(true)` (skip the write) when the store already holds `record`'s block
    ///   with the same id and every stream required for what the archive was written with
    ///   ("we don't want to re-write blocks that we already have"), so a replay after a
    ///   restart keeps the stored suffix instead of truncating and rewriting it.
    /// - Returns [`ShipStoreError::MissingStreams`] when the store holds `record`'s block
    ///   with the same id (`block_num <= last`) but is missing one or more required streams —
    ///   existing history is never rewound because a stream is missing.
    /// - Returns [`ShipStoreError::ForkMismatch`] when `record.prev_block_id` does not match
    ///   the stored id of `block_num - 1` ("missed a fork change").
    fn already_holds_or_check_link(
        &self,
        record: &ShipBlockRecord,
    ) -> Result<bool, ShipStoreError> {
        // Runs before the dedupe below, so even an identical copy of a block at or below the
        // initial-state entry is refused. Startup guarantees replay begins above the entry
        // (`base_head >= H`); a future path that re-records older blocks must skip them first.
        self.check_initial_state_link(record)?;
        let Some(last) = self.backend().last_block_num() else {
            return Ok(false);
        };
        let block_num = record.block_num;
        if block_num <= last {
            let streams = self.dedupe_streams(record, block_num);
            if let Some(missing) = self.missing_streams_at(block_num, record.block_id, streams)? {
                if block_num > 1
                    && let Some(prev) = record.prev_block_id
                    && let Some(stored_prev) = self.get_block_id(block_num - 1)?
                    && stored_prev != prev
                {
                    return Err(ShipStoreError::ForkMismatch {
                        block_num,
                        expected: stored_prev,
                        actual: prev,
                    });
                }
                if missing.is_empty() {
                    return Ok(true);
                }
                return Err(ShipStoreError::MissingStreams {
                    block_num,
                    missing: missing.join(", "),
                });
            }
        }
        // The facade lookup also resolves the initial-state block, so a rewind record right
        // above it is checked against the entry's id (PRR-061).
        if block_num > 1
            && block_num <= last.saturating_add(1)
            && let Some(prev) = record.prev_block_id
            && let Some(stored) = self.get_block_id(block_num - 1)?
            && stored != prev
        {
            return Err(ShipStoreError::ForkMismatch {
                block_num,
                expected: stored,
                actual: prev,
            });
        }
        Ok(false)
    }

    fn missing_streams_at(
        &self,
        block_num: u32,
        block_id: Checksum256,
        streams: ShipStreamMask,
    ) -> Result<Option<Vec<&'static str>>, ShipStoreError> {
        match &self.backend {
            ShipBackend::NativeV1(v1) => v1.missing_streams(block_num, block_id, streams),
            ShipBackend::NativeV2(v2) => {
                backend_missing_streams(v2.as_ref(), block_num, block_id, streams)
            }
            ShipBackend::Spring(b) => {
                spring_store_missing_streams(b.inner_ref()?, block_num, block_id, streams)
            }
            ShipBackend::Hybrid(h) if block_num <= h.cutoff_block => {
                spring_store_missing_streams(&h.spring, block_num, block_id, streams)
            }
            ShipBackend::Hybrid(h) => {
                backend_missing_streams(&h.native, block_num, block_id, streams)
            }
        }
    }

    /// Streams the dedupe check requires: those `record` carries that this store keeps,
    /// judged by what the archive was written with (e.g. a Spring-repacked `NativeV2` archive
    /// with no `raw_block` does not require inline `raw_block`, while a native archive that
    /// kept `raw_block` still does).
    fn dedupe_streams(&self, record: &ShipBlockRecord, block_num: u32) -> ShipStreamMask {
        let carried = record_stream_mask(record);
        let kept = match &self.backend {
            ShipBackend::NativeV1(v1) => v1.enabled_streams,
            ShipBackend::NativeV2(v2) => v2.options.streams,
            // Spring catalogs never hold `raw_block`.
            ShipBackend::Spring(b) => ShipStreamMask {
                raw_block: false,
                ..b.options.streams
            },
            ShipBackend::Hybrid(h) if block_num <= h.cutoff_block => ShipStreamMask {
                raw_block: false,
                ..ShipStreamMask::ALL
            },
            ShipBackend::Hybrid(h) => h.native.options.streams,
        };
        let omit_raw_block = self.archive_omits_raw_block_at(block_num);
        ShipStreamMask {
            raw_block: carried.raw_block && kept.raw_block && !omit_raw_block,
            traces: carried.traces && kept.traces,
            deltas: carried.deltas && kept.deltas,
            finality_data: carried.finality_data && kept.finality_data,
        }
    }

    /// Captures the configuration [`ShipPrepareContext::prepare`] needs, so records can be
    /// compressed without access to the store (PRR-081). `NativeV1` and `Spring` compress at
    /// prepare time; `NativeV2` and `Hybrid` compress columnar chunks at seal time and keep
    /// their inline append path.
    #[must_use]
    pub fn prepare_context(&self) -> ShipPrepareContext {
        let kind = match &self.backend {
            ShipBackend::NativeV1(v1) => ShipPrepareKind::NativeV1 {
                streams: v1.enabled_streams,
            },
            ShipBackend::Spring(b) => ShipPrepareKind::Spring {
                level: u8::try_from(b.options.zlib_level).unwrap_or(MAX_SPRING_ZLIB_LEVEL),
                streams: b.options.streams.to_spring_mask(),
            },
            ShipBackend::NativeV2(_) | ShipBackend::Hybrid(_) => ShipPrepareKind::Inline,
        };
        ShipPrepareContext { kind }
    }

    /// Commits a record prepared by [`ShipPrepareContext::prepare`]: the same rewind and
    /// append as [`Self::replace_or_append_with_lib`] (and the same bytes on disk), minus the
    /// compression, which already ran outside the caller's lock (PRR-081).
    ///
    /// `record` must be the record that was prepared; a prepared payload that does not match
    /// `record` or this store's format is ignored and the record is encoded here instead.
    pub fn commit_prepared(
        &mut self,
        record: &ShipBlockRecord,
        prepared: &PreparedShipRecord,
    ) -> Result<bool, ShipStoreError> {
        Ok(matches!(
            self.commit_prepared_outcome(record, prepared)?,
            ShipDiskWriteOutcome::Rewound
        ))
    }

    /// Same as [`Self::commit_prepared`], returning the full [`ShipDiskWriteOutcome`].
    pub(crate) fn commit_prepared_outcome(
        &mut self,
        record: &ShipBlockRecord,
        prepared: &PreparedShipRecord,
    ) -> Result<ShipDiskWriteOutcome, ShipStoreError> {
        Self::validate_record(record)?;
        if self.already_holds_or_check_link(record)? {
            return Ok(ShipDiskWriteOutcome::AlreadyHeld);
        }
        let lib = prepared.last_irreversible;
        let rewound =
            if prepared.block_num != record.block_num || prepared.block_id != record.block_id {
                self.backend_mut().replace_or_append_with_lib(record, lib)?
            } else {
                self.commit_prepared_payload(record, prepared, lib)?
            };
        self.evict_initial_state_if_expired();
        Ok(if rewound {
            ShipDiskWriteOutcome::Rewound
        } else {
            ShipDiskWriteOutcome::Appended
        })
    }

    fn commit_prepared_payload(
        &mut self,
        record: &ShipBlockRecord,
        prepared: &PreparedShipRecord,
        lib: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        match (&mut self.backend, &prepared.payload) {
            (ShipBackend::NativeV1(v1), PreparedShipPayload::NativeV1(p)) => {
                v1.replace_or_append_prepared(p)
            }
            (ShipBackend::Spring(b), PreparedShipPayload::Spring(framed)) => {
                let rewound = b
                    .inner_mut()?
                    .replace_or_append_framed_with_lib(record, framed, lib)?;
                b.preserved_lib = None;
                Ok(rewound)
            }
            _ => self.backend_mut().replace_or_append_with_lib(record, lib),
        }
    }

    /// Reads `block_num` from disk without decompressing it, so the caller can release its
    /// lock before [`RawShipRead::decode`] (PRR-081). `NativeV1` and `Spring` split the read;
    /// `NativeV2` and `Hybrid` return an already decoded record.
    pub fn read_block_raw(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<RawShipRead>, ShipStoreError> {
        if let Some(sidecar) = self.sidecar_at(block_num) {
            return Ok(Some(RawShipRead {
                kind: RawShipReadKind::InitialState {
                    state: Box::new(sidecar.clone()),
                    mask,
                    limit: self.max_inline_payload_bytes,
                },
            }));
        }
        match &self.backend {
            ShipBackend::NativeV1(v1) => v1.read_block_raw(block_num, mask),
            ShipBackend::Spring(b) => Ok(b
                .inner_ref()?
                .read_block_streams_framed(block_num, mask.to_spring_mask())?
                .map(|framed| RawShipRead {
                    kind: RawShipReadKind::Spring(framed),
                })),
            ShipBackend::NativeV2(_) | ShipBackend::Hybrid(_) => Ok(self
                .backend()
                .get_block_filtered(block_num, mask)?
                .map(RawShipRead::decoded)),
        }
    }

    /// Opens dedicated-handle sources for the requested streams of `block_num` without reading
    /// payloads (PRR-061). Only Spring-format entries (`Spring`, and blocks at or below the
    /// `Hybrid` cutoff) can exceed the inline limit, so other formats and blocks return
    /// `Ok(None)`. Call it under the archive lock after a read failed with
    /// [`ShipStoreError::EntryTooLargeForInline`]; count, decode and stream the sources after
    /// releasing the lock.
    pub fn open_entry_sources(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<SpringEntrySources>, ShipStoreError> {
        match &self.backend {
            ShipBackend::Spring(b) => Ok(b
                .inner_ref()?
                .open_entry_sources(block_num, mask.to_spring_mask())?),
            ShipBackend::Hybrid(h) => {
                if !h.is_visible_block(block_num) || block_num > h.cutoff_block {
                    return Ok(None);
                }
                Ok(h.spring
                    .open_entry_sources(block_num, mask.to_spring_mask())?)
            }
            ShipBackend::NativeV1(_) | ShipBackend::NativeV2(_) => Ok(None),
        }
    }

    /// Hands `NativeV1` retention compaction to a background compactor (PRR-081): appends
    /// and retention changes stop compacting inline. Other formats evict whole segments in
    /// `O(1)` and ignore this.
    pub fn set_background_compaction(&mut self, enabled: bool) {
        if let ShipBackend::NativeV1(v1) = &mut self.backend {
            v1.background_compaction = enabled;
        }
    }

    /// Makes every later write fail with `reason` (PRR-081): used when a background compaction
    /// swap may have left the `NativeV1` files out of step with the store. Other formats are
    /// never compacted in the background and ignore this.
    pub fn mark_unusable(&mut self, reason: &str) {
        if let ShipBackend::NativeV1(v1) = &mut self.backend
            && v1.poisoned.is_none()
        {
            v1.poisoned = Some(reason.to_owned());
        }
    }

    /// Counter bumped by every truncate, fork rewind, compaction and retention change of a
    /// `NativeV1` store (PRR-081); `None` for other formats.
    #[must_use]
    pub const fn compaction_epoch(&self) -> Option<u64> {
        match &self.backend {
            ShipBackend::NativeV1(v1) => Some(v1.store_epoch),
            _ => None,
        }
    }

    /// `true` when a `NativeV1` store has crossed its compaction threshold (PRR-081).
    #[must_use]
    pub fn background_compaction_due(&self) -> bool {
        match &self.backend {
            ShipBackend::NativeV1(v1) => v1.should_compact_retained(),
            _ => false,
        }
    }

    /// Step 1 of a background compaction (PRR-081), under a brief read lock: snapshots the
    /// kept range, the store epoch and separate read handles. `Ok(None)` when nothing is due
    /// or the format is not `NativeV1`. Step 2 is [`ShipCompactionSnapshot::copy`] with no
    /// lock held; step 3 is [`Self::finish_background_compaction`] under the write lock.
    pub fn begin_background_compaction(
        &self,
    ) -> Result<Option<ShipCompactionSnapshot>, ShipStoreError> {
        match &self.backend {
            ShipBackend::NativeV1(v1) => v1.begin_background_compaction(),
            _ => Ok(None),
        }
    }

    /// Step 3 of a background compaction (PRR-081), under the write lock: discards the copy if
    /// the store was truncated, rewound, compacted or re-windowed since the snapshot;
    /// otherwise carries over the records appended during the copy and swaps the files.
    pub fn finish_background_compaction(
        &mut self,
        staged: StagedShipCompaction,
    ) -> Result<ShipCompactionOutcome, ShipCompactionError> {
        let outcome = match &mut self.backend {
            ShipBackend::NativeV1(v1) => v1.finish_background_compaction(staged),
            _ => {
                staged.discard();
                Ok(ShipCompactionOutcome::Aborted)
            }
        };
        self.evict_initial_state_if_expired();
        outcome
    }

    /// Appends a contiguous [`ShipBlockRecord`] preserving the current `last_irreversible`
    /// position and using the configured `sync_on_append` durability policy.
    pub fn append(&mut self, record: &ShipBlockRecord) -> Result<(), ShipStoreError> {
        let lib = self.last_irreversible();
        let sync = self.backend().sync_on_append();
        self.append_with_sync(record, lib, sync)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with an explicit `last_irreversible` position
    /// using the configured `sync_on_append` durability policy.
    pub fn append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<(), ShipStoreError> {
        let sync = self.backend().sync_on_append();
        self.append_with_sync(record, last_irreversible, sync)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with explicit `last_irreversible` and `sync` control.
    pub fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        Self::validate_record(record)?;
        self.check_initial_state_link(record)?;
        let result = self
            .backend_mut()
            .append_with_sync(record, last_irreversible, sync);
        self.evict_initial_state_if_expired();
        result
    }

    /// Cleanly truncates all stored blocks `>= from_block_num` (reversible fork rewind).
    ///
    /// In [`ShipStorageFormat::Hybrid`], rejects any rewind with `from_block_num <= cutoff_block`
    /// via [`ShipStoreError::RewindBelowCutoff`] without mutating either the read-only Spring
    /// layer or the writable `NativeV2` tail.
    ///
    /// Fails with [`ShipStoreError::WouldRemoveInitialState`], changing nothing, when the
    /// truncate would remove the initial full-state entry (PRR-061).
    pub fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        if let Some(state) = self.initial_state.as_ref()
            && from_block_num <= state.block_num
        {
            return Err(ShipStoreError::WouldRemoveInitialState {
                requested: from_block_num,
                initial_state_block: state.block_num,
            });
        }
        self.backend_mut().truncate_from(from_block_num)
    }

    /// Durably flushes all active log/index/WAL files to disk.
    pub fn sync_all(&self) -> Result<(), ShipStoreError> {
        self.backend().sync_all()
    }

    /// Test-only counter of `fsync` calls performed by the backing store.
    #[cfg(test)]
    #[must_use]
    pub fn fsync_count(&self) -> u64 {
        self.backend().fsync_count()
    }

    /// Brings the per-stream catalogs back to one common tip on open (PRR-082).
    ///
    /// Only the `Spring` format keeps one log per stream, so only it can be left with catalogs
    /// at different tips by a crash between catalog appends; see
    /// [`SpringShipStore::reconcile_catalog_tips`] for the rules and the meaning of `floor`
    /// (the committed chain state head). `NativeV1`, `NativeV2` and `Hybrid` (whose read-only
    /// Spring side is never appended to) have a single writable tip and return an empty report.
    pub fn reconcile_streams(
        &mut self,
        floor: u32,
    ) -> Result<SpringReconcileReport, ShipStoreError> {
        match &mut self.backend {
            ShipBackend::Spring(b) => Ok(b.inner_mut()?.reconcile_catalog_tips(floor)?),
            ShipBackend::NativeV1(_) | ShipBackend::NativeV2(_) | ShipBackend::Hybrid(_) => {
                Ok(SpringReconcileReport::default())
            }
        }
    }

    /// Looks up the canonical `block_id` for `block_num` in `O(1)` time without reading payload
    /// streams. Also resolves `begin_block - 1` when present for SHiP `have_positions`
    /// reconciliation.
    pub fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        if let Some(sidecar) = self.sidecar_at(block_num) {
            return Ok(Some(sidecar.block_id));
        }
        let id = self.backend().get_block_id(block_num)?;
        // The initial-state entry records its predecessor's id, which Spring serves as the
        // entry's `prev_block` (PRR-061).
        Ok(id.or_else(|| {
            self.initial_state
                .as_ref()
                .filter(|s| s.block_num == block_num.saturating_add(1))
                .map(|s| s.prev_block_id)
        }))
    }

    /// Looks up the stored `prev_block_id` for `block_num` in `O(1)` time without reading payload
    /// streams.
    pub fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        if let Some(state) = self.initial_state.as_ref()
            && state.block_num == block_num
        {
            return Ok(Some(state.prev_block_id));
        }
        let prev = self.backend().get_prev_block_id(block_num)?;
        Ok(prev.or_else(|| {
            self.sidecar()
                .filter(|s| s.block_num.saturating_add(1) == block_num)
                .map(|s| s.block_id)
        }))
    }

    /// Reads all stored streams for `block_num` in `O(1)` time.
    ///
    /// Returns `Ok(None)` if `block_num` is absent or outside the active `retain_blocks` window.
    pub fn get_block(&self, block_num: u32) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        self.get_block_filtered(block_num, ShipStreamMask::ALL)
    }

    /// Reads ONLY the streams enabled in `mask` for `block_num`.
    ///
    /// - In `NativeV2` (and `Hybrid > cutoff`), unrequested columnar Zstd stream frames are never
    ///   read or decompressed.
    /// - In `Spring` (and `Hybrid <= cutoff`), unrequested Spring catalog files are never touched
    ///   or inflated.
    /// - In `NativeV1`, skips log decompression completely when none of the requested streams are
    ///   present in the index flags, and filters returned payload fields strictly to `mask`.
    pub fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        if let Some(sidecar) = self.sidecar_at(block_num) {
            return initial_state_record(sidecar, mask, self.max_inline_payload_bytes).map(Some);
        }
        let mut record = self.backend().get_block_filtered(block_num, mask)?;
        if let (Some(rec), Some(state)) = (record.as_mut(), self.initial_state.as_ref())
            && rec.block_num == state.block_num
            && rec.prev_block_id.is_none()
        {
            rec.prev_block_id = Some(state.prev_block_id);
        }
        Ok(record)
    }

    #[cfg(test)]
    fn read_raw_index_entry(&self, rel: u64) -> Result<ShipIndexEntry, ShipStoreError> {
        match &self.backend {
            ShipBackend::NativeV1(v1) => v1.read_raw_index_entry(rel),
            other => Err(ShipStoreError::Corrupt(format!(
                "read_raw_index_entry is only valid on NativeV1, got {:?}",
                match other {
                    ShipBackend::NativeV1(_) => ShipStorageFormat::NativeV1,
                    ShipBackend::NativeV2(_) => ShipStorageFormat::NativeV2,
                    ShipBackend::Spring(_) => ShipStorageFormat::Spring,
                    ShipBackend::Hybrid(_) => ShipStorageFormat::Hybrid,
                }
            ))),
        }
    }
}

// ============================================================================
// Initial Full-State `chain_state_history` Entry (PRR-061)
// ============================================================================

impl ShipDiskStore {
    /// Returns the initial full-state `chain_state_history` entry this store holds (PRR-061),
    /// in a sidecar (native formats) or as the first Spring `chain_state_history` entry.
    #[must_use]
    pub const fn initial_state(&self) -> Option<&ShipInitialState> {
        self.initial_state.as_ref()
    }

    /// The initial state when it is a sidecar the facade serves itself.
    fn sidecar(&self) -> Option<&ShipInitialState> {
        self.initial_state
            .as_ref()
            .filter(|s| s.location == ShipInitialStateLocation::Sidecar)
    }

    fn sidecar_at(&self, block_num: u32) -> Option<&ShipInitialState> {
        self.sidecar().filter(|s| s.block_num == block_num)
    }

    /// Writes the initial full-state `chain_state_history` entry of `block_num` (PRR-061,
    /// Spring `store_chain_state` with `fresh == true`): `write_payload` streams the
    /// uncompressed `vector<table_delta>` bytes, which never sit in memory as a whole.
    ///
    /// - `Spring`: streamed as entry 0 of the empty `chain_state_history` catalog, exactly as
    ///   Spring stores it. Every other catalog must be empty or end at `block_num`.
    /// - `NativeV1`, `NativeV2`, `Hybrid`: streamed into a zlib sidecar file; the store must be
    ///   empty. Reads of `block_num` return the entry as its `deltas`, and the next record
    ///   must be `block_num + 1`, linked to `block_id`.
    ///
    /// After it, [`Self::truncate_from`] refuses to remove the entry; only
    /// [`Self::delete_initial_state`] does.
    pub fn write_initial_state(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        prev_block_id: Checksum256,
        write_payload: &mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>,
    ) -> Result<ShipInitialState, ShipStoreError> {
        if let Some(existing) = self.initial_state.as_ref() {
            return Err(ShipStoreError::InvalidConfig(format!(
                "the SHiP history already holds an initial full-state entry at block {}",
                existing.block_num
            )));
        }
        if block_num == 0 || block_num_from_id(&block_id) != block_num {
            return Err(ShipStoreError::InvalidConfig(format!(
                "initial full-state entry block id {block_id} does not belong to block {block_num}"
            )));
        }
        let dir = self.dir().to_path_buf();
        let chain_id = self.chain_id;
        let zlib_level = self.zlib_level;
        let holds_blocks = self.backend().last_block_num().is_some();
        let state = match &mut self.backend {
            ShipBackend::Spring(b) => {
                let inner = b.inner_mut()?;
                if inner.delta_block_range() != (0, 0) {
                    return Err(ShipStoreError::InvalidConfig(
                        "the Spring chain_state_history catalog is not empty".to_owned(),
                    ));
                }
                let mut state = ShipInitialState {
                    block_num,
                    block_id,
                    prev_block_id,
                    location: ShipInitialStateLocation::ChainStateHistory,
                    complete: false,
                    sidecar_path: None,
                    uncompressed_len: 0,
                    stored_len: 0,
                    sha256: None,
                };
                // The pending manifest lets the next open discard a write a crash cut short.
                initial_state::write_manifest(&dir, &state, chain_id)?;
                let len = match inner.append_initial_chain_state(block_num, block_id, write_payload)
                {
                    Ok(len) => len,
                    Err(err) => {
                        let _ = initial_state::remove_manifest(&dir);
                        return Err(err.into());
                    }
                };
                state.uncompressed_len = len;
                state.stored_len = inner.stats().delta.map_or(0, |d| d.log_bytes);
                state.complete = true;
                initial_state::write_manifest(&dir, &state, chain_id)?;
                state
            }
            ShipBackend::NativeV1(_) | ShipBackend::NativeV2(_) | ShipBackend::Hybrid(_) => {
                if holds_blocks {
                    return Err(ShipStoreError::InvalidConfig(
                        "an initial full-state sidecar needs an empty SHiP store".to_owned(),
                    ));
                }
                initial_state::write_sidecar(
                    &dir,
                    block_num,
                    block_id,
                    prev_block_id,
                    chain_id,
                    zlib_level,
                    write_payload,
                )?
            }
        };
        self.initial_state = Some(state.clone());
        Ok(state)
    }

    /// Removes the initial full-state entry's sidecar and manifest (`--delete-state-history`,
    /// PRR-061). A Spring-format entry is removed by the truncate that follows.
    pub fn delete_initial_state(&mut self) -> Result<(), ShipStoreError> {
        let dir = self.dir().to_path_buf();
        initial_state::remove_manifest(&dir)?;
        if let Some(path) = self
            .initial_state
            .take()
            .and_then(|state| state.sidecar_path)
        {
            initial_state::remove_sidecar_file(&path);
        }
        Ok(())
    }

    /// Opens the initial-state sidecar of `block_num` for streaming when `mask` requests its
    /// `deltas` (PRR-061). `None` for any other block, format or mask.
    #[must_use]
    pub fn initial_state_source(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Option<ShipInitialState> {
        if !mask.deltas {
            return None;
        }
        self.sidecar_at(block_num).cloned()
    }

    /// With an initial-state sidecar and no stored record yet, the next record must be its
    /// successor and link to it (Spring "missed a fork change"); no record may land at or
    /// below the initial-state block, whose `chain_state_history` entry a rewrite would drop.
    fn check_initial_state_link(&self, record: &ShipBlockRecord) -> Result<(), ShipStoreError> {
        let Some(state) = self.initial_state.as_ref() else {
            return Ok(());
        };
        if record.block_num <= state.block_num {
            return Err(ShipStoreError::WouldRemoveInitialState {
                requested: record.block_num,
                initial_state_block: state.block_num,
            });
        }
        if state.location != ShipInitialStateLocation::Sidecar
            || self.backend().last_block_num().is_some()
        {
            return Ok(());
        }
        let expected = state.block_num.saturating_add(1);
        if record.block_num != expected {
            return Err(ShipStoreError::NonContiguous {
                expected,
                actual: record.block_num,
            });
        }
        if let Some(prev) = record.prev_block_id
            && prev != state.block_id
        {
            return Err(ShipStoreError::ForkMismatch {
                block_num: record.block_num,
                expected: state.block_id,
                actual: prev,
            });
        }
        Ok(())
    }

    /// Validates the manifest on open: a sidecar must exist with its recorded length and sit
    /// below every stored record unless superseded by native-v2 history from genesis.
    /// A Spring-format marker must name the catalog's entry, and a
    /// pending one whose entry was written completely is completed. Unreferenced sidecars and
    /// temp files are removed.
    fn load_initial_state(&mut self) -> Result<(), ShipStoreError> {
        let dir = self.dir().to_path_buf();
        let Some((mut state, manifest_chain_id)) =
            initial_state::read_manifest_with_chain_id(&dir)?
        else {
            initial_state::cleanup_orphans(&dir, None);
            return Ok(());
        };
        if let (Some(recorded), Some(expected)) = (manifest_chain_id, self.chain_id)
            && recorded != expected
        {
            return Err(ShipStoreError::Corrupt(format!(
                "the SHiP initial full-state entry at {} belongs to chain {recorded}, not {expected} (pass --delete-state-history to rebuild the history)",
                dir.display()
            )));
        }
        match state.location {
            ShipInitialStateLocation::Sidecar => {
                if matches!(self.backend, ShipBackend::Spring(_)) {
                    return Err(ShipStoreError::Corrupt(format!(
                        "the Spring-format SHiP directory {} holds an initial-state sidecar manifest",
                        dir.display()
                    )));
                }
                initial_state::verify_sidecar_file(&state)?;
                if let Some(first) = self.backend().first_block_num()
                    && first <= state.block_num
                {
                    // Replacing the first native-v2 stride can extend history back to
                    // genesis. Serve the regular delta at the old checkpoint, never
                    // the full-state sidecar. Leave both files intact for rollback.
                    if let ShipBackend::NativeV2(native) = &self.backend
                        && native.genesis_deltas_cover(&state)?
                    {
                        tracing::info!(
                            block_num = state.block_num,
                            "SHiP history from genesis supersedes the initial full-state sidecar"
                        );
                        return Ok(());
                    }
                    return Err(ShipStoreError::Corrupt(format!(
                        "the SHiP history at {} holds block {first}, at or below its initial full-state entry at block {}",
                        dir.display(),
                        state.block_num
                    )));
                }
                initial_state::cleanup_orphans(&dir, state.sidecar_path.as_deref());
                self.initial_state = Some(state);
                self.evict_initial_state_if_expired();
            }
            ShipInitialStateLocation::ChainStateHistory => {
                initial_state::cleanup_orphans(&dir, None);
                let ShipBackend::Spring(b) = &self.backend else {
                    return Err(ShipStoreError::Corrupt(format!(
                        "the {:?} SHiP directory {} holds a Spring chain_state initial-state manifest",
                        self.format(),
                        dir.display()
                    )));
                };
                let Some(cat) = b.inner_ref()?.catalog(SpringShipStream::ChainStateHistory) else {
                    // chain_state_history is disabled, so its log is not open: keep the marker
                    // so the entry is verified and protected again once it is re-enabled.
                    tracing::info!(
                        block_num = state.block_num,
                        "chain_state_history is disabled; keeping the SHiP initial full-state marker for when it is enabled again"
                    );
                    return Ok(());
                };
                let stored = cat.get_block_id(state.block_num)?;
                if stored != Some(state.block_id) {
                    tracing::info!(
                        block_num = state.block_num,
                        "the Spring chain_state_history catalog no longer holds the initial full-state entry; dropping its marker"
                    );
                    initial_state::remove_manifest(&dir)?;
                    return Ok(());
                }
                if !state.complete {
                    state.complete = true;
                    initial_state::write_manifest(&dir, &state, self.chain_id)?;
                }
                self.initial_state = Some(state);
                self.evict_initial_state_if_expired();
            }
        }
        Ok(())
    }

    /// Drops the initial-state entry once retention has moved past it (Spring prunes it like
    /// any other entry). A sidecar a reader still holds is unlinked by the next open.
    fn evict_initial_state_if_expired(&mut self) {
        let Some(state) = self.initial_state.as_ref() else {
            return;
        };
        let expired = match state.location {
            ShipInitialStateLocation::Sidecar => {
                let begin = self.backend().begin_block();
                begin > state.block_num.saturating_add(1)
            }
            ShipInitialStateLocation::ChainStateHistory => {
                let (begin, end) = self.backend().delta_block_range();
                begin == 0 || end <= begin || begin > state.block_num
            }
        };
        if !expired {
            return;
        }
        let block_num = state.block_num;
        let sidecar_path = state.sidecar_path.clone();
        let dir = self.dir().to_path_buf();
        if let Err(err) = initial_state::remove_manifest(&dir) {
            tracing::warn!(
                block_num,
                error = %err,
                "failed removing the expired SHiP initial-state manifest"
            );
            return;
        }
        self.initial_state = None;
        if let Some(path) = sidecar_path {
            initial_state::remove_sidecar_file(&path);
        }
        tracing::info!(
            block_num,
            "SHiP retention moved past the initial full-state chain_state entry; removed it"
        );
    }
}

/// A crash while streaming a Spring-format initial state (PRR-061) leaves a pending manifest
/// and a torn first entry in the active `chain_state_history` log. The catalog was empty
/// before that write, so its active log and index are cut back to empty before the catalog
/// opens (crash recovery would otherwise refuse the large torn entry), and the startup writes
/// the entry again. A sealed `chain_state_history` segment means the entry was complete
/// (stride rotation runs only after a whole entry); the open then completes the manifest.
fn discard_pending_spring_initial_state(
    dir: &Path,
    options: &ShipDiskStoreOptions,
) -> Result<(), ShipStoreError> {
    let Some(state) = initial_state::read_manifest(dir)? else {
        return Ok(());
    };
    if state.location != ShipInitialStateLocation::ChainStateHistory || state.complete {
        return Ok(());
    }
    // The truncation is destructive, so it runs only while this process holds the exclusive
    // `.antelope.lock`: a second opener of a directory whose writer is still streaming the
    // entry must fail with the lock error and leave the live log, index and manifest alone.
    // The guard drops at return, before the Spring backend acquires the same lock to open.
    let _lock = crate::segment_catalog::DirLock::acquire(dir).map_err(|err| match err {
        crate::segment_catalog::SegmentCatalogError::Io(io) => ShipStoreError::Io(io),
        other => ShipStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            format!("SHiP directory lock already held: {other}"),
        )),
    })?;
    // Re-read under the lock: the previous holder may have completed the entry meanwhile.
    match initial_state::read_manifest(dir)? {
        Some(current)
            if current.location == ShipInitialStateLocation::ChainStateHistory
                && !current.complete => {}
        _ => return Ok(()),
    }
    let stream = SpringShipStream::ChainStateHistory;
    // The retained dir is relative to the SHiP dir (empty when segments rotate in place), as
    // in the catalog itself; never resolve it against the process working directory.
    let retained = resolve_subdir(
        dir,
        &resolve_spring_retained_dir_opt(dir, options.retained_dir.as_deref()),
    );
    let sealed = fs::read_dir(&retained).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| parse_segment_filename(stream.name(), n, "log").is_some())
        })
    });
    if sealed {
        return Ok(());
    }
    for name in [stream.active_log_filename(), stream.active_index_filename()] {
        let path = dir.join(name);
        if path.is_file() {
            let file = OpenOptions::new().write(true).open(&path)?;
            file.set_len(0)?;
            file.sync_all()?;
        }
    }
    initial_state::remove_manifest(dir)?;
    tracing::warn!(
        block_num = state.block_num,
        dir = %dir.display(),
        "discarded an interrupted SHiP initial full-state chain_state entry; startup writes it again"
    );
    Ok(())
}

// ============================================================================
// Multi-Format Detection, Path, Manifest & Range Helpers
// ============================================================================

pub(crate) fn detect_ship_storage_format_with_retained(
    dir: &Path,
    retained_dir_hint: Option<&Path>,
) -> Result<Option<ShipStorageFormat>, ShipStoreError> {
    if !dir.exists() {
        return Ok(None);
    }

    let has_hybrid = dir.join(HYBRID_CUTOFF_FILENAME).is_file();
    let has_v1 = dir.join(SHIP_LOG_FILENAME).is_file() || dir.join(SHIP_INDEX_FILENAME).is_file();

    let mut search_dirs = vec![dir.to_path_buf()];
    if let Some(hint) = retained_dir_hint {
        let resolved = resolve_subdir(dir, hint);
        if !search_dirs.contains(&resolved) {
            search_dirs.push(resolved);
        }
    }
    let default_retained = dir.join(DEFAULT_SPRING_RETAINED_DIR);
    if !search_dirs.contains(&default_retained) {
        search_dirs.push(default_retained);
    }

    let mut has_v2 = dir.join("ship_active.zseg").is_file()
        || dir.join("ship_active.zidx").is_file()
        || dir.join("ship_tip.wal").is_file();

    let mut has_spring = [
        SpringShipStream::TraceHistory,
        SpringShipStream::ChainStateHistory,
        SpringShipStream::FinalityDataHistory,
    ]
    .into_iter()
    .any(|stream| dir.join(stream.active_log_filename()).is_file());

    for scan_dir in &search_dirs {
        let Ok(entries) = fs::read_dir(scan_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !has_v2
                && (parse_segment_filename(SegmentKind::Ship.prefix(), name, "zseg").is_some()
                    || (name.ends_with(".zseg") && file_starts_with_magic(&path, &SHIP_ZSEG_MAGIC)))
            {
                has_v2 = true;
            }
            if !has_spring {
                for stream in [
                    SpringShipStream::TraceHistory,
                    SpringShipStream::ChainStateHistory,
                    SpringShipStream::FinalityDataHistory,
                ] {
                    if parse_segment_filename(stream.name(), name, "log").is_some() {
                        has_spring = true;
                        break;
                    }
                }
            }
        }
    }

    if has_hybrid {
        if has_v1 || has_spring {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP directory {} mixes {HYBRID_CUTOFF_FILENAME} with incompatible NativeV1/Spring files",
                dir.display()
            )));
        }
        return Ok(Some(ShipStorageFormat::Hybrid));
    }

    let mut found = Vec::with_capacity(3);
    if has_v2 {
        found.push(ShipStorageFormat::NativeV2);
    }
    if has_spring {
        found.push(ShipStorageFormat::Spring);
    }
    if has_v1 {
        found.push(ShipStorageFormat::NativeV1);
    }
    match found.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        many => Err(ShipStoreError::Corrupt(format!(
            "SHiP directory {} contains conflicting storage format files: {many:?}",
            dir.display()
        ))),
    }
}

fn file_starts_with_magic(path: &Path, expected: &[u8; 8]) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == expected
}

fn resolve_subdir(base_dir: &Path, sub: &Path) -> PathBuf {
    if sub.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else if sub.is_absolute() {
        sub.to_path_buf()
    } else {
        base_dir.join(sub)
    }
}

fn has_rotated_v2_segments_in_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path().is_file()
            && e.file_name()
                .to_str()
                .is_some_and(|n| parse_segment_filename("ship", n, "zseg").is_some())
    })
}

fn has_rotated_spring_segments_in_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path().is_file()
            && e.file_name().to_str().is_some_and(|n| {
                [
                    SpringShipStream::TraceHistory,
                    SpringShipStream::ChainStateHistory,
                    SpringShipStream::FinalityDataHistory,
                ]
                .into_iter()
                .any(|s| parse_segment_filename(s.name(), n, "log").is_some())
            })
    })
}

fn resolve_v2_retained_dir_opt(dir: &Path, configured: Option<&Path>) -> PathBuf {
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    if has_rotated_v2_segments_in_dir(dir)
        && !has_rotated_v2_segments_in_dir(&dir.join(DEFAULT_SPRING_RETAINED_DIR))
    {
        PathBuf::new()
    } else {
        PathBuf::from(DEFAULT_SPRING_RETAINED_DIR)
    }
}

fn resolve_spring_retained_dir_opt(dir: &Path, configured: Option<&Path>) -> PathBuf {
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    if has_rotated_spring_segments_in_dir(dir)
        && !has_rotated_spring_segments_in_dir(&dir.join(DEFAULT_SPRING_RETAINED_DIR))
    {
        PathBuf::new()
    } else {
        PathBuf::from(DEFAULT_SPRING_RETAINED_DIR)
    }
}

fn probe_zstd_frame_blocks(dir: &Path, retained_dir: &Path) -> Option<u32> {
    let active_path = dir.join("ship_active.zseg");
    if let Some(fb) = probe_zseg_header_frame_blocks(&active_path) {
        return Some(fb);
    }
    let Ok(entries) = fs::read_dir(retained_dir) else {
        return None;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if parse_segment_filename(SegmentKind::Ship.prefix(), name, "zseg").is_some()
            && let Ok(summary) = verify_sealed_segment(&path)
            && summary.kind == SegmentKind::Ship
        {
            return Some(summary.frame_blocks);
        }
    }
    None
}

fn probe_zseg_header_frame_blocks(path: &Path) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; ZSEG_FILE_HEADER_BYTES];
    f.read_exact(&mut hdr).ok()?;
    if hdr[0..8] != SHIP_ZSEG_MAGIC {
        return None;
    }
    let stored_crc = u32::from_le_bytes(hdr[28..32].try_into().ok()?);
    if crc32_ieee(&hdr[0..28]) != stored_crc {
        return None;
    }
    let fb = u32::from_le_bytes(hdr[20..24].try_into().ok()?);
    if fb > 0 && fb <= MAX_FRAME_BLOCKS && fb.is_power_of_two() {
        Some(fb)
    } else {
        None
    }
}

/// Options for [`repair_ship_store`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipRepairOptions {
    /// SHiP history directory to repair (the node's `ship_dir`).
    pub dir: PathBuf,
    /// Expected on-disk format ([`ShipStorageFormat::Auto`] accepts whatever is found).
    pub format: ShipStorageFormat,
    /// Retained-segment directory, if the node is configured with one.
    pub retained_dir: Option<PathBuf>,
    /// Segment rotation stride the node is configured with.
    pub stride: u32,
    /// Directory for copies of the original files (default: sibling
    /// `<dir>-repair-<unix_ms>`; must not exist yet).
    pub backup_dir: Option<PathBuf>,
}

/// Outcome of [`repair_ship_store`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShipRepairReport {
    /// On-disk format that was repaired.
    pub format: String,
    /// Repaired SHiP directory.
    pub dir: PathBuf,
    /// Directory holding the copies of the original active files.
    pub backup_dir: PathBuf,
    /// Copies written before the repair.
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

/// Explicit offline repair for a SHiP history directory that failed to open because of
/// corruption deeper than a torn tail.
///
/// Holding the directory's `.antelope.lock` while copying (so it refuses to run against a node
/// that holds the lock), it first copies the active files (`ship_history.log`/`.index` for
/// `NativeV1`, `ship_active.zseg`/`.zidx` and `ship_tip.wal` for `NativeV2` and the writable
/// side of `Hybrid`, `<stream>.log`/`.index` for `Spring`) into a fresh backup directory and
/// makes the copies durable. Only then does it reopen the store with
/// [`TailRecoveryMode::Repair`], which truncates the active files at the first unreadable
/// record (the `NativeV1` log is fully CRC-verified, skipping the index-anchored open) and
/// rebuilds their indexes. Sealed or rotated segments, and the read-only Spring side of
/// `Hybrid`, are never truncated.
pub fn repair_ship_store(opts: &ShipRepairOptions) -> Result<ShipRepairReport, ShipStoreError> {
    let dir = opts.dir.as_path();
    if !dir.is_dir() {
        return Err(ShipStoreError::InvalidConfig(format!(
            "SHiP directory '{}' does not exist",
            dir.display()
        )));
    }
    let detected = detect_ship_storage_format_with_retained(dir, opts.retained_dir.as_deref())?
        .ok_or_else(|| {
            ShipStoreError::InvalidConfig(format!("no SHiP history found in '{}'", dir.display()))
        })?;
    if opts.format != ShipStorageFormat::Auto && opts.format != detected {
        return Err(ShipStoreError::FormatMismatch {
            configured: opts.format,
            detected,
        });
    }
    // Fail closed on a corrupt `ship_identity.bin` before creating any backup or mutating files.
    let _ = ShipDiskStore::read_persisted_identity(dir)?;

    let mut streams = ShipStreamMask::ALL;
    let candidates: Vec<String> = match detected {
        ShipStorageFormat::NativeV1 => {
            vec![SHIP_LOG_FILENAME.to_owned(), SHIP_INDEX_FILENAME.to_owned()]
        }
        ShipStorageFormat::NativeV2 | ShipStorageFormat::Hybrid => vec![
            "ship_active.zseg".to_owned(),
            "ship_active.zidx".to_owned(),
            "ship_tip.wal".to_owned(),
        ],
        ShipStorageFormat::Spring => {
            // Open only the catalogs present on disk, so the repair never creates new ones.
            let retained = resolve_spring_retained_dir_opt(dir, opts.retained_dir.as_deref());
            let retained = if retained.is_absolute() {
                retained
            } else {
                dir.join(retained)
            };
            let present =
                |stream| crate::ship_store_spring::stream_exists_on_disk(dir, &retained, stream);
            streams = ShipStreamMask {
                raw_block: false,
                traces: present(SpringShipStream::TraceHistory)?,
                deltas: present(SpringShipStream::ChainStateHistory)?,
                finality_data: present(SpringShipStream::FinalityDataHistory)?,
            };
            [
                SpringShipStream::TraceHistory,
                SpringShipStream::ChainStateHistory,
                SpringShipStream::FinalityDataHistory,
            ]
            .into_iter()
            .flat_map(|s| [s.active_log_filename(), s.active_index_filename()])
            .collect()
        }
        ShipStorageFormat::Auto => unreachable!("detection never returns Auto"),
    };

    let backup_dir = match &opts.backup_dir {
        Some(p) => p.clone(),
        None => default_ship_repair_backup_dir(dir)?,
    };
    if backup_dir.exists() {
        return Err(ShipStoreError::InvalidConfig(format!(
            "repair backup directory '{}' already exists",
            backup_dir.display()
        )));
    }

    // Back up under the directory lock so a running node cannot change the files mid-copy.
    let mut backed_up_files = Vec::new();
    let mut original_bytes = 0u64;
    {
        let _lock = crate::segment_catalog::DirLock::acquire(dir).map_err(|err| {
            ShipStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                err.to_string(),
            ))
        })?;
        fs::create_dir_all(&backup_dir)?;
        for name in &candidates {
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
        crate::segment_catalog::sync_dir(&backup_dir)?;
        if let Some(parent) = backup_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::segment_catalog::sync_dir(parent)?;
        }
    }
    tracing::warn!(
        dir = %dir.display(),
        backup_dir = %backup_dir.display(),
        files = backed_up_files.len(),
        bytes = original_bytes,
        "SHiP repair: copied the original active files to the backup directory"
    );

    let options = ShipDiskStoreOptions {
        format: ShipStorageFormat::Auto,
        retained_dir: opts.retained_dir.clone(),
        stride: opts.stride,
        streams,
        tail_recovery: TailRecoveryMode::Repair,
        ..ShipDiskStoreOptions::default()
    };
    let store = ShipDiskStore::open_with_options(dir, options)?;
    store.sync_all()?;
    let stats = store.stats();
    let report = ShipRepairReport {
        format: format!("{detected:?}"),
        dir: dir.to_path_buf(),
        backup_dir,
        backed_up_files,
        first_block_num: store.first_block_num(),
        last_block_num: store.last_block_num(),
        block_count: store.block_count(),
        truncated_bytes: stats.truncated_tail_bytes,
    };
    tracing::warn!(
        dir = %report.dir.display(),
        first_block_num = ?report.first_block_num,
        last_block_num = ?report.last_block_num,
        block_count = report.block_count,
        truncated_bytes = report.truncated_bytes,
        "SHiP repair finished"
    );
    Ok(report)
}

fn default_ship_repair_backup_dir(dir: &Path) -> Result<PathBuf, ShipStoreError> {
    let base = if dir.file_name().is_some() {
        dir.to_path_buf()
    } else {
        fs::canonicalize(dir)?
    };
    let name = base
        .file_name()
        .map_or_else(|| "ship".to_owned(), |n| n.to_string_lossy().into_owned());
    let parent = base.parent().unwrap_or_else(|| Path::new(""));
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    Ok(parent.join(format!("{name}-repair-{unix_ms}")))
}

fn build_zstd_ship_config(options: &ShipDiskStoreOptions) -> ZstdSegmentConfig {
    let mut cfg = ZstdSegmentConfig::ship_default();
    cfg.retained_dir = options
        .retained_dir
        .clone()
        .or_else(|| Some(PathBuf::from(DEFAULT_SPRING_RETAINED_DIR)));
    cfg.archive_dir = options.archive_dir.clone();
    cfg.stride = options.stride;
    cfg.max_retained_files = options.max_retained_files.map(|n| n as usize);
    cfg.retain_blocks = options.retain_blocks.filter(|&n| n > 0);
    cfg.frame_blocks = options.frame_blocks;
    cfg.compression_level = options.zstd_level;
    cfg.enabled_streams = options.streams.to_zstd_mask();
    // Always leave inner `sync_on_append = true` so the per-call `sync` argument controls
    // durability faithfully for both `append_with_sync(..., true)` and `append_with_sync(..., false)`.
    cfg.sync_on_append = true;
    cfg.chunk_sync = options.chunk_sync;
    cfg.tail_recovery = options.tail_recovery;
    cfg.page_cache = options.page_cache;
    cfg
}

fn build_spring_ship_config(options: &ShipDiskStoreOptions) -> SpringShipStoreConfig {
    let retained_dir = options
        .retained_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SPRING_RETAINED_DIR));
    SpringShipStoreConfig {
        catalog: SpringShipCatalogConfig {
            retained_dir,
            archive_dir: options.archive_dir.clone(),
            stride: options.stride,
            max_retained_files: options.max_retained_files.map(|n| n as usize),
            retain_blocks: options.retain_blocks.filter(|&n| n > 0),
            compression_level: options.zlib_level as u8,
            sync_on_append: options.sync_on_append,
            tail_recovery: options.tail_recovery,
            max_inline_payload_bytes: options.max_inline_payload_bytes,
            page_cache: options.page_cache,
            ..SpringShipCatalogConfig::default()
        },
        store_traces: options.streams.traces,
        store_deltas: options.streams.deltas,
        store_finality_data: options.streams.finality_data,
    }
}

fn scan_sealed_zidx_bytes(retained_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(retained_dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if parse_segment_filename(SegmentKind::Ship.prefix(), name, "zidx").is_some()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn normalize_dir_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    normalize_dir_path(a) == normalize_dir_path(b)
}

fn cleanup_stale_hybrid_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with(".tmp.hybrid_cutoff.")
            && name.ends_with(".tmp")
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_hybrid_manifest_atomic(
    dir: &Path,
    manifest: &HybridCutoffManifest,
) -> Result<(), ShipStoreError> {
    let body = toml::to_string_pretty(manifest).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "failed serializing {HYBRID_CUTOFF_FILENAME}: {err}"
        ))
    })?;
    let seq = HYBRID_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!(".tmp.hybrid_cutoff.{pid}.{seq}.tmp"));
    let dst_path = dir.join(HYBRID_CUTOFF_FILENAME);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &dst_path)?;
    #[cfg(unix)]
    sync_dir(dir)?;
    Ok(())
}

fn read_ship_identity_file(dir: &Path) -> Result<Option<PersistedIdentity>, ShipStoreError> {
    let path = dir.join(SHIP_IDENTITY_FILENAME);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ShipStoreError::Io(err)),
    };
    let max_read = (MAX_PERSISTED_IDENTITY_ENCODED_BYTES + 1) as u64;
    let mut buf = Vec::with_capacity(MAX_PERSISTED_IDENTITY_ENCODED_BYTES.min(512));
    file.take(max_read).read_to_end(&mut buf)?;
    PersistedIdentity::decode_exact(&buf)
        .map(Some)
        .map_err(|err| {
            ShipStoreError::Corrupt(format!(
                "corrupt SHiP identity sidecar {}: {err}",
                path.display()
            ))
        })
}

/// Reads `hybrid_cutoff.toml` chain_id strictly read-only.
///
/// Returns:
/// - `Ok(None)` when `hybrid_cutoff.toml` is absent,
/// - `Ok(Some(None))` when present with an empty `chain_id` field,
/// - `Ok(Some(Some(cid)))` when present with a parsed `chain_id`.
fn read_hybrid_cutoff_chain_id(dir: &Path) -> Result<Option<Option<Checksum256>>, ShipStoreError> {
    let manifest_path = dir.join(HYBRID_CUTOFF_FILENAME);
    let raw = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ShipStoreError::Io(err)),
    };
    let manifest: HybridCutoffManifest = toml::from_str(&raw).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;
    if manifest.version != HYBRID_CUTOFF_MANIFEST_VERSION {
        return Err(ShipStoreError::Corrupt(format!(
            "unsupported {} version {} (expected {HYBRID_CUTOFF_MANIFEST_VERSION})",
            manifest_path.display(),
            manifest.version
        )));
    }
    let trimmed = manifest.chain_id.trim();
    if trimmed.is_empty() {
        return Ok(Some(None));
    }
    let cid = Checksum256::from_str(trimmed).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "invalid chain_id in {}: {err}",
            manifest_path.display()
        ))
    })?;
    Ok(Some(Some(cid)))
}

fn inspect_existing_ship_chain_id(
    dir: &Path,
    skip_initial_state_manifest: bool,
) -> Result<Option<Checksum256>, ShipStoreError> {
    if !dir.exists() {
        return Ok(None);
    }
    let mut found: Option<Checksum256> = None;
    if let Some(id) = read_ship_identity_file(dir)? {
        found = Some(id.chain_id);
    }
    if let Some(Some(cid)) = read_hybrid_cutoff_chain_id(dir)?
        && !cid.is_zero()
    {
        if let Some(prev) = found
            && prev != cid
        {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP directory {} has conflicting chain_id values ({prev} vs {} {cid})",
                dir.display(),
                HYBRID_CUTOFF_FILENAME
            )));
        }
        found = Some(cid);
    }
    if !skip_initial_state_manifest
        && let Some((_, Some(cid))) = initial_state::read_manifest_with_chain_id(dir)?
        && !cid.is_zero()
    {
        if let Some(prev) = found
            && prev != cid
        {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP directory {} has conflicting chain_id values ({prev} vs {} {cid})",
                dir.display(),
                initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME
            )));
        }
        found = Some(cid);
    }
    Ok(found)
}

fn verify_ship_identity_read_only_inner(
    dir: &Path,
    expected: &PersistedIdentity,
    retained_dir_hint: Option<&Path>,
    skip_initial_state_manifest: bool,
) -> Result<ShipIdentityCheckOutcome, ShipStoreError> {
    expected.validate().map_err(|e| {
        ShipStoreError::InvalidConfig(format!("invalid expected SHiP identity: {e}"))
    })?;

    if !dir.exists() {
        return Ok(ShipIdentityCheckOutcome::UnstampedEmpty);
    }

    let persisted = read_ship_identity_file(dir)?;
    let hybrid_cid = read_hybrid_cutoff_chain_id(dir)?;
    let init_manifest = if skip_initial_state_manifest {
        None
    } else {
        initial_state::read_manifest_with_chain_id(dir)?
    };

    if let Some(found) = persisted {
        if let Some(mismatch) = expected.describe_mismatch(&found) {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP store persisted identity mismatch at {}: {mismatch} (found: {found}; expected: {expected})",
                dir.display()
            )));
        }
        if let Some(Some(cid)) = hybrid_cid
            && !cid.is_zero()
            && cid != expected.chain_id
        {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP store at {} ({}) belongs to chain_id {cid}, contradicting expected chain_id {}",
                dir.display(),
                HYBRID_CUTOFF_FILENAME,
                expected.chain_id
            )));
        }
        if let Some((_, Some(cid))) = init_manifest
            && !cid.is_zero()
            && cid != expected.chain_id
        {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP store at {} ({}) belongs to chain_id {cid}, contradicting expected chain_id {}",
                dir.display(),
                initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME,
                expected.chain_id
            )));
        }
        return Ok(ShipIdentityCheckOutcome::Matched);
    }

    let detected = detect_ship_storage_format_with_retained(dir, retained_dir_hint)?;
    let has_existing_artifacts = detected.is_some() || init_manifest.is_some();
    if !has_existing_artifacts {
        return Ok(ShipIdentityCheckOutcome::UnstampedEmpty);
    }

    // Existing non-empty unstamped SHiP store (`beta.2`): strictly Spring-only migration.
    if !expected.is_builtin_spring() {
        return Err(ShipStoreError::Corrupt(format!(
            "refusing to migrate unstamped non-empty SHiP store at {} for non-Spring identity ({expected}): only built-in Spring may migrate unstamped SHiP archives",
            dir.display()
        )));
    }

    if let Some(cid_opt) = hybrid_cid {
        match cid_opt {
            None => {
                return Err(ShipStoreError::Corrupt(format!(
                    "refusing to migrate unstamped Hybrid SHiP store at {}: {} is missing a non-zero chain_id",
                    dir.display(),
                    HYBRID_CUTOFF_FILENAME
                )));
            }
            Some(cid) if cid.is_zero() => {
                return Err(ShipStoreError::Corrupt(format!(
                    "refusing to migrate unstamped Hybrid SHiP store at {}: {} has all-zero chain_id",
                    dir.display(),
                    HYBRID_CUTOFF_FILENAME
                )));
            }
            Some(cid) if cid != expected.chain_id => {
                return Err(ShipStoreError::Corrupt(format!(
                    "unstamped Hybrid SHiP store at {} belongs to chain_id {cid}, refusing to open against expected chain_id {}",
                    dir.display(),
                    expected.chain_id
                )));
            }
            Some(_) => {}
        }
    }

    if let Some((_, Some(cid))) = init_manifest {
        if cid.is_zero() {
            return Err(ShipStoreError::Corrupt(format!(
                "refusing to migrate unstamped SHiP store at {}: {} has all-zero chain_id",
                dir.display(),
                initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME
            )));
        }
        if cid != expected.chain_id {
            return Err(ShipStoreError::Corrupt(format!(
                "unstamped SHiP store at {} ({}) belongs to chain_id {cid}, refusing to open against expected chain_id {}",
                dir.display(),
                initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME,
                expected.chain_id
            )));
        }
    }

    Ok(ShipIdentityCheckOutcome::UnstampedSpringMigratable)
}

fn cleanup_stale_identity_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with(SHIP_IDENTITY_TMP_PREFIX)
            && name.ends_with(".tmp")
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_ship_identity_atomic(
    dir: &Path,
    identity: &PersistedIdentity,
) -> Result<(), ShipStoreError> {
    let encoded = identity.encode().map_err(|err| {
        ShipStoreError::InvalidConfig(format!("invalid SHiP persisted identity: {err}"))
    })?;
    let seq = IDENTITY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!("{SHIP_IDENTITY_TMP_PREFIX}{pid}.{seq}.tmp"));
    let dst_path = dir.join(SHIP_IDENTITY_FILENAME);
    let write_res = (|| -> Result<(), ShipStoreError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &dst_path)?;
        #[cfg(unix)]
        sync_dir(dir)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

const fn clamp_half_open_range(range: (u32, u32), min_begin: u32, max_end: u32) -> (u32, u32) {
    let (b, e) = range;
    if b == 0 || e <= b || max_end <= min_begin {
        return (0, 0);
    }
    let nb = if b > min_begin { b } else { min_begin };
    let ne = if e < max_end { e } else { max_end };
    if ne <= nb { (0, 0) } else { (nb, ne) }
}

const fn merge_half_open_ranges(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
    match (a.0 > 0 && a.1 > a.0, b.0 > 0 && b.1 > b.0) {
        (false, false) => (0, 0),
        (true, false) => a,
        (false, true) => b,
        (true, true) => {
            let begin = if a.0 < b.0 { a.0 } else { b.0 };
            let end = if a.1 > b.1 { a.1 } else { b.1 };
            (begin, end)
        }
    }
}

const fn compute_begin_block(
    first_block_num: u32,
    block_count: u64,
    retain_blocks: Option<u32>,
) -> u32 {
    if block_count == 0 {
        return 0;
    }
    let last = first_block_num.saturating_add((block_count - 1) as u32);
    match retain_blocks {
        Some(retain) if retain > 0 => {
            let window_start = last.saturating_sub(retain - 1);
            if window_start > first_block_num {
                window_start
            } else {
                first_block_num
            }
        }
        _ => first_block_num,
    }
}

const fn range_to_half_open(range: Option<(u32, u32)>) -> (u32, u32) {
    match range {
        Some((begin, last_incl)) => (begin, last_incl.saturating_add(1)),
        None => (0, 0),
    }
}

fn compute_ranges_from_entries(
    entries: &[ShipIndexEntry],
    first_block_num: u32,
    retain_blocks: Option<u32>,
) -> StreamRanges {
    if entries.is_empty() {
        return StreamRanges::default();
    }
    let begin = compute_begin_block(first_block_num, entries.len() as u64, retain_blocks);
    let start_idx = (begin - first_block_num) as usize;

    let find = |flag: u32| -> Option<(u32, u32)> {
        let slice = &entries[start_idx..];
        let first_rel = slice.iter().position(|e| e.has_flag(flag))?;
        let last_rel = slice.iter().rposition(|e| e.has_flag(flag))?;
        Some((begin + first_rel as u32, begin + last_rel as u32))
    };

    StreamRanges {
        raw_block: find(FLAG_HAS_RAW_BLOCK),
        trace: find(FLAG_HAS_TRACES),
        delta: find(FLAG_HAS_DELTAS),
        finality: find(FLAG_HAS_FINALITY_DATA),
    }
}

fn write_log_header(file: &mut File, first_block_num: u32) -> Result<(), ShipStoreError> {
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&SHIP_LOG_MAGIC);
    hdr[8..12].copy_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
    hdr[12..16].copy_from_slice(&first_block_num.to_le_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&hdr)?;
    file.sync_all()?;
    Ok(())
}

fn open_rw_file(path: &Path) -> Result<File, ShipStoreError> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?)
}

fn cleanup_compact_tmp_files(dir: &Path) -> Result<(), ShipStoreError> {
    remove_files_if_exist(
        dir,
        &[
            SHIP_LOG_COMPACT_TMP_FILENAME,
            SHIP_INDEX_COMPACT_TMP_FILENAME,
        ],
    )
}

/// Removes the background compactor's staging files (PRR-081).
fn cleanup_bg_compact_tmp_files(dir: &Path) -> Result<(), ShipStoreError> {
    remove_files_if_exist(
        dir,
        &[
            SHIP_LOG_BG_COMPACT_TMP_FILENAME,
            SHIP_INDEX_BG_COMPACT_TMP_FILENAME,
        ],
    )
}

fn remove_files_if_exist(dir: &Path, names: &[&str]) -> Result<(), ShipStoreError> {
    for name in names {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ShipStoreError::Io(err)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), ShipStoreError> {
    let dir_file = File::open(dir)?;
    dir_file.sync_all()?;
    Ok(())
}

const fn default_compaction_slack(window: u32) -> u64 {
    let quarter = (window / 4) as u64;
    if quarter > DEFAULT_COMPACTION_MIN_SLACK_BLOCKS {
        quarter
    } else {
        DEFAULT_COMPACTION_MIN_SLACK_BLOCKS
    }
}

fn zlib_compress_parts(
    raw_block: Option<&[u8]>,
    traces: Option<&[u8]>,
    deltas: Option<&[u8]>,
    finality_data: Option<&[u8]>,
) -> Result<Vec<u8>, ShipStoreError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    if let Some(b) = raw_block {
        encoder.write_all(b)?;
    }
    if let Some(b) = traces {
        encoder.write_all(b)?;
    }
    if let Some(b) = deltas {
        encoder.write_all(b)?;
    }
    if let Some(b) = finality_data {
        encoder.write_all(b)?;
    }
    Ok(encoder.finish()?)
}

fn zlib_decompress_exact(
    compressed: &[u8],
    expected_len: usize,
    block_num: u32,
) -> Result<Vec<u8>, ShipStoreError> {
    if expected_len > MAX_SHIP_RECORD_PAYLOAD_BYTES {
        return Err(ShipStoreError::Corrupt(format!(
            "decompressed payload length {expected_len} exceeds ceiling at block {block_num}"
        )));
    }
    let decoder = ZlibDecoder::new(compressed);
    let limit = u64::try_from(expected_len)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            ShipStoreError::Corrupt(format!(
                "decompressed payload limit overflow at block {block_num}"
            ))
        })?;
    let mut limited = decoder.take(limit);
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    limited.read_to_end(&mut out).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "zlib decompression failed at block {block_num}: {err}"
        ))
    })?;
    if out.len() > expected_len {
        return Err(ShipStoreError::Corrupt(format!(
            "zlib decompressed payload exceeded expected {expected_len} bytes at block {block_num}"
        )));
    }
    if out.len() != expected_len {
        return Err(ShipStoreError::Corrupt(format!(
            "zlib decompressed payload length mismatch at block {block_num}: expected {expected_len}, got {}",
            out.len()
        )));
    }
    let inner = limited.into_inner();
    if inner.total_in() != compressed.len() as u64 {
        return Err(ShipStoreError::Corrupt(format!(
            "trailing bytes after zlib stream at block {block_num}: consumed {} of {} bytes",
            inner.total_in(),
            compressed.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_id(num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn make_record(num: u32, salt: u8) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num: num,
            block_id: fake_id(num, salt),
            prev_block_id: (num > 1).then(|| fake_id(num - 1, salt)),
            raw_block: Some(format!("signed-block-{num}-{salt}").into_bytes()),
            traces: Some(format!("traces-{num}-{salt}").into_bytes()),
            deltas: Some(format!("deltas-{num}-{salt}").into_bytes()),
            finality_data: Some(format!("finality-{num}-{salt}").into_bytes()),
        }
    }

    #[test]
    fn ship_store_append_o1_lookup_and_reopen() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut store = ShipDiskStore::open(tmp.path()).expect("open fresh");
            assert_eq!(store.first_block_num(), None);
            assert_eq!(store.begin_block(), 0);
            assert_eq!(store.end_block(), 0);
            assert_eq!(store.trace_block_range(), (0, 0));

            for bn in 100u32..=105 {
                let rec = make_record(bn, 0x11);
                let lib = BlockPosition {
                    block_num: bn - 2,
                    block_id: fake_id(bn - 2, 0x11),
                };
                store.append_with_lib(&rec, lib).expect("append");
            }

            // Non-contiguous gap must be rejected cleanly.
            let gap_err = store.append(&make_record(107, 0x11));
            assert!(matches!(
                gap_err,
                Err(ShipStoreError::NonContiguous {
                    expected: 106,
                    actual: 107
                })
            ));

            assert_eq!(store.first_block_num(), Some(100));
            assert_eq!(store.last_block_num(), Some(105));
            assert_eq!(store.begin_block(), 100);
            assert_eq!(store.end_block(), 106);
            assert_eq!(store.trace_block_range(), (100, 106));
            assert_eq!(store.delta_block_range(), (100, 106));
            assert_eq!(store.finality_data_block_range(), (100, 106));
            assert_eq!(store.get_block_id(99).unwrap(), Some(fake_id(99, 0x11)));
            assert_eq!(store.get_block(103).unwrap(), Some(make_record(103, 0x11)));
        }

        let reopened = ShipDiskStore::open(tmp.path()).expect("reopen");
        assert_eq!(reopened.stats().truncated_tail_bytes, 0);
        assert!(!reopened.stats().index_rebuilt);
        assert_eq!(reopened.first_block_num(), Some(100));
        assert_eq!(reopened.last_block_num(), Some(105));
        assert_eq!(reopened.head().block_num, 105);
        assert_eq!(reopened.head().block_id, fake_id(105, 0x11));
        assert_eq!(reopened.last_irreversible().block_num, 103);
        assert_eq!(reopened.trace_block_range(), (100, 106));
        assert_eq!(reopened.delta_block_range(), (100, 106));
        assert_eq!(reopened.finality_data_block_range(), (100, 106));
        for bn in 100u32..=105 {
            assert_eq!(reopened.get_block(bn).unwrap(), Some(make_record(bn, 0x11)));
        }
    }

    #[test]
    fn ship_store_torn_tail_and_deleted_index_recovery() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut store = ShipDiskStore::open(tmp.path()).unwrap();
            for bn in 50u32..=54 {
                store
                    .append_with_lib(
                        &make_record(bn, 0x22),
                        BlockPosition {
                            block_num: bn - 1,
                            block_id: fake_id(bn - 1, 0x22),
                        },
                    )
                    .unwrap();
            }
        }

        // Append torn garbage bytes to log and completely delete the index file.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(tmp.path().join(SHIP_LOG_FILENAME))
                .unwrap();
            f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05])
                .unwrap();
            fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        }

        let reopened = ShipDiskStore::open(tmp.path()).expect("recover");
        let stats = reopened.stats();
        assert_eq!(stats.truncated_tail_bytes, 9);
        assert!(stats.index_rebuilt);
        assert_eq!(stats.total_block_count, 5);
        assert_eq!(reopened.head().block_num, 54);
        assert_eq!(reopened.last_irreversible().block_num, 53);
        for bn in 50u32..=54 {
            assert_eq!(reopened.get_block(bn).unwrap(), Some(make_record(bn, 0x22)));
        }
    }

    #[test]
    fn ship_store_fork_truncation_and_replacement() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut store = ShipDiskStore::open(tmp.path()).unwrap();
            for bn in 10u32..=15 {
                store
                    .append_with_lib(
                        &make_record(bn, 0x0A),
                        BlockPosition {
                            block_num: bn.min(12),
                            block_id: fake_id(bn.min(12), 0x0A),
                        },
                    )
                    .unwrap();
            }
            let removed = store.truncate_from(13).expect("truncate fork");
            assert_eq!(removed, 3);
            assert_eq!(store.last_block_num(), Some(12));
            assert_eq!(store.head().block_id, fake_id(12, 0x0A));
            assert!(store.get_block(13).unwrap().is_none());

            // Append winning fork blocks 13' and 14'.
            let mut b13 = make_record(13, 0x0B);
            b13.prev_block_id = Some(fake_id(12, 0x0A));
            store
                .append_with_lib(
                    &b13,
                    BlockPosition {
                        block_num: 12,
                        block_id: fake_id(12, 0x0A),
                    },
                )
                .unwrap();
            let b14 = make_record(14, 0x0B);
            store
                .append_with_lib(
                    &b14,
                    BlockPosition {
                        block_num: 13,
                        block_id: fake_id(13, 0x0B),
                    },
                )
                .unwrap();
        }

        let reopened = ShipDiskStore::open(tmp.path()).unwrap();
        assert_eq!(reopened.first_block_num(), Some(10));
        assert_eq!(reopened.last_block_num(), Some(14));
        assert_eq!(reopened.head().block_id, fake_id(14, 0x0B));
        assert_eq!(reopened.last_irreversible().block_num, 13);
        assert_eq!(reopened.last_irreversible().block_id, fake_id(13, 0x0B));
        assert_eq!(reopened.get_block_id(12).unwrap(), Some(fake_id(12, 0x0A)));
        assert_eq!(reopened.get_block_id(13).unwrap(), Some(fake_id(13, 0x0B)));
        assert_eq!(reopened.get_block_id(14).unwrap(), Some(fake_id(14, 0x0B)));
    }

    #[test]
    fn ship_store_retain_blocks_window_and_sparse_stream_ranges() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = ShipDiskStore::open_with_retention(tmp.path(), Some(4)).unwrap();
        for bn in 20u32..=27 {
            let rec = ShipBlockRecord {
                block_num: bn,
                block_id: fake_id(bn, 0x33),
                prev_block_id: Some(fake_id(bn - 1, 0x33)),
                raw_block: Some(vec![bn as u8]),
                traces: (bn >= 22).then(|| vec![0xAA, bn as u8]),
                deltas: (bn % 2 == 0).then(|| vec![0xBB, bn as u8]),
                finality_data: (bn >= 25).then(|| vec![0xCC, bn as u8]),
            };
            store.append(&rec).unwrap();
        }

        // Retained window is [24, 28) -> blocks 24, 25, 26, 27.
        assert_eq!(store.begin_block(), 24);
        assert_eq!(store.end_block(), 28);
        assert_eq!(store.retained_block_count(), 4);
        assert_eq!(store.block_count(), 8);
        assert!(store.get_block(23).unwrap().is_none());
        assert!(store.get_block(24).unwrap().is_some());
        // Boundary prev_block_id lookup for 23 still works via block 24's prev_block_id.
        assert_eq!(store.get_block_id(23).unwrap(), Some(fake_id(23, 0x33)));
        assert_eq!(store.get_block_id(22).unwrap(), None);

        // Per-stream ranges within [24, 28):
        // traces: 24..=27 -> (24, 28)
        // deltas: even blocks 24, 26 -> (24, 27)
        // finality_data: 25..=27 -> (25, 28)
        assert_eq!(store.trace_block_range(), (24, 28));
        assert_eq!(store.delta_block_range(), (24, 27));
        assert_eq!(store.finality_data_block_range(), (25, 28));

        drop(store);

        // Reopen with same retention window must report identical ranges!
        let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(4)).unwrap();
        assert_eq!(reopened.begin_block(), 24);
        assert_eq!(reopened.end_block(), 28);
        assert_eq!(reopened.trace_block_range(), (24, 28));
        assert_eq!(reopened.delta_block_range(), (24, 27));
        assert_eq!(reopened.finality_data_block_range(), (25, 28));
    }

    #[test]
    fn ship_store_preserves_empty_some_vs_none_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rec = ShipBlockRecord {
            block_num: 1,
            block_id: fake_id(1, 0x77),
            prev_block_id: None,
            raw_block: Some(Vec::new()),
            traces: None,
            deltas: Some(Vec::new()),
            finality_data: None,
        };
        {
            let mut store = ShipDiskStore::open(tmp.path()).unwrap();
            store.append(&rec).unwrap();
        }
        let reopened = ShipDiskStore::open(tmp.path()).unwrap();
        let got = reopened.get_block(1).unwrap().expect("present");
        assert_eq!(got, rec);
        assert_eq!(reopened.trace_block_range(), (0, 0));
        assert_eq!(reopened.delta_block_range(), (1, 2));
        assert_eq!(reopened.finality_data_block_range(), (0, 0));
    }

    fn make_realistic_ship_record(num: u32, salt: u8) -> ShipBlockRecord {
        let mut raw_block = Vec::with_capacity(1024);
        raw_block.extend_from_slice(&num.to_le_bytes());
        raw_block.extend_from_slice(fake_id(num, salt).as_bytes());
        for i in 0..30u32 {
            raw_block.extend_from_slice(b"eosio.token\0transfer\0\0\0\0");
            raw_block.extend_from_slice(&(num + i).to_le_bytes());
            raw_block.extend_from_slice(&[0u8; 8]);
        }

        let mut traces = Vec::with_capacity(3072);
        for i in 0..64u32 {
            traces.extend_from_slice(b"action_trace_v1\0eosio\0onblock\0\0\0");
            traces.extend_from_slice(&num.to_le_bytes());
            traces.extend_from_slice(&i.to_le_bytes());
            traces.extend_from_slice(&[0u8; 8]);
        }

        let mut deltas = Vec::with_capacity(3072);
        for i in 0..64u32 {
            deltas.extend_from_slice(b"table_delta_v0\0global_property\0\0");
            deltas.extend_from_slice(&num.to_le_bytes());
            deltas.extend_from_slice(&(i % 4).to_le_bytes());
            deltas.extend_from_slice(&[0u8; 8]);
        }

        let mut finality_data = Vec::with_capacity(1024);
        finality_data.extend_from_slice(b"savanna_finality_v1\0");
        finality_data.extend_from_slice(&num.to_le_bytes());
        for _ in 0..32 {
            finality_data.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00]);
            finality_data.extend_from_slice(&[0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00]);
            finality_data.extend_from_slice(&[0x00; 16]);
        }

        ShipBlockRecord {
            block_num: num,
            block_id: fake_id(num, salt),
            prev_block_id: (num > 1).then(|| fake_id(num - 1, salt)),
            raw_block: Some(raw_block),
            traces: Some(traces),
            deltas: Some(deltas),
            finality_data: Some(finality_data),
        }
    }

    fn encode_manual_record(
        block_num: u32,
        flags: u32,
        block_id: Checksum256,
        prev_block_id: Checksum256,
        last_irreversible: BlockPosition,
        lens: [u32; 5],
        on_disk_payload: &[u8],
    ) -> Vec<u8> {
        let mut rec =
            Vec::with_capacity(RECORD_HEADER_BYTES + on_disk_payload.len() + RECORD_TRAILER_BYTES);
        rec.extend_from_slice(&block_num.to_le_bytes());
        rec.extend_from_slice(&flags.to_le_bytes());
        rec.extend_from_slice(block_id.as_bytes());
        rec.extend_from_slice(prev_block_id.as_bytes());
        rec.extend_from_slice(&last_irreversible.block_num.to_le_bytes());
        rec.extend_from_slice(last_irreversible.block_id.as_bytes());
        for len in lens {
            rec.extend_from_slice(&len.to_le_bytes());
        }
        assert_eq!(rec.len(), RECORD_HEADER_BYTES);
        rec.extend_from_slice(on_disk_payload);
        let crc = crc32_ieee(&rec);
        rec.extend_from_slice(&crc.to_le_bytes());
        rec
    }

    fn write_single_crafted_log(dir: &Path, block_num: u32, record_bytes: &[u8]) {
        let mut log = Vec::with_capacity(16 + record_bytes.len());
        log.extend_from_slice(&SHIP_LOG_MAGIC);
        log.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log.extend_from_slice(&block_num.to_le_bytes());
        log.extend_from_slice(record_bytes);
        fs::write(dir.join(SHIP_LOG_FILENAME), log).unwrap();
    }

    #[test]
    fn ship_store_zlib_compression_ratio_roundtrip_and_incompressible_fallback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut expected_records = Vec::new();
        let mut total_uncompressed_payload = 0usize;

        {
            let mut store = ShipDiskStore::open(tmp.path()).unwrap();
            for bn in 1_000u32..1_020 {
                let rec = make_realistic_ship_record(bn, 0x42);
                total_uncompressed_payload += rec.raw_block.as_ref().unwrap().len()
                    + rec.traces.as_ref().unwrap().len()
                    + rec.deltas.as_ref().unwrap().len()
                    + rec.finality_data.as_ref().unwrap().len();
                store
                    .append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: bn - 2,
                            block_id: fake_id(bn - 2, 0x42),
                        },
                    )
                    .unwrap();
                let entry = store.read_raw_index_entry(u64::from(bn - 1_000)).unwrap();
                assert!(
                    entry.has_flag(FLAG_COMPRESSED_ZLIB),
                    "repetitive block {bn} should be zlib-compressed on disk"
                );
                expected_records.push(rec);
            }

            let compressed_log_bytes = store.stats().log_bytes as usize;
            assert!(
                total_uncompressed_payload >= compressed_log_bytes * 3,
                "expected >= 3x disk savings: uncompressed={total_uncompressed_payload}, on_disk_log={compressed_log_bytes}"
            );

            // Append a tiny high-entropy incompressible record -> must stay uncompressed.
            let mut state = 0x9E37_79B9_7F4A_7C15u64;
            let mut random_bytes = [0u8; 24];
            for b in &mut random_bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = state as u8;
            }
            let tiny_rec = ShipBlockRecord {
                block_num: 1_020,
                block_id: fake_id(1_020, 0x99),
                prev_block_id: Some(fake_id(1_019, 0x42)),
                raw_block: Some(random_bytes.to_vec()),
                traces: None,
                deltas: None,
                finality_data: None,
            };
            store.append(&tiny_rec).unwrap();
            let tiny_entry = store.read_raw_index_entry(20).unwrap();
            assert!(
                !tiny_entry.has_flag(FLAG_COMPRESSED_ZLIB),
                "incompressible tiny record must not inflate with FLAG_COMPRESSED_ZLIB"
            );
            expected_records.push(tiny_rec);
        }

        // Delete index and reopen to prove sequential CRC-32 scan handles mixed compressed +
        // uncompressed records in O(1) without decompressing during open!
        fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        let reopened = ShipDiskStore::open(tmp.path()).unwrap();
        assert!(reopened.stats().index_rebuilt);
        assert_eq!(reopened.stats().truncated_tail_bytes, 0);
        assert_eq!(reopened.block_count(), 21);
        for rec in &expected_records {
            assert_eq!(
                reopened.get_block(rec.block_num).unwrap().as_ref(),
                Some(rec)
            );
        }
    }

    #[test]
    fn ship_store_reads_mixed_uncompressed_v1_and_compressed_records() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Hand-craft two legacy v1 uncompressed records (FLAG_COMPRESSED_ZLIB = 0, reserved = 0),
        // even though their payloads are repetitive and compressible.
        let legacy_100 = make_realistic_ship_record(100, 0x10);
        let legacy_101 = make_realistic_ship_record(101, 0x10);
        let mut log_bytes = Vec::new();
        log_bytes.extend_from_slice(&SHIP_LOG_MAGIC);
        log_bytes.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log_bytes.extend_from_slice(&100u32.to_le_bytes());

        for rec in [&legacy_100, &legacy_101] {
            let mut payload = Vec::new();
            payload.extend_from_slice(rec.raw_block.as_deref().unwrap());
            payload.extend_from_slice(rec.traces.as_deref().unwrap());
            payload.extend_from_slice(rec.deltas.as_deref().unwrap());
            payload.extend_from_slice(rec.finality_data.as_deref().unwrap());
            let flags = FLAG_HAS_PREV_BLOCK_ID
                | FLAG_HAS_RAW_BLOCK
                | FLAG_HAS_TRACES
                | FLAG_HAS_DELTAS
                | FLAG_HAS_FINALITY_DATA;
            let raw_rec = encode_manual_record(
                rec.block_num,
                flags,
                rec.block_id,
                rec.prev_block_id.unwrap(),
                BlockPosition {
                    block_num: rec.block_num - 1,
                    block_id: rec.prev_block_id.unwrap(),
                },
                [
                    rec.raw_block.as_ref().unwrap().len() as u32,
                    rec.traces.as_ref().unwrap().len() as u32,
                    rec.deltas.as_ref().unwrap().len() as u32,
                    rec.finality_data.as_ref().unwrap().len() as u32,
                    0, // legacy reserved = 0
                ],
                &payload,
            );
            log_bytes.extend_from_slice(&raw_rec);
        }
        fs::write(tmp.path().join(SHIP_LOG_FILENAME), log_bytes).unwrap();

        let comp_102 = make_realistic_ship_record(102, 0x10);
        let comp_103 = make_realistic_ship_record(103, 0x10);

        {
            let mut store = ShipDiskStore::open(tmp.path()).unwrap();
            assert!(store.stats().index_rebuilt);
            assert_eq!(store.block_count(), 2);
            assert!(
                !store
                    .read_raw_index_entry(0)
                    .unwrap()
                    .has_flag(FLAG_COMPRESSED_ZLIB)
            );
            assert!(
                !store
                    .read_raw_index_entry(1)
                    .unwrap()
                    .has_flag(FLAG_COMPRESSED_ZLIB)
            );

            store.append(&comp_102).unwrap();
            store.append(&comp_103).unwrap();
            assert!(
                store
                    .read_raw_index_entry(2)
                    .unwrap()
                    .has_flag(FLAG_COMPRESSED_ZLIB)
            );
            assert!(
                store
                    .read_raw_index_entry(3)
                    .unwrap()
                    .has_flag(FLAG_COMPRESSED_ZLIB)
            );
        }

        // Reopen cleanly and after deleting index: all 4 mixed records must round-trip identically.
        let reopened = ShipDiskStore::open(tmp.path()).unwrap();
        assert!(!reopened.stats().index_rebuilt);
        assert_eq!(reopened.get_block(100).unwrap(), Some(legacy_100.clone()));
        assert_eq!(reopened.get_block(101).unwrap(), Some(legacy_101.clone()));
        assert_eq!(reopened.get_block(102).unwrap(), Some(comp_102.clone()));
        assert_eq!(reopened.get_block(103).unwrap(), Some(comp_103.clone()));
        drop(reopened);

        fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        let rebuilt = ShipDiskStore::open(tmp.path()).unwrap();
        assert!(rebuilt.stats().index_rebuilt);
        assert_eq!(rebuilt.get_block(100).unwrap(), Some(legacy_100));
        assert_eq!(rebuilt.get_block(101).unwrap(), Some(legacy_101));
        assert_eq!(rebuilt.get_block(102).unwrap(), Some(comp_102));
        assert_eq!(rebuilt.get_block(103).unwrap(), Some(comp_103));
    }

    #[test]
    fn ship_store_rejects_decompression_bomb_corrupt_zlib_and_length_mismatch() {
        let base_flags = FLAG_HAS_RAW_BLOCK | FLAG_COMPRESSED_ZLIB;

        // 1. Decompression bomb: 4 MiB of zeros claiming uncompressed length of only 64 bytes.
        {
            let tmp = tempfile::tempdir().unwrap();
            let bomb_compressed =
                zlib_compress_parts(Some(&vec![0u8; 4 * 1024 * 1024]), None, None, None).unwrap();
            assert!(bomb_compressed.len() < 32 * 1024);
            let rec = encode_manual_record(
                10,
                base_flags,
                fake_id(10, 0xAA),
                Checksum256::ZERO,
                BlockPosition::default(),
                [64, 0, 0, 0, bomb_compressed.len() as u32],
                &bomb_compressed,
            );
            write_single_crafted_log(tmp.path(), 10, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            assert_eq!(store.block_count(), 1);
            let err = store.get_block(10);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "decompression bomb must be rejected with Corrupt, got {err:?}"
            );
        }

        // 2. Short decompressed output (length mismatch: stream produces 32B, header claims 128B).
        {
            let tmp = tempfile::tempdir().unwrap();
            let short_compressed =
                zlib_compress_parts(Some(&[0x5Au8; 32]), None, None, None).unwrap();
            let rec = encode_manual_record(
                11,
                base_flags,
                fake_id(11, 0xBB),
                Checksum256::ZERO,
                BlockPosition::default(),
                [128, 0, 0, 0, short_compressed.len() as u32],
                &short_compressed,
            );
            write_single_crafted_log(tmp.path(), 11, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            let err = store.get_block(11);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "short zlib output must be rejected with Corrupt, got {err:?}"
            );
        }

        // 3. Corrupt zlib bytes with valid outer CRC-32.
        {
            let tmp = tempfile::tempdir().unwrap();
            let bad_zlib = [0x78u8, 0x9C, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x11, 0x22];
            let rec = encode_manual_record(
                12,
                base_flags,
                fake_id(12, 0xCC),
                Checksum256::ZERO,
                BlockPosition::default(),
                [64, 0, 0, 0, bad_zlib.len() as u32],
                &bad_zlib,
            );
            write_single_crafted_log(tmp.path(), 12, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            let err = store.get_block(12);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "corrupt zlib payload must return Corrupt, got {err:?}"
            );
        }

        // 4. Corrupted Adler-32 trailer inside zlib stream with valid outer CRC-32.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut compressed =
                zlib_compress_parts(Some(&[0x33u8; 256]), None, None, None).unwrap();
            let last = compressed.len() - 1;
            compressed[last] ^= 0x01;
            let rec = encode_manual_record(
                13,
                base_flags,
                fake_id(13, 0xDD),
                Checksum256::ZERO,
                BlockPosition::default(),
                [256, 0, 0, 0, compressed.len() as u32],
                &compressed,
            );
            write_single_crafted_log(tmp.path(), 13, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            let err = store.get_block(13);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "bad Adler-32 checksum must return Corrupt, got {err:?}"
            );
        }

        // 5. Trailing junk bytes appended after valid zlib stream with valid outer CRC-32.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut compressed =
                zlib_compress_parts(Some(&[0x44u8; 256]), None, None, None).unwrap();
            compressed.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            let rec = encode_manual_record(
                14,
                base_flags,
                fake_id(14, 0xEE),
                Checksum256::ZERO,
                BlockPosition::default(),
                [256, 0, 0, 0, compressed.len() as u32],
                &compressed,
            );
            write_single_crafted_log(tmp.path(), 14, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            let err = store.get_block(14);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "trailing bytes after zlib stream must return Corrupt, got {err:?}"
            );
        }

        // 6. Inflated header uncompressed length (200 MiB) with tiny invalid zlib payload -> no OOM.
        {
            let tmp = tempfile::tempdir().unwrap();
            let tiny_bad = [0x78u8, 0x9C, 0x00, 0xFF, 0xFF, 0x00];
            let rec = encode_manual_record(
                15,
                base_flags,
                fake_id(15, 0xEF),
                Checksum256::ZERO,
                BlockPosition::default(),
                [200 * 1024 * 1024, 0, 0, 0, tiny_bad.len() as u32],
                &tiny_bad,
            );
            write_single_crafted_log(tmp.path(), 15, &rec);

            let store = ShipDiskStore::open(tmp.path()).unwrap();
            let err = store.get_block(15);
            assert!(
                matches!(err, Err(ShipStoreError::Corrupt(_))),
                "inflated uncompressed length with corrupt zlib must fail fast without OOM, got {err:?}"
            );
        }

        // 7. Header flag/length contradictions:
        //    (a) FLAG_COMPRESSED_ZLIB set with compressed_payload_len == 0
        //    (b) FLAG_COMPRESSED_ZLIB unset with compressed_payload_len != 0
        {
            let hdr_a = DecodedRecordHeader {
                block_num: 1,
                flags: FLAG_HAS_RAW_BLOCK | FLAG_COMPRESSED_ZLIB,
                block_id: fake_id(1, 1),
                prev_block_id: Checksum256::ZERO,
                last_irreversible: BlockPosition::default(),
                raw_block_len: 100,
                traces_len: 0,
                deltas_len: 0,
                finality_data_len: 0,
                compressed_payload_len: 0,
            };
            assert!(hdr_a.validated_payload_sizes().is_none());

            let hdr_b = DecodedRecordHeader {
                block_num: 1,
                flags: FLAG_HAS_RAW_BLOCK,
                block_id: fake_id(1, 1),
                prev_block_id: Checksum256::ZERO,
                last_irreversible: BlockPosition::default(),
                raw_block_len: 100,
                traces_len: 0,
                deltas_len: 0,
                finality_data_len: 0,
                compressed_payload_len: 20,
            };
            assert!(hdr_b.validated_payload_sizes().is_none());
        }
    }

    #[test]
    fn ship_store_physical_compaction_reclaims_disk_preserves_ranges_and_reopens() {
        for sync_on_append in [true, false] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut store = ShipDiskStore::open_with_config(
                tmp.path(),
                ShipDiskStoreConfig {
                    retain_blocks: Some(6),
                    sync_on_append,
                },
            )
            .unwrap()
            .with_compaction_slack(4); // triggers compaction when block_count >= 6 + 4 = 10

            let build_sparse = |bn: u32| -> ShipBlockRecord {
                let mut rec = make_realistic_ship_record(bn, 0x55);
                // Sparse stream availability to verify ranges stay exact across compaction.
                if !bn.is_multiple_of(2) {
                    rec.deltas = None;
                }
                if !bn.is_multiple_of(3) {
                    rec.finality_data = None;
                }
                rec
            };

            // Append 9 blocks (100..=108): below threshold (10), so no compaction yet.
            for bn in 100u32..=108 {
                let rec = build_sparse(bn);
                store
                    .append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: bn - 1,
                            block_id: fake_id(bn - 1, 0x55),
                        },
                    )
                    .unwrap();
            }
            assert_eq!(store.first_block_num(), Some(100));
            assert_eq!(store.block_count(), 9);
            assert_eq!(store.retained_block_count(), 6);
            let pre_log_bytes = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
                .unwrap()
                .len();
            let pre_idx_bytes = fs::metadata(tmp.path().join(SHIP_INDEX_FILENAME))
                .unwrap()
                .len();
            assert_eq!(pre_log_bytes, store.stats().log_bytes);
            assert_eq!(pre_idx_bytes, 9 * INDEX_ENTRY_BYTES as u64);

            // Append block 109 (10th physical block -> triggers automatic physical compaction!).
            store
                .append_with_lib(
                    &build_sparse(109),
                    BlockPosition {
                        block_num: 108,
                        block_id: fake_id(108, 0x55),
                    },
                )
                .unwrap();

            assert_eq!(store.first_block_num(), Some(104));
            assert_eq!(store.begin_block(), 104);
            assert_eq!(store.last_block_num(), Some(109));
            assert_eq!(store.block_count(), 6);
            assert_eq!(store.retained_block_count(), 6);

            let post_log_bytes = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
                .unwrap()
                .len();
            let post_idx_bytes = fs::metadata(tmp.path().join(SHIP_INDEX_FILENAME))
                .unwrap()
                .len();
            assert_eq!(post_log_bytes, store.stats().log_bytes);
            assert_eq!(post_idx_bytes, 6 * INDEX_ENTRY_BYTES as u64);
            assert!(
                post_log_bytes < pre_log_bytes,
                "compacted log ({post_log_bytes}) must be physically smaller than pre-compaction log ({pre_log_bytes})"
            );
            assert!(post_idx_bytes < pre_idx_bytes);
            assert!(!tmp.path().join(SHIP_LOG_COMPACT_TMP_FILENAME).exists());
            assert!(!tmp.path().join(SHIP_INDEX_COMPACT_TMP_FILENAME).exists());

            // Verify retained blocks 104..=109, boundary prev_block_id(103), and sparse ranges:
            // traces: 104..=109 -> (104, 110)
            // deltas (even): 104, 106, 108 -> (104, 109)
            // finality_data (divisible by 3): 105, 108 -> (105, 109)
            assert!(store.get_block(103).unwrap().is_none());
            assert_eq!(store.get_block_id(103).unwrap(), Some(fake_id(103, 0x55)));
            assert_eq!(store.get_block_id(102).unwrap(), None);
            assert_eq!(store.trace_block_range(), (104, 110));
            assert_eq!(store.delta_block_range(), (104, 109));
            assert_eq!(store.finality_data_block_range(), (105, 109));
            for bn in 104u32..=109 {
                assert_eq!(store.get_block(bn).unwrap(), Some(build_sparse(bn)));
            }

            // Trigger a second automatic compaction cycle (110..=117 -> compacts at 113 and 117).
            for bn in 110u32..=117 {
                store
                    .append_with_lib(
                        &build_sparse(bn),
                        BlockPosition {
                            block_num: bn - 1,
                            block_id: fake_id(bn - 1, 0x55),
                        },
                    )
                    .unwrap();
            }
            assert_eq!(store.first_block_num(), Some(112));
            assert_eq!(store.last_block_num(), Some(117));
            assert_eq!(store.block_count(), 6);
            // In [112, 118): traces=(112, 118), deltas even={112,114,116}=(112, 117),
            // finality div3={114, 117}=(114, 118).
            assert_eq!(store.trace_block_range(), (112, 118));
            assert_eq!(store.delta_block_range(), (112, 117));
            assert_eq!(store.finality_data_block_range(), (114, 118));

            // Fork rewind after compaction works cleanly.
            assert_eq!(store.truncate_from(116).unwrap(), 2);
            assert_eq!(store.last_block_num(), Some(115));
            assert_eq!(store.block_count(), 4);
            drop(store);

            // Reopen from disk cleanly on Windows & Unix.
            let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(6)).unwrap();
            assert_eq!(reopened.stats().truncated_tail_bytes, 0);
            assert!(!reopened.stats().index_rebuilt);
            assert_eq!(reopened.first_block_num(), Some(112));
            assert_eq!(reopened.last_block_num(), Some(115));
            assert_eq!(reopened.block_count(), 4);
            assert_eq!(reopened.head().block_num, 115);
            assert_eq!(reopened.last_irreversible().block_num, 114);
            assert_eq!(reopened.trace_block_range(), (112, 116));
            assert_eq!(reopened.delta_block_range(), (112, 115));
            assert_eq!(reopened.finality_data_block_range(), (114, 115));
            for bn in 112u32..=115 {
                assert_eq!(reopened.get_block(bn).unwrap(), Some(build_sparse(bn)));
            }
        }
    }

    #[test]
    fn ship_store_open_cleans_stale_compact_tmp_files_and_recovers_mid_swap_crash() {
        // Case A: Crash left stale `*.compact.tmp` files while live files remained intact.
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut store = ShipDiskStore::open_with_retention(tmp.path(), Some(5)).unwrap();
            for bn in 50u32..=59 {
                store.append(&make_realistic_ship_record(bn, 0x61)).unwrap();
            }
        }
        let tmp_log = tmp.path().join(SHIP_LOG_COMPACT_TMP_FILENAME);
        let tmp_idx = tmp.path().join(SHIP_INDEX_COMPACT_TMP_FILENAME);
        fs::write(&tmp_log, b"partial-corrupt-compact-log").unwrap();
        fs::write(&tmp_idx, b"partial-corrupt-compact-idx").unwrap();

        let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(5)).unwrap();
        assert!(!tmp_log.exists(), "open must remove stale log.compact.tmp");
        assert!(
            !tmp_idx.exists(),
            "open must remove stale index.compact.tmp"
        );
        assert_eq!(reopened.stats().truncated_tail_bytes, 0);
        assert!(!reopened.stats().index_rebuilt);
        assert_eq!(reopened.block_count(), 10);
        for bn in 55u32..=59 {
            assert_eq!(
                reopened.get_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x61))
            );
        }
        drop(reopened);

        // Case B: Simulate crash right AFTER renaming `log.compact.tmp -> ship_history.log`
        // and BEFORE renaming `index.compact.tmp -> ship_history.index`.
        let old_index_bytes = fs::read(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        {
            let mut store = ShipDiskStore::open_with_retention(tmp.path(), Some(5)).unwrap();
            let reclaimed = store.compact_retained().unwrap();
            assert_eq!(reclaimed, 5);
        }
        let compacted_index_bytes = fs::read(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        // Restore stale pre-compaction index + leftover `index.compact.tmp` alongside the
        // already-swapped compacted `ship_history.log`.
        fs::write(tmp.path().join(SHIP_INDEX_FILENAME), &old_index_bytes).unwrap();
        fs::write(&tmp_idx, &compacted_index_bytes).unwrap();

        let recovered = ShipDiskStore::open_with_retention(tmp.path(), Some(5)).unwrap();
        assert!(!tmp_idx.exists());
        assert!(recovered.stats().index_rebuilt);
        assert_eq!(recovered.stats().truncated_tail_bytes, 0);
        assert_eq!(recovered.first_block_num(), Some(55));
        assert_eq!(recovered.last_block_num(), Some(59));
        assert_eq!(recovered.block_count(), 5);
        for bn in 55u32..=59 {
            assert_eq!(
                recovered.get_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x61))
            );
        }
    }

    fn snapshot_dir_tree(dir: &Path) -> std::collections::BTreeMap<PathBuf, u64> {
        let mut out = std::collections::BTreeMap::new();
        fn walk(root: &Path, cur: &Path, out: &mut std::collections::BTreeMap<PathBuf, u64>) {
            let Ok(entries) = fs::read_dir(cur) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else if p.is_file() {
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                    let len = entry.metadata().map_or(0, |m| m.len());
                    out.insert(rel, len);
                }
            }
        }
        walk(dir, dir, &mut out);
        out
    }

    #[test]
    fn ship_store_facade_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ShipDiskStore>();
    }

    #[test]
    fn auto_format_detection_empty_defaults_and_mismatch_rejection() {
        // 1. Empty dir defaults: legacy `open` -> NativeV1, `open_with_options(Auto)` -> NativeV2.
        let v1_dir = tempfile::tempdir().unwrap();
        assert_eq!(detect_ship_storage_format(v1_dir.path()).unwrap(), None);
        {
            let mut s = ShipDiskStore::open(v1_dir.path()).unwrap();
            assert_eq!(s.format(), ShipStorageFormat::NativeV1);
            s.append(&make_record(1, 0x11)).unwrap();
        }
        assert_eq!(
            detect_ship_storage_format(v1_dir.path()).unwrap(),
            Some(ShipStorageFormat::NativeV1)
        );

        let v2_dir = tempfile::tempdir().unwrap();
        assert_eq!(detect_ship_storage_format(v2_dir.path()).unwrap(), None);
        {
            let mut s =
                ShipDiskStore::open_with_options(v2_dir.path(), ShipDiskStoreOptions::default())
                    .unwrap();
            assert_eq!(s.format(), ShipStorageFormat::NativeV2);
            s.append(&make_record(1, 0x22)).unwrap();
        }
        assert_eq!(
            detect_ship_storage_format(v2_dir.path()).unwrap(),
            Some(ShipStorageFormat::NativeV2)
        );

        // 2. Explicit Spring dir.
        let spring_dir = tempfile::tempdir().unwrap();
        {
            let mut s = ShipDiskStore::open_with_options(
                spring_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            assert_eq!(s.format(), ShipStorageFormat::Spring);
            for bn in 1u32..=5 {
                s.append(&make_record(bn, 0x33)).unwrap();
            }
        }
        assert_eq!(
            detect_ship_storage_format(spring_dir.path()).unwrap(),
            Some(ShipStorageFormat::Spring)
        );

        // 3. Explicit Hybrid dir backed by the Spring dir.
        let hybrid_dir = tempfile::tempdir().unwrap();
        {
            let mut s = ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_dir: Some(spring_dir.path().to_path_buf()),
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            assert_eq!(s.format(), ShipStorageFormat::Hybrid);
            s.append(&make_record(6, 0x44)).unwrap();
        }
        assert_eq!(
            detect_ship_storage_format(hybrid_dir.path()).unwrap(),
            Some(ShipStorageFormat::Hybrid)
        );

        // 4. Auto reopen works via BOTH `open()` and `open_with_options(Auto)` for all 4 formats,
        //    and EVERY contradicting explicit non-Auto format fails fast with `FormatMismatch`!
        let cases = [
            (v1_dir.path(), ShipStorageFormat::NativeV1),
            (v2_dir.path(), ShipStorageFormat::NativeV2),
            (spring_dir.path(), ShipStorageFormat::Spring),
            (hybrid_dir.path(), ShipStorageFormat::Hybrid),
        ];
        let all_concrete = [
            ShipStorageFormat::NativeV1,
            ShipStorageFormat::NativeV2,
            ShipStorageFormat::Spring,
            ShipStorageFormat::Hybrid,
        ];
        for (path, expected_fmt) in cases {
            {
                let auto_legacy = ShipDiskStore::open(path).unwrap();
                assert_eq!(auto_legacy.format(), expected_fmt);
            }
            {
                let auto_opts =
                    ShipDiskStore::open_with_options(path, ShipDiskStoreOptions::default())
                        .unwrap();
                assert_eq!(auto_opts.format(), expected_fmt);
            }
            for req_fmt in all_concrete {
                if req_fmt == expected_fmt {
                    continue;
                }
                let err = ShipDiskStore::open_with_options(
                    path,
                    ShipDiskStoreOptions {
                        format: req_fmt,
                        spring_dir: (req_fmt == ShipStorageFormat::Hybrid)
                            .then(|| spring_dir.path().to_path_buf()),
                        ..ShipDiskStoreOptions::default()
                    },
                );
                assert!(
                    matches!(
                        err,
                        Err(ShipStoreError::FormatMismatch {
                            configured,
                            detected
                        }) if configured == req_fmt && detected == expected_fmt
                    ),
                    "opening {expected_fmt:?} dir as {req_fmt:?} must fail with FormatMismatch, got {err:?}"
                );
            }
        }

        // 5. Conflicting mixed format files in the same directory fail fast with `Corrupt`.
        let mixed_dir = tempfile::tempdir().unwrap();
        fs::write(mixed_dir.path().join(SHIP_LOG_FILENAME), SHIP_LOG_MAGIC).unwrap();
        fs::write(mixed_dir.path().join("trace_history.log"), []).unwrap();
        assert!(matches!(
            ShipDiskStore::open(mixed_dir.path()),
            Err(ShipStoreError::Corrupt(_))
        ));

        let mixed_hybrid = tempfile::tempdir().unwrap();
        fs::write(
            mixed_hybrid.path().join(HYBRID_CUTOFF_FILENAME),
            "version = 1",
        )
        .unwrap();
        fs::write(mixed_hybrid.path().join(SHIP_LOG_FILENAME), SHIP_LOG_MAGIC).unwrap();
        assert!(matches!(
            ShipDiskStore::open(mixed_hybrid.path()),
            Err(ShipStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn native_v2_columnar_zstd_stride_eviction_fork_and_selective_decompression() {
        let tmp = tempfile::tempdir().unwrap();
        let archive_dir = tmp.path().join("cold-archive");
        let opts = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            retain_blocks: Some(24),
            sync_on_append: false,
            stride: 16,
            max_retained_files: None,
            retained_dir: Some(PathBuf::from("retained")),
            archive_dir: Some(archive_dir.clone()),
            frame_blocks: 8,
            zstd_level: 3,
            streams: ShipStreamMask::ALL,
            ..ShipDiskStoreOptions::default()
        };

        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), opts).unwrap();
            assert_eq!(store.format(), ShipStorageFormat::NativeV2);

            for bn in 1u32..=64 {
                let rec = make_realistic_ship_record(bn, 0x5A);
                let lib_bn = bn.saturating_sub(2).max(1);
                store
                    .append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: lib_bn,
                            block_id: fake_id(lib_bn, 0x5A),
                        },
                    )
                    .unwrap();
            }
            store.sync_all().unwrap();

            // Retention window is [41, 65) = 24 blocks; earliest segments rotated & archived in O(1)!
            assert_eq!(store.begin_block(), 41);
            assert_eq!(store.end_block(), 65);
            assert_eq!(store.retained_block_count(), 24);
            assert!(store.get_block(40).unwrap().is_none());
            // Boundary `have_positions` prev_block_id lookup for `begin - 1` (block 40) succeeds!
            assert_eq!(store.get_block_id(40).unwrap(), Some(fake_id(40, 0x5A)));
            assert!(
                archive_dir.join("ship-1-16.zseg").is_file(),
                "evicted segment 1..=16 must be archived to archive_dir"
            );
            assert!(
                archive_dir.join("ship-17-32.zseg").is_file(),
                "evicted segment 17..=32 must be archived to archive_dir"
            );
            assert!(
                !tmp.path().join("retained").join("ship-1-16.zseg").exists(),
                "evicted segment must no longer occupy retained_dir"
            );

            // Multi-segment `log_bytes` and `index_bytes` must match exact on-disk file sizes!
            let stats = store.stats();
            let mut disk_log_bytes = 0u64;
            let mut disk_idx_bytes = 0u64;
            for (rel, len) in snapshot_dir_tree(tmp.path()) {
                if rel.starts_with("cold-archive") {
                    continue;
                }
                let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".zseg") || name == "ship_tip.wal" {
                    disk_log_bytes += len;
                } else if name.ends_with(".zidx") {
                    disk_idx_bytes += len;
                }
            }
            assert_eq!(stats.log_bytes, disk_log_bytes);
            assert_eq!(stats.index_bytes, disk_idx_bytes);
            assert!(stats.index_bytes > 0);

            // Selective-stream decompression proof on a finalized block inside a sealed chunk:
            // Reading `TRACES_ONLY` MUST NOT decompress deltas, finality_data, or raw_block!
            store.reset_zstd_read_metrics();
            let filtered = store
                .get_block_filtered(45, ShipStreamMask::TRACES_ONLY)
                .unwrap()
                .expect("block 45 present");
            let full_expected = make_realistic_ship_record(45, 0x5A);
            assert_eq!(filtered.block_num, 45);
            assert_eq!(filtered.block_id, full_expected.block_id);
            assert_eq!(filtered.traces, full_expected.traces);
            assert!(filtered.raw_block.is_none());
            assert!(filtered.deltas.is_none());
            assert!(filtered.finality_data.is_none());

            let m = store.zstd_read_metrics().expect("zstd metrics");
            assert_eq!(m.trace_frames_decompressed, 1);
            assert_eq!(m.delta_frames_decompressed, 0);
            assert_eq!(m.finality_frames_decompressed, 0);
            assert_eq!(m.raw_frames_decompressed, 0);

            // Metadata-only read (`ShipStreamMask::NONE`) decompresses zero payload streams.
            store.reset_zstd_read_metrics();
            let meta_only = store
                .get_block_filtered(52, ShipStreamMask::NONE)
                .unwrap()
                .expect("block 52 present");
            assert_eq!(meta_only.block_id, fake_id(52, 0x5A));
            assert!(meta_only.raw_block.is_none());
            assert!(meta_only.traces.is_none());
            assert!(meta_only.deltas.is_none());
            assert!(meta_only.finality_data.is_none());
            let m2 = store.zstd_read_metrics().expect("zstd metrics");
            assert_eq!(m2.raw_frames_decompressed, 0);
            assert_eq!(m2.trace_frames_decompressed, 0);
            assert_eq!(m2.delta_frames_decompressed, 0);
            assert_eq!(m2.finality_frames_decompressed, 0);

            // Fork rewind on reversible tip + replacement via `replace_or_append_with_lib`.
            let mut b63_fork = make_realistic_ship_record(63, 0x7E);
            b63_fork.prev_block_id = Some(fake_id(62, 0x5A));
            let rewound = store
                .replace_or_append_with_lib(
                    &b63_fork,
                    BlockPosition {
                        block_num: 62,
                        block_id: fake_id(62, 0x5A),
                    },
                )
                .unwrap();
            assert!(rewound);
            assert_eq!(store.last_block_num(), Some(63));
            assert_eq!(store.head().block_id, fake_id(63, 0x7E));
            assert_eq!(store.get_block(63).unwrap(), Some(b63_fork));
            assert!(store.get_block(64).unwrap().is_none());
            store.sync_all().unwrap();
        }

        // Reopen via legacy `ShipDiskStore::open` (`Auto` detects NativeV2 & adopts frame_blocks=8!).
        let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(24)).unwrap();
        assert_eq!(reopened.format(), ShipStorageFormat::NativeV2);
        assert_eq!(reopened.begin_block(), 40);
        assert_eq!(reopened.last_block_num(), Some(63));
        assert_eq!(reopened.head().block_id, fake_id(63, 0x7E));
        assert_eq!(reopened.last_irreversible().block_num, 62);
        assert_eq!(
            reopened.get_block(45).unwrap(),
            Some(make_realistic_ship_record(45, 0x5A))
        );
        assert_eq!(reopened.get_block_id(63).unwrap(), Some(fake_id(63, 0x7E)));
    }

    #[test]
    fn spring_format_three_catalogs_zlib_stride_rewind_and_selective_read() {
        // Invalid zlib level (> 9) must fail fast with InvalidConfig.
        let bad_dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            ShipDiskStore::open_with_options(
                bad_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    zlib_level: 10,
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::InvalidConfig(_))
        ));

        for zlib_level in [0u32, 6u32] {
            let tmp = tempfile::tempdir().unwrap();
            {
                let mut store = ShipDiskStore::open_with_options(
                    tmp.path(),
                    ShipDiskStoreOptions {
                        format: ShipStorageFormat::Spring,
                        stride: 10,
                        zlib_level,
                        sync_on_append: false,
                        streams: ShipStreamMask::ALL,
                        ..ShipDiskStoreOptions::default()
                    },
                )
                .unwrap();
                assert_eq!(store.format(), ShipStorageFormat::Spring);

                for bn in 1u32..=25 {
                    let rec = make_realistic_ship_record(bn, 0x41);
                    store
                        .append_with_lib(
                            &rec,
                            BlockPosition {
                                block_num: bn.saturating_sub(2).max(1),
                                block_id: fake_id(bn.saturating_sub(2).max(1), 0x41),
                            },
                        )
                        .unwrap();
                }
                store.sync_all().unwrap();

                // Verify Spring files & rotated segments exist and multi-segment byte totals match.
                assert!(tmp.path().join("trace_history.log").is_file());
                assert!(tmp.path().join("chain_state_history.log").is_file());
                assert!(tmp.path().join("finality_data_history.log").is_file());
                assert!(
                    tmp.path()
                        .join("retained")
                        .join("trace_history-1-10.log")
                        .is_file()
                );
                assert!(
                    tmp.path()
                        .join("retained")
                        .join("trace_history-11-20.log")
                        .is_file()
                );

                let stats = store.stats();
                let mut expected_log = 0u64;
                let mut expected_idx = 0u64;
                for (rel, len) in snapshot_dir_tree(tmp.path()) {
                    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if name.ends_with(".log") {
                        expected_log += len;
                    } else if name.ends_with(".index") {
                        expected_idx += len;
                    }
                }
                assert_eq!(stats.log_bytes, expected_log);
                assert_eq!(stats.index_bytes, expected_idx);

                // Spring never stores `raw_block`, while preserving traces/deltas/finality_data verbatim.
                let got = store.get_block(15).unwrap().expect("block 15");
                let exp = make_realistic_ship_record(15, 0x41);
                assert!(got.raw_block.is_none());
                assert_eq!(got.traces, exp.traces);
                assert_eq!(got.deltas, exp.deltas);
                assert_eq!(got.finality_data, exp.finality_data);

                // Selective read fetches only requested Spring catalog.
                let traces_only = store
                    .get_block_filtered(15, ShipStreamMask::TRACES_ONLY)
                    .unwrap()
                    .expect("traces only");
                assert!(traces_only.raw_block.is_none());
                assert_eq!(traces_only.traces, exp.traces);
                assert!(traces_only.deltas.is_none());
                assert!(traces_only.finality_data.is_none());

                // Cross-segment fork rewind (un-rotates 11..=20 and truncates 17..=25).
                let removed = store.truncate_from(17).unwrap();
                assert_eq!(removed, 9);
                assert_eq!(store.last_block_num(), Some(16));
                assert!(store.get_block(17).unwrap().is_none());

                for bn in 17u32..=22 {
                    let mut fork_rec = make_realistic_ship_record(bn, 0x42);
                    if bn == 17 {
                        fork_rec.prev_block_id = Some(fake_id(16, 0x41));
                    }
                    store
                        .append_with_lib(
                            &fork_rec,
                            BlockPosition {
                                block_num: 16,
                                block_id: fake_id(16, 0x41),
                            },
                        )
                        .unwrap();
                }

                // Dynamic `set_retain_blocks` tightens window while preserving in-memory LIB.
                store.set_retain_blocks(Some(10)).unwrap();
                assert_eq!(store.begin_block(), 13);
                assert_eq!(store.end_block(), 23);
                assert_eq!(store.last_irreversible().block_num, 16);
                assert_eq!(store.get_block_id(12).unwrap(), Some(fake_id(12, 0x41)));
            }

            // Cold reopen via `Auto`.
            let reopened = ShipDiskStore::open(tmp.path()).unwrap();
            assert_eq!(reopened.format(), ShipStorageFormat::Spring);
            assert_eq!(reopened.last_block_num(), Some(22));
            assert_eq!(reopened.get_block_id(16).unwrap(), Some(fake_id(16, 0x41)));
            assert_eq!(reopened.get_block_id(17).unwrap(), Some(fake_id(17, 0x42)));
            assert_eq!(reopened.get_block_id(22).unwrap(), Some(fake_id(22, 0x42)));
        }
    }

    #[test]
    fn hybrid_cross_cutoff_reads_reopen_selective_mask_and_below_cutoff_rewind_guard() {
        let spring_tmp = tempfile::tempdir().unwrap();
        let hybrid_tmp = tempfile::tempdir().unwrap();
        let chain_id = fake_id(0, 0xCC);

        // 1. Seed a Spring archive with blocks 1..=40 (Savanna finality activates at block 25).
        {
            let mut spring = ShipDiskStore::open_with_options(
                spring_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    stride: 16,
                    zlib_level: 1,
                    sync_on_append: false,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            for bn in 1u32..=40 {
                let mut rec = make_realistic_ship_record(bn, 0x21);
                if bn < 25 {
                    rec.finality_data = None;
                }
                spring.append(&rec).unwrap();
            }
            spring.sync_all().unwrap();
        }
        // Remove the Spring writer lock file so we can prove Hybrid NEVER touches `spring_dir`!
        let _ = fs::remove_file(spring_tmp.path().join(".antelope.lock"));
        let spring_snapshot_before = snapshot_dir_tree(spring_tmp.path());

        // Reject mounting Hybrid directly in-place on `spring_dir`.
        assert!(matches!(
            ShipDiskStore::open_with_options(
                spring_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_dir: Some(spring_tmp.path().to_path_buf()),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::FormatMismatch { .. } | ShipStoreError::InvalidConfig(_))
        ));

        // 2. Mount Hybrid with explicit cutoff = 30 (clamping out Spring's blocks 31..=40!).
        {
            let mut store = ShipDiskStore::open_with_options(
                hybrid_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_dir: Some(spring_tmp.path().to_path_buf()),
                    hybrid_cutoff_block: Some(30),
                    chain_id: Some(chain_id),
                    stride: 16,
                    frame_blocks: 8,
                    sync_on_append: false,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            assert_eq!(store.format(), ShipStorageFormat::Hybrid);
            assert!(hybrid_tmp.path().join(HYBRID_CUTOFF_FILENAME).is_file());
            let manifest = store.hybrid_cutoff().expect("hybrid manifest");
            assert_eq!(manifest.cutoff_block, 30);
            assert_eq!(
                manifest.cutoff_block_id,
                hex::encode(fake_id(30, 0x21).as_bytes())
            );

            // Right after mount: head & LIB are pinned at cutoff 30; Spring blocks > 30 are invisible.
            assert_eq!(store.first_block_num(), Some(1));
            assert_eq!(store.last_block_num(), Some(30));
            assert_eq!(store.head().block_num, 30);
            assert_eq!(store.head().block_id, fake_id(30, 0x21));
            assert_eq!(store.last_irreversible().block_num, 30);
            assert_eq!(store.trace_block_range(), (1, 31));
            assert_eq!(store.delta_block_range(), (1, 31));
            assert_eq!(store.finality_data_block_range(), (25, 31));
            assert!(store.get_block(31).unwrap().is_none());

            // Non-contiguous append skipping cutoff + 1 (31) must be rejected cleanly.
            assert!(matches!(
                store.append(&make_realistic_ship_record(32, 0x22)),
                Err(ShipStoreError::NonContiguous {
                    expected: 31,
                    actual: 32
                })
            ));

            // Append blocks 31..=54 into NativeV2 Zstd stride segments (sealing chunks + rotating).
            for bn in 31u32..=54 {
                let mut rec = make_realistic_ship_record(bn, 0x22);
                if bn == 31 {
                    rec.prev_block_id = Some(fake_id(30, 0x21));
                }
                let lib_bn = (bn - 2).max(30);
                let lib_salt = if lib_bn <= 30 { 0x21 } else { 0x22 };
                store
                    .append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: lib_bn,
                            block_id: fake_id(lib_bn, lib_salt),
                        },
                    )
                    .unwrap();
            }
            store.sync_all().unwrap();

            assert_eq!(store.first_block_num(), Some(1));
            assert_eq!(store.last_block_num(), Some(54));
            assert_eq!(store.block_count(), 54);
            assert_eq!(store.trace_block_range(), (1, 55));
            assert_eq!(store.delta_block_range(), (1, 55));
            assert_eq!(store.finality_data_block_range(), (25, 55));

            // Cross-cutoff seamless reads (`<= 30` from RO Spring, `> 30` from RW NativeV2).
            let b15 = store.get_block(15).unwrap().expect("block 15");
            assert!(b15.raw_block.is_none());
            assert_eq!(b15.traces, make_realistic_ship_record(15, 0x21).traces);
            assert!(b15.finality_data.is_none());

            let b30 = store.get_block(30).unwrap().expect("block 30");
            assert_eq!(b30.block_id, fake_id(30, 0x21));
            assert_eq!(
                b30.finality_data,
                make_realistic_ship_record(30, 0x21).finality_data
            );

            let b31 = store.get_block(31).unwrap().expect("block 31");
            assert_eq!(b31.block_id, fake_id(31, 0x22));
            assert_eq!(b31.prev_block_id, Some(fake_id(30, 0x21)));
            assert_eq!(
                store.get_prev_block_id(31).unwrap(),
                Some(fake_id(30, 0x21))
            );
            assert_eq!(
                b31.raw_block,
                make_realistic_ship_record(31, 0x22).raw_block
            );

            // Selective stream read on BOTH sides of cutoff (proving zero delta inflation in NativeV2).
            let s_traces = store
                .get_block_filtered(28, ShipStreamMask::TRACES_ONLY)
                .unwrap()
                .expect("spring traces 28");
            assert_eq!(s_traces.traces, make_realistic_ship_record(28, 0x21).traces);
            assert!(s_traces.deltas.is_none());
            assert!(s_traces.finality_data.is_none());

            store.reset_zstd_read_metrics();
            let v2_traces = store
                .get_block_filtered(35, ShipStreamMask::TRACES_ONLY)
                .unwrap()
                .expect("native v2 traces 35");
            assert_eq!(
                v2_traces.traces,
                make_realistic_ship_record(35, 0x22).traces
            );
            assert!(v2_traces.deltas.is_none());
            assert!(v2_traces.finality_data.is_none());
            assert!(v2_traces.raw_block.is_none());
            let zm = store.zstd_read_metrics().expect("hybrid zstd metrics");
            assert_eq!(zm.trace_frames_decompressed, 1);
            assert_eq!(zm.delta_frames_decompressed, 0);
            assert_eq!(zm.finality_frames_decompressed, 0);
            assert_eq!(zm.raw_frames_decompressed, 0);

            // Combined multi-segment byte totals cover both Spring and NativeV2 files.
            let stats = store.stats();
            assert!(stats.log_bytes > 0);
            assert!(stats.index_bytes > 0);

            // CRITICAL: Fork rewind at or strictly below `cutoff` MUST be rejected cleanly
            // without corrupting or mutating either Spring or NativeV2!
            for bad_bn in [0u32, 1, 15, 29, 30] {
                assert!(matches!(
                    store.truncate_from(bad_bn),
                    Err(ShipStoreError::RewindBelowCutoff {
                        requested,
                        cutoff: 30
                    }) if requested == bad_bn
                ));
            }
            for bad_bn in [15u32, 30] {
                // Links to the stored parent (PRR-074), so only the cutoff guard refuses it.
                let mut fork = make_realistic_ship_record(bad_bn, 0x99);
                fork.prev_block_id = Some(fake_id(bad_bn - 1, 0x21));
                assert!(matches!(
                    store.replace_or_append_with_lib(
                        &fork,
                        BlockPosition {
                            block_num: 30,
                            block_id: fake_id(30, 0x21),
                        },
                    ),
                    Err(ShipStoreError::RewindBelowCutoff {
                        requested,
                        cutoff: 30
                    }) if requested == bad_bn
                ));
            }
            // Verify zero corruption or partial truncation occurred on either side!
            assert_eq!(store.last_block_num(), Some(54));
            assert_eq!(store.head().block_id, fake_id(54, 0x22));
            assert_eq!(store.get_block_id(30).unwrap(), Some(fake_id(30, 0x21)));
            assert_eq!(store.get_block_id(54).unwrap(), Some(fake_id(54, 0x22)));

            // Fork rewind strictly above cutoff (`> 30`) succeeds cleanly!
            assert_eq!(store.truncate_from(50).unwrap(), 5);
            assert_eq!(store.last_block_num(), Some(49));
            assert_eq!(store.head().block_id, fake_id(49, 0x22));

            // Rewind right to `cutoff + 1` (31) empties NativeV2 and restores head/LIB to cutoff 30!
            assert_eq!(store.truncate_from(31).unwrap(), 19);
            assert_eq!(store.last_block_num(), Some(30));
            assert_eq!(store.head().block_num, 30);
            assert_eq!(store.head().block_id, fake_id(30, 0x21));
            assert_eq!(store.last_irreversible().block_num, 30);

            // Append new winning fork 31..=36 above cutoff.
            for bn in 31u32..=36 {
                let mut rec = make_realistic_ship_record(bn, 0x23);
                if bn == 31 {
                    rec.prev_block_id = Some(fake_id(30, 0x21));
                }
                store
                    .append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: bn - 1,
                            block_id: if bn == 31 {
                                fake_id(30, 0x21)
                            } else {
                                fake_id(bn - 1, 0x23)
                            },
                        },
                    )
                    .unwrap();
            }
            store.sync_all().unwrap();
        }

        // Verify read-only `spring_dir` was NEVER mutated (zero new files, zero lock file!).
        assert!(!spring_tmp.path().join(".antelope.lock").exists());
        assert_eq!(snapshot_dir_tree(spring_tmp.path()), spring_snapshot_before);

        // 3. Reopen via `Auto` (without passing `spring_dir`!) and test cross-cutoff retention!
        {
            let reopened = ShipDiskStore::open_with_retention(hybrid_tmp.path(), Some(15)).unwrap();
            assert_eq!(reopened.format(), ShipStorageFormat::Hybrid);
            assert_eq!(reopened.first_block_num(), Some(1));
            assert_eq!(reopened.begin_block(), 22);
            assert_eq!(reopened.end_block(), 37);
            assert_eq!(reopened.retained_block_count(), 15);
            assert!(reopened.get_block(21).unwrap().is_none());
            assert_eq!(reopened.get_block_id(21).unwrap(), Some(fake_id(21, 0x21)));
            assert_eq!(reopened.get_block_id(20).unwrap(), None);
            assert_eq!(reopened.trace_block_range(), (22, 37));
            assert_eq!(reopened.finality_data_block_range(), (25, 37));
            assert_eq!(reopened.get_block_id(30).unwrap(), Some(fake_id(30, 0x21)));
            assert_eq!(reopened.get_block_id(36).unwrap(), Some(fake_id(36, 0x23)));
        }

        // 4. Reopen with contradicting `spring_dir`, `cutoff`, or `chain_id` must fail fast!
        let other_dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_dir: Some(other_dir.path().to_path_buf()),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    hybrid_cutoff_block: Some(29),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    chain_id: Some(fake_id(0, 0xDD)),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn native_v1_selective_get_block_filtered_and_stream_mask() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = ShipDiskStore::open_with_options(
            tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                streams: ShipStreamMask {
                    raw_block: true,
                    traces: true,
                    deltas: true,
                    finality_data: false, // disable finality persistence on write
                },
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(store.format(), ShipStorageFormat::NativeV1);

        let rec = make_realistic_ship_record(10, 0x88);
        store.append(&rec).unwrap();

        // Finality data was stripped by `streams.finality_data = false`.
        assert_eq!(store.finality_data_block_range(), (0, 0));
        let full = store.get_block(10).unwrap().expect("block 10");
        assert_eq!(full.raw_block, rec.raw_block);
        assert_eq!(full.traces, rec.traces);
        assert_eq!(full.deltas, rec.deltas);
        assert!(full.finality_data.is_none());

        // `TRACES_ONLY` returns only traces.
        let t_only = store
            .get_block_filtered(10, ShipStreamMask::TRACES_ONLY)
            .unwrap()
            .expect("traces only");
        assert!(t_only.raw_block.is_none());
        assert_eq!(t_only.traces, rec.traces);
        assert!(t_only.deltas.is_none());
        assert!(t_only.finality_data.is_none());

        // Requesting only absent `finality_data` takes the zero-decompression index fast path.
        let f_only = store
            .get_block_filtered(
                10,
                ShipStreamMask {
                    raw_block: false,
                    traces: false,
                    deltas: false,
                    finality_data: true,
                },
            )
            .unwrap()
            .expect("metadata only");
        assert_eq!(f_only.block_id, rec.block_id);
        assert!(f_only.raw_block.is_none());
        assert!(f_only.traces.is_none());
        assert!(f_only.deltas.is_none());
        assert!(f_only.finality_data.is_none());
    }

    #[test]
    fn native_v2_rejects_invalid_replace_or_append_without_truncating_store() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            frame_blocks: 8,
            stride: 16,
            sync_on_append: false,
            ..ShipDiskStoreOptions::default()
        };

        // Test directly against `NativeV2ShipStore` (backend trait) AND via `ShipDiskStore`!
        {
            let mut backend = NativeV2ShipStore::open(tmp.path(), opts.clone(), false).unwrap();
            for bn in 10u32..=19 {
                let rec = make_realistic_ship_record(bn, 0x3C);
                backend
                    .append_with_sync(
                        &rec,
                        BlockPosition {
                            block_num: bn.saturating_sub(1),
                            block_id: fake_id(bn.saturating_sub(1), 0x3C),
                        },
                        false,
                    )
                    .unwrap();
            }
            let stats_before = backend.stats();

            // 1. `block_num == 0` satisfies `0 <= last` — MUST reject with `Corrupt` BEFORE
            //    touching `truncate_from` so zero blocks are wiped!
            let bad_zero = ShipBlockRecord {
                block_num: 0,
                block_id: fake_id(0, 0xEE),
                prev_block_id: None,
                raw_block: Some(vec![0x01]),
                traces: Some(vec![0x02]),
                deltas: Some(vec![0x03]),
                finality_data: Some(vec![0x04]),
            };
            assert!(matches!(
                backend.replace_or_append_with_lib(&bad_zero, BlockPosition::default()),
                Err(ShipStoreError::Corrupt(_))
            ));
            assert!(matches!(
                backend.append_with_sync(&bad_zero, BlockPosition::default(), false),
                Err(ShipStoreError::Corrupt(_))
            ));
            assert_eq!(backend.stats(), stats_before);
            assert_eq!(backend.first_block_num(), Some(10));
            assert_eq!(backend.last_block_num(), Some(19));

            // 2. Oversized record (> 256 MiB combined payload) at a rewind height (`15 <= 19`)
            //    MUST fail validation BEFORE truncating blocks 15..=19!
            let oversized = ShipBlockRecord {
                block_num: 15,
                block_id: fake_id(15, 0xEE),
                prev_block_id: Some(fake_id(14, 0x3C)),
                raw_block: Some(vec![0u8; MAX_SHIP_RECORD_PAYLOAD_BYTES / 2 + 1]),
                traces: Some(vec![0u8; MAX_SHIP_RECORD_PAYLOAD_BYTES / 2]),
                deltas: None,
                finality_data: None,
            };
            assert!(matches!(
                backend.replace_or_append_with_lib(&oversized, BlockPosition::default()),
                Err(ShipStoreError::Corrupt(_))
            ));
            assert_eq!(backend.stats(), stats_before);
            for bn in 10u32..=19 {
                assert_eq!(
                    backend.get_block_filtered(bn, ShipStreamMask::ALL).unwrap(),
                    Some(make_realistic_ship_record(bn, 0x3C))
                );
            }
            backend.sync_all().unwrap();
        }

        // Also test via public `ShipDiskStore` facade + cold reopen verification.
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), opts).unwrap();
            assert_eq!(store.block_count(), 10);
            let bad_zero = make_record(0, 0xFF);
            assert!(matches!(
                store.replace_or_append_with_lib(&bad_zero, BlockPosition::default()),
                Err(ShipStoreError::Corrupt(_))
            ));
            assert_eq!(store.block_count(), 10);
            assert_eq!(store.first_block_num(), Some(10));
            assert_eq!(store.last_block_num(), Some(19));
        }

        let reopened = ShipDiskStore::open(tmp.path()).unwrap();
        assert_eq!(reopened.format(), ShipStorageFormat::NativeV2);
        assert_eq!(reopened.block_count(), 10);
        for bn in 10u32..=19 {
            assert_eq!(
                reopened.get_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x3C))
            );
        }
    }

    #[test]
    fn rejects_hybrid_only_options_for_non_hybrid_and_spring_retained_dir_contradiction() {
        // Seed existing non-Hybrid directories (NativeV1, NativeV2, Spring) + an empty dir.
        let empty_dir = tempfile::tempdir().unwrap();
        let v1_dir = tempfile::tempdir().unwrap();
        let v2_dir = tempfile::tempdir().unwrap();
        let spring_dir = tempfile::tempdir().unwrap();

        {
            let mut s = ShipDiskStore::open(v1_dir.path()).unwrap();
            s.append(&make_record(1, 0x11)).unwrap();
        }
        {
            let mut s =
                ShipDiskStore::open_with_options(v2_dir.path(), ShipDiskStoreOptions::default())
                    .unwrap();
            s.append(&make_record(1, 0x22)).unwrap();
        }
        {
            let mut s = ShipDiskStore::open_with_options(
                spring_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    stride: 8,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            for bn in 1u32..=12 {
                s.append(&make_record(bn, 0x33)).unwrap();
            }
        }

        let fake_spring_path = spring_dir.path().to_path_buf();

        // 1. `Auto` + Hybrid-only options on BOTH empty dir and existing non-Hybrid dirs MUST fail
        //    with `InvalidConfig` (and must NOT create files in `empty_dir`!).
        for dir in [
            empty_dir.path(),
            v1_dir.path(),
            v2_dir.path(),
            spring_dir.path(),
        ] {
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: ShipStorageFormat::Auto,
                        spring_dir: Some(fake_spring_path.clone()),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: ShipStorageFormat::Auto,
                        spring_retained_dir: Some(PathBuf::from("retained")),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: ShipStorageFormat::Auto,
                        hybrid_cutoff_block: Some(5),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
        }
        assert_eq!(detect_ship_storage_format(empty_dir.path()).unwrap(), None);

        // 2. Explicit non-Hybrid formats (`NativeV1`, `NativeV2`, `Spring`) + Hybrid-only options
        //    MUST fail fast with `InvalidConfig`.
        for (dir, fmt) in [
            (v1_dir.path(), ShipStorageFormat::NativeV1),
            (v2_dir.path(), ShipStorageFormat::NativeV2),
            (spring_dir.path(), ShipStorageFormat::Spring),
        ] {
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: fmt,
                        spring_dir: Some(fake_spring_path.clone()),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: fmt,
                        spring_retained_dir: Some(PathBuf::from("custom_ret")),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
            assert!(matches!(
                ShipDiskStore::open_with_options(
                    dir,
                    ShipDiskStoreOptions {
                        format: fmt,
                        hybrid_cutoff_block: Some(10),
                        ..ShipDiskStoreOptions::default()
                    },
                ),
                Err(ShipStoreError::InvalidConfig(_))
            ));
        }

        // 3. Hybrid reopen: contradicting `spring_retained_dir` fails fast with `Corrupt`, while
        //    equivalent relative AND absolute `spring_retained_dir` paths succeed!
        let hybrid_dir = tempfile::tempdir().unwrap();
        {
            let mut h = ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_dir: Some(fake_spring_path.clone()),
                    spring_retained_dir: Some(PathBuf::from("retained")),
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            h.append(&make_record(13, 0x44)).unwrap();
        }

        // Contradicting relative `spring_retained_dir` -> `Corrupt`.
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_retained_dir: Some(PathBuf::from("other_retained")),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
        // Contradicting empty `spring_retained_dir = ""` (root dir instead of `retained`) -> `Corrupt`.
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_retained_dir: Some(PathBuf::new()),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
        // Contradicting absolute path -> `Corrupt`.
        assert!(matches!(
            ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_retained_dir: Some(spring_dir.path().join("wrong")),
                    ..ShipDiskStoreOptions::default()
                },
            ),
            Err(ShipStoreError::Corrupt(_))
        ));
        // Matching relative `"retained"` succeeds.
        {
            let ok_rel = ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_retained_dir: Some(PathBuf::from("retained")),
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            assert_eq!(ok_rel.last_block_num(), Some(13));
        }
        // Matching absolute `<spring_dir>/retained` succeeds.
        {
            let ok_abs = ShipDiskStore::open_with_options(
                hybrid_dir.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Hybrid,
                    spring_retained_dir: Some(spring_dir.path().join("retained")),
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            assert_eq!(ok_abs.last_block_num(), Some(13));
        }
    }

    // ---- PRR-081: compression, decompression and compaction outside the archive lock ----

    fn lib_for(bn: u32, salt: u8) -> BlockPosition {
        let lib = bn.saturating_sub(2).max(1);
        BlockPosition {
            block_num: lib,
            block_id: fake_id(lib, salt),
        }
    }

    /// Every file under `dir` (relative path -> bytes), skipping lock files.
    fn dir_bytes(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        snapshot_dir_tree(dir)
            .into_keys()
            .filter(|rel| !rel.to_string_lossy().contains(".lock"))
            .map(|rel| {
                let bytes = fs::read(dir.join(&rel)).unwrap();
                (rel, bytes)
            })
            .collect()
    }

    /// Writes 1..=30 with a fork back to 26 through both the inline append and the prepared
    /// path; returns both stores.
    fn write_both_paths(
        opts: &ShipDiskStoreOptions,
        sparse_finality: bool,
    ) -> (tempfile::TempDir, tempfile::TempDir) {
        let inline_dir = tempfile::tempdir().unwrap();
        let prepared_dir = tempfile::tempdir().unwrap();
        let mut inline = ShipDiskStore::open_with_options(inline_dir.path(), opts.clone()).unwrap();
        let mut prepared =
            ShipDiskStore::open_with_options(prepared_dir.path(), opts.clone()).unwrap();
        let ctx = prepared.prepare_context();
        let mut feed = |rec: &ShipBlockRecord, lib: BlockPosition| {
            let a = inline.replace_or_append_with_lib(rec, lib).unwrap();
            let p = ctx.prepare(rec, lib).unwrap();
            let b = prepared.commit_prepared(rec, &p).unwrap();
            assert_eq!(a, b, "rewind flag differs at block {}", rec.block_num);
        };
        for bn in 1u32..=30 {
            let mut rec = make_realistic_ship_record(bn, 0x21);
            if sparse_finality && bn % 5 == 0 {
                rec.finality_data = None;
            }
            feed(&rec, lib_for(bn, 0x21));
        }
        // Fork switch: 26..=32 on a new branch that forks off the stored #25.
        for bn in 26u32..=32 {
            let mut rec = make_realistic_ship_record(bn, 0x77);
            if bn == 26 {
                rec.prev_block_id = Some(fake_id(25, 0x21));
            }
            feed(&rec, lib_for(bn, 0x21));
        }
        for bn in 1u32..=32 {
            let mask = ShipStreamMask::ALL;
            let via_get = prepared.get_block_filtered(bn, mask).unwrap();
            let via_raw = prepared
                .read_block_raw(bn, mask)
                .unwrap()
                .map(|raw| raw.decode().unwrap());
            assert_eq!(via_get, via_raw, "raw read + decode differs at block {bn}");
            assert_eq!(
                via_get,
                inline.get_block_filtered(bn, mask).unwrap(),
                "stores differ at block {bn}"
            );
        }
        drop(inline);
        drop(prepared);
        (inline_dir, prepared_dir)
    }

    #[test]
    fn native_v1_prepare_commit_roundtrip_matches_append() {
        let opts = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV1,
            sync_on_append: false,
            streams: ShipStreamMask::ALL,
            ..ShipDiskStoreOptions::default()
        };
        let (inline_dir, prepared_dir) = write_both_paths(&opts, true);
        let inline = dir_bytes(inline_dir.path());
        assert!(inline.contains_key(Path::new(SHIP_LOG_FILENAME)));
        assert_eq!(
            inline,
            dir_bytes(prepared_dir.path()),
            "prepared NativeV1 records must be byte-identical on disk"
        );
    }

    #[test]
    fn spring_prepare_commit_roundtrip_matches_append() {
        for zlib_level in [0u32, 1, 6] {
            let opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                stride: 10,
                zlib_level,
                sync_on_append: false,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            };
            // Spring catalogs must stay contiguous, so every block carries every stream.
            let framed_before =
                crate::ship_store_spring::PREFRAMED_APPENDS.with(std::cell::Cell::get);
            let (inline_dir, prepared_dir) = write_both_paths(&opts, false);
            // Every prepared append took the pre-framed path (37 records x 3 catalogs), not the
            // inline fallback, which would also produce identical bytes.
            assert_eq!(
                crate::ship_store_spring::PREFRAMED_APPENDS.with(std::cell::Cell::get)
                    - framed_before,
                37 * 3,
                "prepared Spring appends fell back to inline encoding (level {zlib_level})"
            );
            let inline = dir_bytes(inline_dir.path());
            assert!(
                inline.len() >= 6,
                "expected Spring catalogs, got {inline:?}"
            );
            assert_eq!(
                inline,
                dir_bytes(prepared_dir.path()),
                "prepared Spring entries must be byte-identical on disk (level {zlib_level})"
            );
        }
    }

    #[test]
    fn prepared_record_for_a_different_block_falls_back_to_inline_encoding() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = ShipDiskStore::open_with_options(
            tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        let ctx = store.prepare_context();
        let rec1 = make_record(1, 0x10);
        let rec2 = make_record(2, 0x10);
        let stale = ctx.prepare(&rec2, lib_for(1, 0x10)).unwrap();
        store.commit_prepared(&rec1, &stale).unwrap();
        assert_eq!(store.get_block(1).unwrap(), Some(rec1));
        assert_eq!(store.last_block_num(), Some(1));
    }

    fn open_bg_v1(dir: &Path) -> ShipDiskStore {
        let mut store = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                retain_blocks: Some(6),
                sync_on_append: false,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap()
        .with_compaction_slack(4);
        store.set_background_compaction(true);
        store
    }

    fn append_range(store: &mut ShipDiskStore, range: std::ops::RangeInclusive<u32>, salt: u8) {
        for bn in range {
            store
                .replace_or_append_with_lib(
                    &make_realistic_ship_record(bn, salt),
                    lib_for(bn, salt),
                )
                .unwrap();
        }
    }

    /// A fork record of `salt` at `bn` that links to the stored parent of `parent_salt`
    /// (PRR-074 linkage).
    fn fork_record(bn: u32, salt: u8, parent_salt: u8) -> ShipBlockRecord {
        let mut rec = make_realistic_ship_record(bn, salt);
        rec.prev_block_id = Some(fake_id(bn - 1, parent_salt));
        rec
    }

    /// Writes the fork `range` of `salt` whose first block links to `parent_salt`.
    fn fork_range(
        store: &mut ShipDiskStore,
        range: std::ops::RangeInclusive<u32>,
        salt: u8,
        parent_salt: u8,
    ) {
        let first = *range.start();
        for bn in range {
            let rec = if bn == first {
                fork_record(bn, salt, parent_salt)
            } else {
                make_realistic_ship_record(bn, salt)
            };
            store
                .replace_or_append_with_lib(&rec, lib_for(bn, salt))
                .unwrap();
        }
    }

    fn bg_tmp_files_exist(dir: &Path) -> bool {
        dir.join(SHIP_LOG_BG_COMPACT_TMP_FILENAME).exists()
            || dir.join(SHIP_INDEX_BG_COMPACT_TMP_FILENAME).exists()
    }

    #[test]
    fn native_v1_background_mode_never_compacts_on_append() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = open_bg_v1(tmp.path());
        append_range(&mut store, 100..=125, 0x31);
        // 26 blocks >= 6 + 4: inline mode would have compacted, background mode only flags it.
        assert_eq!(store.first_block_num(), Some(100));
        assert_eq!(store.block_count(), 26);
        assert!(store.background_compaction_due());
        store.set_retain_blocks(Some(6)).unwrap();
        assert_eq!(store.first_block_num(), Some(100));
    }

    #[test]
    fn native_v1_compactor_carries_tail_appended_during_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = open_bg_v1(tmp.path());
        append_range(&mut store, 100..=111, 0x32);
        let log_before = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
            .unwrap()
            .len();
        let snapshot = store.begin_background_compaction().unwrap().expect("due");
        let begin = snapshot.begin_block();
        assert_eq!(begin, 106);
        // Appended after the snapshot, before the copy.
        append_range(&mut store, 112..=113, 0x32);
        let staged = snapshot
            .copy(&AtomicBool::new(false))
            .unwrap()
            .expect("not stopped");
        // Appended while the copy is staged, before the swap.
        append_range(&mut store, 114..=116, 0x32);
        let ranges_before = (
            store.trace_block_range(),
            store.delta_block_range(),
            store.finality_data_block_range(),
        );
        let outcome = store.finish_background_compaction(staged).unwrap();
        assert_eq!(
            outcome,
            ShipCompactionOutcome::Swapped {
                reclaimed_blocks: 6,
                carried_tail_blocks: 5,
            }
        );
        assert!(!bg_tmp_files_exist(tmp.path()));
        assert_eq!(store.first_block_num(), Some(106));
        assert_eq!(store.last_block_num(), Some(116));
        assert_eq!(
            (
                store.trace_block_range(),
                store.delta_block_range(),
                store.finality_data_block_range(),
            ),
            ranges_before
        );
        assert!(
            fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
                .unwrap()
                .len()
                < log_before + 5 * 2048
        );
        let visible_begin = store.begin_block();
        for bn in visible_begin..=116 {
            assert_eq!(
                store.get_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x32)),
                "block {bn} after swap"
            );
        }
        // Appends keep working on the swapped files, and a reopen agrees.
        append_range(&mut store, 117..=118, 0x32);
        drop(store);
        let reopened = open_bg_v1(tmp.path());
        assert_eq!(reopened.first_block_num(), Some(106));
        assert_eq!(reopened.last_block_num(), Some(118));
        assert!(!reopened.stats().index_rebuilt);
        assert_eq!(reopened.stats().truncated_tail_bytes, 0);
        for bn in reopened.begin_block()..=118 {
            assert_eq!(
                reopened.get_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x32))
            );
        }
    }

    #[test]
    fn native_v1_compactor_aborts_on_concurrent_truncate() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = open_bg_v1(tmp.path());
        append_range(&mut store, 100..=111, 0x33);
        let snapshot = store.begin_background_compaction().unwrap().expect("due");
        let staged = snapshot
            .copy(&AtomicBool::new(false))
            .unwrap()
            .expect("not stopped");
        assert!(bg_tmp_files_exist(tmp.path()));
        // Fork rewind while the copy is staged: the same offsets now hold other records.
        fork_range(&mut store, 110..=112, 0x44, 0x33);
        let outcome = store.finish_background_compaction(staged).unwrap();
        assert_eq!(outcome, ShipCompactionOutcome::Aborted);
        assert!(!bg_tmp_files_exist(tmp.path()));
        assert_eq!(store.first_block_num(), Some(100));
        assert_eq!(
            store.get_block(110).unwrap(),
            Some(fork_record(110, 0x44, 0x33))
        );

        // A truncate between the snapshot and the copy is caught as well.
        let snapshot = store.begin_background_compaction().unwrap().expect("due");
        store.truncate_from(112).unwrap();
        fork_range(&mut store, 112..=112, 0x55, 0x44);
        let staged = snapshot.copy(&AtomicBool::new(false));
        if let Ok(Some(staged)) = staged {
            assert_eq!(
                store.finish_background_compaction(staged).unwrap(),
                ShipCompactionOutcome::Aborted
            );
        }
        assert!(!bg_tmp_files_exist(tmp.path()));

        // A fresh attempt with no interference succeeds.
        let snapshot = store.begin_background_compaction().unwrap().expect("due");
        let staged = snapshot
            .copy(&AtomicBool::new(false))
            .unwrap()
            .expect("not stopped");
        assert!(matches!(
            store.finish_background_compaction(staged).unwrap(),
            ShipCompactionOutcome::Swapped { .. }
        ));
        assert_eq!(store.first_block_num(), Some(107));
        assert_eq!(
            store.get_block(112).unwrap(),
            Some(fork_record(112, 0x55, 0x44))
        );
    }

    #[test]
    fn native_v1_store_refuses_writes_after_a_failed_compaction_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = open_bg_v1(tmp.path());
        append_range(&mut store, 100..=102, 0x35);
        store.mark_unusable("background compaction swap failed: test");
        let rec = make_realistic_ship_record(103, 0x35);
        let err = store
            .replace_or_append_with_lib(&rec, lib_for(103, 0x35))
            .unwrap_err();
        assert!(err.to_string().contains("unusable"), "{err}");
        assert!(store.truncate_from(101).is_err());
        assert_eq!(store.last_block_num(), Some(102));
        assert_eq!(
            store.get_block(101).unwrap(),
            Some(make_realistic_ship_record(101, 0x35))
        );
    }

    #[test]
    fn native_v1_compactor_copy_stops_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = open_bg_v1(tmp.path());
        append_range(&mut store, 100..=111, 0x34);
        let snapshot = store.begin_background_compaction().unwrap().expect("due");
        assert!(snapshot.copy(&AtomicBool::new(true)).unwrap().is_none());
        assert!(!bg_tmp_files_exist(tmp.path()));
        assert_eq!(store.first_block_num(), Some(100));
    }

    // ---- PRR-074: Spring `pack_and_write_entry` dedupe and prev-id linkage ----

    /// Writes 1..=20 (salt 0x31) through the node's prepared path, then checks the Spring
    /// append rules: an identical replay of a stored block (through both entry points) changes
    /// no file and keeps the suffix; a record that does not link to the stored block below it
    /// fails with `ForkMismatch` and changes nothing; a different block at a stored height
    /// still rewinds.
    fn prr074_check_dedupe_and_linkage(opts: &ShipDiskStoreOptions, replay_bn: u32) {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = ShipDiskStore::open_with_options(tmp.path(), opts.clone()).unwrap();
        let ctx = store.prepare_context();
        for bn in 1u32..=20 {
            let rec = make_realistic_ship_record(bn, 0x31);
            let prepared = ctx.prepare(&rec, lib_for(bn, 0x31)).unwrap();
            assert!(!store.commit_prepared(&rec, &prepared).unwrap());
        }
        store.sync_all().unwrap();
        let before = dir_bytes(tmp.path());

        // Identical replay: no rewrite, no truncation of 11..=20.
        let same = make_realistic_ship_record(replay_bn, 0x31);
        let prepared = ctx.prepare(&same, lib_for(replay_bn, 0x31)).unwrap();
        assert!(!store.commit_prepared(&same, &prepared).unwrap());
        assert!(
            !store
                .replace_or_append_with_lib(&same, lib_for(replay_bn, 0x31))
                .unwrap()
        );
        store.sync_all().unwrap();
        assert_eq!(store.last_block_num(), Some(20));
        assert_eq!(
            dir_bytes(tmp.path()),
            before,
            "identical replay rewrote files"
        );

        // Missed fork change: #21 whose prev is not the stored #20.
        let mut unlinked = make_realistic_ship_record(21, 0x31);
        unlinked.prev_block_id = Some(fake_id(20, 0x99));
        let err = store
            .replace_or_append_with_lib(&unlinked, lib_for(21, 0x31))
            .expect_err("unlinked record must be refused");
        assert!(
            matches!(
                err,
                ShipStoreError::ForkMismatch { block_num: 21, expected, actual }
                    if expected == fake_id(20, 0x31) && actual == fake_id(20, 0x99)
            ),
            "{err}"
        );
        let prepared = ctx.prepare(&unlinked, lib_for(21, 0x31)).unwrap();
        assert!(matches!(
            store.commit_prepared(&unlinked, &prepared),
            Err(ShipStoreError::ForkMismatch { .. })
        ));
        // A rewind must link to the stored block below it too.
        let mut bad_rewind = make_realistic_ship_record(18, 0x32);
        bad_rewind.prev_block_id = Some(fake_id(17, 0x32));
        assert!(matches!(
            store.replace_or_append_with_lib(&bad_rewind, lib_for(18, 0x31)),
            Err(ShipStoreError::ForkMismatch { block_num: 18, .. })
        ));
        store.sync_all().unwrap();
        assert_eq!(store.last_block_num(), Some(20));
        assert_eq!(
            dir_bytes(tmp.path()),
            before,
            "a refused record changed files"
        );

        // A different block at a stored height still rewinds (fork switch).
        let mut fork = make_realistic_ship_record(18, 0x32);
        fork.prev_block_id = Some(fake_id(17, 0x31));
        assert!(
            store
                .replace_or_append_with_lib(&fork, lib_for(18, 0x31))
                .unwrap()
        );
        assert_eq!(store.last_block_num(), Some(18));
        assert_eq!(store.get_block_id(18).unwrap(), Some(fake_id(18, 0x32)));
    }

    #[test]
    fn prr074_native_v1_replace_or_append_identical_block_is_noop_and_checks_linkage() {
        prr074_check_dedupe_and_linkage(
            &ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
            10,
        );
    }

    #[test]
    fn prr074_native_v2_replace_or_append_identical_block_is_noop_and_checks_linkage() {
        prr074_check_dedupe_and_linkage(
            &ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                stride: 16,
                frame_blocks: 8,
                ..ShipDiskStoreOptions::default()
            },
            19,
        );
    }

    #[test]
    fn prr074_spring_replace_or_append_identical_block_is_noop_and_checks_linkage() {
        prr074_check_dedupe_and_linkage(
            &ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                sync_on_append: false,
                stride: 10,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            },
            10,
        );
    }

    /// PRR-074 / Issue #199: an existing same-ID record (`block_num <= last`) missing a required
    /// stream must fail closed without rewinding or truncating the stored suffix, whereas an
    /// interrupted Spring tip append (`block_num == last + 1`, only some catalogs wrote it) still
    /// rewinds the ahead catalog and writes the complete tip block.
    #[test]
    fn prr074_missing_stream_at_existing_height_fails_closed_and_interrupted_spring_tip_rewinds() {
        // NativeV1: block #10 (<= last 12) lacks the deltas stream — must fail closed and keep
        // blocks #1..=#12 completely untouched on disk.
        let tmp = tempfile::tempdir().unwrap();
        let mut store = ShipDiskStore::open_with_options(
            tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        for bn in 1u32..=12 {
            let mut rec = make_realistic_ship_record(bn, 0x41);
            if bn == 10 {
                rec.deltas = None;
            }
            store
                .replace_or_append_with_lib(&rec, lib_for(bn, 0x41))
                .unwrap();
        }
        store.sync_all().unwrap();
        let before = dir_bytes(tmp.path());
        let full = make_realistic_ship_record(10, 0x41);
        let err = store
            .replace_or_append_with_lib(&full, lib_for(10, 0x41))
            .expect_err("an incomplete existing same-ID record must fail closed, never rewind");
        assert!(
            matches!(
                err,
                ShipStoreError::MissingStreams { block_num: 10, ref missing }
                    if missing.contains("deltas")
            ),
            "unexpected error: {err:?}"
        );
        store.sync_all().unwrap();
        assert_eq!(
            store.last_block_num(),
            Some(12),
            "suffix must not be truncated"
        );
        assert_eq!(
            dir_bytes(tmp.path()),
            before,
            "failing closed must leave all on-disk files unchanged"
        );

        // Spring: the trace catalog is ahead (an interrupted append left #13 only there).
        let tmp = tempfile::tempdir().unwrap();
        let opts = ShipDiskStoreOptions {
            format: ShipStorageFormat::Spring,
            sync_on_append: false,
            stride: 10,
            streams: ShipStreamMask::ALL,
            ..ShipDiskStoreOptions::default()
        };
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), opts.clone()).unwrap();
            for bn in 1u32..=12 {
                store
                    .replace_or_append_with_lib(
                        &make_realistic_ship_record(bn, 0x42),
                        lib_for(bn, 0x42),
                    )
                    .unwrap();
            }
            let mut partial = make_realistic_ship_record(13, 0x42);
            partial.deltas = None;
            partial.finality_data = None;
            store
                .replace_or_append_with_lib(&partial, lib_for(13, 0x42))
                .unwrap();
            assert_eq!(store.last_block_num(), Some(12), "common tip");
            let full = make_realistic_ship_record(13, 0x42);
            assert!(
                store
                    .replace_or_append_with_lib(&full, lib_for(13, 0x42))
                    .unwrap(),
                "a block only some catalogs hold must be rewound"
            );
            assert_eq!(store.last_block_num(), Some(13));
            assert_eq!(store.get_block(13).unwrap().unwrap().deltas, full.deltas);
        }
    }

    /// PRR-074: on a `Hybrid` store, an identical replay of a read-only Spring block at or
    /// below the cutoff is a no-op instead of a `RewindBelowCutoff` failure, and the native
    /// side dedupes and checks linkage like the other formats.
    #[test]
    fn prr074_hybrid_identical_replay_is_noop_on_both_sides_and_checks_linkage() {
        let spring_tmp = tempfile::tempdir().unwrap();
        let hybrid_tmp = tempfile::tempdir().unwrap();
        {
            let mut spring = ShipDiskStore::open_with_options(
                spring_tmp.path(),
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    stride: 16,
                    sync_on_append: false,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .unwrap();
            for bn in 1u32..=30 {
                spring
                    .append(&make_realistic_ship_record(bn, 0x51))
                    .unwrap();
            }
            spring.sync_all().unwrap();
        }
        let _ = fs::remove_file(spring_tmp.path().join(".antelope.lock"));
        let mut store = ShipDiskStore::open_with_options(
            hybrid_tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Hybrid,
                spring_dir: Some(spring_tmp.path().to_path_buf()),
                hybrid_cutoff_block: Some(30),
                chain_id: Some(fake_id(0, 0xCC)),
                stride: 16,
                frame_blocks: 8,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        for bn in 31u32..=40 {
            store
                .replace_or_append_with_lib(
                    &make_realistic_ship_record(bn, 0x51),
                    lib_for(bn, 0x51),
                )
                .unwrap();
        }
        store.sync_all().unwrap();
        let before = dir_bytes(hybrid_tmp.path());

        // Read-only Spring side: the stored record carries no raw block, which Spring never
        // stores, so an identical replay is still complete.
        let below = make_realistic_ship_record(29, 0x51);
        assert!(
            !store
                .replace_or_append_with_lib(&below, lib_for(29, 0x51))
                .unwrap()
        );
        // Native side.
        let native = make_realistic_ship_record(35, 0x51);
        assert!(
            !store
                .replace_or_append_with_lib(&native, lib_for(35, 0x51))
                .unwrap()
        );
        store.sync_all().unwrap();
        assert_eq!(store.last_block_num(), Some(40));
        assert_eq!(dir_bytes(hybrid_tmp.path()), before);

        let mut unlinked = make_realistic_ship_record(41, 0x51);
        unlinked.prev_block_id = Some(fake_id(40, 0x52));
        assert!(matches!(
            store.replace_or_append_with_lib(&unlinked, lib_for(41, 0x51)),
            Err(ShipStoreError::ForkMismatch { block_num: 41, .. })
        ));
        // A different block below the cutoff is still refused.
        let mut other = make_realistic_ship_record(29, 0x53);
        other.prev_block_id = Some(fake_id(28, 0x51));
        assert!(matches!(
            store.replace_or_append_with_lib(&other, lib_for(29, 0x51)),
            Err(ShipStoreError::RewindBelowCutoff { .. })
        ));
    }
}

#[cfg(test)]
mod tail_recovery_tests {
    use super::*;
    use crate::tail_recovery::{TORN_TAIL_BACKUP_INFIX, TORN_TAIL_WINDOW_BYTES};

    const FIRST: u32 = 1_000;
    /// Incompressible payload per record, so the log grows predictably.
    const PAYLOAD: usize = 8 * 1024;

    fn fake_id(num: u32) -> Checksum256 {
        let mut bytes = [0x5A; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn noisy_record(bn: u32) -> ShipBlockRecord {
        let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(bn);
        let raw = (0..PAYLOAD)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        ShipBlockRecord {
            block_num: bn,
            block_id: fake_id(bn),
            prev_block_id: Some(fake_id(bn - 1)),
            raw_block: Some(raw),
            traces: None,
            deltas: None,
            finality_data: None,
        }
    }

    fn open_v1(dir: &Path) -> Result<ShipDiskStore, ShipStoreError> {
        ShipDiskStore::open_with_config(
            dir,
            ShipDiskStoreConfig {
                retain_blocks: None,
                sync_on_append: false,
            },
        )
    }

    /// Writes `count` records starting at [`FIRST`] and returns each record's index entry.
    fn write_v1(dir: &Path, count: u32) -> Vec<ShipIndexEntry> {
        let mut store = open_v1(dir).expect("open fresh NativeV1");
        for bn in FIRST..FIRST + count {
            store.append(&noisy_record(bn)).expect("append");
        }
        store.sync_all().expect("sync");
        (0..u64::from(count))
            .map(|i| store.read_raw_index_entry(i).expect("index entry"))
            .collect()
    }

    fn backups(dir: &Path) -> Vec<PathBuf> {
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
        let mut raw = fs::read(path).unwrap();
        raw[usize::try_from(offset).unwrap()] ^= 0xFF;
        fs::write(path, raw).unwrap();
    }

    fn verified_bytes() -> u64 {
        NATIVE_V1_OPEN_VERIFIED_BYTES.with(std::cell::Cell::get)
    }

    #[test]
    fn native_v1_mid_file_corruption_fails_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let entries = write_v1(tmp.path(), 1_100);
        let log_path = tmp.path().join(SHIP_LOG_FILENAME);
        let index_path = tmp.path().join(SHIP_INDEX_FILENAME);
        let bad = &entries[100];
        flip_byte(&log_path, bad.log_offset + RECORD_HEADER_BYTES as u64 + 10);
        let after_bad = fs::metadata(&log_path).unwrap().len() - bad.log_offset;
        assert!(
            after_bad > TORN_TAIL_WINDOW_BYTES + PAYLOAD as u64,
            "{after_bad}"
        );

        // With a consistent index the open trusts older records and keeps all history; the
        // damaged record is still rejected by its CRC on read.
        {
            let store = open_v1(tmp.path()).expect("index-anchored open");
            assert_eq!(store.block_count(), 1_100);
            assert_eq!(store.stats().truncated_tail_bytes, 0);
            assert!(matches!(
                store.get_block(FIRST + 100),
                Err(ShipStoreError::Corrupt(_))
            ));
            assert_eq!(
                store.get_block(FIRST + 101).unwrap(),
                Some(noisy_record(FIRST + 101))
            );
        }

        // Without the index the full scan reaches the damaged record: the open must refuse
        // instead of silently dropping the 1,000 records behind it.
        fs::remove_file(&index_path).unwrap();
        let log_before = fs::read(&log_path).unwrap();
        let err = open_v1(tmp.path()).expect_err("mid-file corruption must fail closed");
        let msg = err.to_string();
        assert!(matches!(err, ShipStoreError::Corrupt(_)), "{msg}");
        assert!(msg.contains("refusing to truncate"), "{msg}");
        assert!(msg.contains("ship repair"), "{msg}");
        assert!(msg.contains(&format!("offset {}", bad.log_offset)), "{msg}");
        assert_eq!(fs::read(&log_path).unwrap(), log_before);
        assert_eq!(fs::metadata(&index_path).map(|m| m.len()).unwrap_or(0), 0);
        assert!(backups(tmp.path()).is_empty());
    }

    #[test]
    fn native_v1_torn_final_record_is_backed_up_and_truncated() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let entries = write_v1(tmp.path(), 12);
        let log_path = tmp.path().join(SHIP_LOG_FILENAME);
        let last = entries.last().unwrap();
        let cut = last.log_offset + RECORD_HEADER_BYTES as u64 + 100;
        let original = fs::read(&log_path).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&log_path)
            .unwrap()
            .set_len(cut)
            .unwrap();

        let store = open_v1(tmp.path()).expect("torn final record is recovered");
        assert_eq!(store.block_count(), 11);
        assert_eq!(store.last_block_num(), Some(FIRST + 10));
        assert_eq!(store.stats().truncated_tail_bytes, cut - last.log_offset);
        assert_eq!(
            fs::metadata(&log_path).unwrap().len(),
            last.log_offset,
            "log ends at the last whole record"
        );
        let backup = backups(tmp.path());
        assert_eq!(backup.len(), 1, "{backup:?}");
        let start = usize::try_from(last.log_offset).unwrap();
        let end = usize::try_from(cut).unwrap();
        assert_eq!(fs::read(&backup[0]).unwrap(), original[start..end]);
    }

    #[test]
    fn native_v1_zero_filled_tail_is_truncated() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let entries = write_v1(tmp.path(), 8);
        let log_path = tmp.path().join(SHIP_LOG_FILENAME);
        let clean_len = fs::metadata(&log_path).unwrap().len();
        assert_eq!(
            clean_len,
            entries.last().unwrap().log_offset + u64::from(entries.last().unwrap().record_len)
        );
        // An allocated but never written extent (e.g. after power loss) far past the window.
        let zero_len = 2 * TORN_TAIL_WINDOW_BYTES;
        OpenOptions::new()
            .write(true)
            .open(&log_path)
            .unwrap()
            .set_len(clean_len + zero_len)
            .unwrap();

        let store = open_v1(tmp.path()).expect("zero-filled tail is recovered");
        assert_eq!(store.block_count(), 8);
        assert_eq!(store.stats().truncated_tail_bytes, zero_len);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), clean_len);
        let backup = backups(tmp.path());
        assert_eq!(backup.len(), 1, "{backup:?}");
        assert_eq!(
            fs::metadata(&backup[0]).unwrap().len(),
            TORN_TAIL_WINDOW_BYTES,
            "only the bounded window is backed up"
        );
    }

    #[test]
    fn native_v1_repair_mode_truncates_after_backup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ship_dir = tmp.path().join("ship");
        let entries = write_v1(&ship_dir, 1_100);
        let log_path = ship_dir.join(SHIP_LOG_FILENAME);
        let index_path = ship_dir.join(SHIP_INDEX_FILENAME);
        flip_byte(
            &log_path,
            entries[100].log_offset + RECORD_HEADER_BYTES as u64 + 10,
        );
        fs::remove_file(&index_path).unwrap();
        assert!(open_v1(&ship_dir).is_err(), "normal open refuses");
        let original_log = fs::read(&log_path).unwrap();

        let backup_dir = tmp.path().join("ship-backup");
        let report = repair_ship_store(&ShipRepairOptions {
            dir: ship_dir.clone(),
            format: ShipStorageFormat::NativeV1,
            retained_dir: None,
            stride: DEFAULT_STRIDE,
            backup_dir: Some(backup_dir.clone()),
        })
        .expect("explicit repair truncates");
        assert_eq!(report.format, "NativeV1");
        assert_eq!(report.block_count, 100);
        assert_eq!(report.first_block_num, Some(FIRST));
        assert_eq!(report.last_block_num, Some(FIRST + 99));
        assert_eq!(
            report.truncated_bytes,
            original_log.len() as u64 - entries[100].log_offset
        );
        assert_eq!(
            fs::read(backup_dir.join(SHIP_LOG_FILENAME)).unwrap(),
            original_log
        );
        assert!(
            backups(&ship_dir).is_empty(),
            "repair relies on the full copy"
        );

        // An existing backup directory is never overwritten.
        assert!(
            repair_ship_store(&ShipRepairOptions {
                dir: ship_dir.clone(),
                format: ShipStorageFormat::Auto,
                retained_dir: None,
                stride: DEFAULT_STRIDE,
                backup_dir: Some(backup_dir),
            })
            .is_err()
        );

        let reopened = open_v1(&ship_dir).expect("repaired store opens normally");
        assert_eq!(reopened.block_count(), 100);
        assert_eq!(reopened.stats().truncated_tail_bytes, 0);
        assert_eq!(
            reopened.get_block(FIRST + 99).unwrap(),
            Some(noisy_record(FIRST + 99))
        );
    }

    #[test]
    fn spring_repair_backs_up_and_reopens_only_present_catalogs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ship_dir = tmp.path().join("ship");
        let options = ShipDiskStoreOptions {
            format: ShipStorageFormat::Spring,
            sync_on_append: false,
            stride: 0,
            zlib_level: 0,
            streams: ShipStreamMask {
                raw_block: false,
                traces: true,
                deltas: true,
                finality_data: false,
            },
            ..ShipDiskStoreOptions::default()
        };
        {
            let mut store = ShipDiskStore::open_with_options(&ship_dir, options.clone()).unwrap();
            for bn in 1..=6u32 {
                let mut rec = noisy_record(bn);
                rec.traces = rec.raw_block.take();
                rec.deltas = Some(format!("deltas-{bn}").into_bytes());
                store.append(&rec).unwrap();
            }
            store.sync_all().unwrap();
        }
        // Damage the trace log's 4th entry framing, tear its tail and drop its index.
        let trace_log = ship_dir.join("trace_history.log");
        let trace_index = ship_dir.join("trace_history.index");
        let offsets: Vec<u64> = fs::read(&trace_index)
            .unwrap()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        flip_byte(&trace_log, offsets[4] - 8);
        OpenOptions::new()
            .append(true)
            .open(&trace_log)
            .unwrap()
            .write_all(&[0xA7; 29])
            .unwrap();
        fs::remove_file(&trace_index).unwrap();
        let damaged = fs::read(&trace_log).unwrap();

        let backup_dir = tmp.path().join("ship-backup");
        let report = repair_ship_store(&ShipRepairOptions {
            dir: ship_dir.clone(),
            format: ShipStorageFormat::Auto,
            retained_dir: None,
            stride: 0,
            backup_dir: Some(backup_dir.clone()),
        })
        .expect("Spring repair");
        assert_eq!(report.format, "Spring");
        assert_eq!(report.truncated_bytes, damaged.len() as u64 - offsets[3]);
        let mut copied: Vec<String> = report
            .backed_up_files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        copied.sort();
        assert_eq!(
            copied,
            [
                "chain_state_history.index",
                "chain_state_history.log",
                "trace_history.log"
            ]
        );
        assert_eq!(
            fs::read(backup_dir.join("trace_history.log")).unwrap(),
            damaged
        );
        assert!(
            !ship_dir.join("finality_data_history.log").exists(),
            "repair must not create catalogs the node never wrote"
        );
        assert_eq!(fs::metadata(&trace_log).unwrap().len(), offsets[3]);
    }

    #[test]
    fn native_v1_index_anchored_open_verifies_suffix_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let entries = write_v1(tmp.path(), 300);
        let all_bytes: u64 = entries.iter().map(|e| u64::from(e.record_len)).sum();
        let suffix_bytes: u64 = entries[entries.len() - NATIVE_V1_VERIFY_SUFFIX_RECORDS..]
            .iter()
            .map(|e| u64::from(e.record_len))
            .sum();

        {
            let store = open_v1(tmp.path()).expect("index-anchored open");
            assert_eq!(verified_bytes(), suffix_bytes);
            assert!(!store.stats().index_rebuilt);
            assert_eq!(store.block_count(), 300);
            assert_eq!(store.head().block_num, FIRST + 299);
            assert_eq!(store.head().block_id, fake_id(FIRST + 299));
            assert_eq!(
                store.get_block(FIRST + 3).unwrap(),
                Some(noisy_record(FIRST + 3))
            );
        }

        // A damaged record inside the verified suffix forces the full scan.
        let log_path = tmp.path().join(SHIP_LOG_FILENAME);
        let last = *entries.last().unwrap();
        flip_byte(&log_path, last.log_offset + RECORD_HEADER_BYTES as u64 + 1);
        {
            let store = open_v1(tmp.path()).expect("torn final record is recovered");
            assert_eq!(verified_bytes(), all_bytes);
            assert_eq!(store.block_count(), 299);
            assert!(store.stats().index_rebuilt);
            assert_eq!(backups(tmp.path()).len(), 1);
        }

        // A missing index always takes the full scan.
        fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
        let store = open_v1(tmp.path()).expect("full scan");
        assert_eq!(verified_bytes(), all_bytes - u64::from(last.record_len));
        assert_eq!(store.block_count(), 299);
    }
}

#[cfg(test)]
mod initial_state_tests {
    //! PRR-061: the initial full-state `chain_state_history` entry.
    use super::*;
    use crate::ship_initial_state::{
        SHIP_INITIAL_STATE_MANIFEST_FILENAME, ShipInitialStateManifest,
    };
    use crate::ship_store_spring::{SpringShipCatalog, decode_spring_payload};

    const H: u32 = 100;

    fn id(num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn record(num: u32) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num: num,
            block_id: id(num, 7),
            prev_block_id: Some(id(num - 1, 7)),
            raw_block: Some(format!("block-{num}").into_bytes()),
            traces: Some(format!("traces-{num}").into_bytes()),
            deltas: Some(format!("deltas-{num}").into_bytes()),
            finality_data: Some(format!("finality-{num}").into_bytes()),
        }
    }

    /// Deterministic payload, partly compressible.
    fn payload(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|i| {
                if i % 3 == 0 {
                    return (i % 251) as u8;
                }
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn opts(format: ShipStorageFormat) -> ShipDiskStoreOptions {
        ShipDiskStoreOptions {
            format,
            sync_on_append: false,
            chain_id: Some(id(0, 0xC1)),
            ..ShipDiskStoreOptions::default()
        }
    }

    /// Writes `data` as the initial state of `H`, in chunks like the core writer.
    fn write_initial(store: &mut ShipDiskStore, data: &[u8]) -> ShipInitialState {
        store
            .write_initial_state(H, id(H, 7), id(H - 1, 7), &mut |out| {
                for chunk in data.chunks(4093) {
                    out.write_all(chunk)?;
                }
                Ok(())
            })
            .expect("write initial state")
    }

    fn initial_state_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|n| n.starts_with("ship_initial_state"))
            .collect();
        names.sort();
        names
    }

    fn assert_sidecar_view(store: &ShipDiskStore, data: &[u8], last: u32) {
        assert_eq!(store.first_block_num(), Some(H));
        assert_eq!(store.begin_block(), H);
        assert_eq!(store.last_block_num(), Some(last));
        assert_eq!(store.end_block(), last + 1);
        assert_eq!(store.block_count(), u64::from(last - H + 1));
        assert_eq!(store.delta_block_range(), (H, last + 1));
        if last == H {
            assert_eq!(store.trace_block_range(), (0, 0));
            assert_eq!(store.head().block_num, H);
            assert_eq!(store.head().block_id, id(H, 7));
        } else {
            assert_eq!(store.trace_block_range(), (H + 1, last + 1));
        }
        let stats = store.stats();
        assert_eq!(stats.first_block_num, H);
        assert_eq!(stats.last_block_num, last);
        assert_eq!(stats.total_block_count, u64::from(last - H + 1));
        let rec = store.get_block(H).unwrap().expect("initial state block");
        assert_eq!(rec.block_id, id(H, 7));
        assert_eq!(rec.prev_block_id, Some(id(H - 1, 7)));
        assert_eq!(rec.deltas.as_deref(), Some(data));
        assert_eq!(rec.traces, None);
        assert_eq!(rec.finality_data, None);
        assert_eq!(store.get_block_id(H).unwrap(), Some(id(H, 7)));
        assert_eq!(store.get_block_id(H - 1).unwrap(), Some(id(H - 1, 7)));
        assert_eq!(store.get_prev_block_id(H).unwrap(), Some(id(H - 1, 7)));
        let raw = store
            .read_block_raw(H, ShipStreamMask::ALL)
            .unwrap()
            .expect("raw read")
            .decode()
            .unwrap();
        assert_eq!(raw, rec);
    }

    #[test]
    fn native_v2_genesis_requires_contiguous_deltas_through_the_sidecar_checkpoint() {
        const CHECKPOINT: u32 = 85;
        for (salt, missing_delta) in [
            (9, None),
            (7, Some(1)),
            (7, Some(42)),
            (7, Some(CHECKPOINT)),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let options = opts(ShipStorageFormat::NativeV2);
            {
                let mut store =
                    ShipDiskStore::open_with_options(tmp.path(), options.clone()).unwrap();
                for n in 1..=CHECKPOINT + 1 {
                    let mut rec = record(n);
                    if missing_delta == Some(n) {
                        rec.deltas = None;
                    }
                    store
                        .replace_or_append_with_lib(&rec, BlockPosition::default())
                        .unwrap();
                }
                store.sync_all().unwrap();
                if missing_delta == Some(42) {
                    assert_eq!(store.get_block(1).unwrap(), Some(record(1)));
                    assert!(store.get_block(42).unwrap().unwrap().deltas.is_none());
                    assert_eq!(
                        store.get_block(CHECKPOINT).unwrap(),
                        Some(record(CHECKPOINT))
                    );
                }
            }
            initial_state::write_sidecar(
                tmp.path(),
                CHECKPOINT,
                id(CHECKPOINT, salt),
                id(CHECKPOINT - 1, 7),
                options.chain_id,
                options.zlib_level,
                &mut |out| out.write_all(&[0]),
            )
            .unwrap();
            assert!(matches!(
                ShipDiskStore::open_with_options(tmp.path(), options),
                Err(ShipStoreError::Corrupt(message)) if message.contains("at or below")
            ));
        }
    }

    #[test]
    fn native_sidecar_served_and_counted() {
        for format in [ShipStorageFormat::NativeV1, ShipStorageFormat::NativeV2] {
            let tmp = tempfile::tempdir().unwrap();
            let data = payload(300_000, 1);
            {
                let mut store = ShipDiskStore::open_with_options(tmp.path(), opts(format)).unwrap();
                let state = write_initial(&mut store, &data);
                assert_eq!(state.location, ShipInitialStateLocation::Sidecar);
                assert_eq!(state.uncompressed_len, data.len() as u64);
                assert_sidecar_view(&store, &data, H);

                // The next record must be `H + 1` and link to the initial-state block.
                let mut skip = record(H + 2);
                skip.prev_block_id = Some(id(H + 1, 7));
                assert!(matches!(
                    store.replace_or_append_with_lib(&skip, BlockPosition::default()),
                    Err(ShipStoreError::NonContiguous { expected, actual })
                        if expected == H + 1 && actual == H + 2
                ));
                let mut fork = record(H + 1);
                fork.prev_block_id = Some(id(H, 9));
                assert!(matches!(
                    store.replace_or_append_with_lib(&fork, BlockPosition::default()),
                    Err(ShipStoreError::ForkMismatch { .. })
                ));
                for bn in H + 1..=H + 3 {
                    store
                        .replace_or_append_with_lib(&record(bn), BlockPosition::default())
                        .unwrap();
                }
                assert_sidecar_view(&store, &data, H + 3);
                assert_eq!(store.get_prev_block_id(H + 1).unwrap(), Some(id(H, 7)));
                // A rewind record right above the entry must still link to it.
                let mut rewind = record(H + 1);
                rewind.block_id = id(H + 1, 9);
                rewind.prev_block_id = Some(id(H, 9));
                assert!(matches!(
                    store.replace_or_append_with_lib(&rewind, BlockPosition::default()),
                    Err(ShipStoreError::ForkMismatch { block_num, expected, actual })
                        if block_num == H + 1 && expected == id(H, 7) && actual == id(H, 9)
                ));
                assert_sidecar_view(&store, &data, H + 3);
                store.sync_all().unwrap();
            }
            // A restart keeps the entry and does not need another one.
            let store = ShipDiskStore::open_with_options(tmp.path(), opts(format)).unwrap();
            assert_sidecar_view(&store, &data, H + 3);
            assert_eq!(
                store.initial_state().map(|s| s.block_num),
                Some(H),
                "{format:?}"
            );
        }
    }

    #[test]
    fn archive_truncate_at_or_below_initial_state_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let data = payload(10_000, 2);
        let mut store =
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                .unwrap();
        write_initial(&mut store, &data);
        for bn in H + 1..=H + 4 {
            store.append(&record(bn)).unwrap();
        }
        for from in [1, H - 1, H] {
            assert!(matches!(
                store.truncate_from(from),
                Err(ShipStoreError::WouldRemoveInitialState { requested, initial_state_block })
                    if requested == from && initial_state_block == H
            ));
        }
        assert_eq!(store.last_block_num(), Some(H + 4), "nothing was removed");
        // A record at the initial-state block would rewrite its chain_state entry.
        assert!(matches!(
            store.replace_or_append_with_lib(&record(H), BlockPosition::default()),
            Err(ShipStoreError::WouldRemoveInitialState { .. })
        ));
        // A fork rewind above it works and keeps it.
        assert_eq!(store.truncate_from(H + 1).unwrap(), 4);
        assert_sidecar_view(&store, &data, H);

        // The archive refuses too, and keeps RAM and disk unchanged.
        let archive = crate::ship_server::ShipArchive::with_disk_store(
            id(0, 0xC1),
            0,
            true,
            true,
            true,
            store,
        );
        assert!(matches!(
            archive.truncate_from(H),
            Err(ShipStoreError::WouldRemoveInitialState { .. })
        ));
        assert_eq!(archive.status_v1().base.chain_state_begin_block, H);
        assert_eq!(archive.status_v1().base.head.block_num, H);
    }

    #[test]
    fn delete_initial_state_removes_sidecar_and_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store =
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV1))
                .unwrap();
        write_initial(&mut store, &payload(5_000, 3));
        store.append(&record(H + 1)).unwrap();
        assert_eq!(initial_state_files(tmp.path()).len(), 2);
        store.delete_initial_state().unwrap();
        assert_eq!(store.truncate_from(1).unwrap(), 1);
        assert!(initial_state_files(tmp.path()).is_empty());
        assert_eq!(store.last_block_num(), None);
        assert_eq!(store.delta_block_range(), (0, 0));
        drop(store);
        let store = ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV1))
            .unwrap();
        assert!(store.initial_state().is_none());
    }

    #[test]
    fn crash_leftovers_are_removed_and_a_damaged_sidecar_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        // A crash before the manifest named the sidecar leaves only orphans.
        fs::write(
            tmp.path().join("ship_initial_state-100-dead.bin.tmp"),
            b"partial",
        )
        .unwrap();
        fs::write(
            tmp.path().join("ship_initial_state-100-beef.bin"),
            b"orphan",
        )
        .unwrap();
        let mut store =
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                .unwrap();
        assert!(store.initial_state().is_none());
        assert!(initial_state_files(tmp.path()).is_empty());
        let state = write_initial(&mut store, &payload(50_000, 4));
        drop(store);

        // A sidecar whose length disagrees with its manifest is never served.
        let path = state.sidecar_path.expect("sidecar");
        let f = OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(state.stored_len / 2).unwrap();
        drop(f);
        assert!(matches!(
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2)),
            Err(ShipStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn retention_drops_the_initial_state_once_the_window_moves_past_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut options = opts(ShipStorageFormat::NativeV1);
        options.retain_blocks = Some(3);
        let mut store = ShipDiskStore::open_with_options(tmp.path(), options).unwrap();
        write_initial(&mut store, &payload(5_000, 5));
        for bn in H + 1..=H + 3 {
            store.append(&record(bn)).unwrap();
        }
        assert_eq!(store.begin_block(), H, "the window still starts at H + 1");
        store.append(&record(H + 4)).unwrap();
        assert!(store.initial_state().is_none());
        assert!(initial_state_files(tmp.path()).is_empty());
        assert_eq!(store.delta_block_range(), (H + 2, H + 5));
        assert_eq!(store.get_block(H).unwrap(), None);
    }

    fn spring_opts() -> ShipDiskStoreOptions {
        ShipDiskStoreOptions {
            stride: 0,
            zlib_level: 1,
            ..opts(ShipStorageFormat::Spring)
        }
    }

    #[test]
    fn spring_format_initial_entry_is_spring_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let data = payload(400_000, 6);
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
            let state = write_initial(&mut store, &data);
            assert_eq!(state.location, ShipInitialStateLocation::ChainStateHistory);
            assert!(state.complete);
            assert_eq!(state.uncompressed_len, data.len() as u64);
            store.sync_all().unwrap();
        }

        // Spring `log.hpp` layout: header, `tag == 1`, uncompressed size, zlib, trailer.
        let log = fs::read(tmp.path().join("chain_state_history.log")).unwrap();
        let magic = u64::from_le_bytes(log[0..8].try_into().unwrap());
        assert!(crate::ship_store_spring::is_ship_magic(magic));
        assert_eq!(&log[8..40], id(H, 7).as_bytes());
        let payload_size =
            usize::try_from(u64::from_le_bytes(log[40..48].try_into().unwrap())).unwrap();
        assert_eq!(log.len(), 48 + payload_size + 8);
        assert_eq!(u32::from_le_bytes(log[48..52].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_le_bytes(log[52..60].try_into().unwrap()),
            data.len() as u64
        );
        assert_eq!(
            u64::from_le_bytes(log[48 + payload_size..].try_into().unwrap()),
            0
        );
        let (_, decoded) = decode_spring_payload(&log[48..48 + payload_size], H).unwrap();
        assert_eq!(decoded, data);
        assert_eq!(
            fs::read(tmp.path().join("chain_state_history.index")).unwrap(),
            0u64.to_le_bytes()
        );
        // Byte for byte what a regular Spring append of the same payload writes.
        let other = tempfile::tempdir().unwrap();
        {
            let mut cat = SpringShipCatalog::open_rw(
                other.path(),
                SpringShipStream::ChainStateHistory,
                SpringShipCatalogConfig {
                    stride: 0,
                    compression_level: 1,
                    ..SpringShipCatalogConfig::default()
                },
            )
            .unwrap();
            cat.append_with_sync(H, id(H, 7), &data, true).unwrap();
        }
        assert_eq!(
            fs::read(other.path().join("chain_state_history.log")).unwrap(),
            log
        );
        assert!(
            !tmp.path().join("trace_history.index").exists() || {
                fs::read(tmp.path().join("trace_history.index"))
                    .unwrap()
                    .is_empty()
            }
        );

        // A crash after entry H, before H + 1: chain_state begins at H, the other catalogs
        // are empty. The store opens, serves H and appends H + 1 normally.
        let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        assert_eq!(store.initial_state().map(|s| s.block_num), Some(H));
        assert_eq!(store.delta_block_range(), (H, H + 1));
        assert_eq!(store.trace_block_range(), (0, 0));
        assert_eq!(store.finality_data_block_range(), (0, 0));
        assert_eq!(store.last_block_num(), Some(H));
        let rec = store.get_block(H).unwrap().expect("entry H");
        assert_eq!(rec.deltas.as_deref(), Some(data.as_slice()));
        assert_eq!(rec.traces, None);
        assert_eq!(rec.prev_block_id, Some(id(H - 1, 7)));
        assert_eq!(store.reconcile_streams(H).unwrap().trimmed.len(), 0);
        store
            .replace_or_append_with_lib(&record(H + 1), BlockPosition::default())
            .unwrap();
        assert_eq!(store.delta_block_range(), (H, H + 2));
        assert_eq!(store.trace_block_range(), (H + 1, H + 2));
        assert!(matches!(
            store.truncate_from(H),
            Err(ShipStoreError::WouldRemoveInitialState { .. })
        ));
        drop(store);
        let store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        assert_eq!(store.initial_state().map(|s| s.block_num), Some(H));
        assert_eq!(store.last_block_num(), Some(H + 1));
        drop(store);

        // With chain_state_history disabled its log is not open; the marker survives, so the
        // entry is protected again once the stream is re-enabled.
        let manifest_path = tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let no_deltas = ShipDiskStoreOptions {
            streams: ShipStreamMask {
                deltas: false,
                ..ShipStreamMask::SHIP_DEFAULT
            },
            ..spring_opts()
        };
        let store = ShipDiskStore::open_with_options(tmp.path(), no_deltas).unwrap();
        assert!(store.initial_state().is_none());
        drop(store);
        assert!(manifest_path.is_file(), "the marker is kept");
        let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        assert_eq!(store.initial_state().map(|s| s.block_num), Some(H));
        assert!(matches!(
            store.truncate_from(H),
            Err(ShipStoreError::WouldRemoveInitialState { .. })
        ));
    }

    #[test]
    fn spring_interrupted_initial_entry_is_discarded_on_open() {
        let tmp = tempfile::tempdir().unwrap();
        // Poorly compressible and larger than the torn-tail window, so crash recovery alone
        // would refuse the torn entry.
        let data: Vec<u8> = payload(9 * 1024 * 1024, 7)
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                if i % 3 == 0 {
                    b ^ (i as u8).rotate_left(3)
                } else {
                    b
                }
            })
            .collect();
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
            write_initial(&mut store, &data);
        }
        // Simulate a crash mid-write: the manifest is still pending and the entry is torn.
        let manifest_path = tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let mut manifest: ShipInitialStateManifest =
            toml::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest.complete = false;
        fs::write(&manifest_path, toml::to_string(&manifest).unwrap()).unwrap();
        let log_path = tmp.path().join("chain_state_history.log");
        let log_len = fs::metadata(&log_path).unwrap().len();
        let torn = log_len / 2;
        let mut log = fs::read(&log_path).unwrap();
        log.truncate(usize::try_from(torn).unwrap());
        // The header is written last, once the payload is complete.
        log[..48].fill(0);
        fs::write(&log_path, &log).unwrap();
        fs::write(tmp.path().join("chain_state_history.index"), b"").unwrap();
        let torn_copy = tempfile::tempdir().unwrap();
        for name in ["chain_state_history.log", "chain_state_history.index"] {
            fs::copy(tmp.path().join(name), torn_copy.path().join(name)).unwrap();
        }

        let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts())
            .expect("an interrupted initial-state write is discarded, not refused");
        assert!(store.initial_state().is_none());
        assert_eq!(store.delta_block_range(), (0, 0));
        assert!(!manifest_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
        // The startup writes it again.
        write_initial(&mut store, &data[..1000]);
        assert_eq!(store.delta_block_range(), (H, H + 1));

        // Without the pending manifest the same torn log is refused by crash recovery.
        assert!(
            ShipDiskStore::open_with_options(torn_copy.path(), spring_opts()).is_err(),
            "a large torn entry 0 is not a bounded torn tail"
        );
    }

    /// A crash after the initial entry rotated into a sealed segment, before its manifest was
    /// completed: the sealed segment in the SHiP dir's retained dir (not the process CWD) proves
    /// the entry whole, so the open completes the marker instead of dropping it.
    #[test]
    fn spring_pending_initial_entry_in_a_sealed_segment_is_completed_on_open() {
        // Default `retained/`, a relative custom dir, and segments rotated into the dir itself.
        for retained_dir in [None, Some(PathBuf::from("sealed")), Some(PathBuf::new())] {
            let tmp = tempfile::tempdir().unwrap();
            let sealed_dir = match retained_dir.as_deref() {
                None => tmp.path().join(DEFAULT_SPRING_RETAINED_DIR),
                Some(sub) => resolve_subdir(tmp.path(), sub),
            };
            let options = ShipDiskStoreOptions {
                // `H` is a multiple of the stride, so entry `H` rotates right after its write.
                stride: 10,
                retained_dir: retained_dir.clone(),
                ..spring_opts()
            };
            let data = payload(64 * 1024, 13);
            {
                let mut store =
                    ShipDiskStore::open_with_options(tmp.path(), options.clone()).unwrap();
                write_initial(&mut store, &data);
            }
            let sealed_name = format!("chain_state_history-{H}-{H}.log");
            assert!(
                sealed_dir.join(&sealed_name).is_file(),
                "entry {H} rotated into {} ({retained_dir:?})",
                sealed_dir.display()
            );
            // Simulate a crash before the completing manifest write.
            let manifest_path = tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
            let mut manifest: ShipInitialStateManifest =
                toml::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
            manifest.complete = false;
            fs::write(&manifest_path, toml::to_string(&manifest).unwrap()).unwrap();

            let mut store = ShipDiskStore::open_with_options(tmp.path(), options).unwrap();
            let state = store
                .initial_state()
                .unwrap_or_else(|| panic!("the marker is kept ({retained_dir:?})"));
            assert_eq!(state.block_num, H);
            assert!(state.complete, "the open completes the marker");
            let manifest: ShipInitialStateManifest =
                toml::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
            assert!(manifest.complete, "the completed marker is persisted");
            assert_eq!(store.delta_block_range(), (H, H + 1));
            let rec = store.get_block(H).unwrap().expect("entry H");
            assert_eq!(rec.deltas.as_deref(), Some(data.as_slice()));
            assert!(matches!(
                store.truncate_from(H),
                Err(ShipStoreError::WouldRemoveInitialState { requested, initial_state_block })
                    if requested == H && initial_state_block == H
            ));
        }
    }

    #[test]
    fn spring_pending_initial_entry_is_untouched_while_another_writer_holds_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let data = payload(64 * 1024, 11);
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
            write_initial(&mut store, &data);
        }
        // A live writer is still streaming the entry: the manifest is pending.
        let manifest_path = tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let mut manifest: ShipInitialStateManifest =
            toml::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest.complete = false;
        let manifest_text = toml::to_string(&manifest).unwrap();
        fs::write(&manifest_path, &manifest_text).unwrap();
        let log_path = tmp.path().join("chain_state_history.log");
        let index_path = tmp.path().join("chain_state_history.index");
        let log_len = fs::metadata(&log_path).unwrap().len();
        let index_len = fs::metadata(&index_path).unwrap().len();
        assert!(log_len > 0 && index_len > 0);

        let writer_lock = crate::segment_catalog::DirLock::acquire(tmp.path()).unwrap();
        let err = ShipDiskStore::open_with_options(tmp.path(), spring_opts())
            .expect_err("a second opener must not open a locked directory");
        assert!(
            matches!(&err, ShipStoreError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock),
            "unexpected error: {err}"
        );
        assert_eq!(fs::metadata(&log_path).unwrap().len(), log_len);
        assert_eq!(fs::metadata(&index_path).unwrap().len(), index_len);
        assert_eq!(fs::read_to_string(&manifest_path).unwrap(), manifest_text);
        drop(writer_lock);

        // Once the writer is gone, the pending entry is discarded as after a crash.
        let store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        assert!(store.initial_state().is_none());
        assert!(!manifest_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
    }

    #[test]
    fn initial_state_of_another_chain_is_refused_on_open() {
        let tmp = tempfile::tempdir().unwrap();
        let data = payload(10_000, 5);
        {
            let mut store =
                ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                    .unwrap();
            write_initial(&mut store, &data);
        }
        let other_chain = ShipDiskStoreOptions {
            chain_id: Some(id(0, 0xC2)),
            ..opts(ShipStorageFormat::NativeV2)
        };
        let err = ShipDiskStore::open_with_options(tmp.path(), other_chain)
            .expect_err("an entry recorded for another chain is refused");
        assert!(
            matches!(&err, ShipStoreError::Corrupt(msg) if msg.contains("belongs to chain")),
            "{err}"
        );
        // The recorded chain still opens it.
        let store = ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
            .unwrap();
        assert_eq!(store.initial_state().map(|s| s.block_num), Some(H));
    }

    #[test]
    fn delete_state_history_cleanup_recovers_a_damaged_initial_state() {
        let tmp = tempfile::tempdir().unwrap();
        let data = payload(10_000, 6);
        let sidecar = {
            let mut store =
                ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                    .unwrap();
            write_initial(&mut store, &data).sidecar_path.unwrap()
        };
        fs::remove_file(&sidecar).unwrap();
        assert!(matches!(
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2)),
            Err(ShipStoreError::Corrupt(msg)) if msg.contains("--delete-state-history")
        ));

        initial_state::remove_for_delete_state_history(tmp.path()).unwrap();
        assert!(initial_state_files(tmp.path()).is_empty());
        let store = ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
            .expect("the store opens once the damaged marker is gone");
        assert!(store.initial_state().is_none());

        // A malformed manifest is removed too.
        fs::write(
            tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME),
            "not toml [",
        )
        .unwrap();
        drop(store);
        assert!(
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                .is_err()
        );
        initial_state::remove_for_delete_state_history(tmp.path()).unwrap();
        assert!(initial_state_files(tmp.path()).is_empty());
        ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2)).unwrap();
    }

    #[test]
    fn delete_state_history_cleanup_keeps_a_pending_spring_marker() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
            write_initial(&mut store, &payload(10_000, 8));
        }
        let manifest_path = tmp.path().join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let mut manifest: ShipInitialStateManifest =
            toml::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest.complete = false;
        fs::write(&manifest_path, toml::to_string(&manifest).unwrap()).unwrap();

        initial_state::remove_for_delete_state_history(tmp.path()).unwrap();
        assert!(
            manifest_path.exists(),
            "the open needs it to discard the torn entry"
        );
        let store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        assert!(store.initial_state().is_none());
        assert!(!manifest_path.exists());
    }

    #[test]
    fn write_initial_state_preconditions() {
        // A native store that already holds blocks gets no sidecar.
        let tmp = tempfile::tempdir().unwrap();
        let mut store =
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV2))
                .unwrap();
        store.append(&record(H)).unwrap();
        assert!(matches!(
            store.write_initial_state(H, id(H, 7), id(H - 1, 7), &mut |_| Ok(())),
            Err(ShipStoreError::InvalidConfig(_))
        ));
        assert!(initial_state_files(tmp.path()).is_empty());

        // A failing generator leaves nothing behind.
        let tmp = tempfile::tempdir().unwrap();
        let mut store =
            ShipDiskStore::open_with_options(tmp.path(), opts(ShipStorageFormat::NativeV1))
                .unwrap();
        let err = store
            .write_initial_state(H, id(H, 7), id(H - 1, 7), &mut |out| {
                out.write_all(&[1; 1000])?;
                Err(std::io::Error::other("generator failed"))
            })
            .unwrap_err();
        assert!(err.to_string().contains("generator failed"), "{err}");
        assert!(store.initial_state().is_none());
        assert!(initial_state_files(tmp.path()).is_empty());
        assert_eq!(store.last_block_num(), None);

        // Spring: the chain_state catalog must be empty and the other catalogs must end at H.
        let tmp = tempfile::tempdir().unwrap();
        let mut store = ShipDiskStore::open_with_options(tmp.path(), spring_opts()).unwrap();
        let err = store
            .write_initial_state(H, id(H, 7), id(H - 1, 7), &mut |out| {
                out.write_all(&[2; 70_000])?;
                Err(std::io::Error::other("generator failed"))
            })
            .unwrap_err();
        assert!(err.to_string().contains("generator failed"), "{err}");
        assert_eq!(
            fs::metadata(tmp.path().join("chain_state_history.log"))
                .unwrap()
                .len(),
            0,
            "a failed streaming append cuts the log back"
        );
        assert!(
            !tmp.path()
                .join(SHIP_INITIAL_STATE_MANIFEST_FILENAME)
                .exists()
        );
        let mut traces_only = record(H - 5);
        traces_only.deltas = None;
        traces_only.prev_block_id = None;
        store.append(&traces_only).unwrap();
        assert!(
            store
                .write_initial_state(H, id(H, 7), id(H - 1, 7), &mut |_| Ok(()))
                .is_err()
        );
    }
}
