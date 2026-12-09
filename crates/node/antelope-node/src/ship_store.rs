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
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_finality::crc32_ieee;
use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::bufread::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ship_server::{BlockPosition, ShipBlockRecord};
use crate::ship_store_spring::{
    DEFAULT_SPRING_RETAINED_DIR, DEFAULT_SPRING_ZLIB_LEVEL, MAX_SPRING_ZLIB_LEVEL,
    SpringReconcileReport, SpringShipCatalogConfig, SpringShipStore, SpringShipStoreConfig,
    SpringShipStream, SpringStreamMask, block_num_from_id, parse_segment_filename,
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

static HYBRID_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Staging filename used during crash-safe log compaction.
const SHIP_LOG_COMPACT_TMP_FILENAME: &str = "ship_history.log.compact.tmp";

/// Staging filename used during crash-safe index compaction.
const SHIP_INDEX_COMPACT_TMP_FILENAME: &str = "ship_history.index.compact.tmp";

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
            err @ ZstdSegmentError::RecordTooLarge { .. } => Self::Corrupt(err.to_string()),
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
    /// Inclusive `(first, last)` block numbers with traces inside `[begin_block, end_block)`.
    trace_range: Option<(u32, u32)>,
    /// Inclusive `(first, last)` block numbers with deltas inside `[begin_block, end_block)`.
    delta_range: Option<(u32, u32)>,
    /// Inclusive `(first, last)` block numbers with finality data inside `[begin_block, end_block)`.
    finality_range: Option<(u32, u32)>,
    truncated_tail_bytes: u64,
    index_rebuilt: bool,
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
            trace_range: ranges.trace,
            delta_range: ranges.delta,
            finality_range: ranges.finality,
            truncated_tail_bytes,
            index_rebuilt,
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
            trace_range: None,
            delta_range: None,
            finality_range: None,
            truncated_tail_bytes,
            index_rebuilt,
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
        self.recompute_all_ranges_from_index()?;
        self.maybe_compact_retained()?;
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
        self.trace_range = new_ranges.trace;
        self.delta_range = new_ranges.delta;
        self.finality_range = new_ranges.finality;

        Ok(skip_count)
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
        Self::validate_record(record)?;
        let rewound = if self
            .last_block_num()
            .is_some_and(|last| record.block_num <= last)
        {
            self.truncate_from(record.block_num)?;
            true
        } else {
            false
        };
        self.append_with_sync(record, last_irreversible, self.sync_on_append)?;
        Ok(rewound)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with explicit `last_irreversible` and `sync` control.
    ///
    /// Every record is compressed with RFC 1950 zlib (`Compression::fast()`) whenever doing so
    /// reduces payload bytes, and protected by an IEEE 802.3 CRC-32 trailer. Even with
    /// `sync = false`, crash consistency is guaranteed by torn-tail truncation + index rebuild on
    /// [`ShipDiskStore::open`]. When `retain_blocks` is set and expired blocks cross the
    /// compaction slack threshold, physical compaction runs automatically.
    fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        Self::validate_record(record)?;
        let _ = self.log_file_ref()?;
        let _ = self.index_file_ref()?;
        let block_num = record.block_num;

        let raw_block = self
            .enabled_streams
            .raw_block
            .then_some(record.raw_block.as_deref())
            .flatten();
        let traces = self
            .enabled_streams
            .traces
            .then_some(record.traces.as_deref())
            .flatten();
        let deltas = self
            .enabled_streams
            .deltas
            .then_some(record.deltas.as_deref())
            .flatten();
        let finality_data = self
            .enabled_streams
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

        let log_offset = self.log_bytes;
        {
            let log_file = self.log_file_mut()?;
            log_file.seek(SeekFrom::Start(log_offset))?;
            log_file.write_all(&buf)?;
            if sync {
                log_file.sync_data()?;
            }
        }

        let entry = ShipIndexEntry {
            log_offset,
            record_len,
            flags,
            block_id: record.block_id,
            prev_block_id,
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

        self.log_bytes = log_offset + u64::from(record_len);
        self.block_count += 1;
        self.head = BlockPosition {
            block_num,
            block_id: record.block_id,
        };
        self.last_irreversible = last_irreversible;

        // Update per-stream ranges incrementally and advance past expired retention window.
        if traces.is_some() {
            self.trace_range = Some(match self.trace_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        if deltas.is_some() {
            self.delta_range = Some(match self.delta_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        if finality_data.is_some() {
            self.finality_range = Some(match self.finality_range {
                Some((begin, _)) => (begin, block_num),
                None => (block_num, block_num),
            });
        }
        self.advance_ranges_for_retention()?;
        self.maybe_compact_retained()?;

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
        self.log_file_ref()?.sync_data()?;
        self.index_file_ref()?.sync_data()?;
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
        let Some(entry) = self.read_retained_index_entry(block_num)? else {
            return Ok(None);
        };
        if mask != ShipStreamMask::ALL {
            let needs_payload = (mask.raw_block && entry.has_flag(FLAG_HAS_RAW_BLOCK))
                || (mask.traces && entry.has_flag(FLAG_HAS_TRACES))
                || (mask.deltas && entry.has_flag(FLAG_HAS_DELTAS))
                || (mask.finality_data && entry.has_flag(FLAG_HAS_FINALITY_DATA));
            if !needs_payload {
                return Ok(Some(ShipBlockRecord {
                    block_num,
                    block_id: entry.block_id,
                    prev_block_id: entry
                        .has_flag(FLAG_HAS_PREV_BLOCK_ID)
                        .then_some(entry.prev_block_id),
                    raw_block: None,
                    traces: None,
                    deltas: None,
                    finality_data: None,
                }));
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

        Ok(Some(ShipBlockRecord {
            block_num,
            block_id: hdr.block_id,
            prev_block_id: ((hdr.flags & FLAG_HAS_PREV_BLOCK_ID) != 0).then_some(hdr.prev_block_id),
            raw_block,
            traces,
            deltas,
            finality_data,
        }))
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

        let mut log_writer = BufWriter::with_capacity(256 * 1024, tmp_log);
        let mut index_writer = BufWriter::with_capacity(64 * 1024, tmp_index);

        let log_file = self.log_file_ref()?;
        let mut copy_buf = vec![0u8; COMPACTION_COPY_BUF_BYTES];
        let mut new_log_offset = SHIP_LOG_HEADER_BYTES;
        let mut expected_old_offset: Option<u64> = None;
        let mut ranges = StreamRanges::default();

        for rel_new in 0..keep_count {
            let rel_old = skip_count + rel_new;
            let rel_new_u32 = u32::try_from(rel_new)
                .map_err(|_| ShipStoreError::Corrupt("compacted block count exceeds u32".into()))?;
            let block_num = begin.checked_add(rel_new_u32).ok_or_else(|| {
                ShipStoreError::Corrupt("block_num overflow during compaction".into())
            })?;

            let entry = self.read_raw_index_entry(rel_old)?;
            let rec_len_usize = entry.record_len as usize;
            if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&rec_len_usize) {
                return Err(ShipStoreError::Corrupt(format!(
                    "invalid index record_len {rec_len_usize} at block {block_num} during compaction"
                )));
            }
            if let Some(exp_off) = expected_old_offset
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
            if rec_end > self.log_bytes {
                return Err(ShipStoreError::Corrupt(format!(
                    "index entry for block {block_num} points past end of ship_history.log during compaction"
                )));
            }
            expected_old_offset = Some(rec_end);

            // Stream the exact on-disk record bytes verbatim (preserving compressed payloads
            // without decompressing or re-compressing) in bounded 64 KiB chunks.
            let mut remaining = rec_len_usize;
            let mut src_offset = entry.log_offset;
            let mut checked_header = false;
            while remaining > 0 {
                let chunk_len = remaining.min(copy_buf.len());
                self.read_exact_at_offset(log_file, src_offset, &mut copy_buf[..chunk_len])?;
                if !checked_header {
                    let hdr_block_num =
                        u32::from_le_bytes(copy_buf[0..4].try_into().expect("4 bytes"));
                    if hdr_block_num != block_num || &copy_buf[8..40] != entry.block_id.as_bytes() {
                        return Err(ShipStoreError::Corrupt(format!(
                            "record header mismatch during compaction at block {block_num}"
                        )));
                    }
                    checked_header = true;
                }
                log_writer.write_all(&copy_buf[..chunk_len])?;
                src_offset += chunk_len as u64;
                remaining -= chunk_len;
            }

            let new_entry = ShipIndexEntry {
                log_offset: new_log_offset,
                record_len: entry.record_len,
                flags: entry.flags,
                block_id: entry.block_id,
                prev_block_id: entry.prev_block_id,
            };
            index_writer.write_all(&new_entry.encode())?;
            new_log_offset = new_log_offset
                .checked_add(u64::from(entry.record_len))
                .ok_or_else(|| ShipStoreError::Corrupt("compacted log offset overflow".into()))?;

            if new_entry.has_flag(FLAG_HAS_TRACES) {
                ranges.trace = Some(match ranges.trace {
                    Some((first, _)) => (first, block_num),
                    None => (block_num, block_num),
                });
            }
            if new_entry.has_flag(FLAG_HAS_DELTAS) {
                ranges.delta = Some(match ranges.delta {
                    Some((first, _)) => (first, block_num),
                    None => (block_num, block_num),
                });
            }
            if new_entry.has_flag(FLAG_HAS_FINALITY_DATA) {
                ranges.finality = Some(match ranges.finality {
                    Some((first, _)) => (first, block_num),
                    None => (block_num, block_num),
                });
            }
        }

        let tmp_log = log_writer
            .into_inner()
            .map_err(|e| ShipStoreError::Io(e.into_error()))?;
        tmp_log.sync_all()?;
        drop(tmp_log);

        let tmp_index = index_writer
            .into_inner()
            .map_err(|e| ShipStoreError::Io(e.into_error()))?;
        tmp_index.sync_all()?;
        drop(tmp_index);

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
                    let _ = cleanup_compact_tmp_files(&self.dir);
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
            self.trace_range = None;
            self.delta_range = None;
            self.finality_range = None;
            return Ok(());
        }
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
            self.trace_range = None;
            self.delta_range = None;
            self.finality_range = None;
            return Ok(());
        }
        let begin = self.begin_block();
        let last = self.last_block_num().expect("non-empty store");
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

// ============================================================================
// Unified Multi-Format Backend Trait & Implementations
// ============================================================================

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
        let mut guard = lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_all()?;
        Ok(())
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

/// Unified, crash-safe, zero-`unsafe`, multi-format on-disk archive for SHiP v1 block records.
///
/// Supports [`ShipStorageFormat::NativeV1`], [`ShipStorageFormat::NativeV2`] (64-block columnar
/// Zstd stride segments), [`ShipStorageFormat::Spring`] (3-catalog drop-in Spring `state-history/`),
/// and [`ShipStorageFormat::Hybrid`] (RO Spring `<= cutoff` + RW `NativeV2` `> cutoff`), plus
/// [`ShipStorageFormat::Auto`] startup detection with fail-fast format-mismatch protection.
#[derive(Debug)]
pub struct ShipDiskStore {
    backend: ShipBackend,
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

    fn open_internal(
        dir: &Path,
        options: ShipDiskStoreOptions,
        empty_default: ShipStorageFormat,
        auto_adopt_frame_blocks: bool,
    ) -> Result<Self, ShipStoreError> {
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

        Ok(Self { backend })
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
        match &mut self.backend {
            ShipBackend::NativeV2(v2) => v2.flush_irreversible(up_to_block_num),
            ShipBackend::Hybrid(h) => h.flush_irreversible(up_to_block_num),
            _ => Ok(0),
        }
    }

    /// Returns the root directory of this SHiP disk store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.backend().dir()
    }

    /// Returns the first physical block number stored, or `None` if empty.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        self.backend().first_block_num()
    }

    /// Returns the highest block number stored, or `None` if empty.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        self.backend().last_block_num()
    }

    /// Returns the inclusive first block number visible inside the active retention window,
    /// or `0` if the store is empty.
    #[must_use]
    pub fn begin_block(&self) -> u32 {
        self.backend().begin_block()
    }

    /// Returns the exclusive one-past-last block number visible inside the active retention
    /// window, or `0` if the store is empty.
    #[must_use]
    pub fn end_block(&self) -> u32 {
        self.backend().end_block()
    }

    /// Returns the total physical number of blocks stored.
    #[must_use]
    pub fn block_count(&self) -> u64 {
        self.backend().block_count()
    }

    /// Returns the number of blocks currently visible inside `[begin_block, end_block)`.
    #[must_use]
    pub fn retained_block_count(&self) -> u64 {
        self.backend().retained_block_count()
    }

    /// Returns the configured sliding retention window (`None` = unlimited).
    #[must_use]
    pub fn retain_blocks(&self) -> Option<u32> {
        self.backend().retain_blocks()
    }

    /// Updates the sliding `retain_blocks` window (`None` or `Some(0)` = unlimited) and reclaims
    /// expired segments / triggers compaction as appropriate for the active backend.
    pub fn set_retain_blocks(&mut self, retain_blocks: Option<u32>) -> Result<(), ShipStoreError> {
        self.backend_mut().set_retain_blocks(retain_blocks)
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
        self.backend_mut().compact_retained()
    }

    /// Returns the current head [`BlockPosition`] (default zero position when empty).
    #[must_use]
    pub fn head(&self) -> BlockPosition {
        self.backend().head()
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
    #[must_use]
    pub fn delta_block_range(&self) -> (u32, u32) {
        self.backend().delta_block_range()
    }

    /// Returns `(finality_data_begin_block, finality_data_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn finality_data_block_range(&self) -> (u32, u32) {
        self.backend().finality_data_block_range()
    }

    /// Returns summary metrics including block window, accurate multi-segment file sizes, and
    /// crash-recovery counters.
    #[must_use]
    pub fn stats(&self) -> ShipStoreStats {
        self.backend().stats()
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
    /// normal forward append. In [`ShipStorageFormat::Hybrid`], returns
    /// [`ShipStoreError::RewindBelowCutoff`] without mutating either side if `record.block_num <= cutoff`.
    pub fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, ShipStoreError> {
        Self::validate_record(record)?;
        self.backend_mut()
            .replace_or_append_with_lib(record, last_irreversible)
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
        self.backend_mut()
            .append_with_sync(record, last_irreversible, sync)
    }

    /// Cleanly truncates all stored blocks `>= from_block_num` (reversible fork rewind).
    ///
    /// In [`ShipStorageFormat::Hybrid`], rejects any rewind with `from_block_num <= cutoff_block`
    /// via [`ShipStoreError::RewindBelowCutoff`] without mutating either the read-only Spring
    /// layer or the writable `NativeV2` tail.
    pub fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        self.backend_mut().truncate_from(from_block_num)
    }

    /// Durably flushes all active log/index/WAL files to disk.
    pub fn sync_all(&self) -> Result<(), ShipStoreError> {
        self.backend().sync_all()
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
        self.backend().get_block_id(block_num)
    }

    /// Looks up the stored `prev_block_id` for `block_num` in `O(1)` time without reading payload
    /// streams.
    pub fn get_prev_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ShipStoreError> {
        self.backend().get_prev_block_id(block_num)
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
        self.backend().get_block_filtered(block_num, mask)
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
// Multi-Format Detection, Path, Manifest & Range Helpers
// ============================================================================

fn detect_ship_storage_format_with_retained(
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
    cfg.tail_recovery = options.tail_recovery;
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
    for name in [
        SHIP_LOG_COMPACT_TMP_FILENAME,
        SHIP_INDEX_COMPACT_TMP_FILENAME,
    ] {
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
                assert!(matches!(
                    store.replace_or_append_with_lib(
                        &make_realistic_ship_record(bad_bn, 0x99),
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
