//! Byte-exact, zero-`unsafe`, multi-segment Spring `state_history_log` (`state-history/`)
//! drop-in storage module ([`SpringShipCatalog`] and [`SpringShipStore`]).
//!
//! Mirrors `AntelopeIO/spring@e6a99f68b` (`libraries/state_history/include/eosio/state_history/{log.hpp,log_config.hpp,log_catalog.hpp}`):
//!
//! # On-Disk Layout
//! - **Three independent catalogs** under `state-history/`:
//!   - `trace_history` (`trace_history.log` / `trace_history.index`)
//!   - `chain_state_history` (`chain_state_history.log` / `chain_state_history.index`)
//!   - `finality_data_history` (`finality_data_history.log` / `finality_data_history.index`)
//!   - Spring does **not** store `signed_block` (`raw_block`) in `state-history/`.
//! - **No file header:** Entry 0 begins at byte offset `0`.
//! - **48-byte `log_header`:**
//!   - `[0..8]`: `u64 LE magic = 0xC35D_5000_0000_0000 | (version as u64) | ((features as u64) << 16)`
//!     with `version == 0` and `features bit 0` (`0x0001` -> `0xC35D_5000_0001_0000`) =
//!     `ship_feature_pruned_log` (entry 0 only).
//!   - `[8..40]`: `32B block_id` (`u32::from_be_bytes(block_id[0..4])` is `block_num`).
//!   - `[40..48]`: `u64 LE payload_size` (includes the payload sub-header).
//! - **3 Payload Sub-Header Generations at `pos + 48` (keyed by leading `u32 LE tag`):**
//!   1. **Leap 4.0+ / Spring (`tag == 1`):** `[52..60] u64 LE uncompressed_size`,
//!      `[60..48 + payload_size]` RFC 1950 zlib stream (`len = payload_size - 12`).
//!   2. **Leap 3.x (`tag == 0`):** `[52..48 + payload_size]` RFC 1950 zlib stream
//!      (`len = payload_size - 4`).
//!   3. **EOSIO 2.0 legacy (`tag > 1`):** `tag == compressed_size`,
//!      `[52..48 + payload_size]` RFC 1950 zlib stream (`len = payload_size - 4`).
//! - **Trailing Entry Pointer:** Every entry ends with `[u64 LE entry_start_offset]`
//!   enabling backward scans and index rebuilds without decompressing payloads.
//! - **Pruned Logs (Read-Only):** Entry 0 sets `ship_feature_pruned_log`, bytes
//!   `[48..pos(begin_block))` may be sparse hole-punched zeros, and the final 4 bytes
//!   of the `.log` file store `u32 LE num_blocks_in_log`.
//! - **8-byte Fixed `.index` Entries:** `[u64 LE entry_start_offset]` at
//!   `(block_num - index_begin_block) * 8`.
//! - **Multi-Segment Stride Catalog:** Rotates after appending `bn` when `bn % stride == 0`
//!   into `<retained_dir>/<stream>-<start>-<end>.log/.index` (inclusive), closing active
//!   handles before rename for Windows safety, evicting oldest segments to `archive_dir`
//!   (with cross-filesystem `EXDEV` copy+sync+rename+unlink fallback) or unlinking when
//!   exceeding `max_retained_files`, and bounding open sealed-segment FDs via an LRU pool.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use antelope_primitives::Checksum256;

#[cfg(test)]
thread_local! {
    /// Test-only count of pre-framed catalog appends on this thread (PRR-081): proves that the
    /// compress-outside-the-lock path ran instead of the inline fallback.
    pub(crate) static PREFRAMED_APPENDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
use flate2::Compression;
#[cfg(test)]
use flate2::bufread::ZlibDecoder;
#[cfg(test)]
use flate2::write::ZlibEncoder;
use thiserror::Error;

use crate::page_cache::{
    ActivePrefixEvictor, SealedPageCachePolicy, SealedSegmentEvictor, advise_dontneed_file,
    advise_remaining_file, advise_remaining_path, record_durable_sync_for_test,
};
use crate::ship_server::{BlockPosition, ShipBlockRecord};
use crate::ship_store::{SHIP_REPAIR_HINT, ShipStoreError};
use crate::tail_recovery::{
    TailRecoveryError, TailRecoveryMode, TornTail, authorize_tail_truncation, tail_is_bounded,
};

/// Base 64-bit Spring SHiP log magic (`"ship"_n.to_uint64_t()`).
pub const SHIP_MAGIC_BASE: u64 = 0xC35D_5000_0000_0000;

/// Mask isolating the upper 32-bit `"ship"` name prefix of a Spring SHiP log magic.
pub const SHIP_MAGIC_PREFIX_MASK: u64 = 0xFFFF_FFFF_0000_0000;

/// Required Spring SHiP `log_header` format version (`0`).
pub const SHIP_MAGIC_VERSION: u16 = 0;

/// Feature bit 0 (`0x0001`): marks a pruned Spring SHiP log (valid on Entry 0 only).
pub const SHIP_FEATURE_PRUNED_LOG: u16 = 0x0001;

/// Fixed byte length of a Spring `state_history_log_header`.
pub const SPRING_LOG_HEADER_BYTES: usize = 48;

/// Fixed byte length of a Spring `.index` entry (`u64 LE` log offset).
pub const SPRING_INDEX_ENTRY_BYTES: usize = 8;

/// Byte length of the trailing `u64 LE entry_start_offset` appended to every log entry.
pub const SPRING_ENTRY_TRAILER_BYTES: usize = 8;

/// Byte length of the trailing `u32 LE num_blocks_in_log` at EOF of a pruned Spring log.
pub const SPRING_PRUNED_FILE_TRAILER_BYTES: usize = 4;

/// Payload sub-header `u32 LE` tag for Leap 3.x zlib entries (no uncompressed length field).
pub const SPRING_PAYLOAD_TAG_LEAP3: u32 = 0;

/// Payload sub-header `u32 LE` tag for Leap 4.0+ / Spring zlib entries (`tag=1` + `u64` uncompressed size).
pub const SPRING_PAYLOAD_TAG_SPRING: u32 = 1;

/// Default Spring SHiP stride size in blocks (`1_000_000`).
pub const DEFAULT_SPRING_STRIDE: u32 = 1_000_000;

/// Default relative directory name for rotated Spring SHiP segments (`"retained"`).
pub const DEFAULT_SPRING_RETAINED_DIR: &str = "retained";

/// Default RFC 1950 zlib compression level (`1`: fast ~5x smaller than Spring L0, 100% Spring-readable).
pub const DEFAULT_SPRING_ZLIB_LEVEL: u8 = 1;

/// Maximum valid RFC 1950 zlib compression level (`9`).
pub const MAX_SPRING_ZLIB_LEVEL: u8 = 9;

/// Default maximum number of sealed-segment file handles cached in the LRU FD pool.
pub const DEFAULT_MAX_OPEN_SEGMENT_HANDLES: usize = 8;

/// Hard upper bound on uncompressed bytes for a single SHiP stream record this crate writes
/// in one piece (`256 MiB`), and the default inline-materialization limit for reads.
pub const MAX_SHIP_RECORD_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

/// Default largest uncompressed entry [`SpringShipCatalog::get_entry`] materializes in memory
/// (PRR-061). Larger entries, such as Spring's initial full-state `chain_state_history` entry,
/// are read through [`SpringShipCatalog::open_entry_reader`] instead.
pub const DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES: usize = MAX_SHIP_RECORD_PAYLOAD_BYTES;

/// Largest on-disk `payload_size` this crate appends in one buffered write (256 MiB uncompressed
/// plus level-0 zlib framing overhead). It is also the plausibility bound for the header of a
/// torn final entry. Reads accept any `payload_size` that fits inside the log file, as Spring
/// does (`payload_size` is a `u64` with no ceiling).
const MAX_ON_DISK_PAYLOAD_BYTES: u64 = (MAX_SHIP_RECORD_PAYLOAD_BYTES as u64) + 64 * 1024;

/// Uncompressed bytes `open` and crash recovery inflate to check an entry's zlib stream. A
/// larger entry is checked up to this many output bytes (header, trailer, sub-header and the
/// leading zlib data); the rest is verified while it streams to a client.
const MAX_OPEN_VERIFY_UNCOMPRESSED_BYTES: u64 = MAX_SHIP_RECORD_PAYLOAD_BYTES as u64;

/// Number of uncompressed lengths of Leap 3 / EOSIO 2.0 entries a catalog remembers, so the
/// counting pass Spring runs for those generations (`log.hpp:76-82`) is not repeated per read.
const ENTRY_LEN_CACHE_CAPACITY: usize = 32;

/// Exclusive OS writer lock filename created in writable directories.
pub const LOCK_FILENAME: &str = ".antelope.lock";

/// Streaming copy buffer size (`64 KiB`) used during cross-FS archival fallback.
const CROSS_FS_COPY_BUF_BYTES: usize = 64 * 1024;

/// Temporary filename marker used for atomic staging during cross-FS moves and index rebuilds.
const TEMP_FILE_MARKER: &str = ".antelope.tmp.";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Composes a Spring `state_history_log` 64-bit magic (`0xC35D_5000_0000_0000 | version | (features << 16)`).
#[must_use]
pub const fn ship_magic(version: u16, features: u16) -> u64 {
    SHIP_MAGIC_BASE | (version as u64) | ((features as u64) << 16)
}

/// Returns `true` if `magic` carries the Spring `"ship"` 32-bit prefix (`0xC35D_5000`).
#[must_use]
pub const fn is_ship_magic(magic: u64) -> bool {
    (magic & SHIP_MAGIC_PREFIX_MASK) == SHIP_MAGIC_BASE
}

/// Extracts the 16-bit format version from a Spring SHiP log magic.
#[must_use]
pub const fn ship_magic_version(magic: u64) -> u16 {
    (magic & 0xFFFF) as u16
}

/// Extracts the 16-bit feature bitmask from a Spring SHiP log magic.
#[must_use]
pub const fn ship_magic_features(magic: u64) -> u16 {
    ((magic >> 16) & 0xFFFF) as u16
}

/// Extracts the canonical Antelope block number from `block_id[0..4]` (big-endian).
#[must_use]
#[inline]
pub const fn block_num_from_id(block_id: &Checksum256) -> u32 {
    let bytes = block_id.as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Identifies one of the three independent Spring `state-history/` log catalogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpringShipStream {
    /// Transaction & action trace history (`trace_history`).
    TraceHistory,
    /// Table delta history (`chain_state_history`).
    ChainStateHistory,
    /// Savanna finality data history (`finality_data_history`).
    FinalityDataHistory,
}

impl SpringShipStream {
    /// Returns the exact Spring catalog file prefix (`trace_history`, `chain_state_history`,
    /// or `finality_data_history`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TraceHistory => "trace_history",
            Self::ChainStateHistory => "chain_state_history",
            Self::FinalityDataHistory => "finality_data_history",
        }
    }

    /// Returns the active log filename (`<stream>.log`).
    #[must_use]
    pub fn active_log_filename(self) -> String {
        format!("{}.log", self.name())
    }

    /// Returns the active index filename (`<stream>.index`).
    #[must_use]
    pub fn active_index_filename(self) -> String {
        format!("{}.index", self.name())
    }
}

/// Bitmask selecting which Spring SHiP streams to read in [`SpringShipStore::get_block_streams`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpringStreamMask(u8);

impl SpringStreamMask {
    /// Empty mask (metadata / block-ID lookup only; decompresses zero payloads).
    pub const NONE: Self = Self(0);
    /// Fetch `trace_history`.
    pub const TRACES: Self = Self(1 << 0);
    /// Fetch `chain_state_history`.
    pub const DELTAS: Self = Self(1 << 1);
    /// Fetch `finality_data_history`.
    pub const FINALITY_DATA: Self = Self(1 << 2);
    /// Fetch all three Spring SHiP streams.
    pub const ALL: Self = Self((1 << 0) | (1 << 1) | (1 << 2));

    /// Combines two stream masks via bitwise OR.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when no streams are selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Identifies the payload sub-header generation decoded from a Spring SHiP log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpringPayloadGeneration {
    /// Empty zero-byte payload (`payload_size == 0`).
    Empty,
    /// EOSIO 2.0 legacy (`tag > 1`, where `tag == compressed_size` followed by zlib bytes).
    Eosio2Legacy,
    /// Leap 3.x (`tag == 0` followed by zlib bytes; uncompressed length unknown upfront).
    Leap3,
    /// Leap 4.0+ / Spring (`tag == 1`, `u64 LE uncompressed_size`, followed by zlib bytes).
    SpringLeap4,
}

/// Decoded 48-byte Spring `state_history_log_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringLogHeader {
    /// Raw 64-bit magic (`0xC35D_5000_0000_0000 | version | (features << 16)`).
    pub magic: u64,
    /// Canonical 32-byte block ID (`block_id[0..4]` big-endian is `block_num`).
    pub block_id: Checksum256,
    /// Payload byte length including the leading sub-header (`tag` + optional `uncompressed_size`).
    pub payload_size: u64,
}

impl SpringLogHeader {
    /// Encodes this 48-byte header in little-endian Spring wire order.
    #[must_use]
    pub fn encode(self) -> [u8; SPRING_LOG_HEADER_BYTES] {
        let mut buf = [0u8; SPRING_LOG_HEADER_BYTES];
        buf[0..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8..40].copy_from_slice(self.block_id.as_bytes());
        buf[40..48].copy_from_slice(&self.payload_size.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte Spring `log_header` from raw bytes without validating semantics.
    #[must_use]
    pub fn decode(buf: &[u8; SPRING_LOG_HEADER_BYTES]) -> Self {
        let magic = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let block_id_bytes: [u8; 32] = buf[8..40].try_into().expect("32 bytes");
        let payload_size = u64::from_le_bytes(buf[40..48].try_into().expect("8 bytes"));
        Self {
            magic,
            block_id: Checksum256::from_bytes(block_id_bytes),
            payload_size,
        }
    }

    /// Validates magic prefix, `version == 0`, and known feature flags (without checking
    /// `block_num` or `payload_size`). Useful for Entry 0 pruned-log preamble markers where
    /// the original block 0 entry may have been pruned away.
    pub fn validate_magic(&self, allow_pruned_feature: bool) -> Result<(), SpringShipError> {
        if !is_ship_magic(self.magic) {
            return Err(SpringShipError::Corrupt(format!(
                "invalid Spring SHiP magic 0x{:016x} (expected prefix 0x{:016x})",
                self.magic, SHIP_MAGIC_BASE
            )));
        }
        let version = ship_magic_version(self.magic);
        if version != SHIP_MAGIC_VERSION {
            return Err(SpringShipError::Corrupt(format!(
                "unsupported Spring SHiP log version {version} (expected {SHIP_MAGIC_VERSION})"
            )));
        }
        let features = ship_magic_features(self.magic);
        if (features & !SHIP_FEATURE_PRUNED_LOG) != 0 {
            return Err(SpringShipError::Corrupt(format!(
                "unsupported Spring SHiP log feature bits 0x{features:04x}"
            )));
        }
        if (features & SHIP_FEATURE_PRUNED_LOG) != 0 && !allow_pruned_feature {
            return Err(SpringShipError::Corrupt(
                "ship_feature_pruned_log flag is only valid on entry 0".into(),
            ));
        }
        Ok(())
    }

    /// Validates magic prefix, `version == 0`, known feature flags, and `block_num >= 1`.
    ///
    /// `payload_size` has no fixed ceiling (Spring stores it as an unbounded `u64`); use
    /// [`Self::validate_in_log`] to bound it by the log file that holds the entry.
    ///
    /// `allow_pruned_feature` must be `true` only when reading Entry 0 (offset `0`).
    pub fn validate(&self, allow_pruned_feature: bool) -> Result<u32, SpringShipError> {
        self.validate_magic(allow_pruned_feature)?;
        let bn = block_num_from_id(&self.block_id);
        if bn == 0 {
            return Err(SpringShipError::Corrupt(
                "Spring SHiP header has block_num == 0".into(),
            ));
        }
        Ok(bn)
    }

    /// [`Self::validate`] plus the real bound on `payload_size` (PRR-061): the whole entry
    /// (`48 + payload_size + 8` bytes at `offset`) must end at or before `log_end`, computed
    /// with overflow-checked arithmetic, so a corrupt size can never point past the file.
    pub fn validate_in_log(
        &self,
        offset: u64,
        log_end: u64,
        allow_pruned_feature: bool,
    ) -> Result<u32, SpringShipError> {
        let bn = self.validate(allow_pruned_feature)?;
        match self
            .total_entry_bytes()
            .and_then(|total| offset.checked_add(total))
        {
            Some(end) if end <= log_end => Ok(bn),
            _ => Err(SpringShipError::Corrupt(format!(
                "Spring SHiP entry at offset {offset} declares payload_size {} past log end {log_end}",
                self.payload_size
            ))),
        }
    }

    /// Returns `true` if `ship_feature_pruned_log` (bit 0) is set in `magic`.
    #[must_use]
    pub const fn is_pruned(self) -> bool {
        (ship_magic_features(self.magic) & SHIP_FEATURE_PRUNED_LOG) != 0
    }

    /// Returns the total byte length of this entry on disk (`48 + payload_size + 8`), or `None` on overflow.
    #[must_use]
    pub const fn total_entry_bytes(self) -> Option<u64> {
        match (SPRING_LOG_HEADER_BYTES as u64).checked_add(self.payload_size) {
            Some(v) => v.checked_add(SPRING_ENTRY_TRAILER_BYTES as u64),
            None => None,
        }
    }
}

/// Errors raised by [`SpringShipCatalog`] and [`SpringShipStore`].
#[derive(Debug, Error)]
pub enum SpringShipError {
    /// Filesystem I/O failure.
    #[error("Spring SHiP storage I/O error: {0}")]
    Io(#[from] io::Error),
    /// On-disk format violation, corrupt zlib/CRC/magic, or decompression bomb.
    #[error("corrupt Spring SHiP storage data: {0}")]
    Corrupt(String),
    /// Attempted to append a non-contiguous block number.
    #[error(
        "non-contiguous Spring SHiP append on {stream}: expected block {expected}, got {actual}"
    )]
    NonContiguous {
        /// Catalog stream name.
        stream: &'static str,
        /// Expected next sequential block number.
        expected: u32,
        /// Supplied block number.
        actual: u32,
    },
    /// Block ID mismatch across catalogs or against supplied block number.
    #[error(
        "Spring SHiP block ID mismatch at block {block_num}: expected {expected}, got {actual}"
    )]
    BlockIdMismatch {
        /// Block number where mismatch occurred.
        block_num: u32,
        /// Expected canonical block ID.
        expected: Checksum256,
        /// Observed block ID.
        actual: Checksum256,
    },
    /// Attempted a mutating operation on a read-only or pruned Spring SHiP store.
    #[error("Spring SHiP store is read-only: {0}")]
    ReadOnly(&'static str),
    /// Directory is exclusively locked by another writer process (`.antelope.lock`).
    #[error("Spring SHiP directory lock is already held: {0}")]
    Locked(PathBuf),
    /// Invalid configuration parameter (e.g. compression level > 9).
    #[error("invalid Spring SHiP storage configuration: {0}")]
    InvalidConfig(String),
    /// The catalogs end at different blocks and the lowest tip is below the block the caller
    /// needs (the committed chain state head). The missing blocks of the lagging catalog cannot
    /// be regenerated without state at that tip, so nothing was changed.
    #[error(
        "Spring SHiP catalogs end at different blocks ({tips}); the common tip #{common_tip} is below the required block #{floor}, so the lagging catalog cannot be rebuilt from the current chain state"
    )]
    CatalogTipsBelowFloor {
        /// Each open catalog with its tip, e.g. `trace_history=110, chain_state_history=105`.
        tips: String,
        /// Lowest tip across open non-empty catalogs.
        common_tip: u32,
        /// Highest tip across open non-empty catalogs.
        max_tip: u32,
        /// Lowest block the caller must keep (committed chain state head).
        floor: u32,
    },
    /// The entry is larger than the inline-materialization limit (PRR-061). It is valid; read
    /// it with [`SpringShipCatalog::open_entry_reader`] / [`SpringEntrySource`] instead.
    #[error(
        "Spring SHiP entry at block {block_num} ({len} bytes or more) exceeds the inline limit of {limit} bytes and must be streamed"
    )]
    EntryTooLargeForInline {
        /// Block number of the entry.
        block_num: u32,
        /// Declared uncompressed length, or a lower bound when the payload generation does not
        /// record it (Leap 3 / EOSIO 2.0) or only the compressed size is known.
        len: u64,
        /// Inline limit in force.
        limit: u64,
    },
}

impl From<SpringShipError> for ShipStoreError {
    fn from(err: SpringShipError) -> Self {
        match err {
            SpringShipError::Io(e) => Self::Io(e),
            SpringShipError::Corrupt(msg) | SpringShipError::InvalidConfig(msg) => {
                Self::Corrupt(msg)
            }
            SpringShipError::NonContiguous {
                expected, actual, ..
            } => Self::NonContiguous { expected, actual },
            SpringShipError::BlockIdMismatch {
                expected, actual, ..
            } => Self::BlockIdMismatch { expected, actual },
            SpringShipError::ReadOnly(msg) => {
                Self::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg))
            }
            SpringShipError::Locked(path) => Self::Io(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("directory lock already held: {}", path.display()),
            )),
            err @ SpringShipError::CatalogTipsBelowFloor { .. } => Self::Corrupt(err.to_string()),
            SpringShipError::EntryTooLargeForInline {
                block_num,
                len,
                limit,
            } => Self::EntryTooLargeForInline {
                block_num,
                len,
                limit,
            },
        }
    }
}

/// Configuration for a single [`SpringShipCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringShipCatalogConfig {
    /// Directory for rotated `<stream>-<start>-<end>.log/.index` segments.
    /// Relative paths are resolved against the catalog base directory; an empty path
    /// stores rotated segments directly in the base directory. Default: `"retained"`.
    pub retained_dir: PathBuf,
    /// Optional cold archive directory for evicted segments (`None` or empty path => O(1) unlink).
    /// Relative paths are resolved against the catalog base directory.
    pub archive_dir: Option<PathBuf>,
    /// Stride boundary in blocks: rotates after appending `bn` when `bn % stride == 0`.
    /// `0` disables rotation (single active log). Default: `1_000_000`.
    pub stride: u32,
    /// Maximum sealed segments kept in `retained_dir` (`None` = unlimited; `Some(0)` evicts
    /// every rotated segment immediately).
    pub max_retained_files: Option<usize>,
    /// Optional sliding block retention window (`None` or `Some(0)` = unlimited).
    /// Sealed segments strictly older than the retention window are evicted in O(1).
    pub retain_blocks: Option<u32>,
    /// RFC 1950 zlib compression level (`0..=9`; `0` = verbatim Spring stored blocks,
    /// `1` = fast ~5x smaller default).
    pub compression_level: u8,
    /// Whether every append calls `sync_data()` on active `.log` and `.index` (default: `true`).
    pub sync_on_append: bool,
    /// Maximum open file descriptors retained in the sealed-segment LRU cache (default: `8`).
    pub max_open_segment_handles: usize,
    /// How far crash recovery on a writable open may truncate the active `<stream>.log`
    /// (default [`TailRecoveryMode::Bounded`]: only a backed-up torn tail; deeper corruption
    /// fails closed). [`TailRecoveryMode::Repair`] is reserved for explicit operator repairs.
    pub tail_recovery: TailRecoveryMode,
    /// Largest uncompressed entry a read materializes in memory (default
    /// [`DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES`]). Larger entries are rejected inline with
    /// [`SpringShipError::EntryTooLargeForInline`] and served through
    /// [`SpringShipCatalog::open_entry_reader`] (PRR-061). Must be `>= 1`.
    pub max_inline_payload_bytes: usize,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl Default for SpringShipCatalogConfig {
    fn default() -> Self {
        Self {
            retained_dir: PathBuf::from(DEFAULT_SPRING_RETAINED_DIR),
            archive_dir: None,
            stride: DEFAULT_SPRING_STRIDE,
            max_retained_files: None,
            retain_blocks: None,
            compression_level: DEFAULT_SPRING_ZLIB_LEVEL,
            sync_on_append: true,
            max_open_segment_handles: DEFAULT_MAX_OPEN_SEGMENT_HANDLES,
            tail_recovery: TailRecoveryMode::Bounded,
            max_inline_payload_bytes: DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES,
            page_cache: SealedPageCachePolicy::default(),
        }
    }
}

impl SpringShipCatalogConfig {
    fn validate(&self) -> Result<(), SpringShipError> {
        if self.compression_level > MAX_SPRING_ZLIB_LEVEL {
            return Err(SpringShipError::InvalidConfig(format!(
                "compression_level {} exceeds maximum {MAX_SPRING_ZLIB_LEVEL}",
                self.compression_level
            )));
        }
        if self.max_open_segment_handles == 0 {
            return Err(SpringShipError::InvalidConfig(
                "max_open_segment_handles must be >= 1".into(),
            ));
        }
        if self.max_inline_payload_bytes == 0 {
            return Err(SpringShipError::InvalidConfig(
                "max_inline_payload_bytes must be >= 1".into(),
            ));
        }
        Ok(())
    }

    fn resolve_retained_dir(&self, base_dir: &Path) -> PathBuf {
        resolve_dir(base_dir, &self.retained_dir)
    }

    fn resolve_archive_dir(&self, base_dir: &Path) -> Option<PathBuf> {
        self.archive_dir.as_ref().and_then(|p| {
            if p.as_os_str().is_empty() {
                None
            } else {
                Some(resolve_dir(base_dir, p))
            }
        })
    }
}

/// Configuration for the 3-catalog [`SpringShipStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringShipStoreConfig {
    /// Shared catalog stride, retention, archival, and zlib settings.
    pub catalog: SpringShipCatalogConfig,
    /// Enable `trace_history` catalog (default: `true`).
    pub store_traces: bool,
    /// Enable `chain_state_history` catalog (default: `true`).
    pub store_deltas: bool,
    /// Enable `finality_data_history` catalog (default: `true`).
    pub store_finality_data: bool,
}

impl Default for SpringShipStoreConfig {
    fn default() -> Self {
        Self {
            catalog: SpringShipCatalogConfig::default(),
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        }
    }
}

/// Exact durable on-disk layout snapshot for one Spring SHiP catalog during offline repack
/// `--resume` checkpointing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpringShipCatalogWatermarkSnapshot {
    pub(crate) active_first_block: u32,
    pub(crate) active_last_block: u32,
    pub(crate) active_log_bytes: u64,
    pub(crate) active_index_bytes: u64,
    pub(crate) retained_segments: Vec<(u32, u32, u64, u64)>,
}

impl SpringShipCatalogWatermarkSnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            active_first_block: 0,
            active_last_block: 0,
            active_log_bytes: 0,
            active_index_bytes: 0,
            retained_segments: Vec::new(),
        }
    }
}

/// Metadata describing one sealed `<stream>-<start>-<end>.log/.index` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSegmentMeta {
    /// Inclusive first readable block number in this segment.
    pub start_block: u32,
    /// Inclusive last readable block number in this segment.
    pub end_block: u32,
    /// Path to `<stream>-<start>-<end>.log`.
    pub log_path: PathBuf,
    /// Path to `<stream>-<start>-<end>.index`.
    pub index_path: PathBuf,
    /// Byte length of the `.log` file.
    pub log_bytes: u64,
    /// Byte length of the `.index` file (`0` if an RO segment uses an in-memory fallback index).
    pub index_bytes: u64,
    /// `true` if this segment carries `ship_feature_pruned_log` on Entry 0.
    pub is_pruned: bool,
    /// Block number corresponding to `.index` slot `0`.
    pub index_begin_block: u32,
    /// In-memory offset fallback used only in RO mode when a sealed `.index` is absent.
    fallback_offsets: Option<Arc<[u64]>>,
}

/// Summary metrics reported by [`SpringShipCatalog::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringCatalogStats {
    /// First physical block number across sealed + active segments (`0` when empty).
    pub first_block_num: u32,
    /// Inclusive first visible block number (`0` when empty).
    pub begin_block_num: u32,
    /// Exclusive one-past-last visible block number (`0` when empty).
    pub end_block_num: u32,
    /// Highest stored block number (`0` when empty).
    pub last_block_num: u32,
    /// Total physical blocks stored across sealed + active segments.
    pub total_block_count: u64,
    /// Number of sealed segments currently retained.
    pub sealed_segment_count: usize,
    /// Total `.log` bytes across active + all sealed segments.
    pub log_bytes: u64,
    /// Total `.index` bytes across active + all sealed segments.
    pub index_bytes: u64,
    /// Active `.log` bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
    /// `true` if any active or sealed `.index` file was rebuilt on open.
    pub index_rebuilt: bool,
    /// `true` if this catalog contains a pruned log or was opened read-only.
    pub is_pruned: bool,
}

/// Aggregate summary metrics reported by [`SpringShipStore::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringShipStoreStats {
    /// Per-stream stats for `trace_history`, if open.
    pub trace: Option<SpringCatalogStats>,
    /// Per-stream stats for `chain_state_history`, if open.
    pub delta: Option<SpringCatalogStats>,
    /// Per-stream stats for `finality_data_history`, if open.
    pub finality: Option<SpringCatalogStats>,
    /// Combined `.log` bytes across all open catalogs (active + sealed).
    pub total_log_bytes: u64,
    /// Combined `.index` bytes across all open catalogs (active + sealed).
    pub total_index_bytes: u64,
    /// Current number of open sealed-segment file handles in the shared LRU pool.
    pub open_segment_handles: usize,
}

/// One catalog trimmed by [`SpringShipStore::reconcile_catalog_tips`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringCatalogTrim {
    /// Catalog that was ahead of the common tip.
    pub stream: SpringShipStream,
    /// Tip of that catalog before the trim.
    pub previous_tip: u32,
    /// Number of blocks removed from it.
    pub removed_blocks: u64,
}

/// Outcome of [`SpringShipStore::reconcile_catalog_tips`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpringReconcileReport {
    /// Lowest tip across open non-empty catalogs, after the reconcile.
    pub common_tip: Option<u32>,
    /// Highest tip across open non-empty catalogs, before the reconcile.
    pub max_tip_before: Option<u32>,
    /// Catalogs trimmed back to `common_tip` (empty when the tips already matched).
    pub trimmed: Vec<SpringCatalogTrim>,
}

/// Every Spring SHiP stream, in the order the store appends them.
const SPRING_SHIP_STREAMS: [SpringShipStream; 3] = [
    SpringShipStream::TraceHistory,
    SpringShipStream::ChainStateHistory,
    SpringShipStream::FinalityDataHistory,
];

// ============================================================================
// Reusable Catalog Primitives (Self-Contained for Wave 1; Wave 2 Can Unify
// Directly With `segment_catalog.rs`)
// ============================================================================

/// Exclusive OS lock guard on `<dir>/.antelope.lock` via `std::fs::File::try_lock()`.
#[derive(Debug)]
struct DirectoryLock {
    _file: File,
    _path: PathBuf,
}

impl DirectoryLock {
    fn acquire(dir: &Path) -> Result<Self, SpringShipError> {
        fs::create_dir_all(dir)?;
        let path = dir.join(LOCK_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                _path: path,
            }),
            Err(fs::TryLockError::WouldBlock) => Err(SpringShipError::Locked(path)),
            Err(fs::TryLockError::Error(err)) => Err(SpringShipError::Io(err)),
        }
    }
}

/// Bounded LRU cache of read-only sealed-segment file handles (`<= max_handles`).
///
/// Handles never escape the pool mutex, guaranteeing synchronous OS handle closure
/// on [`Self::evict_path`] before any Windows `rename` or `remove_file`.
#[derive(Debug)]
struct SharedFd {
    file: File,
    #[cfg(not(unix))]
    read_lock: Mutex<()>,
}

impl SharedFd {
    fn new(file: File) -> Self {
        Self {
            file,
            #[cfg(not(unix))]
            read_lock: Mutex::new(()),
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SpringShipError> {
        read_exact_at_shared(
            &self.file,
            #[cfg(not(unix))]
            &self.read_lock,
            offset,
            buf,
        )
    }
}

#[derive(Debug)]
struct SegmentFdPool {
    max_handles: usize,
    /// Ordered from least-recently-used (front) to most-recently-used (back).
    entries: VecDeque<(PathBuf, Arc<SharedFd>)>,
}

impl SegmentFdPool {
    fn new(max_handles: usize) -> Self {
        let cap = max_handles.max(1);
        Self {
            max_handles: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    fn open_count(&self) -> usize {
        self.entries.len()
    }

    fn evict_path(&mut self, path: &Path) {
        if let Some(pos) = self.entries.iter().position(|(p, _)| p == path) {
            let _ = self.entries.remove(pos);
        }
    }

    fn evict_segment(&mut self, seg: &SealedSegmentMeta) {
        self.evict_path(&seg.log_path);
        self.evict_path(&seg.index_path);
    }

    /// Returns a cloned `Arc<SharedFd>` for `path` so callers release the pool mutex before
    /// performing blocking disk `pread` syscalls.
    fn get_or_open(&mut self, path: &Path) -> Result<Arc<SharedFd>, SpringShipError> {
        if let Some(pos) = self.entries.iter().position(|(p, _)| p == path) {
            let entry = self.entries.remove(pos).expect("valid index");
            let handle = Arc::clone(&entry.1);
            self.entries.push_back(entry);
            return Ok(handle);
        }
        if self.entries.len() >= self.max_handles {
            let _ = self.entries.pop_front();
        }
        let handle = Arc::new(SharedFd::new(File::open(path)?));
        self.entries
            .push_back((path.to_path_buf(), Arc::clone(&handle)));
        Ok(handle)
    }
}

fn resolve_dir(base_dir: &Path, candidate: &Path) -> PathBuf {
    if candidate.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    }
}

fn open_rw_file(path: &Path) -> Result<File, SpringShipError> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?)
}

fn read_exact_at_mut(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), SpringShipError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.read_exact_at(buf, offset)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)?;
        Ok(())
    }
}

fn read_exact_at_shared(
    file: &File,
    #[cfg(not(unix))] lock: &Mutex<()>,
    offset: u64,
    buf: &mut [u8],
) -> Result<(), SpringShipError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.read_exact_at(buf, offset)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut reader = file;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(buf)?;
        Ok(())
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), SpringShipError> {
    let dir_file = File::open(dir)?;
    dir_file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), SpringShipError> {
    Ok(())
}

fn unique_temp_path(dst: &Path) -> Result<PathBuf, SpringShipError> {
    let parent = dst.parent().ok_or_else(|| {
        SpringShipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("destination has no parent directory: {}", dst.display()),
        ))
    })?;
    let base_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("segment");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    Ok(parent.join(format!("{base_name}{TEMP_FILE_MARKER}{pid}.{seq}")))
}

fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(18) // EXDEV
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(17) // ERROR_NOT_SAME_DEVICE
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Moves `src` to `dst` atomically via `fs::rename`, falling back on `EXDEV` /
/// `CrossesDevices` to copy-to-`<dst_dir>/.tmp` -> `sync_all()` -> atomic `rename()`
/// -> `remove_file(src)`.
///
/// Returns `Ok(true)` when the cross-filesystem copy fallback executed, or `Ok(false)` on a
/// same-filesystem rename.
fn move_file_with_cross_fs_fallback(
    src: &Path,
    dst: &Path,
    advise_on_cross_fs: bool,
) -> Result<bool, SpringShipError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => {
            if let Some(parent) = dst.parent() {
                sync_dir(parent)?;
            }
            if let Some(src_parent) = src.parent()
                && dst.parent() != Some(src_parent)
            {
                sync_dir(src_parent)?;
            }
            Ok(false)
        }
        Err(err) if is_cross_device_error(&err) => {
            move_file_cross_fs_copy_with_advice(src, dst, advise_on_cross_fs)?;
            Ok(true)
        }
        Err(err) => Err(SpringShipError::Io(err)),
    }
}

/// Cross-filesystem safe move: stream-copy `src` -> `<dst_dir>/<name>.antelope.tmp.*`
/// -> `sync_all()` -> atomic `rename()` -> `remove_file(src)`.
#[cfg(test)]
fn move_file_cross_fs_copy(src: &Path, dst: &Path) -> Result<(), SpringShipError> {
    move_file_cross_fs_copy_with_advice(src, dst, false)
}

fn move_file_cross_fs_copy_with_advice(
    src: &Path,
    dst: &Path,
    advise_dontneed: bool,
) -> Result<(), SpringShipError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_temp_path(dst)?;
    let copy_res = (|| -> io::Result<()> {
        let mut reader = File::open(src)?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut buf = vec![0u8; CROSS_FS_COPY_BUF_BYTES];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        record_durable_sync_for_test(&writer);
        if advise_dontneed {
            advise_dontneed_file(&writer, 0, 0, Some(dst));
            advise_dontneed_file(&reader, 0, 0, Some(src));
        }
        drop(writer);
        drop(reader);
        fs::rename(&tmp_path, dst)?;
        Ok(())
    })();

    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SpringShipError::Io(err));
    }

    if let Some(parent) = dst.parent() {
        sync_dir(parent)?;
    }
    fs::remove_file(src)?;
    if let Some(src_parent) = src.parent()
        && dst.parent() != Some(src_parent)
    {
        sync_dir(src_parent)?;
    }
    Ok(())
}

fn cleanup_stale_temp_files(dir: &Path) -> Result<(), SpringShipError> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SpringShipError::Io(err)),
    };
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.contains(TEMP_FILE_MARKER)
        {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(SpringShipError::Io(err)),
            }
        }
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), SpringShipError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SpringShipError::Io(err)),
    }
}

/// Parses `<prefix>-<start>-<end>.<ext>` with strict ASCII decimal digits and `1 <= start <= end`.
#[must_use]
pub fn parse_segment_filename(prefix: &str, filename: &str, ext: &str) -> Option<(u32, u32)> {
    let rest = filename.strip_prefix(prefix)?.strip_prefix('-')?;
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
    if start == 0 || start > end {
        return None;
    }
    Some((start, end))
}

fn format_segment_filename(prefix: &str, start: u32, end: u32, ext: &str) -> String {
    format!("{prefix}-{start}-{end}.{ext}")
}

// ============================================================================
// Payload Sub-Header Codec (All 3 Spring / Leap / EOSIO Generations)
// ============================================================================

/// Encodes `raw_payload` in canonical Leap 4.0+ / Spring payload format:
/// `[u32 LE tag=1][u64 LE uncompressed_size][RFC 1950 zlib stream]`.
struct ZlibDeflatePool {
    encoders: [Option<zlib_rs::Deflate>; 10],
    scratch: Vec<u8>,
}

impl ZlibDeflatePool {
    fn new() -> Self {
        Self {
            encoders: [const { None }; 10],
            scratch: vec![0u8; 64 * 1024],
        }
    }
}

struct ZlibInflatePool {
    inflate: zlib_rs::Inflate,
    scratch: Vec<u8>,
}

impl ZlibInflatePool {
    fn new() -> Self {
        Self {
            inflate: zlib_rs::Inflate::new(true, 15),
            scratch: vec![0u8; 64 * 1024],
        }
    }
}

thread_local! {
    static ZLIB_DEFLATE_POOL: RefCell<ZlibDeflatePool> = RefCell::new(ZlibDeflatePool::new());
    static ZLIB_INFLATE_POOL: RefCell<ZlibInflatePool> = RefCell::new(ZlibInflatePool::new());
}

pub fn encode_spring_payload(raw_payload: &[u8], level: u8) -> Result<Vec<u8>, SpringShipError> {
    if level > MAX_SPRING_ZLIB_LEVEL {
        return Err(SpringShipError::InvalidConfig(format!(
            "zlib compression level {level} exceeds maximum {MAX_SPRING_ZLIB_LEVEL}"
        )));
    }
    if raw_payload.len() > MAX_SHIP_RECORD_PAYLOAD_BYTES {
        return Err(SpringShipError::Corrupt(format!(
            "uncompressed SHiP payload {} bytes exceeds ceiling {MAX_SHIP_RECORD_PAYLOAD_BYTES}",
            raw_payload.len()
        )));
    }
    let mut framed = Vec::with_capacity(12 + (raw_payload.len() / 2).max(64));
    framed.extend_from_slice(&SPRING_PAYLOAD_TAG_SPRING.to_le_bytes());
    framed.extend_from_slice(&(raw_payload.len() as u64).to_le_bytes());

    ZLIB_DEFLATE_POOL.with(|cell| -> Result<(), SpringShipError> {
        let mut pool = cell.borrow_mut();
        let ZlibDeflatePool { encoders, scratch } = &mut *pool;
        let deflater = encoders[usize::from(level)]
            .get_or_insert_with(|| zlib_rs::Deflate::new(i32::from(level), true, 15));
        deflater.reset();
        let mut in_pos = 0usize;
        while in_pos < raw_payload.len() {
            let before_in = deflater.total_in();
            let before_out = deflater.total_out();
            let status = deflater
                .compress(
                    &raw_payload[in_pos..],
                    scratch,
                    zlib_rs::DeflateFlush::NoFlush,
                )
                .map_err(|err| {
                    SpringShipError::Io(io::Error::other(format!(
                        "zlib-rs deflate failed: {}",
                        err.as_str()
                    )))
                })?;
            let consumed = (deflater.total_in() - before_in) as usize;
            let produced = (deflater.total_out() - before_out) as usize;
            in_pos += consumed;
            framed.extend_from_slice(&scratch[..produced]);
            if consumed == 0 && produced == 0 && status != zlib_rs::Status::StreamEnd {
                return Err(SpringShipError::Io(io::Error::other(
                    "zlib-rs deflate stalled before input end",
                )));
            }
        }
        loop {
            let before_out = deflater.total_out();
            let status = deflater
                .compress(&[], scratch, zlib_rs::DeflateFlush::Finish)
                .map_err(|err| {
                    SpringShipError::Io(io::Error::other(format!(
                        "zlib-rs deflate finish failed: {}",
                        err.as_str()
                    )))
                })?;
            let produced = (deflater.total_out() - before_out) as usize;
            framed.extend_from_slice(&scratch[..produced]);
            match status {
                zlib_rs::Status::StreamEnd => break,
                zlib_rs::Status::Ok | zlib_rs::Status::BufError => {
                    if produced == 0 {
                        return Err(SpringShipError::Io(io::Error::other(
                            "zlib-rs deflate stalled before stream end",
                        )));
                    }
                }
            }
        }
        Ok(())
    })?;
    Ok(framed)
}

/// Streaming `zlib-rs` RFC 1950 `Write` adapter used by [`SpringShipCatalog::append_streaming`]
/// so streamed initial-state entries match [`encode_spring_payload`] byte-for-byte.
struct ZlibRsStreamWriter<W: Write> {
    inner: W,
    deflater: zlib_rs::Deflate,
    buf: Vec<u8>,
}

impl<W: Write> ZlibRsStreamWriter<W> {
    fn new(inner: W, level: u8) -> Self {
        Self {
            inner,
            deflater: zlib_rs::Deflate::new(i32::from(level.min(9)), true, 15),
            buf: vec![0u8; 64 * 1024],
        }
    }

    fn finish(mut self) -> io::Result<W> {
        loop {
            let before_out = self.deflater.total_out();
            let status = self
                .deflater
                .compress(&[], &mut self.buf, zlib_rs::DeflateFlush::Finish)
                .map_err(|err| {
                    io::Error::other(format!("zlib-rs deflate finish failed: {}", err.as_str()))
                })?;
            let produced = (self.deflater.total_out() - before_out) as usize;
            if produced > 0 {
                self.inner.write_all(&self.buf[..produced])?;
            }
            match status {
                zlib_rs::Status::StreamEnd => return Ok(self.inner),
                zlib_rs::Status::Ok | zlib_rs::Status::BufError => {
                    if produced == 0 {
                        return Err(io::Error::other("zlib-rs deflate stalled during finish"));
                    }
                }
            }
        }
    }
}

impl<W: Write> Write for ZlibRsStreamWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            let before_in = self.deflater.total_in();
            let before_out = self.deflater.total_out();
            let status = self
                .deflater
                .compress(buf, &mut self.buf, zlib_rs::DeflateFlush::NoFlush)
                .map_err(|err| {
                    io::Error::other(format!("zlib-rs deflate write failed: {}", err.as_str()))
                })?;
            let consumed = (self.deflater.total_in() - before_in) as usize;
            let produced = (self.deflater.total_out() - before_out) as usize;
            if produced > 0 {
                self.inner.write_all(&self.buf[..produced])?;
            }
            buf = &buf[consumed..];
            if consumed == 0 && produced == 0 && status != zlib_rs::Status::StreamEnd {
                return Err(io::Error::other("zlib-rs deflate stalled during write"));
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// `Write` adapter counting the bytes accepted by `inner` (PRR-061 streaming appends).
pub(crate) struct CountingWriter<W: Write> {
    inner: W,
    pub(crate) count: u64,
}

impl<W: Write> CountingWriter<W> {
    pub(crate) const fn new(inner: W) -> Self {
        Self { inner, count: 0 }
    }

    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decodes any of the 3 Spring / Leap / EOSIO payload sub-header generations with strict
/// `Read::take(limit + 1)` decompression-bomb protection, returning `(generation, raw_bytes)`.
pub fn decode_spring_payload(
    framed_payload: &[u8],
    block_num: u32,
) -> Result<(SpringPayloadGeneration, Vec<u8>), SpringShipError> {
    decode_spring_payload_with_limit(framed_payload, block_num, MAX_SHIP_RECORD_PAYLOAD_BYTES)
}

fn decode_spring_payload_with_limit(
    framed_payload: &[u8],
    block_num: u32,
    max_uncompressed: usize,
) -> Result<(SpringPayloadGeneration, Vec<u8>), SpringShipError> {
    if framed_payload.is_empty() {
        return Ok((SpringPayloadGeneration::Empty, Vec::new()));
    }
    if framed_payload.len() < 4 {
        return Err(SpringShipError::Corrupt(format!(
            "truncated Spring SHiP payload sub-header ({} bytes) at block {block_num}",
            framed_payload.len()
        )));
    }
    let tag = u32::from_le_bytes(framed_payload[0..4].try_into().expect("4 bytes"));
    match tag {
        SPRING_PAYLOAD_TAG_SPRING => {
            if framed_payload.len() < 12 {
                return Err(SpringShipError::Corrupt(format!(
                    "truncated Spring/Leap 4 payload sub-header ({} bytes) at block {block_num}",
                    framed_payload.len()
                )));
            }
            let uncompressed_u64 =
                u64::from_le_bytes(framed_payload[4..12].try_into().expect("8 bytes"));
            if uncompressed_u64 > max_uncompressed as u64 {
                return Err(SpringShipError::EntryTooLargeForInline {
                    block_num,
                    len: uncompressed_u64,
                    limit: max_uncompressed as u64,
                });
            }
            let expected_len = usize::try_from(uncompressed_u64).map_err(|_| {
                SpringShipError::Corrupt(format!(
                    "uncompressed payload length overflow at block {block_num}"
                ))
            })?;
            let zlib_bytes = &framed_payload[12..];
            let out =
                zlib_inflate_bounded(zlib_bytes, Some(expected_len), max_uncompressed, block_num)?;
            Ok((SpringPayloadGeneration::SpringLeap4, out))
        }
        SPRING_PAYLOAD_TAG_LEAP3 => {
            let zlib_bytes = &framed_payload[4..];
            let out = zlib_inflate_bounded(zlib_bytes, None, max_uncompressed, block_num)?;
            Ok((SpringPayloadGeneration::Leap3, out))
        }
        compressed_len_tag => {
            let zlib_bytes = &framed_payload[4..];
            if u64::from(compressed_len_tag) != zlib_bytes.len() as u64 {
                return Err(SpringShipError::Corrupt(format!(
                    "EOSIO 2.0 payload compressed_size tag {compressed_len_tag} != remaining {} bytes at block {block_num}",
                    zlib_bytes.len()
                )));
            }
            let out = zlib_inflate_bounded(zlib_bytes, None, max_uncompressed, block_num)?;
            Ok((SpringPayloadGeneration::Eosio2Legacy, out))
        }
    }
}

pub(crate) fn zlib_inflate_bounded(
    compressed: &[u8],
    expected_len: Option<usize>,
    max_uncompressed: usize,
    block_num: u32,
) -> Result<Vec<u8>, SpringShipError> {
    if compressed.is_empty() {
        return Err(SpringShipError::Corrupt(format!(
            "empty zlib stream in Spring SHiP entry at block {block_num}"
        )));
    }
    let effective_cap = match expected_len {
        Some(expected) if expected <= max_uncompressed => expected,
        Some(expected) => {
            return Err(SpringShipError::Corrupt(format!(
                "expected uncompressed size {expected} exceeds ceiling {max_uncompressed} at block {block_num}"
            )));
        }
        None => max_uncompressed,
    };

    ZLIB_INFLATE_POOL.with(|cell| {
        let mut pool = cell.borrow_mut();
        let ZlibInflatePool { inflate, scratch } = &mut *pool;
        inflate.reset(true);

        let initial_cap = expected_len.unwrap_or(4096).min(64 * 1024);
        let mut out = Vec::with_capacity(initial_cap);
        let mut in_pos = 0usize;

        loop {
            let before_in = inflate.total_in();
            let before_out = inflate.total_out();
            let status = inflate
                .decompress(
                    &compressed[in_pos..],
                    scratch,
                    zlib_rs::InflateFlush::NoFlush,
                )
                .map_err(|err| {
                    SpringShipError::Corrupt(format!(
                        "zlib decompression failed at block {block_num}: {}",
                        err.as_str()
                    ))
                })?;
            let consumed = (inflate.total_in() - before_in) as usize;
            let produced = (inflate.total_out() - before_out) as usize;
            in_pos += consumed;

            if out.len().saturating_add(produced) > effective_cap {
                if expected_len.is_none() {
                    // Leap 3 / EOSIO 2.0 record no uncompressed size: an entry above the inline
                    // limit is not materialized (a decompression bomb is rejected the same way)
                    // and has to be streamed (PRR-061).
                    return Err(SpringShipError::EntryTooLargeForInline {
                        block_num,
                        len: (out.len().saturating_add(produced)) as u64,
                        limit: effective_cap as u64,
                    });
                }
                return Err(SpringShipError::Corrupt(format!(
                    "zlib decompression bomb rejected at block {block_num}: output exceeded {effective_cap} byte limit"
                )));
            }
            out.extend_from_slice(&scratch[..produced]);

            match status {
                zlib_rs::Status::StreamEnd => break,
                zlib_rs::Status::Ok => {
                    if consumed == 0 && produced == 0 {
                        return Err(SpringShipError::Corrupt(format!(
                            "zlib decompression failed at block {block_num}: truncated zlib stream"
                        )));
                    }
                }
                zlib_rs::Status::BufError => {
                    if in_pos >= compressed.len() {
                        return Err(SpringShipError::Corrupt(format!(
                            "zlib decompression failed at block {block_num}: truncated zlib stream"
                        )));
                    }
                    if consumed == 0 && produced == 0 {
                        return Err(SpringShipError::Corrupt(format!(
                            "zlib decompression failed at block {block_num}: stalled zlib stream"
                        )));
                    }
                }
            }
        }

        if let Some(expected) = expected_len
            && out.len() != expected
        {
            return Err(SpringShipError::Corrupt(format!(
                "zlib decompressed length mismatch at block {block_num}: expected {expected}, got {}",
                out.len()
            )));
        }
        if inflate.total_in() != compressed.len() as u64 {
            return Err(SpringShipError::Corrupt(format!(
                "trailing bytes after zlib stream at block {block_num}: consumed {} of {} bytes",
                inflate.total_in(),
                compressed.len()
            )));
        }
        Ok(out)
    })
}

/// Reference `flate2` (`miniz_oxide`) bounded inflater retained for backend-parity tests.
#[cfg(test)]
fn zlib_inflate_bounded_flate2(
    compressed: &[u8],
    expected_len: Option<usize>,
    max_uncompressed: usize,
    block_num: u32,
) -> Result<Vec<u8>, SpringShipError> {
    if compressed.is_empty() {
        return Err(SpringShipError::Corrupt(format!(
            "empty zlib stream in Spring SHiP entry at block {block_num}"
        )));
    }
    let effective_cap = match expected_len {
        Some(expected) if expected <= max_uncompressed => expected,
        Some(expected) => {
            return Err(SpringShipError::Corrupt(format!(
                "expected uncompressed size {expected} exceeds ceiling {max_uncompressed} at block {block_num}"
            )));
        }
        None => max_uncompressed,
    };
    let take_limit = u64::try_from(effective_cap)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            SpringShipError::Corrupt(format!("zlib take limit overflow at block {block_num}"))
        })?;

    let decoder = ZlibDecoder::new(compressed);
    let mut limited = decoder.take(take_limit);
    let initial_cap = expected_len.unwrap_or(4096).min(64 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    limited.read_to_end(&mut out).map_err(|err| {
        SpringShipError::Corrupt(format!(
            "zlib decompression failed at block {block_num}: {err}"
        ))
    })?;

    if out.len() > effective_cap {
        if expected_len.is_none() {
            return Err(SpringShipError::EntryTooLargeForInline {
                block_num,
                len: out.len() as u64,
                limit: effective_cap as u64,
            });
        }
        return Err(SpringShipError::Corrupt(format!(
            "zlib decompression bomb rejected at block {block_num}: output exceeded {effective_cap} byte limit"
        )));
    }
    if let Some(expected) = expected_len
        && out.len() != expected
    {
        return Err(SpringShipError::Corrupt(format!(
            "zlib decompressed length mismatch at block {block_num}: expected {expected}, got {}",
            out.len()
        )));
    }
    let inner = limited.into_inner();
    if inner.total_in() != compressed.len() as u64 {
        return Err(SpringShipError::Corrupt(format!(
            "trailing bytes after zlib stream at block {block_num}: consumed {} of {} bytes",
            inner.total_in(),
            compressed.len()
        )));
    }
    Ok(out)
}

// ============================================================================
// Streaming Payload Readers (PRR-061: entries above the inline limit)
// ============================================================================

/// Reads the byte range `[pos, end)` of a file through its own handle, with positional reads
/// under a mutex so the counting pass and the streaming pass of one entry may share it.
#[derive(Debug)]
struct SharedRegionReader {
    file: Arc<Mutex<File>>,
    pos: u64,
    end: u64,
}

impl Read for SharedRegionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.end.saturating_sub(self.pos);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(remaining).map_or(buf.len(), |r| r.min(buf.len()));
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        file.seek(SeekFrom::Start(self.pos))?;
        let n = file.read(&mut buf[..want])?;
        drop(file);
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "Spring SHiP log ended at offset {} before entry end {}",
                    self.pos, self.end
                ),
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// [`SharedRegionReader`] over a borrowed handle, for open and recovery checks.
struct BorrowedRegionReader<'a> {
    file: &'a mut File,
    pos: u64,
    end: u64,
}

impl Read for BorrowedRegionReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.end.saturating_sub(self.pos);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(remaining).map_or(buf.len(), |r| r.min(buf.len()));
        self.file.seek(SeekFrom::Start(self.pos))?;
        let n = self.file.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "Spring SHiP log ended at offset {} before entry end {}",
                    self.pos, self.end
                ),
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Streaming RFC 1950 inflater that, unlike `flate2::read::ZlibDecoder`, fails on a truncated
/// stream and on bytes left after the stream end instead of returning a short EOF.
struct ZlibStreamReader<R: BufRead> {
    inner: R,
    decomp: flate2::Decompress,
    done: bool,
}

impl<R: BufRead> ZlibStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            decomp: flate2::Decompress::new(true),
            done: false,
        }
    }
}

impl<R: BufRead> Read for ZlibStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.done {
                return Ok(0);
            }
            let input = self.inner.fill_buf()?;
            let eof = input.is_empty();
            let in_before = self.decomp.total_in();
            let out_before = self.decomp.total_out();
            let flush = if eof {
                flate2::FlushDecompress::Finish
            } else {
                flate2::FlushDecompress::None
            };
            let status = self.decomp.decompress(input, out, flush).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt zlib stream: {err}"),
                )
            })?;
            let consumed = usize::try_from(self.decomp.total_in() - in_before)
                .map_err(|_| io::Error::other("zlib input counter overflow"))?;
            let produced = usize::try_from(self.decomp.total_out() - out_before)
                .map_err(|_| io::Error::other("zlib output counter overflow"))?;
            self.inner.consume(consumed);
            if status == flate2::Status::StreamEnd {
                self.done = true;
                if !self.inner.fill_buf()?.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes after the zlib stream",
                    ));
                }
            }
            if produced > 0 {
                return Ok(produced);
            }
            if self.done {
                return Ok(0);
            }
            if consumed == 0 {
                return Err(io::Error::new(
                    if eof {
                        io::ErrorKind::UnexpectedEof
                    } else {
                        io::ErrorKind::InvalidData
                    },
                    "truncated or stalled zlib stream",
                ));
            }
        }
    }
}

/// Fails when the wrapped stream yields more or fewer bytes than `expected`.
struct LengthCheckedReader<R> {
    inner: R,
    expected: u64,
    produced: u64,
}

impl<R: Read> Read for LengthCheckedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        self.produced = self.produced.saturating_add(n as u64);
        if self.produced > self.expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Spring SHiP entry inflates past its declared {} bytes",
                    self.expected
                ),
            ));
        }
        if n == 0 && self.produced < self.expected {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "Spring SHiP entry inflated to {} of its declared {} bytes",
                    self.produced, self.expected
                ),
            ));
        }
        Ok(n)
    }
}

/// Inflater over one framed payload (sub-header already parsed); empty for a zero-byte payload.
struct FramedInflater<R: Read> {
    inner: Option<ZlibStreamReader<BufReader<io::Take<R>>>>,
}

impl<R: Read> Read for FramedInflater<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.as_mut() {
            Some(inner) => inner.read(buf),
            None => Ok(0),
        }
    }
}

/// Parses the payload sub-header (all three generations) from `framed`, which must yield the
/// `payload_size` bytes that follow the entry header, and returns the generation, the declared
/// uncompressed length (`Some` for `tag == 1` and the empty payload) and a streaming inflater
/// for the rest. Nothing is materialized and no uncompressed ceiling applies.
fn open_framed_inflater<R: Read>(
    mut framed: R,
    payload_size: u64,
    block_num: u32,
) -> Result<(SpringPayloadGeneration, Option<u64>, FramedInflater<R>), SpringShipError> {
    if payload_size == 0 {
        return Ok((
            SpringPayloadGeneration::Empty,
            Some(0),
            FramedInflater { inner: None },
        ));
    }
    if payload_size < 4 {
        return Err(SpringShipError::Corrupt(format!(
            "truncated Spring SHiP payload sub-header ({payload_size} bytes) at block {block_num}"
        )));
    }
    let mut tag_buf = [0u8; 4];
    framed.read_exact(&mut tag_buf)?;
    let tag = u32::from_le_bytes(tag_buf);
    let (generation, declared, zlib_len) = match tag {
        SPRING_PAYLOAD_TAG_SPRING => {
            if payload_size < 12 {
                return Err(SpringShipError::Corrupt(format!(
                    "truncated Spring/Leap 4 payload sub-header ({payload_size} bytes) at block {block_num}"
                )));
            }
            let mut len_buf = [0u8; 8];
            framed.read_exact(&mut len_buf)?;
            (
                SpringPayloadGeneration::SpringLeap4,
                Some(u64::from_le_bytes(len_buf)),
                payload_size - 12,
            )
        }
        SPRING_PAYLOAD_TAG_LEAP3 => (SpringPayloadGeneration::Leap3, None, payload_size - 4),
        compressed_len_tag => {
            if u64::from(compressed_len_tag) != payload_size - 4 {
                return Err(SpringShipError::Corrupt(format!(
                    "EOSIO 2.0 payload compressed_size tag {compressed_len_tag} != remaining {} bytes at block {block_num}",
                    payload_size - 4
                )));
            }
            (
                SpringPayloadGeneration::Eosio2Legacy,
                None,
                payload_size - 4,
            )
        }
    };
    if zlib_len == 0 {
        return Err(SpringShipError::Corrupt(format!(
            "empty zlib stream in Spring SHiP entry at block {block_num}"
        )));
    }
    let inner = ZlibStreamReader::new(BufReader::with_capacity(64 * 1024, framed.take(zlib_len)));
    Ok((generation, declared, FramedInflater { inner: Some(inner) }))
}

/// Inflates `inflater` into a sink, stopping after `budget` output bytes. Returns the bytes
/// produced and whether the stream ended within the budget.
fn inflate_to_sink<R: Read>(inflater: &mut R, budget: u64) -> io::Result<(u64, bool)> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if total >= budget {
            // One more read tells whether the stream ends exactly at the budget.
            let n = inflater.read(&mut buf[..1])?;
            return Ok((total + n as u64, n == 0));
        }
        let n = inflater.read(&mut buf)?;
        if n == 0 {
            return Ok((total, true));
        }
        total += n as u64;
    }
}

/// Small cache of counted uncompressed lengths, keyed by the entry's identity on disk.
#[derive(Debug, Default)]
struct EntryLenCache {
    entries: VecDeque<((u32, Checksum256, u64, u64), u64)>,
}

impl EntryLenCache {
    fn get(&self, key: &(u32, Checksum256, u64, u64)) -> Option<u64> {
        self.entries
            .iter()
            .find_map(|(k, len)| (k == key).then_some(*len))
    }

    fn insert(&mut self, key: (u32, Checksum256, u64, u64), len: u64) {
        if self.get(&key).is_some() {
            return;
        }
        if self.entries.len() >= ENTRY_LEN_CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back((key, len));
    }
}

/// Streaming reader over one uncompressed Spring entry (PRR-061).
pub type SpringEntryReader = Box<dyn Read + Send>;

/// One Spring entry located on disk, holding its own file handle (PRR-061).
///
/// Built under the caller's lock by [`SpringShipCatalog::open_entry_source`] without reading
/// the payload. Counting, inline decoding and streaming run later on that dedicated handle,
/// so no lock is held while a large entry is inflated, and neither a stride rotation nor the
/// sealed-segment handle pool can close it while it streams.
#[derive(Debug)]
pub struct SpringEntrySource {
    stream: SpringShipStream,
    block_num: u32,
    block_id: Checksum256,
    entry_offset: u64,
    payload_size: u64,
    max_inline: usize,
    file: Arc<Mutex<File>>,
    len_cache: Arc<Mutex<EntryLenCache>>,
}

impl SpringEntrySource {
    /// Catalog stream this entry belongs to.
    #[must_use]
    pub const fn stream(&self) -> SpringShipStream {
        self.stream
    }

    /// Block number of the entry.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Canonical block id from the entry header.
    #[must_use]
    pub const fn block_id(&self) -> Checksum256 {
        self.block_id
    }

    /// On-disk framed payload size (sub-header plus compressed bytes).
    #[must_use]
    pub const fn payload_size(&self) -> u64 {
        self.payload_size
    }

    fn region(&self) -> SharedRegionReader {
        let start = self.entry_offset + SPRING_LOG_HEADER_BYTES as u64;
        SharedRegionReader {
            file: Arc::clone(&self.file),
            pos: start,
            end: start + self.payload_size,
        }
    }

    fn cache_key(&self) -> (u32, Checksum256, u64, u64) {
        (
            self.block_num,
            self.block_id,
            self.entry_offset,
            self.payload_size,
        )
    }

    /// Materializes the entry when its uncompressed size is within the inline limit, else
    /// returns [`SpringShipError::EntryTooLargeForInline`].
    pub fn read_inline(&self) -> Result<Vec<u8>, SpringShipError> {
        if self.payload_size > self.max_inline as u64 {
            return Err(SpringShipError::EntryTooLargeForInline {
                block_num: self.block_num,
                len: self.payload_size,
                limit: self.max_inline as u64,
            });
        }
        let len = usize::try_from(self.payload_size).map_err(|_| {
            SpringShipError::Corrupt(format!(
                "payload_size exceeds usize at block {}",
                self.block_num
            ))
        })?;
        let mut framed = vec![0u8; len];
        self.region().read_exact(&mut framed)?;
        decode_spring_payload_with_limit(&framed, self.block_num, self.max_inline)
            .map(|(_, raw)| raw)
    }

    /// Inline limit this source was opened with.
    #[must_use]
    pub const fn max_inline(&self) -> usize {
        self.max_inline
    }

    /// The uncompressed length when it is known without inflating: the declared size of a
    /// `tag == 1` entry, or an earlier counting pass cached for a Leap 3 / EOSIO 2.0 entry.
    pub fn known_uncompressed_len(&self) -> Result<Option<u64>, SpringShipError> {
        let (_, declared, _) =
            open_framed_inflater(self.region(), self.payload_size, self.block_num)?;
        if declared.is_some() {
            return Ok(declared);
        }
        Ok(self
            .len_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.cache_key()))
    }

    /// Uncompressed length of the entry: the declared size for Spring / Leap 4 (`tag == 1`),
    /// otherwise counted with one full inflate pass into a null sink, as Spring does for
    /// Leap 3 and EOSIO 2.0 entries (`log.hpp:76-82`). Counts are cached per catalog.
    pub fn uncompressed_len(&self) -> Result<u64, SpringShipError> {
        let (_, declared, mut inflater) =
            open_framed_inflater(self.region(), self.payload_size, self.block_num)?;
        if let Some(len) = declared {
            return Ok(len);
        }
        let key = self.cache_key();
        if let Some(len) = self
            .len_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
        {
            return Ok(len);
        }
        let counted = io::copy(&mut inflater, &mut io::sink()).map_err(|err| {
            SpringShipError::Corrupt(format!(
                "{}: counting pass failed at block {}: {err}",
                self.stream.name(),
                self.block_num
            ))
        })?;
        self.len_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, counted);
        Ok(counted)
    }

    /// Opens a streaming reader that yields exactly `expected_len` uncompressed bytes (from
    /// [`Self::uncompressed_len`]) and fails with an I/O error on a short, long or corrupt
    /// stream. Each call opens an independent pass over the entry.
    pub fn open_reader(&self, expected_len: u64) -> Result<SpringEntryReader, SpringShipError> {
        let (_, declared, inflater) =
            open_framed_inflater(self.region(), self.payload_size, self.block_num)?;
        if let Some(declared) = declared
            && declared != expected_len
        {
            return Err(SpringShipError::Corrupt(format!(
                "{}: entry at block {} declares {declared} uncompressed bytes, expected {expected_len}",
                self.stream.name(),
                self.block_num
            )));
        }
        Ok(Box::new(LengthCheckedReader {
            inner: inflater,
            expected: expected_len,
            produced: 0,
        }))
    }
}

// ============================================================================
// Single-Stream Spring SHiP Catalog (`trace_history` / `chain_state_history` /
// `finality_data_history`)
// ============================================================================

/// Per-stream Spring payloads framed by [`encode_spring_payload`] before the SHiP archive write
/// lock is taken (PRR-081), so zlib compression never runs while readers wait on that lock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpringFramedPayloads {
    compression_level: u8,
    traces: Option<Vec<u8>>,
    deltas: Option<Vec<u8>>,
    finality_data: Option<Vec<u8>>,
}

impl SpringFramedPayloads {
    /// Frames the payloads of `record` for the streams enabled in `streams` at `level`.
    pub fn encode(
        record: &ShipBlockRecord,
        level: u8,
        streams: SpringStreamMask,
    ) -> Result<Self, SpringShipError> {
        let frame =
            |enabled: bool, payload: Option<&[u8]>| -> Result<Option<Vec<u8>>, SpringShipError> {
                match payload {
                    Some(bytes) if enabled => encode_spring_payload(bytes, level).map(Some),
                    _ => Ok(None),
                }
            };
        Ok(Self {
            compression_level: level,
            traces: frame(
                streams.contains(SpringStreamMask::TRACES),
                record.traces.as_deref(),
            )?,
            deltas: frame(
                streams.contains(SpringStreamMask::DELTAS),
                record.deltas.as_deref(),
            )?,
            finality_data: frame(
                streams.contains(SpringStreamMask::FINALITY_DATA),
                record.finality_data.as_deref(),
            )?,
        })
    }

    fn for_stream(&self, stream: SpringShipStream) -> Option<&[u8]> {
        match stream {
            SpringShipStream::TraceHistory => self.traces.as_deref(),
            SpringShipStream::ChainStateHistory => self.deltas.as_deref(),
            SpringShipStream::FinalityDataHistory => self.finality_data.as_deref(),
        }
    }
}

/// One block's Spring entries read from disk but not yet inflated (PRR-081).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringFramedBlock {
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Option<Checksum256>,
    traces: Option<Vec<u8>>,
    deltas: Option<Vec<u8>>,
    finality_data: Option<Vec<u8>>,
    max_inline: usize,
}

impl SpringFramedBlock {
    /// Inflates the framed entries into a [`ShipBlockRecord`] (`raw_block` is always `None`).
    ///
    /// Fails with [`SpringShipError::EntryTooLargeForInline`] when an entry exceeds the
    /// catalog's inline limit; the caller then streams it (PRR-061).
    pub fn decode(self) -> Result<ShipBlockRecord, SpringShipError> {
        let block_num = self.block_num;
        let max_inline = self.max_inline;
        let inflate = |framed: Option<Vec<u8>>| -> Result<Option<Vec<u8>>, SpringShipError> {
            framed
                .map(|bytes| {
                    decode_spring_payload_with_limit(&bytes, block_num, max_inline)
                        .map(|(_, raw)| raw)
                })
                .transpose()
        };
        Ok(ShipBlockRecord {
            block_num,
            block_id: self.block_id,
            prev_block_id: self.prev_block_id,
            raw_block: None,
            traces: inflate(self.traces)?,
            deltas: inflate(self.deltas)?,
            finality_data: inflate(self.finality_data)?,
        })
    }
}

/// Manages one Spring `state_history_log` catalog (`<stream>.log`/`.index` +
/// `<retained_dir>/<stream>-<start>-<end>.log/.index`).
#[derive(Debug)]
pub struct SpringShipCatalog {
    stream: SpringShipStream,
    dir: PathBuf,
    retained_dir: PathBuf,
    archive_dir: Option<PathBuf>,
    stride: u32,
    max_retained_files: Option<usize>,
    retain_blocks: Option<u32>,
    compression_level: u8,
    sync_on_append: bool,
    read_only: bool,
    _dir_lock: Option<DirectoryLock>,
    fd_pool: Arc<Mutex<SegmentFdPool>>,
    /// Sorted, strictly contiguous sealed segments.
    sealed: Vec<SealedSegmentMeta>,
    /// Active `<stream>.log` handle (`None` when closed transiently during rotation or empty RO).
    active_log: Option<File>,
    /// Active `<stream>.index` handle (`None` when closed transiently during rotation or RO without index).
    active_index: Option<File>,
    #[cfg(not(unix))]
    active_read_lock: Mutex<()>,
    /// Inclusive first readable block in active log (`0` when active is empty).
    active_begin: u32,
    /// Exclusive one-past-last block in active log (`0` when active is empty).
    active_end: u32,
    /// Block number corresponding to active `.index` slot 0 (`0` when active is empty).
    active_index_begin: u32,
    /// Byte length of active `.log` file.
    active_log_bytes: u64,
    /// Byte length of active `.index` file.
    active_index_bytes: u64,
    /// `true` if the active log carries `ship_feature_pruned_log` (RO only).
    active_pruned: bool,
    /// In-memory offset fallback used only in RO mode when active `.index` is missing.
    active_fallback_offsets: Option<Vec<u64>>,
    /// Bytes truncated from a torn active tail during startup recovery.
    truncated_tail_bytes: u64,
    /// `true` if any active or sealed `.index` was rebuilt during startup recovery.
    index_rebuilt: bool,
    /// Largest uncompressed entry reads materialize in memory (PRR-061).
    max_inline_payload_bytes: usize,
    /// Counted uncompressed lengths of Leap 3 / EOSIO 2.0 entries (PRR-061).
    entry_len_cache: Arc<Mutex<EntryLenCache>>,
    /// Lock-free incremental synced-prefix tracker for active `<stream>.log`.
    active_prefix_evictor: ActivePrefixEvictor,
    /// Per-catalog bounded FIFO advising `POSIX_FADV_DONTNEED` on sealed segments past recency.
    page_cache_evictor: SealedSegmentEvictor,
    /// Test-only failpoint: the next append of this block number fails before writing.
    #[cfg(test)]
    fail_append_at: Option<u32>,
}

impl SpringShipCatalog {
    /// Opens or creates a writable Spring SHiP catalog, acquiring `<dir>/.antelope.lock`.
    pub fn open_rw(
        dir: impl AsRef<Path>,
        stream: SpringShipStream,
        config: SpringShipCatalogConfig,
    ) -> Result<Self, SpringShipError> {
        config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        let lock = DirectoryLock::acquire(&dir)?;
        let fd_pool = Arc::new(Mutex::new(SegmentFdPool::new(
            config.max_open_segment_handles,
        )));
        Self::open_internal(dir, stream, config, false, Some(lock), fd_pool)
    }

    /// Opens an existing Spring SHiP catalog strictly read-only (never writes files or lock files;
    /// supports pruned Spring logs and all 3 payload sub-header generations).
    pub fn open_ro(
        dir: impl AsRef<Path>,
        stream: SpringShipStream,
        config: SpringShipCatalogConfig,
    ) -> Result<Self, SpringShipError> {
        config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        let fd_pool = Arc::new(Mutex::new(SegmentFdPool::new(
            config.max_open_segment_handles,
        )));
        Self::open_internal(dir, stream, config, true, None, fd_pool)
    }

    fn open_internal(
        dir: PathBuf,
        stream: SpringShipStream,
        config: SpringShipCatalogConfig,
        read_only: bool,
        dir_lock: Option<DirectoryLock>,
        fd_pool: Arc<Mutex<SegmentFdPool>>,
    ) -> Result<Self, SpringShipError> {
        let retained_dir = config.resolve_retained_dir(&dir);
        let archive_dir = config.resolve_archive_dir(&dir);
        let retain_blocks = config.retain_blocks.filter(|&n| n > 0);

        if !read_only {
            fs::create_dir_all(&dir)?;
            cleanup_stale_temp_files(&dir)?;
            if retained_dir != dir {
                cleanup_stale_temp_files(&retained_dir)?;
            }
            if let Some(arch) = archive_dir.as_deref()
                && arch != dir
                && arch != retained_dir
            {
                cleanup_stale_temp_files(arch)?;
            }
        }

        let mut index_rebuilt = false;
        let sealed =
            scan_and_verify_sealed_segments(&retained_dir, stream, read_only, &mut index_rebuilt)?;

        let active_log_path = dir.join(stream.active_log_filename());
        let active_index_path = dir.join(stream.active_index_filename());

        let active = open_and_recover_active_log(
            &active_log_path,
            &active_index_path,
            stream,
            read_only,
            config.tail_recovery,
            &mut index_rebuilt,
        )?;

        // Verify strict contiguity between the newest sealed segment and active log.
        if let Some(last_sealed) = sealed.last()
            && active.begin > 0
        {
            let expected_active_begin = last_sealed.end_block.checked_add(1).ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: sealed segment end_block overflow",
                    stream.name()
                ))
            })?;
            if active.begin != expected_active_begin {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: discontinuity between sealed end {} and active begin {}",
                    stream.name(),
                    last_sealed.end_block,
                    active.begin
                )));
            }
        }

        let active_prefix_evictor = ActivePrefixEvictor::new(config.page_cache, 0);
        let mut page_cache_evictor = SealedSegmentEvictor::new(config.page_cache);
        if !read_only {
            page_cache_evictor.seed_existing(
                sealed
                    .iter()
                    .map(|seg| (seg.log_path.clone(), seg.log_bytes)),
                0,
            );
        }

        let mut catalog = Self {
            stream,
            dir,
            retained_dir,
            archive_dir,
            stride: config.stride,
            max_retained_files: config.max_retained_files,
            retain_blocks,
            compression_level: config.compression_level,
            sync_on_append: config.sync_on_append,
            read_only,
            _dir_lock: dir_lock,
            fd_pool,
            sealed,
            active_log: active.log_file,
            active_index: active.index_file,
            #[cfg(not(unix))]
            active_read_lock: Mutex::new(()),
            active_begin: active.begin,
            active_end: active.end,
            active_index_begin: active.index_begin,
            active_log_bytes: active.log_bytes,
            active_index_bytes: active.index_bytes,
            active_pruned: active.is_pruned,
            active_fallback_offsets: active.fallback_offsets,
            truncated_tail_bytes: active.truncated_tail_bytes,
            index_rebuilt,
            max_inline_payload_bytes: config.max_inline_payload_bytes,
            entry_len_cache: Arc::new(Mutex::new(EntryLenCache::default())),
            active_prefix_evictor,
            page_cache_evictor,
            #[cfg(test)]
            fail_append_at: None,
        };

        if !read_only {
            catalog.enforce_retention_eviction()?;
        }

        Ok(catalog)
    }

    /// Returns which Spring SHiP stream this catalog manages.
    #[must_use]
    pub const fn stream(&self) -> SpringShipStream {
        self.stream
    }

    /// Returns the base directory containing active `<stream>.log/.index`.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the directory containing rotated `<stream>-<start>-<end>.log/.index` segments.
    #[must_use]
    pub fn retained_dir(&self) -> &Path {
        &self.retained_dir
    }

    /// Returns the optional cold archive directory for evicted segments.
    #[must_use]
    pub fn archive_dir(&self) -> Option<&Path> {
        self.archive_dir.as_deref()
    }

    /// Returns `true` if this catalog was opened strictly read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns `true` if the active log or any sealed segment is a pruned Spring log.
    #[must_use]
    pub fn is_pruned(&self) -> bool {
        self.active_pruned || self.sealed.iter().any(|s| s.is_pruned)
    }

    /// Returns metadata for all sealed segments currently retained, sorted ascending.
    #[must_use]
    pub fn sealed_segments(&self) -> &[SealedSegmentMeta] {
        &self.sealed
    }

    /// Returns the current count of open sealed-segment file handles in the LRU pool.
    #[must_use]
    pub fn open_segment_fd_count(&self) -> usize {
        self.fd_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .open_count()
    }

    /// Returns the first physical block number stored across sealed + active segments, or `None` if empty.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        if let Some(first_sealed) = self.sealed.first() {
            Some(first_sealed.start_block)
        } else if self.active_begin > 0 && self.active_end > self.active_begin {
            Some(self.active_begin)
        } else {
            None
        }
    }

    /// Returns the highest stored block number across sealed + active segments, or `None` if empty.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        if self.active_begin > 0 && self.active_end > self.active_begin {
            Some(self.active_end - 1)
        } else {
            self.sealed.last().map(|s| s.end_block)
        }
    }

    /// Returns the inclusive first block number visible inside the active retention window (`0` when empty).
    #[must_use]
    pub fn begin_block(&self) -> u32 {
        let (Some(first), Some(last)) = (self.first_block_num(), self.last_block_num()) else {
            return 0;
        };
        match self.retain_blocks {
            Some(retain) if retain > 0 => {
                let window_start = last.saturating_sub(retain - 1);
                first.max(window_start)
            }
            _ => first,
        }
    }

    /// Returns the exclusive one-past-last block number (`0` when empty).
    #[must_use]
    pub fn end_block(&self) -> u32 {
        match self.last_block_num() {
            Some(last) => last.saturating_add(1),
            None => 0,
        }
    }

    /// Returns the half-open visible block range `(begin_block, end_block)` (or `(0, 0)` when empty).
    #[must_use]
    pub fn block_range(&self) -> (u32, u32) {
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 || end <= begin {
            (0, 0)
        } else {
            (begin, end)
        }
    }

    /// Returns summary metrics including block window, byte totals, and recovery counters.
    #[must_use]
    pub fn stats(&self) -> SpringCatalogStats {
        let first = self.first_block_num().unwrap_or(0);
        let last = self.last_block_num().unwrap_or(0);
        let total_block_count = if first == 0 || last < first {
            0
        } else {
            u64::from(last - first) + 1
        };
        let sealed_log_bytes: u64 = self.sealed.iter().map(|s| s.log_bytes).sum();
        let sealed_index_bytes: u64 = self.sealed.iter().map(|s| s.index_bytes).sum();
        SpringCatalogStats {
            first_block_num: first,
            begin_block_num: self.begin_block(),
            end_block_num: self.end_block(),
            last_block_num: last,
            total_block_count,
            sealed_segment_count: self.sealed.len(),
            log_bytes: self.active_log_bytes.saturating_add(sealed_log_bytes),
            index_bytes: self.active_index_bytes.saturating_add(sealed_index_bytes),
            truncated_tail_bytes: self.truncated_tail_bytes,
            index_rebuilt: self.index_rebuilt,
            is_pruned: self.is_pruned(),
        }
    }

    /// Appends one contiguous block entry using the catalog's configured `sync_on_append` policy.
    pub fn append(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_payload: &[u8],
    ) -> Result<(), SpringShipError> {
        self.append_with_sync(block_num, block_id, raw_payload, self.sync_on_append)
    }

    /// Appends one contiguous block entry with explicit durability `sync` control.
    ///
    /// Writes canonical Leap 4.0+ / Spring format (`tag=1` + `u64 LE uncompressed_size` +
    /// RFC 1950 zlib stream + trailing `u64 LE entry_start_offset`) in a single buffered write,
    /// updates the 8-byte `.index`, and triggers Windows-safe stride rotation when
    /// `stride > 0 && block_num % stride == 0`.
    pub fn append_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_payload: &[u8],
        sync: bool,
    ) -> Result<(), SpringShipError> {
        self.ensure_writable()?;
        validate_block_id(block_num, &block_id)?;
        #[cfg(test)]
        if self
            .fail_append_at
            .take_if(|&mut bn| bn == block_num)
            .is_some()
        {
            return Err(SpringShipError::Io(io::Error::other(
                "injected Spring SHiP catalog append failure",
            )));
        }

        if let Some(last) = self.last_block_num() {
            let expected = last.checked_add(1).ok_or_else(|| {
                SpringShipError::Corrupt(format!("{}: block_num overflow", self.stream.name()))
            })?;
            if block_num != expected {
                return Err(SpringShipError::NonContiguous {
                    stream: self.stream.name(),
                    expected,
                    actual: block_num,
                });
            }
        }

        let framed_payload = encode_spring_payload(raw_payload, self.compression_level)?;
        self.append_framed_contiguous(block_num, block_id, &framed_payload, sync)
    }

    /// RFC 1950 zlib level this catalog encodes new entries with.
    #[must_use]
    pub const fn compression_level(&self) -> u8 {
        self.compression_level
    }

    /// Appends one contiguous block entry whose payload was already framed by
    /// [`encode_spring_payload`] (PRR-081: the zlib compression runs before the caller takes the
    /// SHiP archive write lock). The bytes written are identical to
    /// [`Self::append_with_sync`] with the same payload and compression level.
    pub fn append_framed_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        framed_payload: &[u8],
        sync: bool,
    ) -> Result<(), SpringShipError> {
        self.ensure_writable()?;
        validate_block_id(block_num, &block_id)?;
        #[cfg(test)]
        PREFRAMED_APPENDS.with(|n| n.set(n.get() + 1));
        #[cfg(test)]
        if self
            .fail_append_at
            .take_if(|&mut bn| bn == block_num)
            .is_some()
        {
            return Err(SpringShipError::Io(io::Error::other(
                "injected Spring SHiP catalog append failure",
            )));
        }
        if let Some(last) = self.last_block_num() {
            let expected = last.checked_add(1).ok_or_else(|| {
                SpringShipError::Corrupt(format!("{}: block_num overflow", self.stream.name()))
            })?;
            if block_num != expected {
                return Err(SpringShipError::NonContiguous {
                    stream: self.stream.name(),
                    expected,
                    actual: block_num,
                });
            }
        }
        self.append_framed_contiguous(block_num, block_id, framed_payload, sync)
    }

    /// Writes an already framed, validated and contiguous entry.
    fn append_framed_contiguous(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        framed_payload: &[u8],
        sync: bool,
    ) -> Result<(), SpringShipError> {
        let payload_size = framed_payload.len() as u64;
        if payload_size > MAX_ON_DISK_PAYLOAD_BYTES {
            return Err(SpringShipError::Corrupt(format!(
                "{}: encoded payload_size {payload_size} exceeds ceiling {MAX_ON_DISK_PAYLOAD_BYTES}",
                self.stream.name()
            )));
        }

        let entry_start_offset = self.active_log_bytes;
        let header = SpringLogHeader {
            magic: ship_magic(SHIP_MAGIC_VERSION, 0),
            block_id,
            payload_size,
        };
        let total_entry_len =
            SPRING_LOG_HEADER_BYTES + framed_payload.len() + SPRING_ENTRY_TRAILER_BYTES;
        let mut record_buf = Vec::with_capacity(total_entry_len);
        record_buf.extend_from_slice(&header.encode());
        record_buf.extend_from_slice(framed_payload);
        record_buf.extend_from_slice(&entry_start_offset.to_le_bytes());

        // Single buffered write to `.log`, optional sync_data, then 8B `.index` write.
        let new_log_end = entry_start_offset + (total_entry_len as u64);
        {
            let log_file = self.active_log_mut()?;
            log_file.seek(SeekFrom::Start(entry_start_offset))?;
            log_file.write_all(&record_buf)?;
            if sync {
                log_file.sync_data()?;
                record_durable_sync_for_test(log_file);
            }
        }
        if sync
            && self.active_prefix_evictor.is_enabled()
            && let Some(log_file) = self.active_log.as_ref()
        {
            let active_log_path = self.dir.join(self.stream.active_log_filename());
            self.active_prefix_evictor.advise_synced_prefix(
                log_file,
                new_log_end,
                Some(&active_log_path),
            );
        }
        self.commit_written_entry(block_num, entry_start_offset, total_entry_len as u64, sync)
    }

    /// Streams one contiguous entry whose uncompressed payload `write_payload` produces, without
    /// materializing it (PRR-061, Spring `log.hpp` `pack_and_write_entry`): the `tag == 1`
    /// sub-header is reserved, the payload is zlib-compressed at the catalog's level straight
    /// into the log, then `payload_size` and `uncompressed_size` are patched in, followed by
    /// the `u64` trailer and the index slot. The bytes on disk are the same as
    /// [`Self::append_with_sync`] with the same payload. Returns the uncompressed length.
    ///
    /// Used for the initial full-state `chain_state_history` entry, which can exceed the
    /// in-memory record ceiling. Refuses pruned and read-only catalogs like every append. If
    /// writing fails, the log is cut back to its previous length.
    pub fn append_streaming(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        sync: bool,
        write_payload: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<u64, SpringShipError> {
        self.ensure_writable()?;
        validate_block_id(block_num, &block_id)?;
        if let Some(last) = self.last_block_num() {
            let expected = last.checked_add(1).ok_or_else(|| {
                SpringShipError::Corrupt(format!("{}: block_num overflow", self.stream.name()))
            })?;
            if block_num != expected {
                return Err(SpringShipError::NonContiguous {
                    stream: self.stream.name(),
                    expected,
                    actual: block_num,
                });
            }
        }
        let entry_start_offset = self.active_log_bytes;
        let level = self.compression_level;
        let written = (|| -> Result<(u64, u64), SpringShipError> {
            let log_file = self.active_log_mut()?;
            let payload_start = entry_start_offset + SPRING_LOG_HEADER_BYTES as u64;
            log_file.seek(SeekFrom::Start(payload_start))?;
            let mut sub_header = [0u8; 12];
            sub_header[0..4].copy_from_slice(&SPRING_PAYLOAD_TAG_SPRING.to_le_bytes());
            log_file.write_all(&sub_header)?;
            let compressed = CountingWriter::new(BufWriter::with_capacity(1 << 20, &mut *log_file));
            let mut encoder = ZlibRsStreamWriter::new(compressed, level);
            let uncompressed = {
                let mut raw = CountingWriter::new(&mut encoder);
                write_payload(&mut raw)?;
                raw.count
            };
            let mut compressed = encoder.finish()?;
            compressed.flush()?;
            let compressed_len = compressed.count;
            drop(compressed);
            let payload_size = 12 + compressed_len;
            let header = SpringLogHeader {
                magic: ship_magic(SHIP_MAGIC_VERSION, 0),
                block_id,
                payload_size,
            };
            // The header goes in last, once the payload is whole: until then the entry has
            // no valid header and the next open discards it (see the pending manifest).
            log_file.seek(SeekFrom::Start(payload_start + 4))?;
            log_file.write_all(&uncompressed.to_le_bytes())?;
            log_file.seek(SeekFrom::Start(entry_start_offset))?;
            log_file.write_all(&header.encode())?;
            log_file.seek(SeekFrom::Start(payload_start + payload_size))?;
            log_file.write_all(&entry_start_offset.to_le_bytes())?;
            if sync {
                log_file.sync_data()?;
                record_durable_sync_for_test(log_file);
            }
            Ok((uncompressed, payload_size))
        })();
        let (uncompressed, payload_size) = match written {
            Ok(sizes) => sizes,
            Err(err) => {
                if let Ok(log_file) = self.active_log_mut() {
                    let _ = log_file.set_len(entry_start_offset);
                }
                return Err(err);
            }
        };
        if sync
            && self.active_prefix_evictor.is_enabled()
            && let Some(log_file) = self.active_log.as_ref()
        {
            let new_log_end = entry_start_offset
                + (SPRING_LOG_HEADER_BYTES as u64)
                + payload_size
                + (SPRING_ENTRY_TRAILER_BYTES as u64);
            let active_log_path = self.dir.join(self.stream.active_log_filename());
            self.active_prefix_evictor.advise_synced_prefix(
                log_file,
                new_log_end,
                Some(&active_log_path),
            );
        }
        let entry_len =
            SPRING_LOG_HEADER_BYTES as u64 + payload_size + SPRING_ENTRY_TRAILER_BYTES as u64;
        self.commit_written_entry(block_num, entry_start_offset, entry_len, sync)?;
        Ok(uncompressed)
    }

    /// Records an entry already written at `entry_start_offset` of the active log: writes its
    /// index slot, advances the catalog range, then applies stride rotation and retention.
    fn commit_written_entry(
        &mut self,
        block_num: u32,
        entry_start_offset: u64,
        entry_len: u64,
        sync: bool,
    ) -> Result<(), SpringShipError> {
        let idx_slot = if self.active_begin == 0 {
            0u64
        } else {
            u64::from(block_num - self.active_index_begin)
        };
        let idx_offset = idx_slot * (SPRING_INDEX_ENTRY_BYTES as u64);
        {
            let index_file = self.active_index_mut()?;
            index_file.seek(SeekFrom::Start(idx_offset))?;
            index_file.write_all(&entry_start_offset.to_le_bytes())?;
            if sync {
                index_file.sync_data()?;
            }
        }

        if self.active_begin == 0 {
            self.active_begin = block_num;
            self.active_index_begin = block_num;
        }
        self.active_end = block_num.saturating_add(1);
        self.active_log_bytes = entry_start_offset + entry_len;
        self.active_index_bytes = idx_offset + (SPRING_INDEX_ENTRY_BYTES as u64);

        if self.stride > 0 && block_num.is_multiple_of(self.stride) {
            self.rotate_active_segment()?;
        }
        self.enforce_retention_eviction()?;
        Ok(())
    }

    /// Validates inputs first, rewinds any suffix `>= block_num` if `block_num <= last_block_num`,
    /// and appends the new entry. Returns `Ok(true)` if a fork rewind occurred.
    pub fn replace_or_append(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_payload: &[u8],
        sync: bool,
    ) -> Result<bool, SpringShipError> {
        self.ensure_writable()?;
        validate_block_id(block_num, &block_id)?;
        if raw_payload.len() > MAX_SHIP_RECORD_PAYLOAD_BYTES {
            return Err(SpringShipError::Corrupt(format!(
                "uncompressed SHiP payload {} bytes exceeds ceiling {MAX_SHIP_RECORD_PAYLOAD_BYTES}",
                raw_payload.len()
            )));
        }

        let rewound = if let Some(last) = self.last_block_num() {
            if block_num <= last {
                self.truncate_from(block_num)?;
                true
            } else {
                let expected = last.checked_add(1).ok_or_else(|| {
                    SpringShipError::Corrupt(format!("{}: block_num overflow", self.stream.name()))
                })?;
                if block_num != expected {
                    return Err(SpringShipError::NonContiguous {
                        stream: self.stream.name(),
                        expected,
                        actual: block_num,
                    });
                }
                false
            }
        } else {
            false
        };

        self.append_with_sync(block_num, block_id, raw_payload, sync)?;
        Ok(rewound)
    }

    /// Validates upfront (without mutating any files or in-memory metadata) that
    /// `truncate_from(from_block_num)` can execute cleanly — in particular, that it will not
    /// require partially truncating or un-rotating a read-only pruned sealed segment.
    fn validate_truncate_from(&self, from_block_num: u32) -> Result<(), SpringShipError> {
        self.ensure_writable()?;
        let Some(last) = self.last_block_num() else {
            return Ok(());
        };
        if from_block_num > last {
            return Ok(());
        }
        let first = self.first_block_num().expect("non-empty catalog");
        if from_block_num <= first {
            return Ok(());
        }
        if self.active_begin > 0 && from_block_num >= self.active_begin {
            return Ok(());
        }
        if self.sealed.iter().any(|seg| {
            seg.is_pruned && seg.start_block < from_block_num && from_block_num <= seg.end_block
        }) {
            return Err(SpringShipError::ReadOnly(
                "cannot partially truncate or un-rotate a pruned sealed segment",
            ));
        }
        Ok(())
    }

    /// Fork-safely removes all stored blocks `>= from_block_num`, un-rotating and/or deleting
    /// rolled segments above the fork point when the rewind crosses a stride boundary.
    ///
    /// Validates upfront (before modifying any file or `self.sealed`) that `from_block_num`
    /// does not require partially truncating or un-rotating a pruned sealed segment.
    /// Physically truncates active `.log` when entries are strictly monotonic, falling back to
    /// Spring's `.index`-only resize when encountering non-monotonic third-party fork layouts.
    /// Returns the number of physical blocks removed.
    pub fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, SpringShipError> {
        self.validate_truncate_from(from_block_num)?;
        let Some(last) = self.last_block_num() else {
            return Ok(0);
        };
        if from_block_num > last {
            return Ok(0);
        }

        let first = self.first_block_num().expect("non-empty catalog");
        if from_block_num <= first {
            let removed = u64::from(last - first) + 1;
            self.truncate_all()?;
            return Ok(removed);
        }

        let removed = u64::from(last - from_block_num) + 1;

        // Case A: Rewind stays strictly inside the active segment (`active_begin < from <= last`).
        if self.active_begin > 0 && from_block_num > self.active_begin {
            self.truncate_active_from(from_block_num)?;
            return Ok(removed);
        }

        // Case B: Rewind drops the entire active segment (and possibly one or more sealed segments).
        if self.active_begin > 0 {
            self.reset_active_empty()?;
        }

        // Remove sealed segments starting strictly at or above `from_block_num` in reverse order
        // (highest first) so any mid-rewind crash keeps surviving sealed segments contiguous.
        while let Some(tail) = self.sealed.last() {
            if tail.start_block >= from_block_num {
                let seg = self.sealed.pop().expect("checked");
                self.evict_and_delete_sealed(&seg)?;
            } else {
                break;
            }
        }

        // If `from_block_num` lands strictly inside the new newest sealed segment, un-rotate it
        // back to the active log (Windows-safe close/evict before rename) and truncate its tail.
        if let Some(seg) = self.sealed.pop_if(|tail| from_block_num <= tail.end_block) {
            self.unrotate_segment_to_active(seg)?;
            self.truncate_active_from(from_block_num)?;
        }

        Ok(removed)
    }

    /// Returns exact durable on-disk file sizes for offline repack `--resume` checkpointing.
    #[must_use]
    pub(crate) fn watermark_snapshot(&self) -> SpringShipCatalogWatermarkSnapshot {
        let (active_first_block, active_last_block, active_log_bytes, active_index_bytes) =
            if self.active_begin > 0 && self.active_end > self.active_begin {
                (
                    self.active_begin,
                    self.active_end - 1,
                    self.active_log_bytes,
                    self.active_index_bytes,
                )
            } else {
                (0, 0, 0, 0)
            };
        let retained_segments = self
            .sealed
            .iter()
            .map(|seg| {
                (
                    seg.start_block,
                    seg.end_block,
                    seg.log_bytes,
                    seg.index_bytes,
                )
            })
            .collect();
        SpringShipCatalogWatermarkSnapshot {
            active_first_block,
            active_last_block,
            active_log_bytes,
            active_index_bytes,
            retained_segments,
        }
    }

    /// Durably flushes active `.log` and `.index` to disk.
    pub fn sync_all(&self) -> Result<(), SpringShipError> {
        if let Some(log) = self.active_log.as_ref() {
            log.sync_all()?;
            record_durable_sync_for_test(log);
            if self.active_prefix_evictor.is_enabled() {
                let active_log_path = self.dir.join(self.stream.active_log_filename());
                self.active_prefix_evictor.advise_synced_prefix(
                    log,
                    self.active_log_bytes,
                    Some(&active_log_path),
                );
            }
        }
        if let Some(idx) = self.active_index.as_ref() {
            idx.sync_all()?;
        }
        Ok(())
    }

    /// Looks up the canonical 32-byte `block_id` for `block_num` in `O(1)` time without
    /// reading or decompressing the payload.
    pub fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, SpringShipError> {
        self.get_block_id_inner(block_num, true)
    }

    fn get_block_id_physical(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, SpringShipError> {
        self.get_block_id_inner(block_num, false)
    }

    fn get_block_id_inner(
        &self,
        block_num: u32,
        honor_retention: bool,
    ) -> Result<Option<Checksum256>, SpringShipError> {
        let Some(loc) = self.locate_block_inner(block_num, honor_retention)? else {
            return Ok(None);
        };
        let hdr = self.read_header_at(&loc)?;
        let actual_bn = hdr.validate_in_log(loc.offset, loc.effective_log_end, loc.offset == 0)?;
        if actual_bn != block_num {
            return Err(SpringShipError::Corrupt(format!(
                "{}: header block_num {actual_bn} != requested {block_num}",
                self.stream.name()
            )));
        }
        Ok(Some(hdr.block_id))
    }

    /// Reads, validates, and decompresses the entry for `block_num` in `O(1)` time,
    /// returning `(block_id, raw_uncompressed_payload)`.
    pub fn get_entry(
        &self,
        block_num: u32,
    ) -> Result<Option<(Checksum256, Vec<u8>)>, SpringShipError> {
        let Some((id, _gen, payload)) = self.get_entry_with_generation(block_num)? else {
            return Ok(None);
        };
        Ok(Some((id, payload)))
    }

    /// Same as [`Self::get_entry`], additionally returning the detected [`SpringPayloadGeneration`].
    pub fn get_entry_with_generation(
        &self,
        block_num: u32,
    ) -> Result<Option<(Checksum256, SpringPayloadGeneration, Vec<u8>)>, SpringShipError> {
        let Some((block_id, framed)) = self.read_entry_framed(block_num)? else {
            return Ok(None);
        };
        let (generation, raw) =
            decode_spring_payload_with_limit(&framed, block_num, self.max_inline_payload_bytes)?;
        Ok(Some((block_id, generation, raw)))
    }

    /// Largest uncompressed entry this catalog materializes in memory (PRR-061).
    #[must_use]
    pub const fn max_inline_payload_bytes(&self) -> usize {
        self.max_inline_payload_bytes
    }

    /// Locates the entry for `block_num` and opens a dedicated handle to it without reading
    /// its payload (PRR-061). The header, the entry bounds and the trailing offset are
    /// checked here; inflating runs on the returned [`SpringEntrySource`], after the caller
    /// released whatever lock guards this catalog.
    pub fn open_entry_source(
        &self,
        block_num: u32,
    ) -> Result<Option<SpringEntrySource>, SpringShipError> {
        let Some(loc) = self.locate_block(block_num)? else {
            return Ok(None);
        };
        let hdr = self.read_header_at(&loc)?;
        let actual_bn = hdr.validate_in_log(loc.offset, loc.effective_log_end, loc.offset == 0)?;
        if actual_bn != block_num {
            return Err(SpringShipError::Corrupt(format!(
                "{}: header block_num {actual_bn} != requested {block_num}",
                self.stream.name()
            )));
        }
        // A separate handle (not the writer's, not the LRU pool's): a stride rotation renames
        // the file under it and the pool may close its own handles, neither of which affects
        // an entry that is being streamed.
        let path = match loc.source {
            BlockSource::Active => self.dir.join(self.stream.active_log_filename()),
            BlockSource::Sealed(path) => path.to_path_buf(),
        };
        let mut file = File::open(&path)?;
        let trailer_at = loc.offset + SPRING_LOG_HEADER_BYTES as u64 + hdr.payload_size;
        let mut trailer = [0u8; SPRING_ENTRY_TRAILER_BYTES];
        read_exact_at_mut(&mut file, trailer_at, &mut trailer)?;
        let trailing_pos = u64::from_le_bytes(trailer);
        if trailing_pos != loc.offset {
            return Err(SpringShipError::Corrupt(format!(
                "{}: trailing offset {trailing_pos} != entry start {} at block {block_num}",
                self.stream.name(),
                loc.offset
            )));
        }
        Ok(Some(SpringEntrySource {
            stream: self.stream,
            block_num,
            block_id: hdr.block_id,
            entry_offset: loc.offset,
            payload_size: hdr.payload_size,
            max_inline: self.max_inline_payload_bytes,
            file: Arc::new(Mutex::new(file)),
            len_cache: Arc::clone(&self.entry_len_cache),
        }))
    }

    /// Opens a streaming reader over the uncompressed entry of `block_num` and returns it with
    /// the entry's uncompressed length (PRR-061). The length comes from the `tag == 1`
    /// sub-header, or from a full counting pass for Leap 3 / EOSIO 2.0 entries (Spring
    /// `log.hpp:76-82`). The reader fails on a short, long or corrupt stream.
    pub fn open_entry_reader(
        &self,
        block_num: u32,
    ) -> Result<Option<(u64, SpringEntryReader)>, SpringShipError> {
        let Some(source) = self.open_entry_source(block_num)? else {
            return Ok(None);
        };
        let len = source.uncompressed_len()?;
        let reader = source.open_reader(len)?;
        Ok(Some((len, reader)))
    }

    /// Reads the still-compressed framed payload of `block_num` and checks the entry header and
    /// trailer, without inflating it (PRR-081: callers decompress after releasing the SHiP
    /// archive lock). Decode the result with [`decode_spring_payload`].
    pub fn read_entry_framed(
        &self,
        block_num: u32,
    ) -> Result<Option<(Checksum256, Vec<u8>)>, SpringShipError> {
        let Some(loc) = self.locate_block(block_num)? else {
            return Ok(None);
        };
        let hdr = self.read_header_at(&loc)?;
        let actual_bn = hdr.validate_in_log(loc.offset, loc.effective_log_end, loc.offset == 0)?;
        if actual_bn != block_num {
            return Err(SpringShipError::Corrupt(format!(
                "{}: header block_num {actual_bn} != requested {block_num}",
                self.stream.name()
            )));
        }
        if hdr.payload_size > self.max_inline_payload_bytes as u64 {
            return Err(SpringShipError::EntryTooLargeForInline {
                block_num,
                len: hdr.payload_size,
                limit: self.max_inline_payload_bytes as u64,
            });
        }
        let total = hdr.total_entry_bytes().ok_or_else(|| {
            SpringShipError::Corrupt(format!(
                "{}: entry length overflow at block {block_num}",
                self.stream.name()
            ))
        })?;
        let end = loc.offset.checked_add(total).ok_or_else(|| {
            SpringShipError::Corrupt(format!(
                "{}: entry end offset overflow at block {block_num}",
                self.stream.name()
            ))
        })?;
        if end > loc.effective_log_end {
            return Err(SpringShipError::Corrupt(format!(
                "{}: entry at block {block_num} extends past log end ({end} > {})",
                self.stream.name(),
                loc.effective_log_end
            )));
        }

        let payload_len = usize::try_from(hdr.payload_size).map_err(|_| {
            SpringShipError::Corrupt(format!(
                "{}: payload_size exceeds usize at block {block_num}",
                self.stream.name()
            ))
        })?;
        let mut framed_and_trailer = vec![0u8; payload_len + SPRING_ENTRY_TRAILER_BYTES];
        self.read_bytes_at(
            &loc,
            loc.offset + (SPRING_LOG_HEADER_BYTES as u64),
            &mut framed_and_trailer,
        )?;

        let trailing_pos = u64::from_le_bytes(
            framed_and_trailer[payload_len..]
                .try_into()
                .expect("8 bytes"),
        );
        if trailing_pos != loc.offset {
            return Err(SpringShipError::Corrupt(format!(
                "{}: trailing offset {trailing_pos} != entry start {} at block {block_num}",
                self.stream.name(),
                loc.offset
            )));
        }

        framed_and_trailer.truncate(payload_len);
        Ok(Some((hdr.block_id, framed_and_trailer)))
    }

    /// Reads up to `count` contiguous still-compressed framed payloads starting at `first_bn`
    /// using batched index + contiguous log slab `pread`s (1 index read + 1 log read per segment
    /// run when entries are laid out sequentially within 16 MiB), falling back transparently to
    /// `read_entry_framed` for non-contiguous or oversized runs.
    #[allow(clippy::type_complexity)]
    pub fn read_entries_batch_framed(
        &self,
        first_bn: u32,
        count: u32,
    ) -> Result<Vec<Option<(Checksum256, Vec<u8>)>>, SpringShipError> {
        const MAX_SLAB_BYTES: u64 = 16 * 1024 * 1024;
        let mut results = Vec::with_capacity(count as usize);
        if count == 0 {
            return Ok(results);
        }
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 {
            results.resize(count as usize, None);
            return Ok(results);
        }

        let mut remaining = count;
        let mut cur = first_bn;
        while remaining > 0 {
            if cur < begin || cur >= end {
                results.push(None);
                cur = cur.saturating_add(1);
                remaining -= 1;
                continue;
            }

            // Identify a contiguous run within either the active segment or a single sealed segment.
            let in_active =
                self.active_begin > 0 && cur >= self.active_begin && cur < self.active_end;
            if in_active {
                let run_len = remaining.min(self.active_end - cur);
                let effective_end = if self.active_pruned {
                    self.active_log_bytes
                        .saturating_sub(SPRING_PRUNED_FILE_TRAILER_BYTES as u64)
                } else {
                    self.active_log_bytes
                };
                let has_next_in_seg = cur.saturating_add(run_len) < self.active_end;
                let idx_count = (run_len as usize) + usize::from(has_next_in_seg);
                let mut idx_bytes = vec![0u8; idx_count * SPRING_INDEX_ENTRY_BYTES];
                let slot0 = u64::from(cur - self.active_index_begin);
                let idx_ok = read_exact_at_shared(
                    self.active_index_ref()?,
                    #[cfg(not(unix))]
                    &self.active_read_lock,
                    slot0 * (SPRING_INDEX_ENTRY_BYTES as u64),
                    &mut idx_bytes,
                )
                .is_ok();
                if idx_ok {
                    let offsets: Vec<u64> = idx_bytes
                        .as_chunks::<SPRING_INDEX_ENTRY_BYTES>()
                        .0
                        .iter()
                        .map(|c| u64::from_le_bytes(*c))
                        .collect();
                    let slab_end = if has_next_in_seg {
                        offsets[run_len as usize]
                    } else {
                        effective_end
                    };
                    if let Some(parsed) = self.try_read_slab_entries(
                        cur,
                        &offsets[..run_len as usize],
                        slab_end,
                        effective_end,
                        MAX_SLAB_BYTES,
                        |off, buf| {
                            read_exact_at_shared(
                                self.active_log_ref()?,
                                #[cfg(not(unix))]
                                &self.active_read_lock,
                                off,
                                buf,
                            )
                        },
                    )? {
                        results.extend(parsed.into_iter().map(Some));
                        cur = cur.saturating_add(run_len);
                        remaining -= run_len;
                        continue;
                    }
                }
                for offset in 0..run_len {
                    results.push(self.read_entry_framed(cur.saturating_add(offset))?);
                }
                cur = cur.saturating_add(run_len);
                remaining -= run_len;
                continue;
            }

            let seg_idx = self
                .sealed
                .binary_search_by(|seg| {
                    if cur < seg.start_block {
                        std::cmp::Ordering::Greater
                    } else if cur > seg.end_block {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .ok();
            let Some(seg_idx) = seg_idx else {
                results.push(None);
                cur = cur.saturating_add(1);
                remaining -= 1;
                continue;
            };
            let seg = &self.sealed[seg_idx];
            let seg_run_avail = seg.end_block - cur + 1;
            let run_len = remaining.min(seg_run_avail);
            let effective_end = if seg.is_pruned {
                seg.log_bytes
                    .saturating_sub(SPRING_PRUNED_FILE_TRAILER_BYTES as u64)
            } else {
                seg.log_bytes
            };
            let has_next_in_seg = cur.saturating_add(run_len) <= seg.end_block;

            let offsets_opt: Option<Vec<u64>> =
                if let Some(fallback) = seg.fallback_offsets.as_ref() {
                    let rel0 = (cur - seg.start_block) as usize;
                    let need = (run_len as usize) + usize::from(has_next_in_seg);
                    fallback.get(rel0..rel0 + need).map(|s| s.to_vec())
                } else {
                    let slot0 = u64::from(cur - seg.index_begin_block);
                    let idx_count = (run_len as usize) + usize::from(has_next_in_seg);
                    let mut idx_bytes = vec![0u8; idx_count * SPRING_INDEX_ENTRY_BYTES];
                    let idx_fd = {
                        let mut pool = self
                            .fd_pool
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        pool.get_or_open(&seg.index_path)?
                    };
                    if idx_fd
                        .read_exact_at(slot0 * (SPRING_INDEX_ENTRY_BYTES as u64), &mut idx_bytes)
                        .is_ok()
                    {
                        Some(
                            idx_bytes
                                .as_chunks::<SPRING_INDEX_ENTRY_BYTES>()
                                .0
                                .iter()
                                .map(|c| u64::from_le_bytes(*c))
                                .collect(),
                        )
                    } else {
                        None
                    }
                };

            if let Some(offsets) = offsets_opt {
                let slab_end = if has_next_in_seg {
                    offsets[run_len as usize]
                } else {
                    effective_end
                };
                let log_fd = {
                    let mut pool = self
                        .fd_pool
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    pool.get_or_open(&seg.log_path)?
                };
                if let Some(parsed) = self.try_read_slab_entries(
                    cur,
                    &offsets[..run_len as usize],
                    slab_end,
                    effective_end,
                    MAX_SLAB_BYTES,
                    |off, buf| log_fd.read_exact_at(off, buf),
                )? {
                    results.extend(parsed.into_iter().map(Some));
                    cur = cur.saturating_add(run_len);
                    remaining -= run_len;
                    continue;
                }
            }

            for offset in 0..run_len {
                results.push(self.read_entry_framed(cur.saturating_add(offset))?);
            }
            cur = cur.saturating_add(run_len);
            remaining -= run_len;
        }
        Ok(results)
    }

    #[allow(clippy::type_complexity)]
    fn try_read_slab_entries<F>(
        &self,
        first_bn: u32,
        offsets: &[u64],
        slab_end: u64,
        effective_log_end: u64,
        max_slab_bytes: u64,
        read_log: F,
    ) -> Result<Option<Vec<(Checksum256, Vec<u8>)>>, SpringShipError>
    where
        F: Fn(u64, &mut [u8]) -> Result<(), SpringShipError>,
    {
        if offsets.is_empty() || slab_end > effective_log_end {
            return Ok(None);
        }
        let base = offsets[0];
        if slab_end <= base || slab_end - base > max_slab_bytes {
            return Ok(None);
        }
        for i in 0..offsets.len() {
            let next = if i + 1 < offsets.len() {
                offsets[i + 1]
            } else {
                slab_end
            };
            if offsets[i] < base
                || next <= offsets[i]
                || next - offsets[i] < (SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64
            {
                return Ok(None);
            }
        }
        let slab_len = (slab_end - base) as usize;
        let mut slab = vec![0u8; slab_len];
        read_log(base, &mut slab)?;

        let mut out = Vec::with_capacity(offsets.len());
        for (i, &off) in offsets.iter().enumerate() {
            let block_num = first_bn.saturating_add(i as u32);
            let rel = (off - base) as usize;
            let hdr_slice: [u8; SPRING_LOG_HEADER_BYTES] = slab[rel..rel + SPRING_LOG_HEADER_BYTES]
                .try_into()
                .expect("56 bytes");
            let hdr = SpringLogHeader::decode(&hdr_slice);
            let actual_bn = hdr.validate_in_log(off, effective_log_end, off == 0)?;
            if actual_bn != block_num {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: header block_num {actual_bn} != requested {block_num}",
                    self.stream.name()
                )));
            }
            if hdr.payload_size > self.max_inline_payload_bytes as u64 {
                return Err(SpringShipError::EntryTooLargeForInline {
                    block_num,
                    len: hdr.payload_size,
                    limit: self.max_inline_payload_bytes as u64,
                });
            }
            let total = hdr.total_entry_bytes().ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: entry length overflow at block {block_num}",
                    self.stream.name()
                ))
            })?;
            let end = off.checked_add(total).ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: entry end offset overflow at block {block_num}",
                    self.stream.name()
                ))
            })?;
            if end > effective_log_end {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: entry at block {block_num} extends past log end ({end} > {effective_log_end})",
                    self.stream.name(),
                )));
            }
            if end > slab_end {
                // Non-contiguous index entry whose payload extends past the slab; fall back.
                return Ok(None);
            }
            let payload_len = usize::try_from(hdr.payload_size).map_err(|_| {
                SpringShipError::Corrupt(format!(
                    "{}: payload_size exceeds usize at block {block_num}",
                    self.stream.name()
                ))
            })?;
            let payload_start = rel + SPRING_LOG_HEADER_BYTES;
            let payload_end = payload_start + payload_len;
            let trailing_pos = u64::from_le_bytes(
                slab[payload_end..payload_end + SPRING_ENTRY_TRAILER_BYTES]
                    .try_into()
                    .expect("8 bytes"),
            );
            if trailing_pos != off {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: trailing offset {trailing_pos} != entry start {off} at block {block_num}",
                    self.stream.name(),
                )));
            }
            out.push((hdr.block_id, slab[payload_start..payload_end].to_vec()));
        }
        Ok(Some(out))
    }

    // ---- Internal helpers ----

    fn ensure_writable(&self) -> Result<(), SpringShipError> {
        if self.read_only || self.active_pruned {
            return Err(SpringShipError::ReadOnly(
                "cannot mutate a read-only or pruned Spring SHiP catalog",
            ));
        }
        Ok(())
    }

    fn active_log_ref(&self) -> Result<&File, SpringShipError> {
        self.active_log.as_ref().ok_or_else(|| {
            SpringShipError::Io(io::Error::other("active Spring SHiP log file is closed"))
        })
    }

    fn active_log_mut(&mut self) -> Result<&mut File, SpringShipError> {
        self.active_log.as_mut().ok_or_else(|| {
            SpringShipError::Io(io::Error::other("active Spring SHiP log file is closed"))
        })
    }

    fn active_index_ref(&self) -> Result<&File, SpringShipError> {
        self.active_index.as_ref().ok_or_else(|| {
            SpringShipError::Io(io::Error::other("active Spring SHiP index file is closed"))
        })
    }

    fn active_index_mut(&mut self) -> Result<&mut File, SpringShipError> {
        self.active_index.as_mut().ok_or_else(|| {
            SpringShipError::Io(io::Error::other("active Spring SHiP index file is closed"))
        })
    }

    fn read_active_index_slot(&self, block_num: u32) -> Result<u64, SpringShipError> {
        if block_num < self.active_begin || block_num >= self.active_end {
            return Err(SpringShipError::Corrupt(format!(
                "{}: block {block_num} out of active bounds [{}, {})",
                self.stream.name(),
                self.active_begin,
                self.active_end
            )));
        }
        if let Some(offsets) = self.active_fallback_offsets.as_ref() {
            let idx = (block_num - self.active_begin) as usize;
            return offsets.get(idx).copied().ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: fallback index out of bounds at block {block_num}",
                    self.stream.name()
                ))
            });
        }
        let slot = u64::from(block_num - self.active_index_begin);
        let mut buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
        read_exact_at_shared(
            self.active_index_ref()?,
            #[cfg(not(unix))]
            &self.active_read_lock,
            slot * (SPRING_INDEX_ENTRY_BYTES as u64),
            &mut buf,
        )?;
        Ok(u64::from_le_bytes(buf))
    }

    fn locate_block(&self, block_num: u32) -> Result<Option<BlockLocation<'_>>, SpringShipError> {
        self.locate_block_inner(block_num, true)
    }

    fn locate_block_inner(
        &self,
        block_num: u32,
        honor_retention: bool,
    ) -> Result<Option<BlockLocation<'_>>, SpringShipError> {
        let begin = if honor_retention {
            self.begin_block()
        } else {
            self.first_block_num().unwrap_or(0)
        };
        let end = self.end_block();
        if begin == 0 || block_num < begin || block_num >= end {
            return Ok(None);
        }

        if self.active_begin > 0 && block_num >= self.active_begin && block_num < self.active_end {
            let offset = self.read_active_index_slot(block_num)?;
            let effective_end = if self.active_pruned {
                self.active_log_bytes
                    .saturating_sub(SPRING_PRUNED_FILE_TRAILER_BYTES as u64)
            } else {
                self.active_log_bytes
            };
            return Ok(Some(BlockLocation {
                source: BlockSource::Active,
                offset,
                effective_log_end: effective_end,
            }));
        }

        // O(log S) binary search across sealed segments.
        let idx = self
            .sealed
            .binary_search_by(|seg| {
                if block_num < seg.start_block {
                    std::cmp::Ordering::Greater
                } else if block_num > seg.end_block {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok();
        let Some(seg_idx) = idx else {
            return Ok(None);
        };
        let seg = &self.sealed[seg_idx];
        let offset = if let Some(fallback) = seg.fallback_offsets.as_ref() {
            let rel = (block_num - seg.start_block) as usize;
            *fallback.get(rel).ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: sealed fallback index out of bounds at block {block_num}",
                    self.stream.name()
                ))
            })?
        } else {
            let slot = u64::from(block_num - seg.index_begin_block);
            let mut buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
            let fd = {
                let mut pool = self
                    .fd_pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                pool.get_or_open(&seg.index_path)?
            };
            fd.read_exact_at(slot * (SPRING_INDEX_ENTRY_BYTES as u64), &mut buf)?;
            u64::from_le_bytes(buf)
        };
        let effective_end = if seg.is_pruned {
            seg.log_bytes
                .saturating_sub(SPRING_PRUNED_FILE_TRAILER_BYTES as u64)
        } else {
            seg.log_bytes
        };
        Ok(Some(BlockLocation {
            source: BlockSource::Sealed(&seg.log_path),
            offset,
            effective_log_end: effective_end,
        }))
    }

    fn read_header_at(&self, loc: &BlockLocation<'_>) -> Result<SpringLogHeader, SpringShipError> {
        if loc
            .offset
            .checked_add(SPRING_LOG_HEADER_BYTES as u64)
            .is_none_or(|end| end > loc.effective_log_end)
        {
            return Err(SpringShipError::Corrupt(format!(
                "{}: index offset {} points past log end {}",
                self.stream.name(),
                loc.offset,
                loc.effective_log_end
            )));
        }
        let mut hdr_buf = [0u8; SPRING_LOG_HEADER_BYTES];
        self.read_bytes_at(loc, loc.offset, &mut hdr_buf)?;
        Ok(SpringLogHeader::decode(&hdr_buf))
    }

    fn read_bytes_at(
        &self,
        loc: &BlockLocation<'_>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), SpringShipError> {
        match loc.source {
            BlockSource::Active => read_exact_at_shared(
                self.active_log_ref()?,
                #[cfg(not(unix))]
                &self.active_read_lock,
                offset,
                buf,
            ),
            BlockSource::Sealed(path) => {
                let fd = {
                    let mut pool = self
                        .fd_pool
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    pool.get_or_open(path)?
                };
                fd.read_exact_at(offset, buf)
            }
        }
    }

    /// Windows-safe stride rotation: `sync_all()` + close active handles BEFORE `rename()`,
    /// rename `.log` first then `.index`, reopen fresh empty active files.
    fn rotate_active_segment(&mut self) -> Result<(), SpringShipError> {
        if self.active_begin == 0 || self.active_end <= self.active_begin {
            return Ok(());
        }
        let start = self.active_begin;
        let end = self.active_end - 1;
        let log_bytes = self.active_log_bytes;
        let index_bytes = self.active_index_bytes;
        let index_begin_block = self.active_index_begin;

        fs::create_dir_all(&self.retained_dir)?;

        let active_log_path = self.dir.join(self.stream.active_log_filename());
        let active_index_path = self.dir.join(self.stream.active_index_filename());
        let dst_log_path = self.retained_dir.join(format_segment_filename(
            self.stream.name(),
            start,
            end,
            "log",
        ));
        let dst_index_path = self.retained_dir.join(format_segment_filename(
            self.stream.name(),
            start,
            end,
            "index",
        ));
        let advise_now = self.page_cache_evictor.advises_immediately();
        let remaining_seal = self.active_prefix_evictor.remaining_range_for_seal();

        // Durable flush before closing handles.
        if let Some(log) = self.active_log.as_ref() {
            log.sync_all()?;
            record_durable_sync_for_test(log);
            if advise_now {
                advise_remaining_file(log, remaining_seal, Some(&dst_log_path));
            }
        }
        if let Some(idx) = self.active_index.as_ref() {
            idx.sync_all()?;
        }

        // CRITICAL (Windows): drop active handles BEFORE renaming.
        self.active_log = None;
        self.active_index = None;

        // Crash-safe rename order: `.log` first, then `.index`.
        move_file_with_cross_fs_fallback(&active_log_path, &dst_log_path, advise_now)?;
        move_file_with_cross_fs_fallback(&active_index_path, &dst_index_path, false)?;

        // Open fresh empty active handles.
        let new_log = open_rw_file(&active_log_path)?;
        let new_index = open_rw_file(&active_index_path)?;
        self.active_log = Some(new_log);
        self.active_index = Some(new_index);
        self.active_begin = 0;
        self.active_end = 0;
        self.active_index_begin = 0;
        self.active_log_bytes = 0;
        self.active_index_bytes = 0;
        self.active_fallback_offsets = None;
        self.active_prefix_evictor.reset();

        self.sealed.push(SealedSegmentMeta {
            start_block: start,
            end_block: end,
            log_path: dst_log_path.clone(),
            index_path: dst_index_path,
            log_bytes,
            index_bytes,
            is_pruned: false,
            index_begin_block,
            fallback_offsets: None,
        });
        if !advise_now {
            self.page_cache_evictor
                .record_sealed_file(dst_log_path, remaining_seal);
        }
        Ok(())
    }

    fn enforce_retention_eviction(&mut self) -> Result<(), SpringShipError> {
        // 1. Evict oldest sealed segments exceeding `max_retained_files`.
        if let Some(max_files) = self.max_retained_files {
            while self.sealed.len() > max_files {
                let oldest = self.sealed.remove(0);
                self.evict_sealed_segment(&oldest)?;
            }
        }
        // 2. O(1) eviction of sealed segments completely older than `retain_blocks`.
        if self.retain_blocks.is_some() {
            let visible_begin = self.begin_block();
            while let Some(oldest) = self.sealed.first() {
                if visible_begin > 0 && oldest.end_block < visible_begin {
                    let seg = self.sealed.remove(0);
                    self.evict_sealed_segment(&seg)?;
                } else {
                    break;
                }
            }
        }
        Ok(())
    }

    fn evict_sealed_segment(&mut self, seg: &SealedSegmentMeta) -> Result<(), SpringShipError> {
        let remaining_warm = self.page_cache_evictor.remove_path(&seg.log_path);
        {
            let mut pool = self
                .fd_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pool.evict_segment(seg);
        }
        if let Some(arch_dir) = self.archive_dir.as_deref() {
            fs::create_dir_all(arch_dir)?;
            let dst_log = arch_dir.join(format_segment_filename(
                self.stream.name(),
                seg.start_block,
                seg.end_block,
                "log",
            ));
            let dst_index = arch_dir.join(format_segment_filename(
                self.stream.name(),
                seg.start_block,
                seg.end_block,
                "index",
            ));
            let advise_archive = self.page_cache_evictor.is_enabled();
            let log_copied =
                move_file_with_cross_fs_fallback(&seg.log_path, &dst_log, advise_archive)?;
            if advise_archive
                && !log_copied
                && let Some(remaining) = remaining_warm
            {
                advise_remaining_path(&dst_log, remaining);
            }
            if seg.index_path.exists() {
                let _ = move_file_with_cross_fs_fallback(&seg.index_path, &dst_index, false)?;
            }
        } else {
            remove_file_if_exists(&seg.log_path)?;
            remove_file_if_exists(&seg.index_path)?;
            sync_dir(&self.retained_dir)?;
        }
        Ok(())
    }

    fn evict_and_delete_sealed(&mut self, seg: &SealedSegmentMeta) -> Result<(), SpringShipError> {
        let _ = self.page_cache_evictor.remove_path(&seg.log_path);
        {
            let mut pool = self
                .fd_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pool.evict_segment(seg);
        }
        remove_file_if_exists(&seg.log_path)?;
        remove_file_if_exists(&seg.index_path)?;
        sync_dir(&self.retained_dir)?;
        Ok(())
    }

    fn unrotate_segment_to_active(
        &mut self,
        seg: SealedSegmentMeta,
    ) -> Result<(), SpringShipError> {
        let _ = self.page_cache_evictor.remove_path(&seg.log_path);
        if seg.is_pruned {
            return Err(SpringShipError::ReadOnly(
                "cannot un-rotate a pruned sealed segment into writable active log",
            ));
        }
        self.active_prefix_evictor.reset();
        {
            let mut pool = self
                .fd_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pool.evict_segment(&seg);
        }

        // Close active handles before replacing them on Windows.
        self.active_log = None;
        self.active_index = None;

        let active_log_path = self.dir.join(self.stream.active_log_filename());
        let active_index_path = self.dir.join(self.stream.active_index_filename());
        remove_file_if_exists(&active_log_path)?;
        remove_file_if_exists(&active_index_path)?;

        move_file_with_cross_fs_fallback(&seg.log_path, &active_log_path, false)?;
        move_file_with_cross_fs_fallback(&seg.index_path, &active_index_path, false)?;

        self.active_log = Some(open_rw_file(&active_log_path)?);
        self.active_index = Some(open_rw_file(&active_index_path)?);
        self.active_begin = seg.start_block;
        self.active_end = seg.end_block.saturating_add(1);
        self.active_index_begin = seg.index_begin_block;
        self.active_log_bytes = seg.log_bytes;
        self.active_index_bytes = seg.index_bytes;
        self.active_pruned = false;
        self.active_fallback_offsets = None;
        Ok(())
    }

    fn reset_active_empty(&mut self) -> Result<(), SpringShipError> {
        {
            let log = self.active_log_mut()?;
            log.set_len(0)?;
            log.sync_all()?;
        }
        {
            let idx = self.active_index_mut()?;
            idx.set_len(0)?;
            idx.sync_all()?;
        }
        self.active_begin = 0;
        self.active_end = 0;
        self.active_index_begin = 0;
        self.active_log_bytes = 0;
        self.active_index_bytes = 0;
        self.active_fallback_offsets = None;
        self.active_prefix_evictor.reset();
        Ok(())
    }

    fn truncate_all(&mut self) -> Result<(), SpringShipError> {
        self.reset_active_empty()?;
        while let Some(seg) = self.sealed.pop() {
            self.evict_and_delete_sealed(&seg)?;
        }
        Ok(())
    }

    fn truncate_active_from(&mut self, from_block_num: u32) -> Result<(), SpringShipError> {
        debug_assert!(from_block_num > self.active_begin && from_block_num < self.active_end);
        let new_last = from_block_num - 1;
        let keep_slots = u64::from(from_block_num - self.active_index_begin);
        let new_index_bytes = keep_slots * (SPRING_INDEX_ENTRY_BYTES as u64);

        let new_last_pos = self.read_active_index_slot(new_last)?;
        let cut_pos = self.read_active_index_slot(from_block_num)?;
        let tip_loc = BlockLocation {
            source: BlockSource::Active,
            offset: new_last_pos,
            effective_log_end: self.active_log_bytes,
        };
        let tip_hdr = self.read_header_at(&tip_loc)?;
        let tip_bn =
            tip_hdr.validate_in_log(new_last_pos, self.active_log_bytes, new_last_pos == 0)?;
        if tip_bn != new_last {
            return Err(SpringShipError::Corrupt(format!(
                "{}: surviving tip mismatch on truncate: header block {tip_bn} != expected {new_last}",
                self.stream.name()
            )));
        }
        let tip_total = tip_hdr.total_entry_bytes().ok_or_else(|| {
            SpringShipError::Corrupt(format!("{}: tip entry length overflow", self.stream.name()))
        })?;
        let new_last_end = new_last_pos.checked_add(tip_total).ok_or_else(|| {
            SpringShipError::Corrupt(format!("{}: tip end offset overflow", self.stream.name()))
        })?;

        // Check whether kept entries are strictly monotonic below `new_last_end` so physical
        // log truncation cannot erase any kept block (fallback: Spring index-only resize).
        let mut can_truncate_log = new_last_end <= cut_pos && new_last_end <= self.active_log_bytes;
        if can_truncate_log && new_last > self.active_begin {
            let prev_pos = self.read_active_index_slot(new_last - 1)?;
            let first_pos = self.read_active_index_slot(self.active_begin)?;
            if prev_pos >= new_last_pos || first_pos >= new_last_end {
                can_truncate_log = false;
            }
        }

        if can_truncate_log {
            // Crash-safe order: truncate `.log` first, then `.index`.
            {
                let log = self.active_log_mut()?;
                log.set_len(new_last_end)?;
                log.sync_all()?;
            }
            {
                let idx = self.active_index_mut()?;
                idx.set_len(new_index_bytes)?;
                idx.sync_all()?;
            }
            self.active_log_bytes = new_last_end;
            self.active_prefix_evictor.clamp_on_truncate(new_last_end);
        } else {
            // Non-monotonic Spring fork log fallback: resize `.index` only; dead fork bytes remain.
            let idx = self.active_index_mut()?;
            idx.set_len(new_index_bytes)?;
            idx.sync_all()?;
        }

        self.active_end = from_block_num;
        self.active_index_bytes = new_index_bytes;
        Ok(())
    }
}

enum BlockSource<'a> {
    Active,
    Sealed(&'a Path),
}

struct BlockLocation<'a> {
    source: BlockSource<'a>,
    offset: u64,
    effective_log_end: u64,
}

struct ActiveOpenState {
    log_file: Option<File>,
    index_file: Option<File>,
    begin: u32,
    end: u32,
    index_begin: u32,
    log_bytes: u64,
    index_bytes: u64,
    is_pruned: bool,
    fallback_offsets: Option<Vec<u64>>,
    truncated_tail_bytes: u64,
}

impl ActiveOpenState {
    fn empty(log_file: Option<File>, index_file: Option<File>, truncated_tail_bytes: u64) -> Self {
        Self {
            log_file,
            index_file,
            begin: 0,
            end: 0,
            index_begin: 0,
            log_bytes: 0,
            index_bytes: 0,
            is_pruned: false,
            fallback_offsets: None,
            truncated_tail_bytes,
        }
    }
}

// ============================================================================
// O(1) Startup Verification, Torn-Tail Truncation, & Backward-Pointer Rebuild
// ============================================================================

fn scan_and_verify_sealed_segments(
    retained_dir: &Path,
    stream: SpringShipStream,
    read_only: bool,
    index_rebuilt: &mut bool,
) -> Result<Vec<SealedSegmentMeta>, SpringShipError> {
    let entries = match fs::read_dir(retained_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(SpringShipError::Io(err)),
    };

    let mut discovered: Vec<(u32, u32, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some((start, end)) = parse_segment_filename(stream.name(), &name, "log") {
            discovered.push((start, end, entry.path()));
        }
    }
    discovered.sort_by_key(|&(start, end, _)| (start, end));

    let mut segments = Vec::with_capacity(discovered.len());
    for (start, end, log_path) in discovered {
        if let Some(prev) = segments.last() {
            let prev: &SealedSegmentMeta = prev;
            if start <= prev.end_block {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: overlapping sealed segments {}-{} and {start}-{end}",
                    stream.name(),
                    prev.start_block,
                    prev.end_block
                )));
            }
            let expected_start = prev.end_block.checked_add(1).ok_or_else(|| {
                SpringShipError::Corrupt(format!(
                    "{}: sealed segment block_num overflow",
                    stream.name()
                ))
            })?;
            if start != expected_start {
                return Err(SpringShipError::Corrupt(format!(
                    "{}: gap between sealed segments {}-{} and {start}-{end}",
                    stream.name(),
                    prev.start_block,
                    prev.end_block
                )));
            }
        }

        let index_path =
            retained_dir.join(format_segment_filename(stream.name(), start, end, "index"));
        let meta = verify_sealed_segment_o1(
            &log_path,
            &index_path,
            stream,
            start,
            end,
            read_only,
            index_rebuilt,
        )?;
        segments.push(meta);
    }

    Ok(segments)
}

fn verify_sealed_segment_o1(
    log_path: &Path,
    index_path: &Path,
    stream: SpringShipStream,
    expected_start: u32,
    expected_end: u32,
    read_only: bool,
    index_rebuilt: &mut bool,
) -> Result<SealedSegmentMeta, SpringShipError> {
    let mut log_file = File::open(log_path)?;
    let log_bytes = log_file.metadata()?.len();
    if log_bytes < (SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64 {
        return Err(SpringShipError::Corrupt(format!(
            "{}: sealed segment {} is truncated ({log_bytes} bytes)",
            stream.name(),
            log_path.display()
        )));
    }

    let hdr0 = read_header_from_file(&mut log_file, 0)?;
    hdr0.validate_magic(true)?;
    let is_pruned = hdr0.is_pruned();

    let (actual_begin, actual_end, last_pos, effective_end) = if is_pruned {
        let info = inspect_pruned_log_o1(&mut log_file, log_bytes, stream)?;
        if info.begin == 0 || info.end <= info.begin {
            return Err(SpringShipError::Corrupt(format!(
                "{}: sealed pruned segment {} is empty",
                stream.name(),
                log_path.display()
            )));
        }
        (info.begin, info.end - 1, info.last_pos, info.effective_end)
    } else {
        let hdr0_bn = hdr0.validate_in_log(0, log_bytes, true)?;
        let (last_pos, last_hdr, last_bn) =
            read_and_validate_tail_header(&mut log_file, log_bytes, stream)?;
        let _ = last_hdr;
        (hdr0_bn, last_bn, last_pos, log_bytes)
    };

    if actual_begin != expected_start || actual_end != expected_end {
        return Err(SpringShipError::Corrupt(format!(
            "{}: sealed segment {} range mismatch: filename {expected_start}-{expected_end} != content {actual_begin}-{actual_end}",
            stream.name(),
            log_path.display()
        )));
    }

    let expected_count = u64::from(expected_end - expected_start) + 1;
    let mut index_bytes = 0u64;
    let mut index_begin_block = expected_start;
    let mut fallback_offsets: Option<Arc<[u64]>> = None;

    let idx_ok = match File::open(index_path) {
        Ok(mut idx_file) => {
            let idx_len = idx_file.metadata()?.len();
            if let Some(idx_begin) = validate_index_o1(
                &mut log_file,
                effective_end,
                &mut idx_file,
                idx_len,
                expected_start,
                expected_end,
                last_pos,
                is_pruned,
            )? {
                index_bytes = idx_len;
                index_begin_block = idx_begin;
                true
            } else {
                false
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(SpringShipError::Io(err)),
    };

    if !idx_ok {
        let offsets = rebuild_offsets_backward(
            &mut log_file,
            effective_end,
            expected_start,
            expected_end,
            stream,
        )?;
        debug_assert_eq!(offsets.len() as u64, expected_count);
        if read_only || is_pruned {
            fallback_offsets = Some(Arc::from(offsets.into_boxed_slice()));
            index_bytes = 0;
            index_begin_block = expected_start;
        } else {
            write_index_file_atomic(index_path, &offsets)?;
            index_bytes = (offsets.len() as u64) * (SPRING_INDEX_ENTRY_BYTES as u64);
            index_begin_block = expected_start;
            *index_rebuilt = true;
        }
    }

    Ok(SealedSegmentMeta {
        start_block: expected_start,
        end_block: expected_end,
        log_path: log_path.to_path_buf(),
        index_path: index_path.to_path_buf(),
        log_bytes,
        index_bytes,
        is_pruned,
        index_begin_block,
        fallback_offsets,
    })
}

fn open_and_recover_active_log(
    log_path: &Path,
    index_path: &Path,
    stream: SpringShipStream,
    read_only: bool,
    recovery: TailRecoveryMode,
    index_rebuilt: &mut bool,
) -> Result<ActiveOpenState, SpringShipError> {
    let (mut log_file, mut index_file_opt) = if read_only {
        let log_file = match File::open(log_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(ActiveOpenState::empty(None, None, 0));
            }
            Err(err) => return Err(SpringShipError::Io(err)),
        };
        let index_file = match File::open(index_path) {
            Ok(f) => Some(f),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(SpringShipError::Io(err)),
        };
        (log_file, index_file)
    } else {
        (open_rw_file(log_path)?, Some(open_rw_file(index_path)?))
    };

    let orig_log_len = log_file.metadata()?.len();
    let orig_idx_len = match index_file_opt.as_ref() {
        Some(f) => f.metadata()?.len(),
        None => 0,
    };

    if orig_log_len == 0 {
        if !read_only && orig_idx_len > 0 {
            let idx = index_file_opt.as_mut().expect("rw index");
            idx.set_len(0)?;
            idx.sync_all()?;
            *index_rebuilt = true;
        }
        return Ok(ActiveOpenState::empty(Some(log_file), index_file_opt, 0));
    }

    if orig_log_len < SPRING_LOG_HEADER_BYTES as u64 {
        if read_only {
            return Err(SpringShipError::Corrupt(format!(
                "{}: truncated active log ({orig_log_len} bytes)",
                stream.name()
            )));
        }
        authorize_tail_truncation(
            &log_file,
            TornTail {
                path: log_path,
                valid_end: 0,
                file_len: orig_log_len,
                declared_record_end: None,
            },
            recovery,
            SHIP_REPAIR_HINT,
        )
        .map_err(map_spring_tail_error)?;
        log_file.set_len(0)?;
        log_file.sync_all()?;
        let idx = index_file_opt.as_mut().expect("rw index");
        if orig_idx_len > 0 {
            idx.set_len(0)?;
            idx.sync_all()?;
            *index_rebuilt = true;
        }
        return Ok(ActiveOpenState::empty(
            Some(log_file),
            index_file_opt,
            orig_log_len,
        ));
    }

    // Validate Entry 0 magic immediately (fail fast on wrong format such as native ANTSHIPL).
    let hdr0 = read_header_from_file(&mut log_file, 0)?;
    hdr0.validate_magic(true)?;

    if hdr0.is_pruned() {
        if !read_only {
            return Err(SpringShipError::ReadOnly(
                "pruned Spring SHiP log must be opened read-only",
            ));
        }
        let info = inspect_pruned_log_o1(&mut log_file, orig_log_len, stream)?;
        if info.begin == 0 || info.end <= info.begin {
            return Ok(ActiveOpenState {
                log_file: Some(log_file),
                index_file: index_file_opt,
                begin: 0,
                end: 0,
                index_begin: 0,
                log_bytes: orig_log_len,
                index_bytes: orig_idx_len,
                is_pruned: true,
                fallback_offsets: None,
                truncated_tail_bytes: 0,
            });
        }
        let last_bn = info.end - 1;
        // Verify tail payload Adler-32 in O(1).
        verify_entry_payload_at(
            &mut log_file,
            info.last_pos,
            info.effective_end,
            last_bn,
            stream,
        )?;

        let mut valid_idx_begin = None;
        if let Some(idx_file) = index_file_opt.as_mut() {
            valid_idx_begin = validate_index_o1(
                &mut log_file,
                info.effective_end,
                idx_file,
                orig_idx_len,
                info.begin,
                last_bn,
                info.last_pos,
                true,
            )?;
        }

        return if let Some(idx_begin) = valid_idx_begin {
            Ok(ActiveOpenState {
                log_file: Some(log_file),
                index_file: index_file_opt,
                begin: info.begin,
                end: info.end,
                index_begin: idx_begin,
                log_bytes: orig_log_len,
                index_bytes: orig_idx_len,
                is_pruned: true,
                fallback_offsets: None,
                truncated_tail_bytes: 0,
            })
        } else {
            let offsets = rebuild_offsets_backward(
                &mut log_file,
                info.effective_end,
                info.begin,
                last_bn,
                stream,
            )?;
            Ok(ActiveOpenState {
                log_file: Some(log_file),
                index_file: None,
                begin: info.begin,
                end: info.end,
                index_begin: info.begin,
                log_bytes: orig_log_len,
                index_bytes: 0,
                is_pruned: true,
                fallback_offsets: Some(offsets),
                truncated_tail_bytes: 0,
            })
        };
    }

    // Normal (non-pruned) active log: O(1) tail verification first!
    let hdr0_bn = hdr0.validate(true)?;
    let clean_tail = try_validate_clean_tail_o1(&mut log_file, orig_log_len, hdr0_bn, stream)?;

    if let Some((last_pos, last_bn)) = clean_tail {
        // Tail entry is intact and its zlib Adler-32 verified in O(1).
        let mut idx_ok = false;
        let mut idx_begin = hdr0_bn;
        if let Some(idx_file) = index_file_opt.as_mut()
            && let Some(b) = validate_index_o1(
                &mut log_file,
                orig_log_len,
                idx_file,
                orig_idx_len,
                hdr0_bn,
                last_bn,
                last_pos,
                false,
            )?
        {
            idx_ok = true;
            idx_begin = b;
        }

        if idx_ok {
            return Ok(ActiveOpenState {
                log_file: Some(log_file),
                index_file: index_file_opt,
                begin: hdr0_bn,
                end: last_bn.saturating_add(1),
                index_begin: idx_begin,
                log_bytes: orig_log_len,
                index_bytes: orig_idx_len,
                is_pruned: false,
                fallback_offsets: None,
                truncated_tail_bytes: 0,
            });
        }

        // Index missing or out of sync: rebuild via backward u64 jump pointers without
        // decompressing any payloads!
        let offsets =
            rebuild_offsets_backward(&mut log_file, orig_log_len, hdr0_bn, last_bn, stream)?;
        if read_only {
            return Ok(ActiveOpenState {
                log_file: Some(log_file),
                index_file: None,
                begin: hdr0_bn,
                end: last_bn.saturating_add(1),
                index_begin: hdr0_bn,
                log_bytes: orig_log_len,
                index_bytes: 0,
                is_pruned: false,
                fallback_offsets: Some(offsets),
                truncated_tail_bytes: 0,
            });
        }
        let idx = index_file_opt.as_mut().expect("rw index");
        write_offsets_into_open_index(idx, &offsets)?;
        *index_rebuilt = true;
        return Ok(ActiveOpenState {
            log_file: Some(log_file),
            index_file: index_file_opt,
            begin: hdr0_bn,
            end: last_bn.saturating_add(1),
            index_begin: hdr0_bn,
            log_bytes: orig_log_len,
            index_bytes: (offsets.len() as u64) * (SPRING_INDEX_ENTRY_BYTES as u64),
            is_pruned: false,
            fallback_offsets: None,
            truncated_tail_bytes: 0,
        });
    }

    // Torn or corrupt tail detected!
    if read_only {
        return Err(SpringShipError::Corrupt(format!(
            "{}: active log has a torn or corrupt tail (cannot auto-truncate in read-only mode)",
            stream.name()
        )));
    }

    // Fast O(1) torn-tail recovery via `index.last()`. Only a bounded torn tail is truncated
    // (after a backup); anything deeper either falls back to the forward scan below (a stale
    // index) or fails closed with the files untouched.
    let idx = index_file_opt.as_mut().expect("rw index");
    let index_cut = match try_recover_torn_tail_from_index(
        &mut log_file,
        orig_log_len,
        idx,
        orig_idx_len,
        hdr0_bn,
        stream,
    )? {
        Some((valid_end, last_bn, keep_slots)) => {
            let tail = TornTail {
                path: log_path,
                valid_end,
                file_len: orig_log_len,
                declared_record_end: spring_declared_entry_end(
                    &mut log_file,
                    valid_end,
                    orig_log_len,
                    hdr0_bn,
                    Some(last_bn),
                ),
            };
            spring_index_cut_is_bounded(&log_file, tail, stream)?
                .then_some((tail, last_bn, keep_slots))
        }
        None => None,
    };
    if let Some((tail, last_bn, keep_slots)) = index_cut {
        authorize_tail_truncation(&log_file, tail, recovery, SHIP_REPAIR_HINT)
            .map_err(map_spring_tail_error)?;
        let valid_end = tail.valid_end;
        let truncated_tail_bytes = orig_log_len - valid_end;
        log_file.set_len(valid_end)?;
        log_file.sync_all()?;

        let new_idx_bytes = keep_slots * (SPRING_INDEX_ENTRY_BYTES as u64);
        if orig_idx_len != new_idx_bytes {
            idx.set_len(new_idx_bytes)?;
            idx.sync_all()?;
            *index_rebuilt = true;
        }

        return Ok(ActiveOpenState {
            log_file: Some(log_file),
            index_file: index_file_opt,
            begin: hdr0_bn,
            end: last_bn.saturating_add(1),
            index_begin: hdr0_bn,
            log_bytes: valid_end,
            index_bytes: new_idx_bytes,
            is_pruned: false,
            fallback_offsets: None,
            truncated_tail_bytes,
        });
    }

    // Fallback when BOTH tail is torn AND `.index` is missing/corrupt:
    // header-only forward scan (verifying Adler-32 only on the final surviving tip).
    let (valid_end, last_bn_opt, offsets) =
        recover_torn_log_forward(&mut log_file, orig_log_len, hdr0_bn, stream)?;
    // Decide before touching anything: a deep defect fails closed.
    let declared_record_end =
        spring_declared_entry_end(&mut log_file, valid_end, orig_log_len, hdr0_bn, last_bn_opt);
    authorize_tail_truncation(
        &log_file,
        TornTail {
            path: log_path,
            valid_end,
            file_len: orig_log_len,
            declared_record_end,
        },
        recovery,
        SHIP_REPAIR_HINT,
    )
    .map_err(map_spring_tail_error)?;
    let truncated_tail_bytes = orig_log_len - valid_end;
    log_file.set_len(valid_end)?;
    log_file.sync_all()?;

    write_offsets_into_open_index(idx, &offsets)?;
    *index_rebuilt = true;

    match last_bn_opt {
        Some(last_bn) => Ok(ActiveOpenState {
            log_file: Some(log_file),
            index_file: index_file_opt,
            begin: hdr0_bn,
            end: last_bn.saturating_add(1),
            index_begin: hdr0_bn,
            log_bytes: valid_end,
            index_bytes: (offsets.len() as u64) * (SPRING_INDEX_ENTRY_BYTES as u64),
            is_pruned: false,
            fallback_offsets: None,
            truncated_tail_bytes,
        }),
        None => Ok(ActiveOpenState::empty(
            Some(log_file),
            index_file_opt,
            truncated_tail_bytes,
        )),
    }
}

struct PrunedLogInfo {
    begin: u32,
    end: u32,
    last_pos: u64,
    effective_end: u64,
}

fn inspect_pruned_log_o1(
    log_file: &mut File,
    log_len: u64,
    stream: SpringShipStream,
) -> Result<PrunedLogInfo, SpringShipError> {
    let min_pruned_len = (SPRING_LOG_HEADER_BYTES + SPRING_PRUNED_FILE_TRAILER_BYTES) as u64;
    if log_len < min_pruned_len {
        return Err(SpringShipError::Corrupt(format!(
            "{}: pruned log truncated ({log_len} bytes)",
            stream.name()
        )));
    }
    let mut count_buf = [0u8; SPRING_PRUNED_FILE_TRAILER_BYTES];
    read_exact_at_mut(
        log_file,
        log_len - (SPRING_PRUNED_FILE_TRAILER_BYTES as u64),
        &mut count_buf,
    )?;
    let num_blocks = u32::from_le_bytes(count_buf);
    let effective_end = log_len - (SPRING_PRUNED_FILE_TRAILER_BYTES as u64);

    if num_blocks == 0 {
        return Ok(PrunedLogInfo {
            begin: 0,
            end: 0,
            last_pos: 0,
            effective_end,
        });
    }

    let (last_pos, _last_hdr, last_bn) =
        read_and_validate_tail_header(log_file, effective_end, stream)?;
    let end = last_bn.checked_add(1).ok_or_else(|| {
        SpringShipError::Corrupt(format!("{}: pruned log block_num overflow", stream.name()))
    })?;
    let begin = end.checked_sub(num_blocks).ok_or_else(|| {
        SpringShipError::Corrupt(format!(
            "{}: pruned log num_blocks_in_log ({num_blocks}) exceeds end_block ({end})",
            stream.name()
        ))
    })?;
    if begin == 0 {
        return Err(SpringShipError::Corrupt(format!(
            "{}: pruned log computes invalid begin_block == 0 (end={end}, num_blocks={num_blocks})",
            stream.name()
        )));
    }

    Ok(PrunedLogInfo {
        begin,
        end,
        last_pos,
        effective_end,
    })
}

fn read_header_from_file(file: &mut File, offset: u64) -> Result<SpringLogHeader, SpringShipError> {
    let mut buf = [0u8; SPRING_LOG_HEADER_BYTES];
    read_exact_at_mut(file, offset, &mut buf)?;
    Ok(SpringLogHeader::decode(&buf))
}

fn read_and_validate_tail_header(
    log_file: &mut File,
    effective_end: u64,
    stream: SpringShipStream,
) -> Result<(u64, SpringLogHeader, u32), SpringShipError> {
    if effective_end < (SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64 {
        return Err(SpringShipError::Corrupt(format!(
            "{}: log too small ({effective_end} bytes) for a valid tail entry",
            stream.name()
        )));
    }
    let mut pos_buf = [0u8; SPRING_ENTRY_TRAILER_BYTES];
    read_exact_at_mut(
        log_file,
        effective_end - (SPRING_ENTRY_TRAILER_BYTES as u64),
        &mut pos_buf,
    )?;
    let last_pos = u64::from_le_bytes(pos_buf);
    if last_pos
        .checked_add((SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64)
        .is_none_or(|min_end| min_end > effective_end)
    {
        return Err(SpringShipError::Corrupt(format!(
            "{}: invalid tail start offset {last_pos} for log length {effective_end}",
            stream.name()
        )));
    }
    let hdr = read_header_from_file(log_file, last_pos)?;
    let bn = hdr.validate_in_log(last_pos, effective_end, last_pos == 0)?;
    let expected_end = hdr
        .total_entry_bytes()
        .and_then(|total| last_pos.checked_add(total));
    if expected_end != Some(effective_end) {
        return Err(SpringShipError::Corrupt(format!(
            "{}: tail entry length mismatch at offset {last_pos} (expected end {effective_end}, got {expected_end:?})",
            stream.name()
        )));
    }
    Ok((last_pos, hdr, bn))
}

fn verify_entry_payload_at(
    log_file: &mut File,
    offset: u64,
    effective_end: u64,
    expected_bn: u32,
    stream: SpringShipStream,
) -> Result<u64, SpringShipError> {
    let hdr = read_header_from_file(log_file, offset)?;
    let actual_bn = hdr.validate_in_log(offset, effective_end, offset == 0)?;
    if actual_bn != expected_bn {
        return Err(SpringShipError::Corrupt(format!(
            "{}: entry block_num {actual_bn} != expected {expected_bn}",
            stream.name()
        )));
    }
    let total = hdr.total_entry_bytes().ok_or_else(|| {
        SpringShipError::Corrupt(format!(
            "{}: entry length overflow at block {expected_bn}",
            stream.name()
        ))
    })?;
    let entry_end = offset.checked_add(total).ok_or_else(|| {
        SpringShipError::Corrupt(format!(
            "{}: entry end overflow at block {expected_bn}",
            stream.name()
        ))
    })?;
    if entry_end > effective_end {
        return Err(SpringShipError::Corrupt(format!(
            "{}: entry at block {expected_bn} exceeds log end ({entry_end} > {effective_end})",
            stream.name()
        )));
    }
    let mut trailer = [0u8; SPRING_ENTRY_TRAILER_BYTES];
    read_exact_at_mut(
        log_file,
        entry_end - SPRING_ENTRY_TRAILER_BYTES as u64,
        &mut trailer,
    )?;
    let trailing = u64::from_le_bytes(trailer);
    if trailing != offset {
        return Err(SpringShipError::Corrupt(format!(
            "{}: trailing offset {trailing} != {offset} at block {expected_bn}",
            stream.name()
        )));
    }
    // Inflate through a streaming reader (PRR-061): nothing is materialized, so an entry of
    // any size (Spring's initial full-state entry included) can be checked. Output past
    // `MAX_OPEN_VERIFY_UNCOMPRESSED_BYTES` is not inflated here; it is verified while it streams.
    let payload_start = offset + SPRING_LOG_HEADER_BYTES as u64;
    let region = BorrowedRegionReader {
        file: log_file,
        pos: payload_start,
        end: payload_start + hdr.payload_size,
    };
    let (_, declared, mut inflater) = open_framed_inflater(region, hdr.payload_size, expected_bn)?;
    let (produced, ended) = inflate_to_sink(&mut inflater, MAX_OPEN_VERIFY_UNCOMPRESSED_BYTES)
        .map_err(|err| {
            SpringShipError::Corrupt(format!(
                "{}: zlib verification failed at block {expected_bn}: {err}",
                stream.name()
            ))
        })?;
    if let Some(declared) = declared {
        let mismatch = if ended {
            produced != declared
        } else {
            produced > declared
        };
        if mismatch {
            return Err(SpringShipError::Corrupt(format!(
                "{}: entry at block {expected_bn} inflates to {produced}{} bytes, declared {declared}",
                stream.name(),
                if ended { "" } else { "+" }
            )));
        }
    }
    Ok(entry_end)
}

fn try_validate_clean_tail_o1(
    log_file: &mut File,
    log_len: u64,
    hdr0_bn: u32,
    stream: SpringShipStream,
) -> Result<Option<(u64, u32)>, SpringShipError> {
    let Ok((last_pos, _hdr, last_bn)) = read_and_validate_tail_header(log_file, log_len, stream)
    else {
        return Ok(None);
    };
    if last_bn < hdr0_bn {
        return Ok(None);
    }
    // Verify the single tail entry's zlib stream + Adler-32 in O(1).
    if verify_entry_payload_at(log_file, last_pos, log_len, last_bn, stream).is_err() {
        return Ok(None);
    }
    Ok(Some((last_pos, last_bn)))
}

#[allow(clippy::too_many_arguments)]
fn validate_index_o1(
    log_file: &mut File,
    effective_end: u64,
    idx_file: &mut File,
    idx_len: u64,
    begin_bn: u32,
    last_bn: u32,
    last_pos: u64,
    is_pruned: bool,
) -> Result<Option<u32>, SpringShipError> {
    if idx_len == 0 || !idx_len.is_multiple_of(SPRING_INDEX_ENTRY_BYTES as u64) {
        return Ok(None);
    }
    let idx_entries = idx_len / (SPRING_INDEX_ENTRY_BYTES as u64);
    let visible_count = u64::from(last_bn - begin_bn) + 1;

    if is_pruned {
        if idx_entries < visible_count {
            return Ok(None);
        }
    } else if idx_entries != visible_count {
        return Ok(None);
    }

    let end_bn = last_bn.saturating_add(1);
    let Ok(idx_entries_u32) = u32::try_from(idx_entries) else {
        return Ok(None);
    };
    let Some(idx_begin) = end_bn.checked_sub(idx_entries_u32) else {
        return Ok(None);
    };
    if idx_begin == 0 || idx_begin > begin_bn {
        return Ok(None);
    }

    // Check tail slot equals `last_pos`.
    let tail_slot = idx_entries - 1;
    let mut tail_buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
    if read_exact_at_mut(
        idx_file,
        tail_slot * (SPRING_INDEX_ENTRY_BYTES as u64),
        &mut tail_buf,
    )
    .is_err()
    {
        return Ok(None);
    }
    if u64::from_le_bytes(tail_buf) != last_pos {
        return Ok(None);
    }

    // Check first visible slot points to a valid header matching `begin_bn`.
    let head_slot = u64::from(begin_bn - idx_begin);
    let mut head_buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
    if read_exact_at_mut(
        idx_file,
        head_slot * (SPRING_INDEX_ENTRY_BYTES as u64),
        &mut head_buf,
    )
    .is_err()
    {
        return Ok(None);
    }
    let head_pos = u64::from_le_bytes(head_buf);
    if head_pos
        .checked_add((SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64)
        .is_none_or(|min_end| min_end > effective_end)
    {
        return Ok(None);
    }
    let Ok(head_hdr) = read_header_from_file(log_file, head_pos) else {
        return Ok(None);
    };
    let Ok(head_bn) = head_hdr.validate_in_log(head_pos, effective_end, head_pos == 0) else {
        return Ok(None);
    };
    if head_bn != begin_bn {
        return Ok(None);
    }
    Ok(Some(idx_begin))
}

/// Rebuilds `.index` offsets in ascending order `[begin_bn..=last_bn]` by walking trailing
/// `u64 LE` jump pointers backward from `effective_end` without decompressing any payloads.
///
/// Automatically skips dead fork entries left by Spring's non-truncating fork rewinds.
fn rebuild_offsets_backward(
    log_file: &mut File,
    effective_end: u64,
    begin_bn: u32,
    last_bn: u32,
    stream: SpringShipStream,
) -> Result<Vec<u64>, SpringShipError> {
    if last_bn < begin_bn {
        return Err(SpringShipError::Corrupt(format!(
            "{}: invalid range {begin_bn}..={last_bn} during backward index rebuild",
            stream.name()
        )));
    }
    let expected_count = (last_bn - begin_bn) as usize + 1;
    let mut rev_offsets = Vec::with_capacity(expected_count.min(65_536));
    let mut cursor = effective_end;
    let mut next_expected = Some(last_bn);

    while let Some(target_bn) = next_expected {
        if cursor < (SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64 {
            return Err(SpringShipError::Corrupt(format!(
                "{}: backward index rebuild hit start of log before block {target_bn}",
                stream.name()
            )));
        }
        let mut pos_buf = [0u8; SPRING_ENTRY_TRAILER_BYTES];
        read_exact_at_mut(
            log_file,
            cursor - (SPRING_ENTRY_TRAILER_BYTES as u64),
            &mut pos_buf,
        )?;
        let entry_pos = u64::from_le_bytes(pos_buf);
        if entry_pos >= cursor {
            return Err(SpringShipError::Corrupt(format!(
                "{}: backward pointer {entry_pos} >= cursor {cursor}",
                stream.name()
            )));
        }
        let hdr = read_header_from_file(log_file, entry_pos)?;
        let bn = hdr.validate_in_log(entry_pos, cursor, entry_pos == 0)?;
        let expected_end = hdr
            .total_entry_bytes()
            .and_then(|total| entry_pos.checked_add(total));
        if expected_end != Some(cursor) {
            return Err(SpringShipError::Corrupt(format!(
                "{}: entry framing mismatch during backward rebuild at offset {entry_pos}",
                stream.name()
            )));
        }

        if bn == target_bn {
            rev_offsets.push(entry_pos);
            if target_bn == begin_bn {
                next_expected = None;
            } else {
                next_expected = Some(target_bn - 1);
            }
        } else if bn > target_bn {
            // Abandoned Spring fork entry: skip and continue walking backward.
        } else {
            return Err(SpringShipError::Corrupt(format!(
                "{}: missing block {target_bn} during backward index rebuild (saw block {bn})",
                stream.name()
            )));
        }
        cursor = entry_pos;
    }

    rev_offsets.reverse();
    debug_assert_eq!(rev_offsets.len(), expected_count);
    Ok(rev_offsets)
}

fn map_spring_tail_error(err: TailRecoveryError) -> SpringShipError {
    match err {
        TailRecoveryError::Io(e) => SpringShipError::Io(e),
        TailRecoveryError::Refused(msg) => SpringShipError::Corrupt(msg),
    }
}

/// Returns `true` when cutting the active log at the index-anchored `tail.valid_end` removes
/// only a bounded torn tail. Otherwise (typically an index that lags the log) the caller falls
/// back to the forward framing scan, which keeps every framed entry.
fn spring_index_cut_is_bounded(
    log_file: &File,
    tail: TornTail<'_>,
    stream: SpringShipStream,
) -> Result<bool, SpringShipError> {
    if tail_is_bounded(log_file, tail)? {
        return Ok(true);
    }
    tracing::warn!(
        file = %tail.path.display(),
        stream = stream.name(),
        valid_end = tail.valid_end,
        file_len = tail.file_len,
        "Spring SHiP index-anchored torn-tail recovery would drop {} byte(s); falling back to \
         the forward framing scan",
        tail.file_len - tail.valid_end
    );
    Ok(false)
}

/// End offset declared by the entry header at `pos` when it is plausibly the final, partially
/// written entry: a valid Spring header (magic, version, payload size within the format
/// ceiling) whose block number continues the log (`hdr0_bn` for the first entry; at most
/// `prev_bn + 1`, as Spring fork rewinds append lower block numbers).
fn spring_declared_entry_end(
    log_file: &mut File,
    pos: u64,
    log_len: u64,
    hdr0_bn: u32,
    prev_bn: Option<u32>,
) -> Option<u64> {
    if pos.checked_add(SPRING_LOG_HEADER_BYTES as u64)? > log_len {
        return None;
    }
    let hdr = read_header_from_file(log_file, pos).ok()?;
    let bn = hdr.validate(pos == 0).ok()?;
    // A torn final entry extends past the file by definition, so the file length cannot
    // bound it: keep the write-side ceiling as the plausibility bound for its header.
    if hdr.payload_size > MAX_ON_DISK_PAYLOAD_BYTES {
        return None;
    }
    let plausible = match prev_bn {
        Some(prev) => bn >= hdr0_bn && bn <= prev.saturating_add(1),
        None => bn == hdr0_bn,
    };
    if !plausible {
        return None;
    }
    pos.checked_add(hdr.total_entry_bytes()?)
}

fn try_recover_torn_tail_from_index(
    log_file: &mut File,
    log_len: u64,
    idx_file: &mut File,
    idx_len: u64,
    hdr0_bn: u32,
    stream: SpringShipStream,
) -> Result<Option<(u64, u32, u64)>, SpringShipError> {
    let complete_slots = idx_len / (SPRING_INDEX_ENTRY_BYTES as u64);
    if complete_slots == 0 {
        return Ok(None);
    }

    // O(1) sanity check on slot 0 so a completely corrupt index falls back to forward recovery.
    let mut head_buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
    if read_exact_at_mut(idx_file, 0, &mut head_buf).is_err() {
        return Ok(None);
    }
    let head_pos = u64::from_le_bytes(head_buf);
    if head_pos
        .checked_add((SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64)
        .is_none_or(|min_end| min_end > log_len)
    {
        return Ok(None);
    }
    let Ok(head_hdr) = read_header_from_file(log_file, head_pos) else {
        return Ok(None);
    };
    if head_hdr
        .validate_in_log(head_pos, log_len, head_pos == 0)
        .ok()
        != Some(hdr0_bn)
    {
        return Ok(None);
    }

    // Walk backward from the last complete `.index` slot (O(1) on normal single-entry crash).
    let mut slot = complete_slots;
    while slot > 0 {
        slot -= 1;
        let mut buf = [0u8; SPRING_INDEX_ENTRY_BYTES];
        if read_exact_at_mut(idx_file, slot * (SPRING_INDEX_ENTRY_BYTES as u64), &mut buf).is_err()
        {
            continue;
        }
        let cand_pos = u64::from_le_bytes(buf);
        let Ok(slot_u32) = u32::try_from(slot) else {
            continue;
        };
        let Some(expected_bn) = hdr0_bn.checked_add(slot_u32) else {
            continue;
        };
        if cand_pos
            .checked_add((SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64)
            .is_none_or(|min_end| min_end > log_len)
        {
            continue;
        }
        if let Ok(cand_end) =
            verify_entry_payload_at(log_file, cand_pos, log_len, expected_bn, stream)
        {
            return Ok(Some((cand_end, expected_bn, slot + 1)));
        }
    }
    Ok(None)
}

fn recover_torn_log_forward(
    log_file: &mut File,
    log_len: u64,
    hdr0_bn: u32,
    stream: SpringShipStream,
) -> Result<(u64, Option<u32>, Vec<u64>), SpringShipError> {
    // Collect valid framed entries by reading headers + trailing pointers only (no decompression).
    let mut entries: Vec<(u64, u64, u32)> = Vec::new();
    let mut cursor = 0u64;

    while cursor < log_len {
        let remaining = log_len - cursor;
        if remaining < (SPRING_LOG_HEADER_BYTES + SPRING_ENTRY_TRAILER_BYTES) as u64 {
            break;
        }
        let Ok(hdr) = read_header_from_file(log_file, cursor) else {
            break;
        };
        let Ok(bn) = hdr.validate(cursor == 0) else {
            break;
        };
        let Some(entry_end) = hdr
            .total_entry_bytes()
            .and_then(|total| cursor.checked_add(total))
        else {
            break;
        };
        if entry_end > log_len {
            break;
        }
        let mut trailer_buf = [0u8; SPRING_ENTRY_TRAILER_BYTES];
        if read_exact_at_mut(
            log_file,
            entry_end - (SPRING_ENTRY_TRAILER_BYTES as u64),
            &mut trailer_buf,
        )
        .is_err()
        {
            break;
        }
        if u64::from_le_bytes(trailer_buf) != cursor {
            break;
        }
        if bn < hdr0_bn {
            break;
        }
        // Check contiguity: either first entry == hdr0_bn, next sequential, or Spring fork rewind <= prev_bn.
        if let Some(&(_, _, prev_bn)) = entries.last() {
            if bn > prev_bn.saturating_add(1) {
                break;
            }
        } else if bn != hdr0_bn {
            break;
        }

        entries.push((cursor, entry_end, bn));
        cursor = entry_end;
    }

    // Verify the final surviving tip's zlib stream + Adler-32; step back if torn.
    while let Some(&(pos, end, bn)) = entries.last() {
        if verify_entry_payload_at(log_file, pos, end, bn, stream).is_ok() {
            let offsets = rebuild_offsets_backward(log_file, end, hdr0_bn, bn, stream)?;
            return Ok((end, Some(bn), offsets));
        }
        entries.pop();
    }

    Ok((0, None, Vec::new()))
}

fn write_offsets_into_open_index(
    idx_file: &mut File,
    offsets: &[u64],
) -> Result<(), SpringShipError> {
    idx_file.set_len(0)?;
    idx_file.seek(SeekFrom::Start(0))?;
    if !offsets.is_empty() {
        let mut buf = Vec::with_capacity(offsets.len() * SPRING_INDEX_ENTRY_BYTES);
        for &off in offsets {
            buf.extend_from_slice(&off.to_le_bytes());
        }
        idx_file.write_all(&buf)?;
    }
    idx_file.sync_all()?;
    Ok(())
}

fn write_index_file_atomic(index_path: &Path, offsets: &[u64]) -> Result<(), SpringShipError> {
    let tmp_path = unique_temp_path(index_path)?;
    let write_res = (|| -> io::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        for &off in offsets {
            writer.write_all(&off.to_le_bytes())?;
        }
        let file = writer
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, index_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SpringShipError::Io(err));
    }
    if let Some(parent) = index_path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn validate_block_id(block_num: u32, block_id: &Checksum256) -> Result<(), SpringShipError> {
    if block_num == 0 {
        return Err(SpringShipError::Corrupt(
            "Spring SHiP block_num must be >= 1".into(),
        ));
    }
    let id_bn = block_num_from_id(block_id);
    if id_bn != block_num {
        let mut expected_bytes = *block_id.as_bytes();
        expected_bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        return Err(SpringShipError::BlockIdMismatch {
            block_num,
            expected: Checksum256::from_bytes(expected_bytes),
            actual: *block_id,
        });
    }
    Ok(())
}

// ============================================================================
// Multi-Catalog Spring `state-history/` Store
// ============================================================================

/// Drop-in Spring `state-history/` store managing the three independent SHiP catalogs
/// (`trace_history`, `chain_state_history`, `finality_data_history`) with a single shared
/// `.antelope.lock` and a shared bounded LRU sealed-segment FD pool.
///
/// Matches Spring `state_history_plugin`: does **not** store `signed_block` (`raw_block`);
/// callers resolve `raw_block` from `blocks.log` / fork-DB when `fetch_block == true`.
#[derive(Debug)]
pub struct SpringShipStore {
    dir: PathBuf,
    read_only: bool,
    _dir_lock: Option<DirectoryLock>,
    fd_pool: Arc<Mutex<SegmentFdPool>>,
    traces: Option<SpringShipCatalog>,
    deltas: Option<SpringShipCatalog>,
    finality: Option<SpringShipCatalog>,
    head: BlockPosition,
    last_irreversible: BlockPosition,
    /// Largest uncompressed entry reads materialize in memory (PRR-061).
    max_inline_payload_bytes: usize,
}

/// Dedicated-handle sources for the requested streams of one block (PRR-061), returned by
/// [`SpringShipStore::open_entry_sources`].
#[derive(Debug)]
pub struct SpringEntrySources {
    /// Block number.
    pub block_num: u32,
    /// Canonical block id.
    pub block_id: Checksum256,
    /// Previous block's id, when the catalogs still hold it.
    pub prev_block_id: Option<Checksum256>,
    /// `trace_history` entry, when requested and present.
    pub traces: Option<SpringEntrySource>,
    /// `chain_state_history` entry, when requested and present.
    pub deltas: Option<SpringEntrySource>,
    /// `finality_data_history` entry, when requested and present.
    pub finality_data: Option<SpringEntrySource>,
}

impl SpringShipStore {
    /// Opens or creates a writable Spring `state-history/` directory, acquiring `<dir>/.antelope.lock`.
    pub fn open_rw(
        dir: impl AsRef<Path>,
        config: SpringShipStoreConfig,
    ) -> Result<Self, SpringShipError> {
        config.catalog.validate()?;
        let max_inline_payload_bytes = config.catalog.max_inline_payload_bytes;
        if !config.store_traces && !config.store_deltas && !config.store_finality_data {
            return Err(SpringShipError::InvalidConfig(
                "at least one Spring SHiP stream must be enabled for writable open".into(),
            ));
        }

        let dir = dir.as_ref().to_path_buf();
        let dir_lock = DirectoryLock::acquire(&dir)?;
        let fd_pool = Arc::new(Mutex::new(SegmentFdPool::new(
            config.catalog.max_open_segment_handles,
        )));

        let traces = if config.store_traces {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::TraceHistory,
                config.catalog.clone(),
                false,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };
        let deltas = if config.store_deltas {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::ChainStateHistory,
                config.catalog.clone(),
                false,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };
        let finality = if config.store_finality_data {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::FinalityDataHistory,
                config.catalog,
                false,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };

        let mut store = Self {
            dir,
            read_only: false,
            _dir_lock: Some(dir_lock),
            fd_pool,
            traces,
            deltas,
            finality,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            max_inline_payload_bytes,
        };
        store.refresh_head()?;
        Ok(store)
    }

    /// Opens an existing Spring `state-history/` directory strictly read-only (never writes files
    /// or lock files; auto-opens whichever enabled catalogs have data on disk; supports pruned logs).
    pub fn open_ro(
        dir: impl AsRef<Path>,
        config: SpringShipStoreConfig,
    ) -> Result<Self, SpringShipError> {
        config.catalog.validate()?;
        let max_inline_payload_bytes = config.catalog.max_inline_payload_bytes;
        let dir = dir.as_ref().to_path_buf();
        let retained_dir = config.catalog.resolve_retained_dir(&dir);
        let fd_pool = Arc::new(Mutex::new(SegmentFdPool::new(
            config.catalog.max_open_segment_handles,
        )));

        let traces = if config.store_traces
            && stream_exists_on_disk(&dir, &retained_dir, SpringShipStream::TraceHistory)?
        {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::TraceHistory,
                config.catalog.clone(),
                true,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };
        let deltas = if config.store_deltas
            && stream_exists_on_disk(&dir, &retained_dir, SpringShipStream::ChainStateHistory)?
        {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::ChainStateHistory,
                config.catalog.clone(),
                true,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };
        let finality = if config.store_finality_data
            && stream_exists_on_disk(&dir, &retained_dir, SpringShipStream::FinalityDataHistory)?
        {
            Some(SpringShipCatalog::open_internal(
                dir.clone(),
                SpringShipStream::FinalityDataHistory,
                config.catalog,
                true,
                None,
                Arc::clone(&fd_pool),
            )?)
        } else {
            None
        };

        let mut store = Self {
            dir,
            read_only: true,
            _dir_lock: None,
            fd_pool,
            traces,
            deltas,
            finality,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            max_inline_payload_bytes,
        };
        store.refresh_head()?;
        Ok(store)
    }

    /// Returns the base `state-history/` directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns `true` if opened strictly read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns a reference to one of the three underlying Spring catalogs, if open.
    #[must_use]
    pub const fn catalog(&self, stream: SpringShipStream) -> Option<&SpringShipCatalog> {
        match stream {
            SpringShipStream::TraceHistory => self.traces.as_ref(),
            SpringShipStream::ChainStateHistory => self.deltas.as_ref(),
            SpringShipStream::FinalityDataHistory => self.finality.as_ref(),
        }
    }

    /// Returns the current head [`BlockPosition`]: the common tip, i.e. the highest block every
    /// open non-empty catalog holds (PRR-082).
    #[must_use]
    pub const fn head(&self) -> BlockPosition {
        self.head
    }

    /// Returns the last-irreversible [`BlockPosition`] tracked in memory across appends.
    #[must_use]
    pub const fn last_irreversible(&self) -> BlockPosition {
        self.last_irreversible
    }

    /// Returns the minimum physical first block number across open non-empty catalogs.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        self.all_catalogs()
            .filter_map(SpringShipCatalog::first_block_num)
            .min()
    }

    /// Returns the common tip: the lowest last block across open non-empty catalogs (PRR-082).
    ///
    /// Only enabled streams have an open catalog, so a disabled stream never counts. An enabled
    /// catalog that is still empty (for example a newly enabled stream) is excluded until it
    /// holds data. Every block `<=` the common tip is present in every catalog that has data, so
    /// this is the highest block the store can serve completely and the block the next append
    /// must follow. Use [`Self::max_catalog_tip`] for the highest tip of any catalog.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        self.all_catalogs()
            .filter_map(SpringShipCatalog::last_block_num)
            .min()
    }

    /// Returns the highest last block across open non-empty catalogs.
    ///
    /// It differs from [`Self::last_block_num`] only when a crash or failed append left one
    /// catalog ahead of the others. Rewind decisions use it so that catalogs that are ahead are
    /// trimmed before the next append.
    #[must_use]
    pub fn max_catalog_tip(&self) -> Option<u32> {
        self.all_catalogs()
            .filter_map(SpringShipCatalog::last_block_num)
            .max()
    }

    /// Returns each stream with its own catalog tip (`None` when the stream is disabled or its
    /// catalog is empty).
    #[must_use]
    pub fn catalog_tips(&self) -> [(SpringShipStream, Option<u32>); 3] {
        SPRING_SHIP_STREAMS.map(|stream| {
            (
                stream,
                self.catalog(stream)
                    .and_then(SpringShipCatalog::last_block_num),
            )
        })
    }

    /// Returns the minimum visible `begin_block` across open non-empty catalogs (`0` when empty).
    #[must_use]
    pub fn begin_block(&self) -> u32 {
        self.all_catalogs()
            .map(SpringShipCatalog::begin_block)
            .filter(|&b| b > 0)
            .min()
            .unwrap_or(0)
    }

    /// Returns the exclusive end of the common range, `common tip + 1` (`0` when empty).
    #[must_use]
    pub fn end_block(&self) -> u32 {
        self.last_block_num()
            .map_or(0, |last| last.saturating_add(1))
    }

    /// Returns `(trace_begin_block, trace_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn trace_block_range(&self) -> (u32, u32) {
        self.traces
            .as_ref()
            .map_or((0, 0), SpringShipCatalog::block_range)
    }

    /// Returns `(chain_state_begin_block, chain_state_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn delta_block_range(&self) -> (u32, u32) {
        self.deltas
            .as_ref()
            .map_or((0, 0), SpringShipCatalog::block_range)
    }

    /// Returns `(finality_data_begin_block, finality_data_end_block)` (`[begin, end)` half-open, or `(0, 0)`).
    #[must_use]
    pub fn finality_data_block_range(&self) -> (u32, u32) {
        self.finality
            .as_ref()
            .map_or((0, 0), SpringShipCatalog::block_range)
    }

    /// Returns aggregate metrics across all open Spring SHiP catalogs.
    #[must_use]
    pub fn stats(&self) -> SpringShipStoreStats {
        let trace = self.traces.as_ref().map(SpringShipCatalog::stats);
        let delta = self.deltas.as_ref().map(SpringShipCatalog::stats);
        let finality = self.finality.as_ref().map(SpringShipCatalog::stats);
        let total_log_bytes = [trace, delta, finality]
            .into_iter()
            .flatten()
            .map(|s| s.log_bytes)
            .sum();
        let total_index_bytes = [trace, delta, finality]
            .into_iter()
            .flatten()
            .map(|s| s.index_bytes)
            .sum();
        let open_segment_handles = self
            .fd_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .open_count();
        SpringShipStoreStats {
            trace,
            delta,
            finality,
            total_log_bytes,
            total_index_bytes,
            open_segment_handles,
        }
    }

    /// Resolves the canonical `block_id` for `block_num` in `O(1)` time without decompressing
    /// any payloads.
    pub fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, SpringShipError> {
        for cat in self.all_catalogs() {
            if let Some(id) = cat.get_block_id(block_num)? {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// Resolves `prev_block_id` for `block_num` by looking up `block_num - 1` in `O(1)` time.
    ///
    /// When `block_num == begin_block`, also checks whether `block_num - 1` is still physically
    /// present in an active or retained segment so boundary `have_positions` reconciliation succeeds.
    pub fn get_prev_block_id(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, SpringShipError> {
        if block_num <= 1 {
            return Ok(None);
        }
        let begin = self.begin_block();
        let end = self.end_block();
        if begin == 0 || block_num < begin || block_num >= end {
            return Ok(None);
        }
        let prev = block_num - 1;
        for cat in self.all_catalogs() {
            if let Some(id) = cat.get_block_id_physical(prev)? {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// Reads only the streams requested in `mask` for `block_num` without touching or
    /// decompressing unselected catalogs.
    ///
    /// Always sets `raw_block: None` because Spring `state-history/` does not store `signed_block`.
    pub fn get_block_streams(
        &self,
        block_num: u32,
        mask: SpringStreamMask,
    ) -> Result<Option<ShipBlockRecord>, SpringShipError> {
        self.read_block_streams_framed(block_num, mask)?
            .map(SpringFramedBlock::decode)
            .transpose()
    }

    /// Reads the still-compressed entries of the streams in `mask` for `block_num` (PRR-081):
    /// all file reads and id checks happen here, while [`SpringFramedBlock::decode`] only
    /// inflates, so a caller can decompress after releasing its SHiP archive lock.
    pub fn read_block_streams_framed(
        &self,
        block_num: u32,
        mask: SpringStreamMask,
    ) -> Result<Option<SpringFramedBlock>, SpringShipError> {
        let mut block_id: Option<Checksum256> = None;
        let mut traces = None;
        let mut deltas = None;
        let mut finality_data = None;

        let mut merge_id = |id: Checksum256| -> Result<(), SpringShipError> {
            if let Some(prev) = block_id {
                if prev != id {
                    return Err(SpringShipError::BlockIdMismatch {
                        block_num,
                        expected: prev,
                        actual: id,
                    });
                }
            } else {
                block_id = Some(id);
            }
            Ok(())
        };

        if mask.contains(SpringStreamMask::TRACES)
            && let Some(cat) = self.traces.as_ref()
            && let Some((id, bytes)) = cat.read_entry_framed(block_num)?
        {
            merge_id(id)?;
            traces = Some(bytes);
        }
        if mask.contains(SpringStreamMask::DELTAS)
            && let Some(cat) = self.deltas.as_ref()
            && let Some((id, bytes)) = cat.read_entry_framed(block_num)?
        {
            merge_id(id)?;
            deltas = Some(bytes);
        }
        if mask.contains(SpringStreamMask::FINALITY_DATA)
            && let Some(cat) = self.finality.as_ref()
            && let Some((id, bytes)) = cat.read_entry_framed(block_num)?
        {
            merge_id(id)?;
            finality_data = Some(bytes);
        }

        let Some(block_id) = (match block_id {
            Some(id) => Some(id),
            None => self.get_block_id(block_num)?,
        }) else {
            return Ok(None);
        };

        let prev_block_id = self.get_prev_block_id(block_num)?;
        Ok(Some(SpringFramedBlock {
            block_num,
            block_id,
            prev_block_id,
            traces,
            deltas,
            finality_data,
            max_inline: self.max_inline_payload_bytes,
        }))
    }

    /// Reads up to `count` contiguous still-compressed blocks starting at `first_bn` using
    /// batched sequential slab I/O per catalog, avoiding per-block `get_prev_block_id` syscalls
    /// inside the batch.
    pub fn read_block_streams_batch_framed(
        &self,
        first_bn: u32,
        count: u32,
        mask: SpringStreamMask,
        resolve_first_prev_id: bool,
    ) -> Result<Vec<Option<SpringFramedBlock>>, SpringShipError> {
        let traces_batch = if mask.contains(SpringStreamMask::TRACES)
            && let Some(cat) = self.traces.as_ref()
        {
            Some(cat.read_entries_batch_framed(first_bn, count)?)
        } else {
            None
        };
        let deltas_batch = if mask.contains(SpringStreamMask::DELTAS)
            && let Some(cat) = self.deltas.as_ref()
        {
            Some(cat.read_entries_batch_framed(first_bn, count)?)
        } else {
            None
        };
        let finality_batch = if mask.contains(SpringStreamMask::FINALITY_DATA)
            && let Some(cat) = self.finality.as_ref()
        {
            Some(cat.read_entries_batch_framed(first_bn, count)?)
        } else {
            None
        };

        let mut traces_iter = traces_batch.map(Vec::into_iter);
        let mut deltas_iter = deltas_batch.map(Vec::into_iter);
        let mut finality_iter = finality_batch.map(Vec::into_iter);

        let mut out = Vec::with_capacity(count as usize);
        let mut prev_id_in_batch: Option<Checksum256> = None;

        for i in 0..count {
            let block_num = first_bn.saturating_add(i);
            let mut block_id: Option<Checksum256> = None;
            let mut traces = None;
            let mut deltas = None;
            let mut finality_data = None;

            let mut merge_id = |id: Checksum256| -> Result<(), SpringShipError> {
                if let Some(prev) = block_id {
                    if prev != id {
                        return Err(SpringShipError::BlockIdMismatch {
                            block_num,
                            expected: prev,
                            actual: id,
                        });
                    }
                } else {
                    block_id = Some(id);
                }
                Ok(())
            };

            if let Some(Some((id, bytes))) = traces_iter.as_mut().and_then(Iterator::next) {
                merge_id(id)?;
                traces = Some(bytes);
            }
            if let Some(Some((id, bytes))) = deltas_iter.as_mut().and_then(Iterator::next) {
                merge_id(id)?;
                deltas = Some(bytes);
            }
            if let Some(Some((id, bytes))) = finality_iter.as_mut().and_then(Iterator::next) {
                merge_id(id)?;
                finality_data = Some(bytes);
            }

            let Some(block_id) = (match block_id {
                Some(id) => Some(id),
                None => self.get_block_id(block_num)?,
            }) else {
                prev_id_in_batch = None;
                out.push(None);
                continue;
            };

            let prev_block_id = if i == 0 {
                if resolve_first_prev_id {
                    self.get_prev_block_id(block_num)?
                } else {
                    None
                }
            } else if prev_id_in_batch.is_some() {
                prev_id_in_batch
            } else {
                self.get_prev_block_id(block_num)?
            };
            prev_id_in_batch = Some(block_id);
            out.push(Some(SpringFramedBlock {
                block_num,
                block_id,
                prev_block_id,
                traces,
                deltas,
                finality_data,
                max_inline: self.max_inline_payload_bytes,
            }));
        }

        Ok(out)
    }

    /// Opens dedicated-handle [`SpringEntrySource`]s for the streams in `mask` of `block_num`
    /// without reading payloads (PRR-061), checking that every catalog agrees on the block id.
    /// Used for entries above the inline limit: the caller releases its lock, then counts,
    /// decodes or streams each source.
    pub fn open_entry_sources(
        &self,
        block_num: u32,
        mask: SpringStreamMask,
    ) -> Result<Option<SpringEntrySources>, SpringShipError> {
        let mut block_id: Option<Checksum256> = None;
        let mut open = |enabled: bool,
                        cat: Option<&SpringShipCatalog>|
         -> Result<Option<SpringEntrySource>, SpringShipError> {
            let Some(cat) = cat.filter(|_| enabled) else {
                return Ok(None);
            };
            let Some(source) = cat.open_entry_source(block_num)? else {
                return Ok(None);
            };
            match block_id {
                Some(prev) if prev != source.block_id() => {
                    return Err(SpringShipError::BlockIdMismatch {
                        block_num,
                        expected: prev,
                        actual: source.block_id(),
                    });
                }
                Some(_) => {}
                None => block_id = Some(source.block_id()),
            }
            Ok(Some(source))
        };
        let traces = open(
            mask.contains(SpringStreamMask::TRACES),
            self.traces.as_ref(),
        )?;
        let deltas = open(
            mask.contains(SpringStreamMask::DELTAS),
            self.deltas.as_ref(),
        )?;
        let finality_data = open(
            mask.contains(SpringStreamMask::FINALITY_DATA),
            self.finality.as_ref(),
        )?;
        let Some(block_id) = (match block_id {
            Some(id) => Some(id),
            None => self.get_block_id(block_num)?,
        }) else {
            return Ok(None);
        };
        let prev_block_id = self.get_prev_block_id(block_num)?;
        Ok(Some(SpringEntrySources {
            block_num,
            block_id,
            prev_block_id,
            traces,
            deltas,
            finality_data,
        }))
    }

    /// Reads all available streams (`trace_history`, `chain_state_history`, `finality_data_history`)
    /// for `block_num`.
    pub fn get_block(&self, block_num: u32) -> Result<Option<ShipBlockRecord>, SpringShipError> {
        self.get_block_streams(block_num, SpringStreamMask::ALL)
    }

    /// Validates `record` strictly before mutation, rewinds any suffix `>= record.block_num`
    /// across all open catalogs on fork switch, and appends `record` to enabled catalogs.
    ///
    /// Returns `Ok(true)` if a fork rewind occurred.
    pub fn replace_or_append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<bool, SpringShipError> {
        self.validate_record(record, true)?;

        // Decide the rewind on the highest catalog tip, so a catalog left ahead of the common
        // tip by an interrupted append is trimmed before this block is written (PRR-082).
        let rewound = self
            .max_catalog_tip()
            .is_some_and(|last| record.block_num <= last);
        if rewound {
            self.truncate_from(record.block_num)?;
        }

        self.append_inner(record, last_irreversible, None, None)?;
        Ok(rewound)
    }

    /// [`Self::replace_or_append_with_lib`] with payloads already framed by
    /// [`SpringFramedPayloads::encode`] outside the caller's lock (PRR-081). A catalog whose
    /// payload is missing from `framed`, or whose compression level differs, encodes its
    /// payload here instead, so the bytes on disk are always the same as the unframed path.
    pub fn replace_or_append_framed_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        framed: &SpringFramedPayloads,
        last_irreversible: BlockPosition,
    ) -> Result<bool, SpringShipError> {
        self.validate_record(record, true)?;
        let rewound = self
            .max_catalog_tip()
            .is_some_and(|last| record.block_num <= last);
        if rewound {
            self.truncate_from(record.block_num)?;
        }
        self.append_inner(record, last_irreversible, None, Some(framed))?;
        Ok(rewound)
    }

    /// Appends a contiguous [`ShipBlockRecord`] using each catalog's configured `sync_on_append` policy.
    pub fn append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<(), SpringShipError> {
        self.validate_record(record, false)?;
        self.append_inner(record, last_irreversible, None, None)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with explicit durability `sync` control.
    pub fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), SpringShipError> {
        self.validate_record(record, false)?;
        self.append_inner(record, last_irreversible, Some(sync), None)
    }

    /// Streams the initial full-state entry of `block_num` into the empty `chain_state_history`
    /// catalog (PRR-061, Spring `store_chain_state` with `fresh == true`); see
    /// [`SpringShipCatalog::append_streaming`]. The other catalogs are not written: their next
    /// entry is `block_num + 1`. Requires the chain state catalog to be enabled and empty, and
    /// every other catalog to be empty or to end at `block_num`. Returns the uncompressed
    /// length.
    pub fn append_initial_chain_state(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        write_payload: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<u64, SpringShipError> {
        if self.read_only {
            return Err(SpringShipError::ReadOnly(
                "cannot append to a read-only Spring SHiP store",
            ));
        }
        if let Some(tip) = self.max_catalog_tip()
            && tip != block_num
        {
            return Err(SpringShipError::NonContiguous {
                stream: SpringShipStream::ChainStateHistory.name(),
                expected: tip.saturating_add(1),
                actual: block_num,
            });
        }
        let cat = self.deltas.as_mut().ok_or(SpringShipError::ReadOnly(
            "the chain_state_history catalog is disabled",
        ))?;
        if let Some(last) = cat.last_block_num() {
            return Err(SpringShipError::NonContiguous {
                stream: SpringShipStream::ChainStateHistory.name(),
                expected: last.saturating_add(1),
                actual: block_num,
            });
        }
        let len = cat.append_streaming(block_num, block_id, true, write_payload)?;
        self.refresh_head()?;
        Ok(len)
    }

    /// Fork-safely truncates all open catalogs from `from_block_num` onward (including
    /// un-rotating / removing rolled segments above the fork point) and refreshes `head`.
    ///
    /// Pre-validates all open catalogs before mutating any file or metadata so a rejected
    /// rewind into a pruned sealed segment in any catalog leaves every catalog untouched.
    /// Returns the maximum number of blocks removed from any catalog.
    pub fn truncate_from(&mut self, from_block_num: u32) -> Result<u64, SpringShipError> {
        self.validate_truncate_from(from_block_num)?;
        let mut max_removed = 0u64;
        if let Some(cat) = self.traces.as_mut() {
            max_removed = max_removed.max(cat.truncate_from(from_block_num)?);
        }
        if let Some(cat) = self.deltas.as_mut() {
            max_removed = max_removed.max(cat.truncate_from(from_block_num)?);
        }
        if let Some(cat) = self.finality.as_mut() {
            max_removed = max_removed.max(cat.truncate_from(from_block_num)?);
        }
        self.refresh_head()?;
        if self.last_irreversible.block_num >= from_block_num {
            self.last_irreversible = BlockPosition::default();
        }
        Ok(max_removed)
    }

    fn validate_truncate_from(&self, from_block_num: u32) -> Result<(), SpringShipError> {
        if self.read_only {
            return Err(SpringShipError::ReadOnly(
                "cannot truncate a read-only Spring SHiP store",
            ));
        }
        for cat in self.all_catalogs() {
            cat.validate_truncate_from(from_block_num)?;
        }
        Ok(())
    }

    /// Returns exact durable on-disk file sizes across all three catalogs (`[traces, deltas,
    /// finality]`) for offline repack `--resume` checkpointing.
    #[must_use]
    pub(crate) fn watermark_snapshot(&self) -> [SpringShipCatalogWatermarkSnapshot; 3] {
        [
            self.traces.as_ref().map_or_else(
                SpringShipCatalogWatermarkSnapshot::empty,
                SpringShipCatalog::watermark_snapshot,
            ),
            self.deltas.as_ref().map_or_else(
                SpringShipCatalogWatermarkSnapshot::empty,
                SpringShipCatalog::watermark_snapshot,
            ),
            self.finality.as_ref().map_or_else(
                SpringShipCatalogWatermarkSnapshot::empty,
                SpringShipCatalog::watermark_snapshot,
            ),
        ]
    }

    /// Returns `(total_truncated_tail_bytes, any_index_rebuilt)` observed when opening catalogs.
    #[must_use]
    pub(crate) fn recovery_counts(&self) -> (u64, bool) {
        let mut truncated = 0u64;
        let mut rebuilt = false;
        for cat in self.all_catalogs() {
            let st = cat.stats();
            truncated = truncated.saturating_add(st.truncated_tail_bytes);
            rebuilt |= st.index_rebuilt;
        }
        (truncated, rebuilt)
    }

    /// Durably flushes all open catalogs to disk.
    pub fn sync_all(&self) -> Result<(), SpringShipError> {
        for cat in self.all_catalogs() {
            cat.sync_all()?;
        }
        Ok(())
    }

    /// Brings every open catalog back to the common tip after a crash or failed append left
    /// some catalogs ahead of others (PRR-082).
    ///
    /// `floor` is the lowest block the caller must keep, normally the committed chain state
    /// head: blocks above it are regenerated by replay, blocks at or below it are not.
    ///
    /// - When the tips already match (or the store is empty) nothing changes.
    /// - When the common tip is `>= floor`, every catalog that is ahead is truncated to the
    ///   common tip, with a WARN naming the catalog and the removed blocks. All catalogs are
    ///   validated before any of them is changed.
    /// - When the common tip is `< floor`, returns [`SpringShipError::CatalogTipsBelowFloor`]
    ///   naming every catalog tip and changes nothing: the lagging catalog's missing blocks
    ///   cannot be rebuilt from the current chain state.
    ///
    /// Spring never reconciles its logs on open; it fails the next append with "skips over
    /// block" instead. This performs the same check at startup, where it can be acted on.
    pub fn reconcile_catalog_tips(
        &mut self,
        floor: u32,
    ) -> Result<SpringReconcileReport, SpringShipError> {
        let common = self.last_block_num();
        let max = self.max_catalog_tip();
        let mut report = SpringReconcileReport {
            common_tip: common,
            max_tip_before: max,
            trimmed: Vec::new(),
        };
        let (Some(common), Some(max)) = (common, max) else {
            return Ok(report);
        };
        if common == max {
            return Ok(report);
        }
        if common < floor {
            return Err(SpringShipError::CatalogTipsBelowFloor {
                tips: self.describe_catalog_tips(),
                common_tip: common,
                max_tip: max,
                floor,
            });
        }
        let from = common.saturating_add(1);
        self.validate_truncate_from(from)?;
        for stream in SPRING_SHIP_STREAMS {
            let Some(cat) = self.catalog_mut(stream) else {
                continue;
            };
            let Some(previous_tip) = cat.last_block_num().filter(|&tip| tip > common) else {
                continue;
            };
            let removed_blocks = cat.truncate_from(from)?;
            tracing::warn!(
                stream = stream.name(),
                previous_tip,
                common_tip = common,
                removed_blocks,
                "Spring SHiP catalog was ahead of the other catalogs; trimmed it to the common tip (replay regenerates the removed blocks)"
            );
            report.trimmed.push(SpringCatalogTrim {
                stream,
                previous_tip,
                removed_blocks,
            });
        }
        self.refresh_head()?;
        if self.last_irreversible.block_num >= from {
            self.last_irreversible = BlockPosition::default();
        }
        report.common_tip = self.last_block_num();
        Ok(report)
    }

    // ---- Internal helpers ----

    fn catalog_mut(&mut self, stream: SpringShipStream) -> Option<&mut SpringShipCatalog> {
        match stream {
            SpringShipStream::TraceHistory => self.traces.as_mut(),
            SpringShipStream::ChainStateHistory => self.deltas.as_mut(),
            SpringShipStream::FinalityDataHistory => self.finality.as_mut(),
        }
    }

    /// Formats every open catalog with its tip, e.g. `trace_history=110, chain_state_history=105`.
    fn describe_catalog_tips(&self) -> String {
        self.all_catalogs()
            .map(|cat| match cat.last_block_num() {
                Some(tip) => format!("{}={tip}", cat.stream().name()),
                None => format!("{}=empty", cat.stream().name()),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Undoes a partial append of `block_num`: truncates `block_num` from every catalog whose
    /// tip changed during the attempt. Best effort; a failure is logged at ERROR and left to
    /// the open-time reconcile.
    fn rollback_partial_append(
        &mut self,
        block_num: u32,
        attempted: &[(SpringShipStream, Option<u32>)],
    ) {
        for &(stream, tip_before) in attempted {
            let Some(cat) = self.catalog_mut(stream) else {
                continue;
            };
            if cat.last_block_num() == tip_before {
                continue;
            }
            if let Err(err) = cat.truncate_from(block_num) {
                tracing::error!(
                    stream = stream.name(),
                    block_num,
                    error = %err,
                    "failed to roll back a partial Spring SHiP append; the catalogs disagree until the next open reconciles them"
                );
            }
        }
        if let Err(err) = self.refresh_head() {
            tracing::error!(
                block_num,
                error = %err,
                "failed to refresh the Spring SHiP head after rolling back a partial append"
            );
        }
    }

    fn all_catalogs(&self) -> impl Iterator<Item = &SpringShipCatalog> {
        [
            self.traces.as_ref(),
            self.deltas.as_ref(),
            self.finality.as_ref(),
        ]
        .into_iter()
        .flatten()
    }

    fn validate_record(
        &self,
        record: &ShipBlockRecord,
        allow_rewind: bool,
    ) -> Result<(), SpringShipError> {
        if self.read_only {
            return Err(SpringShipError::ReadOnly(
                "cannot append to a read-only Spring SHiP store",
            ));
        }
        validate_block_id(record.block_num, &record.block_id)?;

        let check_stream = |cat_opt: Option<&SpringShipCatalog>,
                            payload: Option<&[u8]>|
         -> Result<(), SpringShipError> {
            let Some(cat) = cat_opt else {
                return Ok(());
            };
            if let Some(bytes) = payload {
                if bytes.len() > MAX_SHIP_RECORD_PAYLOAD_BYTES {
                    return Err(SpringShipError::Corrupt(format!(
                        "{}: payload {} bytes exceeds ceiling {MAX_SHIP_RECORD_PAYLOAD_BYTES}",
                        cat.stream().name(),
                        bytes.len()
                    )));
                }
                if let Some(last) = cat.last_block_num() {
                    let expected = last.checked_add(1).ok_or_else(|| {
                        SpringShipError::Corrupt(format!(
                            "{}: block_num overflow",
                            cat.stream().name()
                        ))
                    })?;
                    if record.block_num > expected
                        || (!allow_rewind && record.block_num != expected)
                    {
                        return Err(SpringShipError::NonContiguous {
                            stream: cat.stream().name(),
                            expected,
                            actual: record.block_num,
                        });
                    }
                }
            }
            Ok(())
        };

        check_stream(self.traces.as_ref(), record.traces.as_deref())?;
        check_stream(self.deltas.as_ref(), record.deltas.as_deref())?;
        check_stream(self.finality.as_ref(), record.finality_data.as_deref())?;
        if allow_rewind
            && self
                .max_catalog_tip()
                .is_some_and(|last| record.block_num <= last)
        {
            self.validate_truncate_from(record.block_num)?;
        }
        Ok(())
    }

    /// Appends `record` to every open catalog that has a payload for it.
    ///
    /// If a later catalog fails, the catalogs already appended are rolled back to their
    /// previous tip so the store never keeps a block in only some catalogs (PRR-082).
    fn append_inner(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync_override: Option<bool>,
        framed: Option<&SpringFramedPayloads>,
    ) -> Result<(), SpringShipError> {
        let mut attempted: Vec<(SpringShipStream, Option<u32>)> = Vec::with_capacity(3);
        for stream in SPRING_SHIP_STREAMS {
            let payload = match stream {
                SpringShipStream::TraceHistory => record.traces.as_deref(),
                SpringShipStream::ChainStateHistory => record.deltas.as_deref(),
                SpringShipStream::FinalityDataHistory => record.finality_data.as_deref(),
            };
            let Some(cat) = self.catalog_mut(stream) else {
                continue;
            };
            let Some(bytes) = payload else {
                tracing::debug!(
                    stream = stream.name(),
                    block_num = record.block_num,
                    "Spring SHiP record has no payload for an enabled catalog; skipping that catalog"
                );
                continue;
            };
            attempted.push((stream, cat.last_block_num()));
            let sync = sync_override.unwrap_or(cat.sync_on_append);
            let pre_framed = framed
                .filter(|f| f.compression_level == cat.compression_level())
                .and_then(|f| f.for_stream(stream));
            let appended = match pre_framed {
                Some(framed_bytes) => cat.append_framed_with_sync(
                    record.block_num,
                    record.block_id,
                    framed_bytes,
                    sync,
                ),
                None => cat.append_with_sync(record.block_num, record.block_id, bytes, sync),
            };
            if let Err(err) = appended {
                self.rollback_partial_append(record.block_num, &attempted);
                return Err(err);
            }
        }

        self.last_irreversible = last_irreversible;
        self.refresh_head()?;
        Ok(())
    }

    fn refresh_head(&mut self) -> Result<(), SpringShipError> {
        let Some(last_bn) = self.last_block_num() else {
            self.head = BlockPosition::default();
            return Ok(());
        };
        let Some(block_id) = self.get_block_id(last_bn)? else {
            self.head = BlockPosition::default();
            return Ok(());
        };
        self.head = BlockPosition {
            block_num: last_bn,
            block_id,
        };
        Ok(())
    }
}

pub(crate) fn stream_exists_on_disk(
    dir: &Path,
    retained_dir: &Path,
    stream: SpringShipStream,
) -> Result<bool, SpringShipError> {
    let active_log = dir.join(stream.active_log_filename());
    if active_log.exists() {
        return Ok(true);
    }
    let entries = match fs::read_dir(retained_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(SpringShipError::Io(err)),
    };
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && parse_segment_filename(stream.name(), name, "log").is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_block_id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn zlib_compress(raw: &[u8], level: u32) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(level));
        enc.write_all(raw).expect("zlib write");
        enc.finish().expect("zlib finish")
    }

    /// Writes a single raw Spring SHiP log entry (`48B header + framed_payload + 8B start_offset`)
    /// directly into `log_buf` and returns its start offset.
    fn push_raw_spring_entry(
        log_buf: &mut Vec<u8>,
        magic: u64,
        block_id: Checksum256,
        framed_payload: &[u8],
    ) -> u64 {
        let start_offset = log_buf.len() as u64;
        let hdr = SpringLogHeader {
            magic,
            block_id,
            payload_size: framed_payload.len() as u64,
        };
        log_buf.extend_from_slice(&hdr.encode());
        log_buf.extend_from_slice(framed_payload);
        log_buf.extend_from_slice(&start_offset.to_le_bytes());
        start_offset
    }

    fn encode_index(offsets: &[u64]) -> Vec<u8> {
        let mut out = Vec::with_capacity(offsets.len() * SPRING_INDEX_ENTRY_BYTES);
        for &off in offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        out
    }

    fn make_ship_record(block_num: u32, salt: u8, include_finality: bool) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num,
            block_id: fake_block_id(block_num, salt),
            prev_block_id: (block_num > 1).then(|| fake_block_id(block_num - 1, salt)),
            raw_block: Some(format!("raw-signed-block-{block_num}-{salt}").into_bytes()),
            traces: Some(format!("traces-payload-{block_num}-{salt}").into_bytes()),
            deltas: Some(format!("deltas-payload-{block_num}-{salt}").into_bytes()),
            finality_data: include_finality
                .then(|| format!("finality-payload-{block_num}-{salt}").into_bytes()),
        }
    }

    #[test]
    fn spring_exact_byte_layout_header_payload_trailer_and_index() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipCatalogConfig {
            stride: 0,
            compression_level: 0, // verbatim Spring level 0 stored blocks
            ..Default::default()
        };

        let id1 = fake_block_id(42, 0xAA);
        let id2 = fake_block_id(43, 0xBB);
        let p1 = b"first-block-traces-payload";
        let p2 = b"second-block-traces-payload-longer";

        {
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg.clone())
                    .expect("open_rw");
            cat.append(42, id1, p1).expect("append 42");
            cat.append(43, id2, p2).expect("append 43");
        }

        let log_bytes = fs::read(tmp.path().join("trace_history.log")).expect("read log");
        let idx_bytes = fs::read(tmp.path().join("trace_history.index")).expect("read index");

        // No file header: entry 0 begins at byte offset 0.
        assert_eq!(idx_bytes.len(), 16);
        let off0 = u64::from_le_bytes(idx_bytes[0..8].try_into().unwrap());
        let off1 = u64::from_le_bytes(idx_bytes[8..16].try_into().unwrap());
        assert_eq!(off0, 0);

        // Exact LE magic bytes: [ver_lo=0, ver_hi=0, feat_lo=0, feat_hi=0, 00, 50, 5D, C3].
        assert_eq!(
            &log_bytes[0..8],
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x5D, 0xC3]
        );
        assert_eq!(
            u64::from_le_bytes(log_bytes[0..8].try_into().unwrap()),
            0xC35D_5000_0000_0000
        );
        assert_eq!(&log_bytes[8..40], id1.as_bytes());
        let payload_size_0 = u64::from_le_bytes(log_bytes[40..48].try_into().unwrap());
        assert!(payload_size_0 >= 12);

        // Leap 4+/Spring sub-header at [48..60]: tag=1, u64 LE uncompressed_size.
        assert_eq!(
            u32::from_le_bytes(log_bytes[48..52].try_into().unwrap()),
            SPRING_PAYLOAD_TAG_SPRING
        );
        assert_eq!(
            u64::from_le_bytes(log_bytes[52..60].try_into().unwrap()),
            p1.len() as u64
        );

        // Trailing u64 LE entry_start_offset immediately after payload.
        let trailer0_off = 48 + (payload_size_0 as usize);
        let trailer0 = u64::from_le_bytes(
            log_bytes[trailer0_off..trailer0_off + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(trailer0, 0);
        assert_eq!(off1, (trailer0_off + 8) as u64);

        // Entry 1 begins immediately at `off1` and ends with trailing `off1`.
        let o1 = off1 as usize;
        assert_eq!(&log_bytes[o1 + 8..o1 + 40], id2.as_bytes());
        let payload_size_1 = u64::from_le_bytes(log_bytes[o1 + 40..o1 + 48].try_into().unwrap());
        let trailer1_off = o1 + 48 + (payload_size_1 as usize);
        assert_eq!(trailer1_off + 8, log_bytes.len());
        let trailer1 = u64::from_le_bytes(
            log_bytes[trailer1_off..trailer1_off + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(trailer1, off1);

        // Reopen cleanly and verify O(1) lookup.
        let cat = SpringShipCatalog::open_ro(tmp.path(), SpringShipStream::TraceHistory, cfg)
            .expect("open_ro");
        assert_eq!(cat.block_range(), (42, 44));
        assert_eq!(cat.get_entry(42).unwrap(), Some((id1, p1.to_vec())));
        assert_eq!(cat.get_entry(43).unwrap(), Some((id2, p2.to_vec())));
        assert_eq!(cat.get_entry(41).unwrap(), None);
        assert_eq!(cat.get_entry(44).unwrap(), None);
    }

    #[test]
    fn rejects_wrong_magic_nonzero_version_and_unknown_features() {
        // Native ANTSHIPL header fails fast on startup.
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut fake_native = vec![0u8; 64];
        fake_native[0..8].copy_from_slice(b"ANTSHIPL");
        fs::write(tmp.path().join("trace_history.log"), &fake_native).expect("write");

        let err = SpringShipCatalog::open_ro(
            tmp.path(),
            SpringShipStream::TraceHistory,
            SpringShipCatalogConfig::default(),
        )
        .expect_err("must reject native magic");
        assert!(matches!(err, SpringShipError::Corrupt(_)));

        // Version = 1 must be rejected (`version` MUST be 0).
        let hdr_v1 = SpringLogHeader {
            magic: ship_magic(1, 0),
            block_id: fake_block_id(1, 0x11),
            payload_size: 16,
        };
        assert!(matches!(
            hdr_v1.validate(true),
            Err(SpringShipError::Corrupt(_))
        ));

        // Unknown feature bit (bit 1 = 0x0002) must be rejected.
        let hdr_feat = SpringLogHeader {
            magic: ship_magic(0, 0x0002),
            block_id: fake_block_id(1, 0x11),
            payload_size: 16,
        };
        assert!(matches!(
            hdr_feat.validate(true),
            Err(SpringShipError::Corrupt(_))
        ));

        // Pruned bit on entry > 0 must be rejected.
        let hdr_pruned = SpringLogHeader {
            magic: ship_magic(0, SHIP_FEATURE_PRUNED_LOG),
            block_id: fake_block_id(2, 0x22),
            payload_size: 16,
        };
        assert!(hdr_pruned.validate(true).is_ok());
        assert!(matches!(
            hdr_pruned.validate(false),
            Err(SpringShipError::Corrupt(_))
        ));
    }

    #[test]
    fn reads_all_three_payload_generations_eosio2_leap3_and_spring_leap4() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut log_buf = Vec::new();
        let mut offsets = Vec::new();
        let normal_magic = ship_magic(SHIP_MAGIC_VERSION, 0);

        // Block 100: EOSIO 2.0 legacy (`tag = compressed_size > 1`, zlib bytes immediately after tag).
        let p100 = b"eosio-2.0-legacy-state-history-payload-repeated-repeated";
        let z100 = zlib_compress(p100, 6);
        assert!(z100.len() > 1);
        let mut f100 = Vec::with_capacity(4 + z100.len());
        f100.extend_from_slice(&(z100.len() as u32).to_le_bytes());
        f100.extend_from_slice(&z100);
        let id100 = fake_block_id(100, 0x01);
        offsets.push(push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id100,
            &f100,
        ));

        // Block 101: Leap 3.x (`tag == 0`, zlib bytes immediately after tag).
        let p101 = b"leap-3.x-payload-without-uncompressed-size-header";
        let z101 = zlib_compress(p101, 4);
        let mut f101 = Vec::with_capacity(4 + z101.len());
        f101.extend_from_slice(&SPRING_PAYLOAD_TAG_LEAP3.to_le_bytes());
        f101.extend_from_slice(&z101);
        let id101 = fake_block_id(101, 0x02);
        offsets.push(push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id101,
            &f101,
        ));

        // Block 102: Leap 4.0+/Spring (`tag == 1`, u64 LE uncompressed_size, zlib level 0 stored blocks).
        let p102 = b"spring-leap-4-level-0-stored-zlib-stream-payload";
        let f102 = encode_spring_payload(p102, 0).expect("encode L0");
        let id102 = fake_block_id(102, 0x03);
        offsets.push(push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id102,
            &f102,
        ));

        // Block 103: Leap 4.0+/Spring (`tag == 1`, zlib level 9 best compression).
        let p103 = b"spring-leap-4-level-9-compressed-stream-aaaaaaaaaaaaaaaaaaaaaaaa";
        let f103 = encode_spring_payload(p103, 9).expect("encode L9");
        let id103 = fake_block_id(103, 0x04);
        offsets.push(push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id103,
            &f103,
        ));

        // Block 104: Empty zero-byte payload (`payload_size == 0`).
        let id104 = fake_block_id(104, 0x05);
        offsets.push(push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id104,
            &[],
        ));

        fs::write(tmp.path().join("chain_state_history.log"), &log_buf).expect("write log");
        fs::write(
            tmp.path().join("chain_state_history.index"),
            encode_index(&offsets),
        )
        .expect("write idx");

        let cat = SpringShipCatalog::open_ro(
            tmp.path(),
            SpringShipStream::ChainStateHistory,
            SpringShipCatalogConfig::default(),
        )
        .expect("open_ro");
        assert_eq!(cat.block_range(), (100, 105));

        assert_eq!(
            cat.get_entry_with_generation(100).unwrap(),
            Some((id100, SpringPayloadGeneration::Eosio2Legacy, p100.to_vec()))
        );
        assert_eq!(
            cat.get_entry_with_generation(101).unwrap(),
            Some((id101, SpringPayloadGeneration::Leap3, p101.to_vec()))
        );
        assert_eq!(
            cat.get_entry_with_generation(102).unwrap(),
            Some((id102, SpringPayloadGeneration::SpringLeap4, p102.to_vec()))
        );
        assert_eq!(
            cat.get_entry_with_generation(103).unwrap(),
            Some((id103, SpringPayloadGeneration::SpringLeap4, p103.to_vec()))
        );
        assert_eq!(
            cat.get_entry_with_generation(104).unwrap(),
            Some((id104, SpringPayloadGeneration::Empty, Vec::new()))
        );

        // Corrupt EOSIO 2.0 tag mismatch, truncated sub-header, and trailing garbage rejected.
        let mut bad_eosio2 = f100.clone();
        bad_eosio2[0..4].copy_from_slice(&((z100.len() as u32) + 5).to_le_bytes());
        assert!(matches!(
            decode_spring_payload(&bad_eosio2, 100),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            decode_spring_payload(&[1, 0, 0], 100),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            decode_spring_payload(&[1, 0, 0, 0, 5, 0, 0], 100),
            Err(SpringShipError::Corrupt(_))
        ));
        let mut trailing_garbage = f102.clone();
        trailing_garbage.push(0xFF);
        assert!(matches!(
            decode_spring_payload(&trailing_garbage, 102),
            Err(SpringShipError::Corrupt(_))
        ));
    }

    #[test]
    fn zlib_levels_0_through_9_roundtrip_and_shrinkage() {
        let repetitive: Vec<u8> = b"{\"account\":\"eosio.token\",\"name\":\"transfer\",\"data\":\"00112233445566778899aabbccddeeff\"}"
            .repeat(128);
        let mut l0_size = 0usize;

        for level in 0u8..=9u8 {
            let tmp = tempfile::tempdir().expect("tempdir");
            let cfg = SpringShipCatalogConfig {
                stride: 0,
                compression_level: level,
                ..Default::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg.clone())
                    .expect("open_rw");

            let id1 = fake_block_id(1, level);
            let id2 = fake_block_id(2, level);
            cat.append(1, id1, &repetitive).expect("append repetitive");
            cat.append(2, id2, &[]).expect("append empty");

            let log_len = cat.stats().log_bytes as usize;
            if level == 0 {
                l0_size = log_len;
                assert!(l0_size > repetitive.len());
            } else {
                // Any compressed level 1..=9 should massively shrink repetitive SHiP data.
                assert!(
                    log_len * 5 < l0_size,
                    "level {level} log_len={log_len} not >5x smaller than L0={l0_size}"
                );
            }

            assert_eq!(cat.get_entry(1).unwrap(), Some((id1, repetitive.clone())));
            assert_eq!(cat.get_entry(2).unwrap(), Some((id2, Vec::new())));
            drop(cat);

            let reopened =
                SpringShipCatalog::open_ro(tmp.path(), SpringShipStream::TraceHistory, cfg)
                    .expect("reopen");
            assert_eq!(
                reopened.get_entry(1).unwrap(),
                Some((id1, repetitive.clone()))
            );
            assert_eq!(reopened.get_entry(2).unwrap(), Some((id2, Vec::new())));
        }

        // Level > 9 rejected cleanly by config validation and encoder.
        let bad_cfg = SpringShipCatalogConfig {
            compression_level: 10,
            ..Default::default()
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, bad_cfg),
            Err(SpringShipError::InvalidConfig(_))
        ));
        assert!(matches!(
            encode_spring_payload(b"abc", 10),
            Err(SpringShipError::InvalidConfig(_))
        ));
    }

    #[test]
    fn pruned_ro_log_handles_hole_punched_region_full_trimmed_and_missing_index() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let normal_magic = ship_magic(SHIP_MAGIC_VERSION, 0);
        let pruned_magic = ship_magic(SHIP_MAGIC_VERSION, SHIP_FEATURE_PRUNED_LOG);

        // Build 20 blocks [1..=20], then simulate Spring pruning to retain last 5 blocks [16..=20]:
        // - Entry 0 magic sets `ship_feature_pruned_log`
        // - Bytes `[48..pos(16))` are zeroed (sparse hole punch)
        // - Trailing `u32 LE num_blocks_in_log = 5` at EOF
        let mut log_buf = Vec::new();
        let mut offsets = Vec::new();
        let mut expected = Vec::new();
        for bn in 1u32..=20 {
            let id = fake_block_id(bn, 0x33);
            let payload = format!("pruned-stream-block-{bn}-payload").into_bytes();
            let framed = encode_spring_payload(&payload, 1).expect("encode");
            let off = push_raw_spring_entry(&mut log_buf, normal_magic, id, &framed);
            offsets.push(off);
            expected.push((bn, id, payload));
        }

        // Mark Entry 0 as pruned and punch sparse zero hole over `[48..pos(16))`.
        log_buf[0..8].copy_from_slice(&pruned_magic.to_le_bytes());
        let first_retained_off = offsets[15] as usize;
        assert!(first_retained_off > SPRING_LOG_HEADER_BYTES);
        log_buf[SPRING_LOG_HEADER_BYTES..first_retained_off].fill(0);
        log_buf.extend_from_slice(&5u32.to_le_bytes());

        let log_path = tmp.path().join("trace_history.log");
        let idx_path = tmp.path().join("trace_history.index");
        fs::write(&log_path, &log_buf).expect("write pruned log");
        fs::write(&idx_path, encode_index(&offsets)).expect("write full 20-entry index");

        // (a) Full original 20-entry `.index` (`_index_begin_block = 1`, `begin_block = 16`).
        {
            let cat = SpringShipCatalog::open_ro(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig::default(),
            )
            .expect("open pruned RO with full index");
            assert!(cat.is_pruned());
            assert!(cat.is_read_only());
            assert_eq!(cat.block_range(), (16, 21));
            for bn in 1u32..=15 {
                assert_eq!(cat.get_entry(bn).unwrap(), None);
                assert_eq!(cat.get_block_id(bn).unwrap(), None);
            }
            for &(bn, id, ref payload) in &expected[15..] {
                assert_eq!(cat.get_block_id(bn).unwrap(), Some(id));
                assert_eq!(cat.get_entry(bn).unwrap(), Some((id, payload.clone())));
            }
        }

        // Opening a pruned log in RW mode must fail fast with ReadOnly.
        assert!(matches!(
            SpringShipCatalog::open_rw(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig::default(),
            ),
            Err(SpringShipError::ReadOnly(_))
        ));

        // (b) Trimmed 5-entry `.index` (`_index_begin_block = 16`).
        fs::write(&idx_path, encode_index(&offsets[15..])).expect("write trimmed index");
        {
            let cat = SpringShipCatalog::open_ro(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig::default(),
            )
            .expect("open pruned RO with trimmed index");
            assert_eq!(cat.block_range(), (16, 21));
            assert_eq!(
                cat.get_entry(16).unwrap(),
                Some((expected[15].1, expected[15].2.clone()))
            );
            assert_eq!(
                cat.get_entry(20).unwrap(),
                Some((expected[19].1, expected[19].2.clone()))
            );
        }

        // (c) Missing `.index` in RO mode -> backward-pointer in-memory fallback without mutating dir!
        fs::remove_file(&idx_path).expect("remove index");
        {
            let cat = SpringShipCatalog::open_ro(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig::default(),
            )
            .expect("open pruned RO without index");
            assert_eq!(cat.block_range(), (16, 21));
            assert!(!idx_path.exists(), "RO open must not create index file");
            for &(bn, id, ref payload) in &expected[15..] {
                assert_eq!(cat.get_entry(bn).unwrap(), Some((id, payload.clone())));
            }
        }

        // (d) Zeroed Entry 0 preamble (`header0[8..48] == 0`) still opens RO cleanly.
        log_buf[8..SPRING_LOG_HEADER_BYTES].fill(0);
        fs::write(&log_path, &log_buf).expect("write zero-preamble pruned log");
        {
            let cat = SpringShipCatalog::open_ro(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig::default(),
            )
            .expect("open zero-preamble pruned RO");
            assert_eq!(cat.block_range(), (16, 21));
            assert_eq!(
                cat.get_entry(18).unwrap(),
                Some((expected[17].1, expected[17].2.clone()))
            );
        }

        // (e) Single-block pruned log where `pos(begin) == 0` (`num_blocks_in_log = 1`).
        let tmp_single = tempfile::tempdir().expect("tempdir");
        let mut single_log = Vec::new();
        let id50 = fake_block_id(50, 0x55);
        let p50 = b"single-entry-pruned-at-offset-0";
        let f50 = encode_spring_payload(p50, 1).expect("encode");
        let off50 = push_raw_spring_entry(&mut single_log, pruned_magic, id50, &f50);
        assert_eq!(off50, 0);
        single_log.extend_from_slice(&1u32.to_le_bytes());
        fs::write(tmp_single.path().join("trace_history.log"), &single_log).expect("write");
        fs::write(
            tmp_single.path().join("trace_history.index"),
            encode_index(&[0]),
        )
        .expect("write");
        let single_cat = SpringShipCatalog::open_ro(
            tmp_single.path(),
            SpringShipStream::TraceHistory,
            SpringShipCatalogConfig::default(),
        )
        .expect("open single pruned");
        assert_eq!(single_cat.block_range(), (50, 51));
        assert_eq!(
            single_cat.get_entry(50).unwrap(),
            Some((id50, p50.to_vec()))
        );
    }

    #[test]
    fn stride_rotation_eviction_archival_cross_fs_and_lru_fd_cap() {
        // 1. Stride rotation + archival to `archive_dir`.
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipCatalogConfig {
            retained_dir: PathBuf::from("retained"),
            archive_dir: Some(PathBuf::from("archive")),
            stride: 5,
            max_retained_files: Some(2),
            retain_blocks: None,
            compression_level: 1,
            sync_on_append: false,
            max_open_segment_handles: 8,
            tail_recovery: TailRecoveryMode::Bounded,
            max_inline_payload_bytes: DEFAULT_SPRING_MAX_INLINE_PAYLOAD_BYTES,
            page_cache: SealedPageCachePolicy::default(),
        };

        {
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg.clone())
                    .expect("open_rw");
            for bn in 1u32..=27 {
                cat.append(
                    bn,
                    fake_block_id(bn, 0x77),
                    format!("block-{bn}-trace").as_bytes(),
                )
                .expect("append");
            }
            assert_eq!(cat.sealed_segments().len(), 2);
            assert_eq!(cat.sealed_segments()[0].start_block, 16);
            assert_eq!(cat.sealed_segments()[0].end_block, 20);
            assert_eq!(cat.sealed_segments()[1].start_block, 21);
            assert_eq!(cat.sealed_segments()[1].end_block, 25);
            assert_eq!(cat.block_range(), (16, 28));

            // Evicted segments 1-5, 6-10, 11-15 must be archived cleanly.
            for (s, e) in [(1, 5), (6, 10), (11, 15)] {
                assert!(
                    tmp.path()
                        .join("archive")
                        .join(format!("trace_history-{s}-{e}.log"))
                        .exists()
                );
                assert!(
                    tmp.path()
                        .join("archive")
                        .join(format!("trace_history-{s}-{e}.index"))
                        .exists()
                );
                assert!(
                    !tmp.path()
                        .join("retained")
                        .join(format!("trace_history-{s}-{e}.log"))
                        .exists()
                );
            }

            // Evicted blocks return None; retained + active blocks match byte-for-byte.
            for bn in 1u32..=15 {
                assert_eq!(cat.get_entry(bn).unwrap(), None);
            }
            for bn in 16u32..=27 {
                assert_eq!(
                    cat.get_entry(bn).unwrap(),
                    Some((
                        fake_block_id(bn, 0x77),
                        format!("block-{bn}-trace").into_bytes()
                    ))
                );
            }
        }

        // Reopen fresh and confirm O(1) reload preserves exact state.
        {
            let cat = SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg)
                .expect("reopen");
            assert_eq!(cat.block_range(), (16, 28));
            assert!(!cat.stats().index_rebuilt);
            assert_eq!(cat.stats().truncated_tail_bytes, 0);
            for bn in 16u32..=27 {
                assert_eq!(
                    cat.get_entry(bn).unwrap(),
                    Some((
                        fake_block_id(bn, 0x77),
                        format!("block-{bn}-trace").into_bytes()
                    ))
                );
            }
        }

        // 2. Eviction without `archive_dir` unlinks expired segments in O(1).
        let tmp_unlink = tempfile::tempdir().expect("tempdir");
        let cfg_unlink = SpringShipCatalogConfig {
            retained_dir: PathBuf::from("retained"),
            archive_dir: None,
            stride: 4,
            max_retained_files: Some(1),
            sync_on_append: false,
            ..Default::default()
        };
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp_unlink.path(),
                SpringShipStream::FinalityDataHistory,
                cfg_unlink,
            )
            .expect("open_rw");
            for bn in 1u32..=10 {
                cat.append(bn, fake_block_id(bn, 0x44), b"fin")
                    .expect("append");
            }
            assert_eq!(cat.sealed_segments().len(), 1);
            assert_eq!(cat.block_range(), (5, 11));
            assert!(
                !tmp_unlink
                    .path()
                    .join("retained")
                    .join("finality_data_history-1-4.log")
                    .exists()
            );
            assert!(
                tmp_unlink
                    .path()
                    .join("retained")
                    .join("finality_data_history-5-8.log")
                    .exists()
            );
        }

        // 3. Direct test of cross-filesystem copy -> sync -> atomic rename -> unlink fallback.
        let tmp_xfs = tempfile::tempdir().expect("tempdir");
        let src = tmp_xfs.path().join("src.log");
        let dst = tmp_xfs.path().join("cold").join("dst.log");
        let payload = vec![0x5Au8; 150_000]; // spans multiple 64 KiB copy chunks
        fs::write(&src, &payload).expect("write src");
        move_file_cross_fs_copy(&src, &dst).expect("cross-fs move");
        assert!(!src.exists(), "source must be unlinked after sync+rename");
        assert_eq!(fs::read(&dst).expect("read dst"), payload);
        for entry in fs::read_dir(tmp_xfs.path().join("cold")).expect("read_dir") {
            let name = entry.expect("entry").file_name();
            assert!(!name.to_string_lossy().contains(TEMP_FILE_MARKER));
        }

        // 4. LRU open-FD pool strictly capped at 8 handles across 20 sealed segments.
        let tmp_lru = tempfile::tempdir().expect("tempdir");
        let cfg_lru = SpringShipCatalogConfig {
            stride: 2,
            max_retained_files: None,
            max_open_segment_handles: DEFAULT_MAX_OPEN_SEGMENT_HANDLES,
            sync_on_append: false,
            ..Default::default()
        };
        let mut cat_lru = SpringShipCatalog::open_rw(
            tmp_lru.path(),
            SpringShipStream::ChainStateHistory,
            cfg_lru,
        )
        .expect("open_rw");
        for bn in 1u32..=40 {
            cat_lru
                .append(bn, fake_block_id(bn, 0x99), format!("d-{bn}").as_bytes())
                .expect("append");
        }
        assert_eq!(cat_lru.sealed_segments().len(), 20);
        for bn in 1u32..=40 {
            let entry = cat_lru.get_entry(bn).expect("get").expect("present");
            assert_eq!(entry.1, format!("d-{bn}").into_bytes());
            assert!(
                cat_lru.open_segment_fd_count() <= DEFAULT_MAX_OPEN_SEGMENT_HANDLES,
                "LRU open FD count {} exceeded cap {DEFAULT_MAX_OPEN_SEGMENT_HANDLES}",
                cat_lru.open_segment_fd_count()
            );
        }
    }

    #[test]
    fn fork_rewind_within_active_at_boundary_and_across_multiple_segments() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipCatalogConfig {
            stride: 5,
            sync_on_append: false,
            ..Default::default()
        };

        let mut cat =
            SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg.clone())
                .expect("open_rw");

        for bn in 1u32..=27 {
            cat.append(
                bn,
                fake_block_id(bn, 0x0A),
                format!("forkA-{bn}").as_bytes(),
            )
            .expect("append forkA");
        }
        assert_eq!(cat.sealed_segments().len(), 5);
        assert_eq!(cat.block_range(), (1, 28));

        // Rewind within active segment (drop block 27).
        assert_eq!(cat.truncate_from(27).expect("truncate 27"), 1);
        assert_eq!(cat.block_range(), (1, 27));
        assert_eq!(cat.get_entry(27).unwrap(), None);
        assert_eq!(
            cat.get_entry(26).unwrap(),
            Some((fake_block_id(26, 0x0A), b"forkA-26".to_vec()))
        );

        // Rewind to exact active/sealed boundary (drop block 26; 21-25 remains sealed).
        assert_eq!(cat.truncate_from(26).expect("truncate 26"), 1);
        assert_eq!(cat.block_range(), (1, 26));
        assert_eq!(cat.sealed_segments().len(), 5);

        // Rewind across multiple sealed segments into middle of `11-15` (truncate from 13):
        // deletes `21-25` and `16-20`, un-rotates `11-15` back into active, truncates to `11..13`.
        assert_eq!(cat.truncate_from(13).expect("truncate 13"), 13);
        assert_eq!(cat.block_range(), (1, 13));
        assert_eq!(cat.sealed_segments().len(), 2); // `1-5`, `6-10`
        assert!(
            !tmp.path()
                .join("retained")
                .join("trace_history-11-15.log")
                .exists()
        );
        assert!(
            !tmp.path()
                .join("retained")
                .join("trace_history-16-20.log")
                .exists()
        );
        assert!(
            !tmp.path()
                .join("retained")
                .join("trace_history-21-25.log")
                .exists()
        );

        // Append Fork B blocks 13..=22 and verify clean re-rotation at blocks 15 and 20!
        for bn in 13u32..=22 {
            cat.append(
                bn,
                fake_block_id(bn, 0x0B),
                format!("forkB-{bn}").as_bytes(),
            )
            .expect("append forkB");
        }
        assert_eq!(cat.sealed_segments().len(), 4);
        assert_eq!(cat.block_range(), (1, 23));
        drop(cat);

        // Reopen and verify blocks 1..=12 are Fork A and 13..=22 are Fork B.
        let mut reopened =
            SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg)
                .expect("reopen");
        assert_eq!(reopened.block_range(), (1, 23));
        for bn in 1u32..=12 {
            assert_eq!(
                reopened.get_entry(bn).unwrap(),
                Some((fake_block_id(bn, 0x0A), format!("forkA-{bn}").into_bytes()))
            );
        }
        for bn in 13u32..=22 {
            assert_eq!(
                reopened.get_entry(bn).unwrap(),
                Some((fake_block_id(bn, 0x0B), format!("forkB-{bn}").into_bytes()))
            );
        }

        // Truncate everything (`from <= first`).
        assert_eq!(reopened.truncate_from(1).expect("truncate all"), 22);
        assert_eq!(reopened.block_range(), (0, 0));
        assert!(reopened.sealed_segments().is_empty());
    }

    #[test]
    fn spring_non_truncating_fork_log_backward_rebuild_and_truncate() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let normal_magic = ship_magic(SHIP_MAGIC_VERSION, 0);

        // Simulate Spring's non-truncating fork log: `[1][2A][3A][4A][2B][3B]`.
        let mut log_buf = Vec::new();
        let id1 = fake_block_id(1, 0x01);
        let id2a = fake_block_id(2, 0xAA);
        let id3a = fake_block_id(3, 0xAA);
        let id4a = fake_block_id(4, 0xAA);
        let id2b = fake_block_id(2, 0xBB);
        let id3b = fake_block_id(3, 0xBB);

        let off1 = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id1,
            &encode_spring_payload(b"blk-1", 1).unwrap(),
        );
        let _off2a = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id2a,
            &encode_spring_payload(b"dead-2a", 1).unwrap(),
        );
        let _off3a = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id3a,
            &encode_spring_payload(b"dead-3a", 1).unwrap(),
        );
        let _off4a = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id4a,
            &encode_spring_payload(b"dead-4a", 1).unwrap(),
        );
        let off2b = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id2b,
            &encode_spring_payload(b"live-2b", 1).unwrap(),
        );
        let off3b = push_raw_spring_entry(
            &mut log_buf,
            normal_magic,
            id3b,
            &encode_spring_payload(b"live-3b", 1).unwrap(),
        );

        let log_path = tmp.path().join("trace_history.log");
        let idx_path = tmp.path().join("trace_history.index");
        fs::write(&log_path, &log_buf).expect("write spring fork log");

        // Open WITHOUT `.index`: backward-pointer rebuild MUST skip dead 4A/3A/2A without
        // decompressing payloads and reconstruct `[off1, off2b, off3b]`.
        let cfg = SpringShipCatalogConfig {
            stride: 0,
            ..Default::default()
        };
        let mut cat =
            SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg.clone())
                .expect("rebuild fork index");
        assert!(cat.stats().index_rebuilt);
        assert_eq!(cat.block_range(), (1, 4));
        assert_eq!(
            fs::read(&idx_path).unwrap(),
            encode_index(&[off1, off2b, off3b])
        );
        assert_eq!(cat.get_entry(1).unwrap(), Some((id1, b"blk-1".to_vec())));
        assert_eq!(cat.get_entry(2).unwrap(), Some((id2b, b"live-2b".to_vec())));
        assert_eq!(cat.get_entry(3).unwrap(), Some((id3b, b"live-3b".to_vec())));

        // Truncate from block 2: physically reclaims dead fork bytes too (`off1 + len(1)`).
        assert_eq!(cat.truncate_from(2).expect("truncate 2"), 2);
        assert_eq!(cat.block_range(), (1, 2));
        assert_eq!(cat.get_entry(1).unwrap(), Some((id1, b"blk-1".to_vec())));
        drop(cat);

        // Reopen cleanly with zero rebuild needed.
        let reopened = SpringShipCatalog::open_ro(tmp.path(), SpringShipStream::TraceHistory, cfg)
            .expect("reopen clean");
        assert_eq!(reopened.block_range(), (1, 2));
        assert_eq!(
            reopened.get_entry(1).unwrap(),
            Some((id1, b"blk-1".to_vec()))
        );
    }

    #[test]
    fn crash_recovery_torn_tail_missing_index_orphan_rotation_and_corrupt_tail() {
        let cfg = SpringShipCatalogConfig {
            stride: 0,
            sync_on_append: false,
            ..Default::default()
        };

        // Case A: Torn tail bytes appended to `.log` + partial 5-byte torn `.index` entry ->
        // O(1) recovery via `index.last()`.
        let tmp_a = tempfile::tempdir().expect("tempdir");
        let clean_log_len;
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp_a.path(),
                SpringShipStream::TraceHistory,
                cfg.clone(),
            )
            .expect("open_rw");
            for bn in 1u32..=10 {
                cat.append(bn, fake_block_id(bn, 0x12), format!("rec-{bn}").as_bytes())
                    .expect("append");
            }
            clean_log_len = cat.stats().log_bytes;
        }
        let log_path = tmp_a.path().join("trace_history.log");
        let idx_path = tmp_a.path().join("trace_history.index");
        let clean_idx_bytes = fs::read(&idx_path).expect("read clean idx");

        // Append torn bytes to both `.log` (37 bytes) and `.index` (5 partial bytes).
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(&[0xDE; 37]).unwrap();
            let mut idx_f = OpenOptions::new().append(true).open(&idx_path).unwrap();
            idx_f.write_all(&[0xAD; 5]).unwrap();
        }

        // RO open on torn tail must fail fast without modifying disk.
        assert!(matches!(
            SpringShipCatalog::open_ro(tmp_a.path(), SpringShipStream::TraceHistory, cfg.clone()),
            Err(SpringShipError::Corrupt(_))
        ));

        // RW open auto-truncates the 37 torn log bytes + 5 partial index bytes in O(1).
        {
            let cat = SpringShipCatalog::open_rw(
                tmp_a.path(),
                SpringShipStream::TraceHistory,
                cfg.clone(),
            )
            .expect("recover torn tail");
            assert_eq!(cat.stats().truncated_tail_bytes, 37);
            assert_eq!(cat.stats().log_bytes, clean_log_len);
            assert_eq!(cat.block_range(), (1, 11));
            assert_eq!(
                cat.get_entry(10).unwrap(),
                Some((fake_block_id(10, 0x12), b"rec-10".to_vec()))
            );
        }

        // Case B: Bit-flip inside block 10's zlib payload (corrupt Adler-32, same file length) ->
        // O(1) tail Adler-32 check rejects block 10 and truncates cleanly to block 9!
        {
            let mut raw = fs::read(&log_path).unwrap();
            let flip_idx = raw.len() - SPRING_ENTRY_TRAILER_BYTES - 2; // inside zlib Adler-32
            raw[flip_idx] ^= 0xFF;
            fs::write(&log_path, &raw).unwrap();
        }
        {
            let cat = SpringShipCatalog::open_rw(
                tmp_a.path(),
                SpringShipStream::TraceHistory,
                cfg.clone(),
            )
            .expect("recover corrupt tail Adler-32");
            assert!(cat.stats().truncated_tail_bytes > 0);
            assert_eq!(cat.block_range(), (1, 10));
            assert_eq!(
                cat.get_entry(9).unwrap(),
                Some((fake_block_id(9, 0x12), b"rec-9".to_vec()))
            );
        }

        // Case C: Missing `.index` with clean `.log` -> exact backward-pointer rebuild.
        let tmp_c = tempfile::tempdir().expect("tempdir");
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp_c.path(),
                SpringShipStream::TraceHistory,
                cfg.clone(),
            )
            .expect("open_rw");
            for bn in 1u32..=10 {
                cat.append(bn, fake_block_id(bn, 0x12), format!("rec-{bn}").as_bytes())
                    .expect("append");
            }
        }
        let idx_c = tmp_c.path().join("trace_history.index");
        fs::remove_file(&idx_c).expect("delete index");
        {
            let cat = SpringShipCatalog::open_rw(
                tmp_c.path(),
                SpringShipStream::TraceHistory,
                cfg.clone(),
            )
            .expect("rebuild index");
            assert!(cat.stats().index_rebuilt);
            assert_eq!(cat.stats().truncated_tail_bytes, 0);
            assert_eq!(cat.block_range(), (1, 11));
            assert_eq!(fs::read(&idx_c).unwrap(), clean_idx_bytes);
        }

        // Case D: BOTH torn tail AND deleted `.index` -> forward header-skip recovery!
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(tmp_c.path().join("trace_history.log"))
                .unwrap();
            f.write_all(&[0xAB; 53]).unwrap();
            fs::remove_file(&idx_c).unwrap();
        }
        {
            let cat = SpringShipCatalog::open_rw(tmp_c.path(), SpringShipStream::TraceHistory, cfg)
                .expect("recover torn + missing idx");
            assert!(cat.stats().index_rebuilt);
            assert_eq!(cat.stats().truncated_tail_bytes, 53);
            assert_eq!(cat.block_range(), (1, 11));
            assert_eq!(
                cat.get_entry(10).unwrap(),
                Some((fake_block_id(10, 0x12), b"rec-10".to_vec()))
            );
        }

        // Case E: Mid-rotation crash (rotated `.log` present without `.index`, active `.log` empty
        // while stale active `.index` still sits in base dir).
        let tmp_e = tempfile::tempdir().expect("tempdir");
        let cfg_rot = SpringShipCatalogConfig {
            stride: 5,
            sync_on_append: false,
            ..Default::default()
        };
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp_e.path(),
                SpringShipStream::TraceHistory,
                cfg_rot.clone(),
            )
            .expect("open_rw");
            for bn in 1u32..=5 {
                cat.append(bn, fake_block_id(bn, 0x55), format!("r-{bn}").as_bytes())
                    .expect("append");
            }
        }
        let rot_idx = tmp_e
            .path()
            .join("retained")
            .join("trace_history-1-5.index");
        let active_idx = tmp_e.path().join("trace_history.index");
        // Move rotated index back to active index to simulate crash right between the 2 renames.
        fs::rename(&rot_idx, &active_idx).expect("simulate mid-rotation crash");
        assert!(!rot_idx.exists());
        assert_eq!(fs::metadata(&active_idx).unwrap().len(), 40);

        {
            let cat =
                SpringShipCatalog::open_rw(tmp_e.path(), SpringShipStream::TraceHistory, cfg_rot)
                    .expect("recover mid-rotation crash");
            assert!(cat.stats().index_rebuilt);
            assert!(rot_idx.exists(), "orphan rotated .log must rebuild .index");
            assert_eq!(
                fs::metadata(&active_idx).unwrap().len(),
                0,
                "stale active .index must be reset to 0"
            );
            assert_eq!(cat.block_range(), (1, 6));
            for bn in 1u32..=5 {
                assert_eq!(
                    cat.get_entry(bn).unwrap(),
                    Some((fake_block_id(bn, 0x55), format!("r-{bn}").into_bytes()))
                );
            }
        }
    }

    #[test]
    fn decompression_bomb_rejection_all_generations() {
        // 1. Leap 4+/Spring (`tag == 1`) declaring uncompressed_size > ceiling (rejected pre-inflate).
        let mut fake_huge_hdr = Vec::new();
        fake_huge_hdr.extend_from_slice(&SPRING_PAYLOAD_TAG_SPRING.to_le_bytes());
        fake_huge_hdr
            .extend_from_slice(&((MAX_SHIP_RECORD_PAYLOAD_BYTES as u64) + 1).to_le_bytes());
        fake_huge_hdr.extend_from_slice(&zlib_compress(b"tiny", 1));
        // PRR-061: valid but too large to materialize; it is streamed instead.
        assert!(matches!(
            decode_spring_payload(&fake_huge_hdr, 1),
            Err(SpringShipError::EntryTooLargeForInline { block_num: 1, .. })
        ));

        // 2. Leap 4+/Spring (`tag == 1`) forging small declared uncompressed_size (16B) while
        // zlib stream inflates to 4096 bytes (`Read::take(17)` catches immediately).
        let bomb_4k = zlib_compress(&vec![0u8; 4096], 9);
        let mut forged_small = Vec::new();
        forged_small.extend_from_slice(&SPRING_PAYLOAD_TAG_SPRING.to_le_bytes());
        forged_small.extend_from_slice(&16u64.to_le_bytes());
        forged_small.extend_from_slice(&bomb_4k);
        assert!(matches!(
            decode_spring_payload(&forged_small, 2),
            Err(SpringShipError::Corrupt(_))
        ));

        // 3. Leap 4+/Spring (`tag == 1`) forging larger declared uncompressed_size than actual output.
        let mut forged_large = Vec::new();
        forged_large.extend_from_slice(&SPRING_PAYLOAD_TAG_SPRING.to_le_bytes());
        forged_large.extend_from_slice(&8192u64.to_le_bytes());
        forged_large.extend_from_slice(&bomb_4k);
        assert!(matches!(
            decode_spring_payload(&forged_large, 3),
            Err(SpringShipError::Corrupt(_))
        ));

        // 4. Leap 3 (`tag == 0`) & EOSIO 2.0 (`tag > 1`) bombs caught by bounded limit.
        let mut leap3_bomb = Vec::new();
        leap3_bomb.extend_from_slice(&SPRING_PAYLOAD_TAG_LEAP3.to_le_bytes());
        leap3_bomb.extend_from_slice(&bomb_4k);
        assert!(matches!(
            decode_spring_payload_with_limit(&leap3_bomb, 4, 1024),
            Err(SpringShipError::EntryTooLargeForInline { limit: 1024, .. })
        ));

        let mut eosio2_bomb = Vec::new();
        eosio2_bomb.extend_from_slice(&(bomb_4k.len() as u32).to_le_bytes());
        eosio2_bomb.extend_from_slice(&bomb_4k);
        assert!(matches!(
            decode_spring_payload_with_limit(&eosio2_bomb, 5, 1024),
            Err(SpringShipError::EntryTooLargeForInline { limit: 1024, .. })
        ));

        // 5. Real end-to-end > 256 MiB zlib bomb (streams 256 MiB + 4 KiB zeros into ~260 KiB
        // compressed payload with `tag == 0` Leap 3 framing) written to disk and rejected cleanly!
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        let zero_chunk = [0u8; 64 * 1024];
        let total_chunks = (MAX_SHIP_RECORD_PAYLOAD_BYTES / zero_chunk.len()) + 1;
        for _ in 0..total_chunks {
            encoder.write_all(&zero_chunk).expect("write bomb chunk");
        }
        let real_bomb_zlib = encoder.finish().expect("finish bomb");
        assert!(
            real_bomb_zlib.len() < 2 * 1024 * 1024,
            "compressed 256MiB+ bomb should be small on disk"
        );

        let mut leap3_real_bomb = Vec::with_capacity(4 + real_bomb_zlib.len());
        leap3_real_bomb.extend_from_slice(&SPRING_PAYLOAD_TAG_LEAP3.to_le_bytes());
        leap3_real_bomb.extend_from_slice(&real_bomb_zlib);

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut log_buf = Vec::new();
        let off0 = push_raw_spring_entry(
            &mut log_buf,
            ship_magic(SHIP_MAGIC_VERSION, 0),
            fake_block_id(1, 0x01),
            &encode_spring_payload(b"good-block-1", 1).unwrap(),
        );
        let off1 = push_raw_spring_entry(
            &mut log_buf,
            ship_magic(SHIP_MAGIC_VERSION, 0),
            fake_block_id(2, 0x02),
            &leap3_real_bomb,
        );
        let off2 = push_raw_spring_entry(
            &mut log_buf,
            ship_magic(SHIP_MAGIC_VERSION, 0),
            fake_block_id(3, 0x03),
            &encode_spring_payload(b"good-block-3", 1).unwrap(),
        );
        fs::write(tmp.path().join("trace_history.log"), &log_buf).expect("write bomb log");
        fs::write(
            tmp.path().join("trace_history.index"),
            encode_index(&[off0, off1, off2]),
        )
        .expect("write bomb idx");

        // O(1) open validates only tail (block 3), then reading block 2 rejects the >256 MiB bomb!
        let cat = SpringShipCatalog::open_ro(
            tmp.path(),
            SpringShipStream::TraceHistory,
            SpringShipCatalogConfig::default(),
        )
        .expect("open_ro");
        assert_eq!(
            cat.get_entry(1).unwrap(),
            Some((fake_block_id(1, 0x01), b"good-block-1".to_vec()))
        );
        // Never materialized inline (PRR-061: it would be streamed, as Spring does).
        assert!(matches!(
            cat.get_entry(2),
            Err(SpringShipError::EntryTooLargeForInline { block_num: 2, .. })
        ));
        assert_eq!(
            cat.get_entry(3).unwrap(),
            Some((fake_block_id(3, 0x03), b"good-block-3".to_vec()))
        );
    }

    #[test]
    fn directory_lock_prevents_concurrent_writers_allows_ro() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // RO open on non-existent / empty directory does not create `.antelope.lock`.
        let ro_empty = SpringShipStore::open_ro(tmp.path(), SpringShipStoreConfig::default())
            .expect("open_ro empty");
        assert!(!tmp.path().join(LOCK_FILENAME).exists());
        drop(ro_empty);

        // First RW writer acquires `.antelope.lock`.
        let store1 = SpringShipStore::open_rw(tmp.path(), SpringShipStoreConfig::default())
            .expect("first open_rw");
        assert!(tmp.path().join(LOCK_FILENAME).exists());

        // Second RW writer on same directory is rejected immediately with `Locked`.
        let err = SpringShipStore::open_rw(tmp.path(), SpringShipStoreConfig::default())
            .expect_err("second open_rw must fail");
        assert!(matches!(err, SpringShipError::Locked(_)));

        // Standalone catalog RW open in same directory is also blocked by `.antelope.lock`.
        let cat_err = SpringShipCatalog::open_rw(
            tmp.path(),
            SpringShipStream::TraceHistory,
            SpringShipCatalogConfig::default(),
        )
        .expect_err("concurrent catalog open_rw must fail");
        assert!(matches!(cat_err, SpringShipError::Locked(_)));

        // RO open succeeds concurrently.
        let _ro = SpringShipStore::open_ro(tmp.path(), SpringShipStoreConfig::default())
            .expect("concurrent open_ro allowed");

        // Dropping first writer releases OS lock so another RW open succeeds.
        drop(store1);
        let _store2 = SpringShipStore::open_rw(tmp.path(), SpringShipStoreConfig::default())
            .expect("open_rw after release");
    }

    #[test]
    fn spring_ship_store_three_catalogs_selective_mask_savanna_activation_and_fork_rewind() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride: 5,
                sync_on_append: false,
                ..Default::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        };

        {
            let mut store = SpringShipStore::open_rw(tmp.path(), cfg.clone()).expect("open_rw");

            // Blocks 1..=7 pre-Savanna (no finality_data); blocks 8..=12 Savanna (with finality_data).
            for bn in 1u32..=12 {
                let rec = make_ship_record(bn, 0x11, bn >= 8);
                let lib = BlockPosition {
                    block_num: bn.saturating_sub(2),
                    block_id: if bn > 2 {
                        fake_block_id(bn - 2, 0x11)
                    } else {
                        Checksum256::default()
                    },
                };
                store.append_with_lib(&rec, lib).expect("append");
            }

            assert_eq!(store.trace_block_range(), (1, 13));
            assert_eq!(store.delta_block_range(), (1, 13));
            assert_eq!(store.finality_data_block_range(), (8, 13));
            assert_eq!(store.begin_block(), 1);
            assert_eq!(store.end_block(), 13);
            assert_eq!(
                store.head(),
                BlockPosition {
                    block_num: 12,
                    block_id: fake_block_id(12, 0x11),
                }
            );

            // Spring does NOT store signed_block (`raw_block` is always `None`).
            let b5 = store.get_block(5).unwrap().expect("block 5");
            assert_eq!(b5.raw_block, None);
            assert_eq!(b5.prev_block_id, Some(fake_block_id(4, 0x11)));
            assert_eq!(b5.traces, Some(b"traces-payload-5-17".to_vec()));
            assert_eq!(b5.deltas, Some(b"deltas-payload-5-17".to_vec()));
            assert_eq!(b5.finality_data, None);

            let b10 = store.get_block(10).unwrap().expect("block 10");
            assert_eq!(b10.raw_block, None);
            assert_eq!(b10.finality_data, Some(b"finality-payload-10-17".to_vec()));

            // Selective stream mask: TRACES only returns traces (deltas/finality None).
            let b10_traces = store
                .get_block_streams(10, SpringStreamMask::TRACES)
                .unwrap()
                .expect("block 10 traces");
            assert_eq!(b10_traces.traces, Some(b"traces-payload-10-17".to_vec()));
            assert_eq!(b10_traces.deltas, None);
            assert_eq!(b10_traces.finality_data, None);

            // Empty mask returns metadata only without touching payloads.
            let b10_meta = store
                .get_block_streams(10, SpringStreamMask::NONE)
                .unwrap()
                .expect("block 10 meta");
            assert_eq!(b10_meta.block_id, fake_block_id(10, 0x11));
            assert_eq!(b10_meta.traces, None);
            assert_eq!(b10_meta.deltas, None);
            assert_eq!(b10_meta.finality_data, None);

            // Strict validation BEFORE truncation: invalid records must NOT mutate store!
            let bad_bn0 = ShipBlockRecord {
                block_num: 0,
                block_id: Checksum256::default(),
                prev_block_id: None,
                raw_block: None,
                traces: Some(b"bad".to_vec()),
                deltas: None,
                finality_data: None,
            };
            assert!(
                store
                    .replace_or_append_with_lib(&bad_bn0, BlockPosition::default())
                    .is_err()
            );

            let bad_id = ShipBlockRecord {
                block_num: 10,
                block_id: fake_block_id(99, 0x11), // block_id[0..4] != 10
                prev_block_id: None,
                raw_block: None,
                traces: Some(b"bad".to_vec()),
                deltas: None,
                finality_data: None,
            };
            assert!(matches!(
                store.replace_or_append_with_lib(&bad_id, BlockPosition::default()),
                Err(SpringShipError::BlockIdMismatch { .. })
            ));

            let bad_gap = make_ship_record(20, 0x11, true);
            assert!(matches!(
                store.replace_or_append_with_lib(&bad_gap, BlockPosition::default()),
                Err(SpringShipError::NonContiguous { .. })
            ));
            assert_eq!(store.end_block(), 13, "failed validation must not mutate");

            // Fork rewind back to block 6 (crosses stride boundary 10 AND drops Savanna finality
            // catalog completely back to empty!).
            let fork_b6 = make_ship_record(6, 0x22, false);
            assert!(
                store
                    .replace_or_append_with_lib(&fork_b6, BlockPosition::default())
                    .expect("fork rewind to 6")
            );
            assert_eq!(store.trace_block_range(), (1, 7));
            assert_eq!(store.delta_block_range(), (1, 7));
            assert_eq!(store.finality_data_block_range(), (0, 0));
            assert_eq!(store.head().block_num, 6);
            assert_eq!(store.head().block_id, fake_block_id(6, 0x22));
        }

        // Verify selective mask genuinely skips corrupt/unselected catalog payloads:
        // corrupt block 3 in `retained/chain_state_history-1-5.log` while reading ONLY `TRACES`!
        {
            let sealed_delta = tmp
                .path()
                .join("retained")
                .join("chain_state_history-1-5.log");
            let mut raw = fs::read(&sealed_delta).unwrap();
            // Flip a byte inside block 3's payload (in the middle of sealed segment `1-5`)
            // so O(1) open passes and `DELTAS` read fails, while `TRACES`-only read succeeds!
            let idx = fs::read(
                tmp.path()
                    .join("retained")
                    .join("chain_state_history-1-5.index"),
            )
            .unwrap();
            let off3 = u64::from_le_bytes(idx[16..24].try_into().unwrap()) as usize;
            raw[off3 + SPRING_LOG_HEADER_BYTES + 14] ^= 0xFF;
            fs::write(&sealed_delta, &raw).unwrap();

            let ro = SpringShipStore::open_ro(tmp.path(), cfg).expect("open_ro");
            let t3 = ro
                .get_block_streams(3, SpringStreamMask::TRACES)
                .expect("TRACES-only read must never touch chain_state_history payload")
                .expect("block 3");
            assert_eq!(t3.traces, Some(b"traces-payload-3-17".to_vec()));
            assert_eq!(t3.deltas, None);

            assert!(
                ro.get_block_streams(3, SpringStreamMask::DELTAS).is_err(),
                "reading corrupted DELTAS must detect zlib corruption"
            );
        }
    }

    #[test]
    fn segment_filename_parser_ro_autodiscovery_and_cross_catalog_id_mismatch() {
        // Strict filename parser checks.
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history-1-1000000.log", "log"),
            Some((1, 1_000_000))
        );
        assert_eq!(
            parse_segment_filename(
                "finality_data_history",
                "finality_data_history-400000001-401000000.index",
                "index"
            ),
            Some((400_000_001, 401_000_000))
        );
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history-0-10.log", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history-11-10.log", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history-1-10.index", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history.log", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("trace_history", "trace_history-+1-10.log", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("chain_state_history", "trace_history-1-10.log", "log"),
            None
        );

        // RO auto-discovery when only `trace_history` exists on disk.
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp.path(),
                SpringShipStream::TraceHistory,
                SpringShipCatalogConfig {
                    stride: 0,
                    ..Default::default()
                },
            )
            .expect("open_rw");
            cat.append(1, fake_block_id(1, 0xAA), b"trace-only")
                .expect("append");
        }
        fs::remove_file(tmp.path().join(LOCK_FILENAME)).expect("remove lock");

        let mut ro_store = SpringShipStore::open_ro(tmp.path(), SpringShipStoreConfig::default())
            .expect("open_ro");
        assert!(!tmp.path().join(LOCK_FILENAME).exists());
        assert!(ro_store.catalog(SpringShipStream::TraceHistory).is_some());
        assert!(
            ro_store
                .catalog(SpringShipStream::ChainStateHistory)
                .is_none()
        );
        assert!(
            ro_store
                .catalog(SpringShipStream::FinalityDataHistory)
                .is_none()
        );
        let rec = ro_store.get_block(1).unwrap().expect("block 1");
        assert_eq!(rec.traces, Some(b"trace-only".to_vec()));
        assert_eq!(rec.deltas, None);
        assert_eq!(rec.finality_data, None);
        assert!(matches!(
            ro_store.truncate_from(1),
            Err(SpringShipError::ReadOnly(_))
        ));

        // Cross-catalog block_id mismatch detection when two catalogs disagree on block 1.
        {
            let mut delta_cat = SpringShipCatalog::open_rw(
                tmp.path(),
                SpringShipStream::ChainStateHistory,
                SpringShipCatalogConfig {
                    stride: 0,
                    ..Default::default()
                },
            )
            .expect("open_rw delta");
            delta_cat
                .append(1, fake_block_id(1, 0xBB), b"mismatched-fork-delta")
                .expect("append");
        }
        let ro_mismatch = SpringShipStore::open_ro(tmp.path(), SpringShipStoreConfig::default())
            .expect("open_ro mismatch");
        assert!(matches!(
            ro_mismatch.get_block(1),
            Err(SpringShipError::BlockIdMismatch { block_num: 1, .. })
        ));
    }

    #[test]
    fn retain_blocks_evicts_expired_sealed_segments_and_resolves_prev_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride: 5,
                retain_blocks: Some(7),
                sync_on_append: false,
                ..Default::default()
            },
            store_traces: true,
            store_deltas: false,
            store_finality_data: false,
        };

        let mut store = SpringShipStore::open_rw(tmp.path(), cfg).expect("open_rw");
        for bn in 1u32..=14 {
            let rec = make_ship_record(bn, 0x66, false);
            store
                .append_with_lib(&rec, BlockPosition::default())
                .expect("append");
        }
        // Last = 14, retain_blocks = 7 -> visible begin = 8, end = 15.
        // Sealed segment `1-5` has end 5 < 8 -> evicted in O(1)!
        // Sealed segment `6-10` is retained because 10 >= 8.
        assert_eq!(store.begin_block(), 8);
        assert_eq!(store.end_block(), 15);
        assert!(
            !tmp.path()
                .join("retained")
                .join("trace_history-1-5.log")
                .exists()
        );
        assert!(
            tmp.path()
                .join("retained")
                .join("trace_history-6-10.log")
                .exists()
        );

        // Block 7 is hidden by `retain_blocks`, yet still physically in `6-10`, so
        // `get_block(8)` resolves `prev_block_id = id(7)` for SHiP `have_positions`!
        assert_eq!(store.get_block(7).unwrap(), None);
        let b8 = store.get_block(8).unwrap().expect("block 8");
        assert_eq!(b8.prev_block_id, Some(fake_block_id(7, 0x66)));

        // ShipStoreError conversion works cleanly.
        let converted: ShipStoreError = SpringShipError::ReadOnly("ro").into();
        assert!(matches!(converted, ShipStoreError::Io(_)));
    }

    /// Writes a valid pruned sealed segment `<retained_dir>/<stream>-<keep_start>-<end>.log/.index`
    /// synthesized from `[1..=end]` pruned down to `[keep_start..=end]`.
    fn write_pruned_sealed_segment(
        retained_dir: &Path,
        stream: SpringShipStream,
        keep_start: u32,
        end: u32,
        salt: u8,
        prefix_label: &str,
    ) {
        fs::create_dir_all(retained_dir).expect("create retained_dir");
        let normal_magic = ship_magic(SHIP_MAGIC_VERSION, 0);
        let pruned_magic = ship_magic(SHIP_MAGIC_VERSION, SHIP_FEATURE_PRUNED_LOG);

        let mut log_buf = Vec::new();
        let mut offsets = Vec::new();
        for bn in 1u32..=end {
            let id = fake_block_id(bn, salt);
            let payload = format!("{prefix_label}-{bn}-{salt}").into_bytes();
            let framed = encode_spring_payload(&payload, 1).expect("encode");
            offsets.push(push_raw_spring_entry(
                &mut log_buf,
                normal_magic,
                id,
                &framed,
            ));
        }

        let keep_idx = (keep_start - 1) as usize;
        let first_retained_off = offsets[keep_idx] as usize;
        log_buf[0..8].copy_from_slice(&pruned_magic.to_le_bytes());
        if first_retained_off > SPRING_LOG_HEADER_BYTES {
            log_buf[SPRING_LOG_HEADER_BYTES..first_retained_off].fill(0);
        }
        let num_blocks = end - keep_start + 1;
        log_buf.extend_from_slice(&num_blocks.to_le_bytes());

        let log_path = retained_dir.join(format_segment_filename(
            stream.name(),
            keep_start,
            end,
            "log",
        ));
        let idx_path = retained_dir.join(format_segment_filename(
            stream.name(),
            keep_start,
            end,
            "index",
        ));
        fs::write(&log_path, &log_buf).expect("write pruned sealed log");
        fs::write(&idx_path, encode_index(&offsets[keep_idx..])).expect("write pruned sealed idx");
    }

    #[test]
    fn failed_rewind_into_pruned_sealed_segment_leaves_catalog_and_store_untouched() {
        // 1. Single-catalog atomicity: pruned sealed `6-10`, normal sealed `11-15`, active `16-17`.
        let tmp_cat = tempfile::tempdir().expect("tempdir");
        let retained_cat = tmp_cat.path().join("retained");
        write_pruned_sealed_segment(
            &retained_cat,
            SpringShipStream::TraceHistory,
            6,
            10,
            0x21,
            "traces-payload",
        );

        let cat_cfg = SpringShipCatalogConfig {
            stride: 5,
            sync_on_append: false,
            ..Default::default()
        };
        {
            let mut cat = SpringShipCatalog::open_rw(
                tmp_cat.path(),
                SpringShipStream::TraceHistory,
                cat_cfg.clone(),
            )
            .expect("open_rw over pruned sealed segment");
            assert_eq!(cat.sealed_segments().len(), 1);
            assert!(cat.sealed_segments()[0].is_pruned);

            for bn in 11u32..=17 {
                cat.append(
                    bn,
                    fake_block_id(bn, 0x21),
                    format!("traces-payload-{bn}-33").as_bytes(),
                )
                .expect("append");
            }
            assert_eq!(cat.sealed_segments().len(), 2); // pruned `6-10`, normal `11-15`
            assert_eq!(cat.block_range(), (6, 18));

            // Rewinds targeting blocks inside pruned `6-10` (7..=10) MUST fail upfront with
            // ReadOnly and leave active (`16-17`), normal sealed (`11-15`), and pruned sealed
            // (`6-10`) 100% untouched on disk and in memory!
            for bad_from in [7u32, 8, 10] {
                assert!(matches!(
                    cat.truncate_from(bad_from),
                    Err(SpringShipError::ReadOnly(_))
                ));
            }
            assert!(matches!(
                cat.replace_or_append(9, fake_block_id(9, 0x99), b"fork", false),
                Err(SpringShipError::ReadOnly(_))
            ));

            assert_eq!(cat.block_range(), (6, 18));
            assert_eq!(cat.sealed_segments().len(), 2);
            assert!(cat.sealed_segments()[0].is_pruned);
            assert_eq!(
                (
                    cat.sealed_segments()[0].start_block,
                    cat.sealed_segments()[0].end_block
                ),
                (6, 10)
            );
            assert_eq!(
                (
                    cat.sealed_segments()[1].start_block,
                    cat.sealed_segments()[1].end_block
                ),
                (11, 15)
            );
            assert!(retained_cat.join("trace_history-6-10.log").exists());
            assert!(retained_cat.join("trace_history-11-15.log").exists());
            assert!(
                fs::metadata(tmp_cat.path().join("trace_history.log"))
                    .unwrap()
                    .len()
                    > 0
            );
            for bn in 6u32..=17 {
                assert_eq!(
                    cat.get_entry(bn).unwrap(),
                    Some((
                        fake_block_id(bn, 0x21),
                        format!("traces-payload-{bn}-33").into_bytes()
                    ))
                );
            }
        }
        // Fresh reopen confirms disk state is completely intact as well.
        {
            let mut reopened =
                SpringShipCatalog::open_rw(tmp_cat.path(), SpringShipStream::TraceHistory, cat_cfg)
                    .expect("reopen untouched catalog");
            assert_eq!(reopened.block_range(), (6, 18));
            assert_eq!(reopened.sealed_segments().len(), 2);

            // Rewind to exact boundary right AFTER pruned `6-10` (`from = 11`) succeeds cleanly
            // without touching pruned `6-10`.
            assert_eq!(reopened.truncate_from(11).expect("truncate at 11"), 7);
            assert_eq!(reopened.block_range(), (6, 11));
            assert_eq!(reopened.sealed_segments().len(), 1);
            assert!(reopened.sealed_segments()[0].is_pruned);
        }

        // 2. Multi-catalog `SpringShipStore` atomicity: `traces` and `deltas` have normal
        // segments, while the LAST catalog (`finality`) has pruned sealed `6-10`.
        // Rewinding to block 8 MUST fail upfront BEFORE mutating `traces` or `deltas`!
        let tmp_store = tempfile::tempdir().expect("tempdir");
        let retained_store = tmp_store.path().join("retained");
        let store_cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride: 5,
                sync_on_append: false,
                ..Default::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        };

        // Seed normal `traces` & `deltas` blocks `6..=10` (rotated to `6-10`), then plant
        // pruned `finality_data_history-6-10` in `retained/`.
        {
            let mut store = SpringShipStore::open_rw(tmp_store.path(), store_cfg.clone())
                .expect("open_rw seed");
            for bn in 6u32..=10 {
                let rec = make_ship_record(bn, 0x33, false);
                store
                    .append_with_lib(&rec, BlockPosition::default())
                    .expect("append seed");
            }
        }
        write_pruned_sealed_segment(
            &retained_store,
            SpringShipStream::FinalityDataHistory,
            6,
            10,
            0x33,
            "finality-payload",
        );

        {
            let mut store = SpringShipStore::open_rw(tmp_store.path(), store_cfg.clone())
                .expect("open_rw with pruned finality");
            for bn in 11u32..=17 {
                let rec = make_ship_record(bn, 0x33, true);
                store
                    .append_with_lib(&rec, BlockPosition::default())
                    .expect("append 11..=17");
            }
            assert_eq!(store.trace_block_range(), (6, 18));
            assert_eq!(store.delta_block_range(), (6, 18));
            assert_eq!(store.finality_data_block_range(), (6, 18));

            // Both `truncate_from(8)` and `replace_or_append_with_lib` at block 8 MUST fail
            // atomically before mutating `traces`, `deltas`, OR `finality`!
            assert!(matches!(
                store.truncate_from(8),
                Err(SpringShipError::ReadOnly(_))
            ));
            let fork_b8 = make_ship_record(8, 0x44, true);
            assert!(matches!(
                store.replace_or_append_with_lib(&fork_b8, BlockPosition::default()),
                Err(SpringShipError::ReadOnly(_))
            ));

            // Verify ALL 3 catalogs remain completely intact in memory and on disk!
            assert_eq!(store.trace_block_range(), (6, 18));
            assert_eq!(store.delta_block_range(), (6, 18));
            assert_eq!(store.finality_data_block_range(), (6, 18));
            assert_eq!(store.head().block_num, 17);
            assert_eq!(store.head().block_id, fake_block_id(17, 0x33));
            for stream in [
                SpringShipStream::TraceHistory,
                SpringShipStream::ChainStateHistory,
                SpringShipStream::FinalityDataHistory,
            ] {
                let cat = store.catalog(stream).expect("catalog open");
                assert_eq!(cat.sealed_segments().len(), 2);
                assert!(
                    retained_store
                        .join(format!("{}-6-10.log", stream.name()))
                        .exists()
                );
                assert!(
                    retained_store
                        .join(format!("{}-11-15.log", stream.name()))
                        .exists()
                );
                assert!(
                    fs::metadata(tmp_store.path().join(stream.active_log_filename()))
                        .unwrap()
                        .len()
                        > 0
                );
            }
            for bn in 6u32..=17 {
                let rec = store.get_block(bn).unwrap().expect("block intact");
                assert_eq!(rec.block_id, fake_block_id(bn, 0x33));
                assert_eq!(
                    rec.traces,
                    Some(format!("traces-payload-{bn}-51").into_bytes())
                );
                assert_eq!(
                    rec.deltas,
                    Some(format!("deltas-payload-{bn}-51").into_bytes())
                );
                assert_eq!(
                    rec.finality_data,
                    Some(format!("finality-payload-{bn}-51").into_bytes())
                );
            }
        }

        // Reopen fresh from disk to confirm zero on-disk desync across all 3 catalogs.
        let reopened = SpringShipStore::open_ro(tmp_store.path(), store_cfg)
            .expect("reopen untouched 3-catalog store");
        assert_eq!(reopened.trace_block_range(), (6, 18));
        assert_eq!(reopened.delta_block_range(), (6, 18));
        assert_eq!(reopened.finality_data_block_range(), (6, 18));
        assert_eq!(reopened.head().block_num, 17);
    }
}

#[cfg(test)]
mod tail_recovery_tests {
    use super::*;
    use crate::tail_recovery::{TORN_TAIL_BACKUP_INFIX, TORN_TAIL_WINDOW_BYTES};

    const STREAM: SpringShipStream = SpringShipStream::TraceHistory;
    const ENTRIES: u32 = 100;
    /// Incompressible payload per entry (stored zlib blocks), so 100 entries span ~6.4 MiB.
    const PAYLOAD: usize = 64 * 1024;

    fn block_id(bn: u32) -> Checksum256 {
        let mut bytes = [0x3C; 32];
        bytes[0..4].copy_from_slice(&bn.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn payload(bn: u32) -> Vec<u8> {
        let mut state = 0xD1B5_4A32_D192_ED03u64 ^ u64::from(bn);
        (0..PAYLOAD)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    fn cfg(tail_recovery: TailRecoveryMode) -> SpringShipCatalogConfig {
        SpringShipCatalogConfig {
            stride: 0,
            compression_level: 0,
            sync_on_append: false,
            tail_recovery,
            ..SpringShipCatalogConfig::default()
        }
    }

    /// Writes [`ENTRIES`] entries and returns each entry's start offset from the index.
    fn write_catalog(dir: &Path) -> Vec<u64> {
        let mut cat =
            SpringShipCatalog::open_rw(dir, STREAM, cfg(TailRecoveryMode::Bounded)).unwrap();
        for bn in 1..=ENTRIES {
            cat.append(bn, block_id(bn), &payload(bn)).unwrap();
        }
        drop(cat);
        fs::read(dir.join(STREAM.active_index_filename()))
            .unwrap()
            .as_chunks::<SPRING_INDEX_ENTRY_BYTES>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect()
    }

    fn append_garbage(path: &Path, len: usize) {
        let mut f = OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(&vec![0xA7; len]).unwrap();
    }

    /// Overwrites the trailing start-offset pointer of the entry that ends at `entry_end`.
    fn corrupt_trailer_before(path: &Path, entry_end: u64) {
        let mut raw = fs::read(path).unwrap();
        let at = usize::try_from(entry_end).unwrap() - SPRING_ENTRY_TRAILER_BYTES;
        raw[at] ^= 0x55;
        fs::write(path, raw).unwrap();
    }

    fn backups(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.contains(TORN_TAIL_BACKUP_INFIX))
            })
            .count()
    }

    fn assert_refused(dir: &Path, log_path: &Path) {
        let before = fs::read(log_path).unwrap();
        let err = SpringShipCatalog::open_rw(dir, STREAM, cfg(TailRecoveryMode::Bounded))
            .expect_err("mid-file corruption must fail closed");
        let msg = err.to_string();
        assert!(matches!(err, SpringShipError::Corrupt(_)), "{msg}");
        assert!(msg.contains("refusing to truncate"), "{msg}");
        assert!(msg.contains("ship repair"), "{msg}");
        assert_eq!(
            fs::read(log_path).unwrap(),
            before,
            "log must stay untouched"
        );
        assert_eq!(backups(dir), 0);
    }

    #[test]
    fn spring_catalog_mid_file_corruption_fails_closed_forward_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let offsets = write_catalog(tmp.path());
        let log_path = tmp.path().join(STREAM.active_log_filename());
        // Entry 20's trailer pointer is damaged, the tail is torn, and the index is gone.
        corrupt_trailer_before(&log_path, offsets[20]);
        append_garbage(&log_path, 37);
        fs::remove_file(tmp.path().join(STREAM.active_index_filename())).unwrap();
        assert!(fs::metadata(&log_path).unwrap().len() - offsets[20] > TORN_TAIL_WINDOW_BYTES);

        assert_refused(tmp.path(), &log_path);

        // The explicit repair mode truncates at the first unreadable entry.
        let cat = SpringShipCatalog::open_rw(tmp.path(), STREAM, cfg(TailRecoveryMode::Repair))
            .expect("repair mode truncates");
        assert_eq!(cat.block_range(), (1, 20));
        assert_eq!(cat.stats().log_bytes, offsets[19]);
    }

    #[test]
    fn spring_catalog_mid_file_corruption_fails_closed_index_anchored() {
        let tmp = tempfile::tempdir().unwrap();
        let offsets = write_catalog(tmp.path());
        let log_path = tmp.path().join(STREAM.active_log_filename());
        let index_path = tmp.path().join(STREAM.active_index_filename());
        // A lagging index (10 slots) plus a torn tail and a damaged entry 25.
        corrupt_trailer_before(&log_path, offsets[25]);
        append_garbage(&log_path, 37);
        assert!(fs::metadata(&log_path).unwrap().len() - offsets[25] > TORN_TAIL_WINDOW_BYTES);
        OpenOptions::new()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_len(10 * SPRING_INDEX_ENTRY_BYTES as u64)
            .unwrap();

        assert_refused(tmp.path(), &log_path);
    }

    #[test]
    fn spring_catalog_lagging_index_with_torn_tail_keeps_history() {
        let tmp = tempfile::tempdir().unwrap();
        let offsets = write_catalog(tmp.path());
        let log_path = tmp.path().join(STREAM.active_log_filename());
        let index_path = tmp.path().join(STREAM.active_index_filename());
        let clean_len = fs::metadata(&log_path).unwrap().len();
        append_garbage(&log_path, 37);
        OpenOptions::new()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_len(10 * SPRING_INDEX_ENTRY_BYTES as u64)
            .unwrap();

        // The index-anchored cut would drop 90 good entries; the forward scan keeps them and
        // only the 37 torn bytes go (backed up).
        let cat = SpringShipCatalog::open_rw(tmp.path(), STREAM, cfg(TailRecoveryMode::Bounded))
            .expect("torn tail with lagging index recovers");
        assert_eq!(cat.block_range(), (1, ENTRIES + 1));
        assert_eq!(cat.stats().truncated_tail_bytes, 37);
        assert_eq!(cat.stats().log_bytes, clean_len);
        assert_eq!(backups(tmp.path()), 1);
        assert_eq!(
            cat.get_entry(ENTRIES).unwrap(),
            Some((block_id(ENTRIES), payload(ENTRIES)))
        );
        drop(cat);
        let rebuilt: Vec<u64> = fs::read(&index_path)
            .unwrap()
            .as_chunks::<SPRING_INDEX_ENTRY_BYTES>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        assert_eq!(rebuilt, offsets);
    }
}

/// PRR-082: catalogs at different tips (common tip reporting, open-time reconcile with a
/// floor, append rollback, and self-heal on replay).
#[cfg(test)]
mod prr082_catalog_tip_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn record(
        block_num: u32,
        salt: u8,
        traces: bool,
        deltas: bool,
        finality: bool,
    ) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num,
            block_id: id(block_num, salt),
            prev_block_id: (block_num > 1).then(|| id(block_num - 1, salt)),
            raw_block: None,
            traces: traces.then(|| format!("traces-{block_num}-{salt}").into_bytes()),
            deltas: deltas.then(|| format!("deltas-{block_num}-{salt}").into_bytes()),
            finality_data: finality.then(|| format!("finality-{block_num}-{salt}").into_bytes()),
        }
    }

    fn full(block_num: u32, salt: u8) -> ShipBlockRecord {
        record(block_num, salt, true, true, true)
    }

    fn lib() -> BlockPosition {
        BlockPosition::default()
    }

    fn cfg(stride: u32) -> SpringShipStoreConfig {
        SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride,
                sync_on_append: false,
                ..Default::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        }
    }

    /// Every catalog holds `1..=common`; traces alone also holds `common+1..=traces_tip`.
    fn seed(dir: &Path, stride: u32, common: u32, traces_tip: u32) {
        let mut store = SpringShipStore::open_rw(dir, cfg(stride)).expect("open_rw");
        for bn in 1..=common {
            store
                .append_with_lib(&full(bn, 0x11), lib())
                .expect("append");
        }
        for bn in common + 1..=traces_tip {
            store
                .append_with_lib(&record(bn, 0x11, true, false, false), lib())
                .expect("append traces only");
        }
    }

    /// Relative path -> bytes for every catalog file (the lock file is excluded).
    fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).expect("read_dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if path.extension().is_some_and(|e| e == "log" || e == "index") {
                    let rel = path.strip_prefix(root).expect("prefix").to_path_buf();
                    out.insert(rel, fs::read(&path).expect("read"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    fn trace_files(tree: &BTreeMap<PathBuf, Vec<u8>>) -> BTreeMap<PathBuf, Vec<u8>> {
        tree.iter()
            .filter(|(p, _)| p.to_string_lossy().contains("trace_history"))
            .map(|(p, b)| (p.clone(), b.clone()))
            .collect()
    }

    fn tips(store: &SpringShipStore) -> [Option<u32>; 3] {
        store.catalog_tips().map(|(_, tip)| tip)
    }

    #[test]
    fn spring_store_reports_common_tip_after_partial_append() {
        let tmp = tempfile::tempdir().expect("tempdir");
        seed(tmp.path(), 0, 10, 11);
        for store in [
            SpringShipStore::open_ro(tmp.path(), cfg(0)).expect("open_ro"),
            SpringShipStore::open_rw(tmp.path(), cfg(0)).expect("open_rw"),
        ] {
            assert_eq!(tips(&store), [Some(11), Some(10), Some(10)]);
            assert_eq!(store.last_block_num(), Some(10), "common tip");
            assert_eq!(store.max_catalog_tip(), Some(11));
            assert_eq!(
                store.head(),
                BlockPosition {
                    block_num: 10,
                    block_id: id(10, 0x11),
                }
            );
            assert_eq!(store.end_block(), 11);
            // Per-stream ranges keep each catalog's own extent.
            assert_eq!(store.trace_block_range(), (1, 12));
            assert_eq!(store.delta_block_range(), (1, 11));
        }
    }

    #[test]
    fn spring_empty_enabled_catalog_does_not_hold_back_common_tip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(0)).expect("open_rw");
        for bn in 1..=5 {
            store
                .append_with_lib(&record(bn, 0x22, true, true, false), lib())
                .expect("append without finality");
        }
        assert_eq!(tips(&store), [Some(5), Some(5), None]);
        assert_eq!(store.last_block_num(), Some(5));
        assert_eq!(store.head().block_num, 5);
        let report = store.reconcile_catalog_tips(5).expect("reconcile");
        assert!(report.trimmed.is_empty());
    }

    #[test]
    fn spring_reconcile_truncates_ahead_catalogs_on_open() {
        // Stride 5 so the trim also un-rotates the sealed `6-10` traces segment.
        let tmp = tempfile::tempdir().expect("tempdir");
        seed(tmp.path(), 5, 8, 11);
        let reference = tempfile::tempdir().expect("reference tempdir");
        seed(reference.path(), 5, 8, 8);

        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(5)).expect("reopen");
        assert_eq!(tips(&store), [Some(11), Some(8), Some(8)]);
        let report = store.reconcile_catalog_tips(8).expect("reconcile");
        assert_eq!(report.common_tip, Some(8));
        assert_eq!(report.max_tip_before, Some(11));
        assert_eq!(
            report.trimmed,
            vec![SpringCatalogTrim {
                stream: SpringShipStream::TraceHistory,
                previous_tip: 11,
                removed_blocks: 3,
            }]
        );
        assert_eq!(tips(&store), [Some(8), Some(8), Some(8)]);
        assert_eq!(store.max_catalog_tip(), Some(8));
        assert_eq!(store.head().block_num, 8);
        drop(store);

        assert_eq!(
            trace_files(&tree(tmp.path())),
            trace_files(&tree(reference.path())),
            "trimmed traces catalog must equal one that only ever held 1..=8"
        );

        // A second reconcile is a no-op and the next block appends to every catalog.
        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(5)).expect("reopen again");
        assert!(
            store
                .reconcile_catalog_tips(8)
                .expect("noop")
                .trimmed
                .is_empty()
        );
        store
            .append_with_lib(&full(9, 0x11), lib())
            .expect("append 9");
        assert_eq!(tips(&store), [Some(9), Some(9), Some(9)]);
    }

    #[test]
    fn spring_reconcile_refuses_when_common_tip_below_floor() {
        let tmp = tempfile::tempdir().expect("tempdir");
        seed(tmp.path(), 5, 8, 11);
        let before = tree(tmp.path());

        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(5)).expect("reopen");
        let err = store
            .reconcile_catalog_tips(9)
            .expect_err("common tip 8 is below floor 9");
        match &err {
            SpringShipError::CatalogTipsBelowFloor {
                tips,
                common_tip,
                max_tip,
                floor,
            } => {
                assert_eq!((*common_tip, *max_tip, *floor), (8, 11, 9));
                assert!(tips.contains("trace_history=11"), "{tips}");
                assert!(tips.contains("chain_state_history=8"), "{tips}");
                assert!(tips.contains("finality_data_history=8"), "{tips}");
            }
            other => panic!("unexpected error {other:?}"),
        }
        let msg = ShipStoreError::from(err).to_string();
        assert!(
            msg.contains("trace_history=11") && msg.contains("#9"),
            "{msg}"
        );
        assert_eq!(tips(&store), [Some(11), Some(8), Some(8)]);
        drop(store);
        assert_eq!(
            tree(tmp.path()),
            before,
            "a refused reconcile must not touch any file"
        );
    }

    #[test]
    fn spring_append_rolls_back_partial_on_second_catalog_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        seed(tmp.path(), 0, 10, 10);
        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(0)).expect("open_rw");

        store.deltas.as_mut().expect("deltas").fail_append_at = Some(11);
        store
            .append_with_lib(&full(11, 0x11), lib())
            .expect_err("injected deltas failure");
        assert_eq!(
            tips(&store),
            [Some(10), Some(10), Some(10)],
            "traces must be rolled back to 10"
        );
        assert_eq!(store.head().block_num, 10);

        // Third catalog fails: both earlier catalogs are rolled back.
        store.finality.as_mut().expect("finality").fail_append_at = Some(11);
        store
            .append_with_lib(&full(11, 0x11), lib())
            .expect_err("injected finality failure");
        assert_eq!(tips(&store), [Some(10), Some(10), Some(10)]);

        // The retry appends cleanly everywhere.
        store
            .append_with_lib(&full(11, 0x11), lib())
            .expect("retry 11");
        assert_eq!(tips(&store), [Some(11), Some(11), Some(11)]);
        let rec = store.get_block(11).expect("read").expect("present");
        assert!(rec.traces.is_some() && rec.deltas.is_some() && rec.finality_data.is_some());
        drop(store);

        let reopened = SpringShipStore::open_ro(tmp.path(), cfg(0)).expect("open_ro");
        assert_eq!(tips(&reopened), [Some(11), Some(11), Some(11)]);
    }

    #[test]
    fn spring_append_failure_on_empty_first_catalog_rolls_back_to_empty() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(0)).expect("open_rw");
        store.deltas.as_mut().expect("deltas").fail_append_at = Some(1);
        store
            .append_with_lib(&full(1, 0x33), lib())
            .expect_err("injected deltas failure");
        assert_eq!(tips(&store), [None, None, None]);
        assert_eq!(store.last_block_num(), None);
        store
            .append_with_lib(&full(1, 0x33), lib())
            .expect("retry 1");
        assert_eq!(tips(&store), [Some(1), Some(1), Some(1)]);
    }

    #[test]
    fn spring_replay_of_partially_appended_block_self_heals() {
        let tmp = tempfile::tempdir().expect("tempdir");
        seed(tmp.path(), 0, 10, 11);
        let mut store = SpringShipStore::open_rw(tmp.path(), cfg(0)).expect("open_rw");

        // The lagging catalogs cannot skip block 11 (Spring "skips over block").
        let err = store
            .replace_or_append_with_lib(&full(12, 0x11), lib())
            .expect_err("block 12 skips block 11 on the lagging catalogs");
        assert!(
            matches!(err, SpringShipError::NonContiguous { .. }),
            "{err:?}"
        );
        assert_eq!(tips(&store), [Some(11), Some(10), Some(10)]);

        // Replaying block 11 (here on a different fork) rewinds the catalog that is ahead first.
        let rewound = store
            .replace_or_append_with_lib(&full(11, 0x44), lib())
            .expect("replay 11");
        assert!(rewound);
        assert_eq!(tips(&store), [Some(11), Some(11), Some(11)]);
        let rec = store.get_block(11).expect("read").expect("present");
        assert_eq!(rec.block_id, id(11, 0x44));
        assert_eq!(rec.traces.as_deref(), Some(&b"traces-11-68"[..]));
        assert_eq!(rec.deltas.as_deref(), Some(&b"deltas-11-68"[..]));
        assert_eq!(store.head().block_id, id(11, 0x44));
    }
}

/// PRR-061 (reader): entries above the inline limit, file-length-bounded headers, and
/// streaming reads of all three payload generations.
#[cfg(test)]
mod prr061_reader_tests {
    use super::*;

    const STREAM: SpringShipStream = SpringShipStream::ChainStateHistory;
    const SMALL_INLINE: usize = 64 * 1024;

    fn id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    /// Deterministic, poorly compressible bytes.
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn zlib(raw: &[u8], level: u32) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(level));
        enc.write_all(raw).expect("zlib write");
        enc.finish().expect("zlib finish")
    }

    fn tag1(raw: &[u8], level: u32) -> Vec<u8> {
        let mut framed = SPRING_PAYLOAD_TAG_SPRING.to_le_bytes().to_vec();
        framed.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        framed.extend_from_slice(&zlib(raw, level));
        framed
    }

    fn leap3(raw: &[u8]) -> Vec<u8> {
        let mut framed = SPRING_PAYLOAD_TAG_LEAP3.to_le_bytes().to_vec();
        framed.extend_from_slice(&zlib(raw, 6));
        framed
    }

    fn eosio2(raw: &[u8]) -> Vec<u8> {
        let z = zlib(raw, 6);
        let mut framed = (z.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&z);
        framed
    }

    /// Writes `<stream>.log` / `.index` holding `entries` (block 1 upward) in raw Spring format.
    fn write_log(dir: &Path, entries: &[Vec<u8>]) -> Vec<u64> {
        let mut log = Vec::new();
        let mut offsets = Vec::new();
        for (i, framed) in entries.iter().enumerate() {
            let bn = u32::try_from(i).expect("small") + 1;
            let start = log.len() as u64;
            let hdr = SpringLogHeader {
                magic: ship_magic(SHIP_MAGIC_VERSION, 0),
                block_id: id(bn, 0x61),
                payload_size: framed.len() as u64,
            };
            log.extend_from_slice(&hdr.encode());
            log.extend_from_slice(framed);
            log.extend_from_slice(&start.to_le_bytes());
            offsets.push(start);
        }
        fs::write(dir.join(STREAM.active_log_filename()), &log).expect("write log");
        let index: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
        fs::write(dir.join(STREAM.active_index_filename()), index).expect("write index");
        offsets
    }

    fn small_cfg() -> SpringShipCatalogConfig {
        SpringShipCatalogConfig {
            max_inline_payload_bytes: SMALL_INLINE,
            ..SpringShipCatalogConfig::default()
        }
    }

    fn read_all(reader: &mut dyn Read) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        reader.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn header_payload_size_is_bounded_by_the_log_not_a_fixed_ceiling() {
        // Spring's initial full-state entry is written with zlib `no_compression`, so its
        // payload_size is routinely far above 256 MiB. Only the file length bounds it.
        let big = 300 * 1024 * 1024u64;
        let hdr = SpringLogHeader {
            magic: ship_magic(SHIP_MAGIC_VERSION, 0),
            block_id: id(7, 0x01),
            payload_size: big,
        };
        assert_eq!(hdr.validate(true).expect("no fixed ceiling"), 7);
        let entry_end = 48 + big + 8;
        assert_eq!(hdr.validate_in_log(0, entry_end, true).expect("fits"), 7);
        assert!(matches!(
            hdr.validate_in_log(0, entry_end - 1, true),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            hdr.validate_in_log(4096, entry_end, false),
            Err(SpringShipError::Corrupt(_))
        ));
        // Overflow-checked: u64::MAX can never pass, at any offset.
        let huge = SpringLogHeader {
            payload_size: u64::MAX,
            ..hdr
        };
        assert!(huge.total_entry_bytes().is_none());
        assert!(matches!(
            huge.validate_in_log(0, u64::MAX, true),
            Err(SpringShipError::Corrupt(_))
        ));
        let near = SpringLogHeader {
            payload_size: u64::MAX - 100,
            ..hdr
        };
        assert!(matches!(
            near.validate_in_log(50, u64::MAX, true),
            Err(SpringShipError::Corrupt(_))
        ));
    }

    #[test]
    fn spring_catalog_opens_log_whose_entry0_exceeds_injected_inline_limit() {
        // A ~200 KiB entry 0 stored like Spring's initial entry (zlib level 0, `tag == 1`),
        // above a 64 KiB injected inline limit, followed by an ordinary block.
        let tmp = tempfile::tempdir().expect("tempdir");
        let initial = noise(200 * 1024, 1);
        let block2 = b"ordinary-block-2".to_vec();
        write_log(tmp.path(), &[tag1(&initial, 0), tag1(&block2, 1)]);

        for read_only in [true, false] {
            let cat = if read_only {
                SpringShipCatalog::open_ro(tmp.path(), STREAM, small_cfg())
            } else {
                SpringShipCatalog::open_rw(tmp.path(), STREAM, small_cfg())
            }
            .expect("a log starting with a large entry opens");
            assert_eq!(cat.block_range(), (1, 3));
            assert_eq!(cat.get_block_id(1).unwrap(), Some(id(1, 0x61)));
            assert!(matches!(
                cat.get_entry(1),
                Err(SpringShipError::EntryTooLargeForInline { block_num: 1, .. })
            ));
            let (len, mut reader) = cat.open_entry_reader(1).unwrap().expect("present");
            assert_eq!(len, initial.len() as u64);
            assert_eq!(read_all(&mut reader).expect("stream"), initial);
            assert_eq!(
                cat.get_entry(2).unwrap(),
                Some((id(2, 0x61), block2.clone()))
            );
            // A small entry streams too.
            let (len, mut reader) = cat.open_entry_reader(2).unwrap().expect("present");
            assert_eq!(len, block2.len() as u64);
            assert_eq!(read_all(&mut reader).unwrap(), block2);
            assert!(cat.open_entry_reader(3).unwrap().is_none());
        }
    }

    #[test]
    fn leap3_and_eosio2_entries_without_uncompressed_size_are_counted_then_streamed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = noise(150 * 1024, 2);
        let b: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        let c = noise(20 * 1024, 3);
        write_log(tmp.path(), &[leap3(&a), eosio2(&b), leap3(&c)]);
        let cat = SpringShipCatalog::open_ro(tmp.path(), STREAM, small_cfg()).expect("open");

        // `b` compresses below the inline limit but inflates above it.
        for (bn, raw) in [(1u32, &a), (2, &b)] {
            assert!(matches!(
                cat.get_entry(bn),
                Err(SpringShipError::EntryTooLargeForInline { .. })
            ));
            let source = cat.open_entry_source(bn).unwrap().expect("present");
            assert!(matches!(
                source.read_inline(),
                Err(SpringShipError::EntryTooLargeForInline { .. })
            ));
            // Counting pass (Spring log.hpp:76-82), then a separate streaming pass.
            let len = source.uncompressed_len().expect("count");
            assert_eq!(len, raw.len() as u64);
            let mut reader = source.open_reader(len).expect("open reader");
            assert_eq!(&read_all(&mut reader).unwrap(), raw);
            // A wrong expected length is caught while streaming.
            let mut short = source.open_reader(len - 1).expect("open reader");
            assert!(read_all(&mut short).is_err());
            let mut long = source.open_reader(len + 1).expect("open reader");
            assert!(read_all(&mut long).is_err());
        }
        // The counts are cached per catalog.
        assert_eq!(
            cat.entry_len_cache
                .lock()
                .unwrap()
                .get(&(1, id(1, 0x61), 0, leap3(&a).len() as u64)),
            Some(a.len() as u64)
        );
        // Small old-generation entries still decode inline.
        assert_eq!(cat.get_entry(3).unwrap(), Some((id(3, 0x61), c)));
    }

    #[test]
    fn truncated_or_corrupt_zlib_fails_the_stream_instead_of_ending_short() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let raw = noise(100 * 1024, 4);
        // Leap 3 framing has no length to catch a short stream: drop the zlib tail but keep the
        // entry framing consistent, so only the inflater can notice.
        let mut truncated = leap3(&raw);
        truncated.truncate(truncated.len() - 2048);
        // Spring framing whose Adler-32 is wrong.
        let mut bad_adler = tag1(&raw, 1);
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 0xFF;
        // Bytes after the zlib stream end.
        let mut trailing = leap3(&raw);
        trailing.extend_from_slice(b"junk");
        write_log(
            tmp.path(),
            &[truncated, bad_adler, trailing, tag1(b"tail", 1)],
        );
        let cat = SpringShipCatalog::open_ro(tmp.path(), STREAM, small_cfg()).expect("open");
        for bn in 1u32..=3 {
            let source = cat.open_entry_source(bn).unwrap().expect("present");
            let streamed = source
                .uncompressed_len()
                .and_then(|len| source.open_reader(len))
                .map_err(|e| io::Error::other(e.to_string()))
                .and_then(|mut r| read_all(&mut r));
            assert!(streamed.is_err(), "block {bn} must not stream successfully");
        }
    }

    #[test]
    fn header_payload_size_past_file_end_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let offsets = write_log(
            tmp.path(),
            &[tag1(b"one", 1), tag1(b"two", 1), tag1(b"three", 1)],
        );
        // Corrupt block 2's payload_size to point past the end of the file.
        let path = tmp.path().join(STREAM.active_log_filename());
        let mut bytes = fs::read(&path).unwrap();
        let at = usize::try_from(offsets[1]).unwrap() + 40;
        bytes[at..at + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        fs::write(&path, &bytes).unwrap();
        let cat = SpringShipCatalog::open_ro(tmp.path(), STREAM, small_cfg()).expect("open");
        assert!(matches!(cat.get_entry(2), Err(SpringShipError::Corrupt(_))));
        assert!(matches!(
            cat.open_entry_source(2),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            cat.get_block_id(2),
            Err(SpringShipError::Corrupt(_))
        ));
        assert_eq!(
            cat.get_entry(3).unwrap(),
            Some((id(3, 0x61), b"three".to_vec()))
        );

        // u64::MAX in entry 0 of a single-entry log: open fails closed.
        let tmp2 = tempfile::tempdir().expect("tempdir");
        write_log(tmp2.path(), &[tag1(b"only", 1)]);
        let path2 = tmp2.path().join(STREAM.active_log_filename());
        let mut bytes2 = fs::read(&path2).unwrap();
        bytes2[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        fs::write(&path2, &bytes2).unwrap();
        assert!(SpringShipCatalog::open_ro(tmp2.path(), STREAM, small_cfg()).is_err());
    }

    #[test]
    fn default_limit_log_whose_only_entry_inflates_past_256_mib_opens_read_only() {
        // A Leap 3 entry of zeros: ~260 KiB on disk, 256 MiB + 64 KiB uncompressed, and the
        // tail of the log. Opening used to inflate it whole and reject it as a corrupt tail.
        let tmp = tempfile::tempdir().expect("tempdir");
        let total = MAX_SHIP_RECORD_PAYLOAD_BYTES + 64 * 1024;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        let mut left = total;
        while left > 0 {
            let n = left.min(zeros.len());
            enc.write_all(&zeros[..n]).unwrap();
            left -= n;
        }
        let mut framed = SPRING_PAYLOAD_TAG_LEAP3.to_le_bytes().to_vec();
        framed.extend_from_slice(&enc.finish().unwrap());
        write_log(tmp.path(), &[framed]);

        let cat =
            SpringShipCatalog::open_ro(tmp.path(), STREAM, SpringShipCatalogConfig::default())
                .expect("a log whose tail entry is larger than 256 MiB opens");
        assert_eq!(cat.block_range(), (1, 2));
        assert!(matches!(
            cat.get_entry(1),
            Err(SpringShipError::EntryTooLargeForInline { block_num: 1, .. })
        ));
        let source = cat.open_entry_source(1).unwrap().expect("present");
        assert_eq!(source.uncompressed_len().unwrap(), total as u64);
    }

    #[test]
    fn zlib_rs_and_flate2_agree_on_valid_and_adversarial_corpus() {
        let random_64k: Vec<u8> = (0u32..65_536)
            .map(|i| ((i.wrapping_mul(1_664_525).wrapping_add(1_013_904_223)) >> 24) as u8)
            .collect();
        let structured_128k: Vec<u8> = (0u32..131_072)
            .map(|i| b"eosio.token:transfer:accounts:balance:"[(i % 38) as usize])
            .collect();
        let inputs: Vec<&[u8]> = vec![
            b"",
            b"a",
            b"spring-ship-zlib-parity",
            &[0x42u8; 4096],
            &random_64k,
            &structured_128k,
        ];

        // 1. Valid corpus across levels 0..=9 compressed by both zlib-rs and flate2.
        for input in &inputs {
            for level in 0u8..=9 {
                let framed_rs = encode_spring_payload(input, level).expect("zlib-rs encode");
                let comp_rs = &framed_rs[12..];
                let dec_rs = zlib_inflate_bounded(comp_rs, Some(input.len()), 256 * 1024, 1)
                    .expect("zlib-rs decode");
                let dec_flate2 =
                    zlib_inflate_bounded_flate2(comp_rs, Some(input.len()), 256 * 1024, 1)
                        .expect("flate2 decode");
                assert_eq!(dec_rs, *input);
                assert_eq!(dec_flate2, *input);

                let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(u32::from(level)));
                enc.write_all(input).unwrap();
                let comp_flate2 = enc.finish().unwrap();
                let dec_rs2 = zlib_inflate_bounded(&comp_flate2, Some(input.len()), 256 * 1024, 1)
                    .expect("zlib-rs decode of flate2 stream");
                let dec_flate2_2 =
                    zlib_inflate_bounded_flate2(&comp_flate2, Some(input.len()), 256 * 1024, 1)
                        .expect("flate2 decode of flate2 stream");
                assert_eq!(dec_rs2, *input);
                assert_eq!(dec_flate2_2, *input);
            }
        }

        // 2. Shared adversarial corpus — zlib-rs and flate2 MUST both reject every invalid input.
        let sample = b"spring-ship-zlib-adversarial-sample-0123456789";
        let valid_comp = encode_spring_payload(sample, 6).unwrap()[12..].to_vec();

        // Empty
        assert!(zlib_inflate_bounded(&[], None, 4096, 1).is_err());
        assert!(zlib_inflate_bounded_flate2(&[], None, 4096, 1).is_err());

        // Every truncated prefix
        for cut in 1..valid_comp.len() {
            assert!(
                zlib_inflate_bounded(&valid_comp[..cut], None, 4096, 1).is_err(),
                "zlib-rs must reject truncated prefix cut={cut}"
            );
            assert!(
                zlib_inflate_bounded_flate2(&valid_comp[..cut], None, 4096, 1).is_err(),
                "flate2 must reject truncated prefix cut={cut}"
            );
        }

        // Corrupt header, corrupt body, bad Adler-32, trailing byte, concatenated streams
        let mut bad_hdr = valid_comp.clone();
        bad_hdr[0] ^= 0xFF;
        let mut bad_adler = valid_comp.clone();
        *bad_adler.last_mut().unwrap() ^= 0x01;
        let mut trailing = valid_comp.clone();
        trailing.push(0xAA);
        let mut concat = valid_comp.clone();
        concat.extend_from_slice(&valid_comp);

        for bad in [&bad_hdr[..], &bad_adler[..], &trailing[..], &concat[..]] {
            assert!(zlib_inflate_bounded(bad, None, 4096, 1).is_err());
            assert!(zlib_inflate_bounded_flate2(bad, None, 4096, 1).is_err());
        }

        // Length mismatches
        for exp in [Some(sample.len() - 1), Some(sample.len() + 1), Some(8192)] {
            assert!(zlib_inflate_bounded(&valid_comp, exp, 4096, 1).is_err());
            assert!(zlib_inflate_bounded_flate2(&valid_comp, exp, 4096, 1).is_err());
        }

        // Bomb: expected_len = Some -> Corrupt; expected_len = None -> EntryTooLargeForInline.
        let bomb_comp = encode_spring_payload(&vec![0u8; 256 * 1024], 1).unwrap()[12..].to_vec();
        assert!(matches!(
            zlib_inflate_bounded(&bomb_comp, Some(1024), 4096, 7),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            zlib_inflate_bounded_flate2(&bomb_comp, Some(1024), 4096, 7),
            Err(SpringShipError::Corrupt(_))
        ));
        assert!(matches!(
            zlib_inflate_bounded(&bomb_comp, None, 4096, 7),
            Err(SpringShipError::EntryTooLargeForInline { block_num: 7, .. })
        ));
        assert!(matches!(
            zlib_inflate_bounded_flate2(&bomb_comp, None, 4096, 7),
            Err(SpringShipError::EntryTooLargeForInline { block_num: 7, .. })
        ));
    }

    #[test]
    fn batched_slab_reader_matches_single_block_reads_across_segments_and_missing_ranges() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride: 10,
                compression_level: 1,
                ..SpringShipCatalogConfig::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        };
        {
            let mut store = SpringShipStore::open_rw(tmp.path(), cfg.clone()).unwrap();
            let mut prev = None;
            for bn in 1u32..=25 {
                let mut bid_bytes = [bn as u8; 32];
                bid_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
                let bid = Checksum256::from_bytes(bid_bytes);
                let rec = ShipBlockRecord {
                    block_num: bn,
                    block_id: bid,
                    prev_block_id: prev,
                    raw_block: None,
                    traces: Some(vec![bn as u8; 128 + (bn as usize * 7)]),
                    deltas: Some(vec![(bn.wrapping_mul(3)) as u8; 256 + (bn as usize * 11)]),
                    finality_data: Some(vec![0xF0; 48]),
                };
                store
                    .append_with_sync(
                        &rec,
                        BlockPosition {
                            block_num: bn,
                            block_id: bid,
                        },
                        false,
                    )
                    .unwrap();
                prev = Some(bid);
            }
            store.sync_all().unwrap();
        }

        let ro = SpringShipStore::open_ro(tmp.path(), cfg).unwrap();
        // Batch spanning 2 rotated segments [1..=10], [11..=20], active [21..=25], and missing 26..=28.
        let batch = ro
            .read_block_streams_batch_framed(1, 28, SpringStreamMask::ALL, true)
            .unwrap();
        assert_eq!(batch.len(), 28);
        for (i, item) in batch.into_iter().enumerate() {
            let bn = (i as u32) + 1;
            let expected = ro.get_block(bn).unwrap();
            let got = item.map(|f| f.decode()).transpose().unwrap();
            assert_eq!(got, expected, "mismatch at block {bn}");
        }
    }

    #[test]
    fn spring_ship_page_cache_advice_respects_recency_window_and_cross_fs_copy() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        let append_range = |cat: &mut SpringShipCatalog, start: u32, end: u32| {
            for bn in start..=end {
                let mut bid_bytes = [bn as u8; 32];
                bid_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
                let bid = Checksum256::from_bytes(bid_bytes);
                cat.append_with_sync(bn, bid, &[bn as u8; 64], true)
                    .unwrap();
            }
        };

        // 0. Default config is disabled: zero advice calls.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 4,
                ..SpringShipCatalogConfig::default()
            };
            assert!(!cfg.page_cache.evict_sealed_page_cache);
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::FinalityDataHistory, cfg)
                    .unwrap();

            reset_advice_log_for_test();
            append_range(&mut cat, 1, 16);
            assert!(take_advice_log_for_test().is_empty());
        }

        // 1. N = 0: advises first sealed segment data file immediately post-sync (tiny .index skipped).
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 4,
                page_cache: SealedPageCachePolicy::immediate(),
                ..SpringShipCatalogConfig::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg)
                    .unwrap();

            reset_advice_log_for_test();
            append_range(&mut cat, 1, 3);
            assert!(take_advice_log_for_test().is_empty());

            let active_log_path = tmp.path().join("trace_history.log");
            let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);
            append_range(&mut cat, 4, 4);
            let log = take_advice_log_for_test();
            assert_eq!(log.len(), 1);
            assert_eq!(
                log[0].file_id,
                file_identity_of_path(&tmp.path().join("retained").join("trace_history-1-4.log"))
            );
            assert!(log[0].file_sync_count > syncs_before);
        }

        // 2. N = 2: holds 2 newest sealed segments warm and advises seg 1 when seg 3 rotates.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 4,
                page_cache: SealedPageCachePolicy::enabled(),
                ..SpringShipCatalogConfig::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::ChainStateHistory, cfg)
                    .unwrap();

            reset_advice_log_for_test();
            append_range(&mut cat, 1, 8);
            assert!(take_advice_log_for_test().is_empty());

            append_range(&mut cat, 9, 12);
            let log = take_advice_log_for_test();
            assert_eq!(log.len(), 1);
            assert_eq!(
                log[0].file_id,
                file_identity_of_path(
                    &tmp.path()
                        .join("retained")
                        .join("chain_state_history-1-4.log")
                )
            );

            // Unrotate seg 3 via truncate_from: active files must never be advised.
            cat.truncate_from(10).unwrap();
            assert!(take_advice_log_for_test().is_empty());
        }

        // 3. Active synced-prefix incremental advice + tail window + truncate clamp + bounded
        //    rotation suffix on headerless Spring SHiP `.log`.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 10,
                compression_level: 0, // stored uncompressed for predictable entry sizes
                page_cache: SealedPageCachePolicy::enabled_with_tail_for_test(0, 8 * 1024),
                ..SpringShipCatalogConfig::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg)
                    .unwrap();

            let active_log_path = tmp.path().join("trace_history.log");
            reset_advice_log_for_test();
            let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);
            // Unsynced appends (`sync = false`) must emit ZERO advice before `sync_all()`.
            for bn in 1u32..=6 {
                let mut bid_bytes = [bn as u8; 32];
                bid_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
                let bid = Checksum256::from_bytes(bid_bytes);
                cat.append_with_sync(bn, bid, &vec![bn as u8; 4 * 1024], false)
                    .unwrap();
            }
            assert!(take_advice_log_for_test().is_empty());
            assert_eq!(
                durable_sync_count_for_path_for_test(&active_log_path),
                syncs_before
            );

            cat.sync_all().unwrap();
            let sync_log = take_advice_log_for_test();
            assert_eq!(sync_log.len(), 1);
            assert_eq!(sync_log[0].file_id, file_identity_of_path(&active_log_path));
            assert_eq!(sync_log[0].offset, 0);
            assert_eq!(sync_log[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
            assert!(sync_log[0].len >= 12 * 1024);
            assert!(sync_log[0].len <= cat.active_log_bytes.saturating_sub(8 * 1024));
            assert_eq!(sync_log[0].file_sync_count, syncs_before + 1);
            let advised_end = sync_log[0].len;

            // Truncate back to block 3 clamps `advised_end` cleanly without advising.
            cat.truncate_from(3).unwrap();
            assert!(take_advice_log_for_test().is_empty());
            assert!(
                cat.active_prefix_evictor
                    .remaining_range_for_seal()
                    .suffix_offset
                    < advised_end
            );
        }

        // 4. Cross-FS copy helper with advice enabled advises destination and source post-sync.
        {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("trace_history-1-4.log");
            let dst = tmp.path().join("archive").join("trace_history-1-4.log");
            fs::write(&src, b"cross-fs-ship-archive").unwrap();
            let src_id = file_identity_of_path(&src);

            reset_advice_log_for_test();
            move_file_cross_fs_copy_with_advice(&src, &dst, true).unwrap();
            let log = take_advice_log_for_test();
            assert_eq!(log.len(), 2);
            assert_eq!(log[0].file_id, file_identity_of_path(&dst));
            assert_eq!(log[1].file_id, src_id);
            assert_eq!(
                log[0].file_sync_count, 1,
                "destination temp file must be durably synced before advising"
            );
        }
    }

    #[test]
    fn spring_ship_live_append_and_streaming_advise_synced_active_prefix_per_file_sync() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        const TAIL: u64 = 8 * 1024;
        let make_bid = |bn: u32| -> Checksum256 {
            let mut bid_bytes = [bn as u8; 32];
            bid_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(bid_bytes)
        };

        // 1. Live `append_with_sync(..., sync = true)` path.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 32,
                compression_level: 0,
                page_cache: SealedPageCachePolicy::enabled_with_tail_for_test(2, TAIL),
                ..SpringShipCatalogConfig::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::TraceHistory, cfg)
                    .unwrap();
            let active_log_path = tmp.path().join("trace_history.log");
            let mut expected_offset = 0u64;
            let mut advice_events = 0usize;

            reset_advice_log_for_test();
            for bn in 1u32..=6 {
                let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);
                let payload = vec![bn as u8; 5 * 1024];
                cat.append_with_sync(bn, make_bid(bn), &payload, true)
                    .unwrap();
                let syncs_after = durable_sync_count_for_path_for_test(&active_log_path);
                assert_eq!(syncs_after, syncs_before + 1);
                let active_id = file_identity_of_path(&active_log_path);

                for entry in take_advice_log_for_test() {
                    assert_eq!(entry.file_id, active_id);
                    assert_eq!(entry.offset, expected_offset);
                    assert!(entry.len >= PAGE_CACHE_ALIGN_BYTES);
                    assert_eq!(entry.len % PAGE_CACHE_ALIGN_BYTES, 0);
                    assert!(
                        entry.offset + entry.len <= cat.active_log_bytes.saturating_sub(TAIL),
                        "advised end {} must stay <= synced_len {} - tail {}",
                        entry.offset + entry.len,
                        cat.active_log_bytes,
                        TAIL
                    );
                    assert_eq!(entry.file_sync_count, syncs_before + 1);
                    expected_offset += entry.len;
                    advice_events += 1;
                }
            }
            assert!(
                advice_events >= 4,
                "live strict appends must emit incremental advice, got {advice_events}"
            );
        }

        // 2. Live `append_streaming(..., sync = true)` path.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = SpringShipCatalogConfig {
                stride: 32,
                compression_level: 0,
                page_cache: SealedPageCachePolicy::enabled_with_tail_for_test(2, TAIL),
                ..SpringShipCatalogConfig::default()
            };
            let mut cat =
                SpringShipCatalog::open_rw(tmp.path(), SpringShipStream::ChainStateHistory, cfg)
                    .unwrap();
            let active_log_path = tmp.path().join("chain_state_history.log");
            let mut expected_offset = 0u64;
            let mut advice_events = 0usize;

            reset_advice_log_for_test();
            for bn in 1u32..=6 {
                let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);
                let payload = vec![(bn as u8) ^ 0x5A; 5 * 1024];
                cat.append_streaming(bn, make_bid(bn), true, &mut |w| w.write_all(&payload))
                    .unwrap();
                let syncs_after = durable_sync_count_for_path_for_test(&active_log_path);
                assert_eq!(syncs_after, syncs_before + 1);
                let active_id = file_identity_of_path(&active_log_path);

                for entry in take_advice_log_for_test() {
                    assert_eq!(entry.file_id, active_id);
                    assert_eq!(entry.offset, expected_offset);
                    assert!(entry.len >= PAGE_CACHE_ALIGN_BYTES);
                    assert_eq!(entry.len % PAGE_CACHE_ALIGN_BYTES, 0);
                    assert!(
                        entry.offset + entry.len <= cat.active_log_bytes.saturating_sub(TAIL),
                        "streaming advised end {} must stay <= synced_len {} - tail {}",
                        entry.offset + entry.len,
                        cat.active_log_bytes,
                        TAIL
                    );
                    assert_eq!(entry.file_sync_count, syncs_before + 1);
                    expected_offset += entry.len;
                    advice_events += 1;
                }
            }
            assert!(
                advice_events >= 4,
                "live strict streaming appends must emit incremental advice, got {advice_events}"
            );
        }
    }
}
