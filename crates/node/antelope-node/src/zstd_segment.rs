//! Disk-optimal, zero-`unsafe`, seekable columnar Zstd stride-segment storage engine
//! (`ANTBLKZ2` for signed blocks, `ANTSHPZ2` for multi-stream SHiP history).
//!
//! # Architecture & On-Disk Formats (Zero `unsafe`)
//!
//! This module implements the `native` v2 storage format specified for multi-TB Antelope
//! block and State History (`SHiP`) archives:
//!
//! 1. **Hot Reversible / Unsealed Tail (`blocks_tip.wal` / `ship_tip.wal`):**
//!    - 32-byte file header:
//!      - `[0..8]`: magic `"ANTTIPW2"`
//!      - `[8..12]`: `u32 LE version = 2`
//!      - `[12..16]`: `u32 LE kind` (`1 = Blocks`, `2 = Ship`)
//!      - `[16..20]`: `u32 LE flags` (`TIP_WAL_FLAG_REWIND = 1` while a cross-chunk rewind is in-flight)
//!      - `[20..24]`: `u32 LE first_block_num` (`0` when empty)
//!      - `[24..28]`: `u32 LE rewind_target_bn` (`0` when idle; `truncate_from` cut block when rewinding)
//!      - `[28..32]`: `u32 LE header_crc32` (IEEE 802.3 CRC-32 over `[0..28]`)
//!    - Contiguous records (128-byte fixed header + raw `[raw_block][traces][deltas][finality_data]`
//!      + 4-byte trailing IEEE 802.3 CRC-32 covering header + payload).
//!    - Keeps live single-block appends crash-safe and immediately readable before `frame_blocks`
//!      (default `64`) irreversible blocks accumulate to seal a columnar Zstd chunk.
//!
//! 2. **Immutable Columnar Zstd Stride Segments:**
//!    - Active pair: `<dir>/blocks_active.zblk` + `blocks_active.zidx` (or `ship_active.zseg` + `ship_active.zidx`).
//!    - Rotated sealed pairs: `<retained_dir>/blocks-<start>-<end>.zblk` + `.zidx`
//!      (or `<retained_dir>/ship-<start>-<end>.zseg` + `.zidx`).
//!    - **32-byte File Header:**
//!      - `[0..8]`: magic `"ANTBLKZ2"` (Blocks) or `"ANTSHPZ2"` (SHiP)
//!      - `[8..12]`: `u32 LE version = 2`
//!      - `[12..16]`: `u32 LE flags` (stream mask in bits `0..4` + `ZSEG_FLAG_SEALED = 1 << 16`)
//!      - `[16..20]`: `u32 LE first_block_num` (`0` while active and empty)
//!      - `[20..24]`: `u32 LE frame_blocks` (power of 2 in `1..=1024`, default `64`)
//!      - `[24..28]`: `u32 LE codec = 1` (RFC 8878 Zstandard)
//!      - `[28..32]`: `u32 LE header_crc32` (IEEE 802.3 CRC-32 over `[0..28]`)
//!    - **Columnar Chunk Frame** (groups `frame_blocks` consecutive blocks; only the final chunk
//!      of a sealed segment at a non-aligned stride boundary may hold `< frame_blocks` blocks):
//!      - **32-byte Chunk Header:**
//!        - `[0..4]`: magic `"CHNK"`
//!        - `[4..8]`: `u32 LE first_bn` (`>= 1`)
//!        - `[8..10]`: `u16 LE block_count` (`1..=frame_blocks`)
//!        - `[10..12]`: `u16 LE stream_mask` (`RAW_BLOCK | TRACES | DELTAS | FINALITY_DATA`)
//!        - `[12..16]`: `u32 LE meta_comp_len` (`> 0`)
//!        - `[16..20]`: `u32 LE raw_comp_len` (`> 0` iff `RAW_BLOCK` set)
//!        - `[20..24]`: `u32 LE trace_comp_len` (`> 0` iff `TRACES` set)
//!        - `[24..28]`: `u32 LE delta_comp_len` (`> 0` iff `DELTAS` set)
//!        - `[28..32]`: `u32 LE finality_comp_len` (`> 0` iff `FINALITY_DATA` set)
//!      - **Payload:** Up to 5 independent standard RFC 8878 Zstd frames in fixed order:
//!        `[meta_zstd][raw_zstd][trace_zstd][delta_zstd][finality_zstd]`.
//!        Selective consumers (e.g. `fetch_traces=true, fetch_deltas=false`) seek directly to and
//!        decompress ONLY `meta_zstd` and the requested stream frames.
//!      - **8-byte Chunk Trailer:**
//!        - `[0..4]`: `u32 LE chunk_crc32` (IEEE 802.3 CRC-32 over 32B chunk header + all Zstd frames)
//!        - `[4..8]`: `u32 LE chunk_total_bytes` (`32 + sum(comp_lens) + 8`)
//!    - **32-byte Sealed Segment Footer** (appended on stride rotation / explicit seal):
//!      - `[0..8]`: `u64 LE total_chunks`
//!      - `[8..12]`: `u32 LE last_bn`
//!      - `[12..16]`: `u32 LE stream_mask` (union of all stream bits present in the segment)
//!      - `[16..24]`: `u64 LE embedded_idx_off` (`0` when `.zidx` is external)
//!      - `[24..28]`: `u32 LE footer_crc32` (IEEE 802.3 CRC-32 over `[0..24]`)
//!      - `[28..32]`: magic `"ENDZ"`
//!    - **16-byte `.zidx` Chunk Index Entry** at `((bn - seg_first_bn) / frame_blocks) * 16`:
//!      - `[0..8]`: `u64 LE chunk_offset`
//!      - `[8..12]`: `u32 LE chunk_total_bytes`
//!      - `[12..14]`: `u16 LE block_count`
//!      - `[14..16]`: `u16 LE stream_mask`
//!
//! # Safety & Recovery Invariants
//! - Single-writer lock via `<dir>/.antelope.lock` using `std::fs::File::try_lock()`.
//! - `O(1)` sealed-segment startup validation (reads only 32B header + 32B footer + `.zidx` size).
//! - `O(1)` active-segment tail check via `.zidx` last entry + tail chunk CRC, plus tiny `tip.wal`.
//! - Windows-safe rotation & replacement: always `sync_all()` and close active handles before `rename()`.
//! - Cross-filesystem archival fallback (`EXDEV` / `CrossesDevices`) via temp-copy + `sync_all()` + atomic `rename()` + `unlink()`.
//! - Bounded open segment FD LRU pool (default 8) and bounded stream-aware decoded-chunk LRU cache
//!   (default 8 chunks / 32 MiB) so sequential reads decompress each 64-block chunk once.
//! - Strict decompression-bomb defense via `Read::take(limit + 1)`, bounded Zstd window size,
//!   exact length checks, trailing-byte rejection, and xxHash64 Zstd content-checksum verification.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use antelope_finality::crc32_ieee;
use antelope_primitives::Checksum256;
#[cfg(any(test, not(feature = "libzstd")))]
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, FrameCompressor};
use thiserror::Error;

use crate::block_log::pin_active_file;
use crate::durability::{BATCHED_TIP_WAL_MAX_BLOCKS, BATCHED_TIP_WAL_MAX_BYTES, ZstdChunkSyncMode};
use crate::page_cache::{
    ActivePrefixEvictor, SealedPageCachePolicy, SealedSegmentEvictor, advise_dontneed_file,
    advise_remaining_file, advise_remaining_path, record_durable_sync_for_test,
};
use crate::segment_catalog::read_exact_at;
use crate::ship_server::{BlockPosition, ShipBlockRecord};
use crate::tail_recovery::{
    TailRecoveryError, TailRecoveryMode, TornTail, authorize_tail_truncation,
};

/// 8-byte file header magic for `native` v2 block segments (`.zblk`).
pub const BLOCK_ZSEG_MAGIC: [u8; 8] = *b"ANTBLKZ2";

/// 8-byte file header magic for `native` v2 SHiP multi-stream segments (`.zseg`).
pub const SHIP_ZSEG_MAGIC: [u8; 8] = *b"ANTSHPZ2";

/// 8-byte file header magic for the hot unsealed/reversible tail WAL (`*_tip.wal`).
pub const TIP_WAL_MAGIC: [u8; 8] = *b"ANTTIPW2";

/// 4-byte chunk header magic (`"CHNK"`).
pub const CHUNK_MAGIC: [u8; 4] = *b"CHNK";

/// 4-byte sealed segment footer magic (`"ENDZ"`).
pub const FOOTER_MAGIC: [u8; 4] = *b"ENDZ";

/// Current on-disk format version for `ANTBLKZ2`, `ANTSHPZ2`, and `ANTTIPW2`.
pub const ZSEG_FORMAT_VERSION: u32 = 2;

/// Codec identifier for standard RFC 8878 Zstandard frames.
pub const ZSEG_CODEC_ZSTD: u32 = 1;

/// Segment header flag indicating the segment has been sealed with a 32-byte footer.
pub const ZSEG_FLAG_SEALED: u32 = 1 << 16;

/// Exact file header size in bytes (`32`).
pub const ZSEG_FILE_HEADER_BYTES: usize = 32;

/// Exact chunk header size in bytes (`32`).
pub const ZSEG_CHUNK_HEADER_BYTES: usize = 32;

/// Exact chunk trailer size in bytes (`8`).
pub const ZSEG_CHUNK_TRAILER_BYTES: usize = 8;

/// Exact sealed footer size in bytes (`32`).
pub const ZSEG_FOOTER_BYTES: usize = 32;

/// Exact `.zidx` chunk index entry size in bytes (`16`).
pub const ZIDX_ENTRY_BYTES: usize = 16;

/// Default number of blocks grouped into each columnar Zstd chunk (`64`).
pub const DEFAULT_FRAME_BLOCKS: u32 = 64;

/// Maximum supported `frame_blocks` value (`1024`, must be power of 2).
pub const MAX_FRAME_BLOCKS: u32 = 1_024;

/// Default stride length in blocks (`1_000_000`).
pub const DEFAULT_STRIDE: u32 = 1_000_000;

/// Default maximum open sealed segment FD handles retained in the LRU pool.
pub const DEFAULT_MAX_OPEN_SEGMENTS: usize = 8;

/// Default maximum decoded chunks retained in the per-store LRU cache.
pub const DEFAULT_CHUNK_CACHE_ENTRIES: usize = 8;

/// Default strict RAM byte budget for the decoded-chunk LRU cache (`32 MiB`).
pub const DEFAULT_CHUNK_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Default hard upper bound on decompressed bytes for a single block stream (`64 MiB`).
pub const MAX_ZSTD_BLOCK_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Default hard upper bound on decompressed bytes for a single SHiP stream (`256 MiB`).
pub const MAX_ZSTD_SHIP_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

const LOCK_FILENAME: &str = ".antelope.lock";

const TIP_WAL_HEADER_BYTES: usize = 32;
const TIP_RECORD_HEADER_BYTES: usize = 128;
const TIP_RECORD_TRAILER_BYTES: usize = 4;
const TIP_WAL_FLAG_REWIND: u32 = 1 << 0;

const BLOCK_META_HEADER_BYTES: usize = 4;
const BLOCK_META_ENTRY_BYTES: usize = 36;
const BLOCK_META_KIND_TAG: u16 = 1;

const SHIP_META_HEADER_BYTES: usize = 4;
const SHIP_META_ENTRY_BYTES: usize = 120;
const SHIP_META_KIND_TAG: u16 = 2;

const REC_FLAG_HAS_PREV_BLOCK_ID: u16 = 1 << 0;
const REC_FLAG_HAS_RAW_BLOCK: u16 = 1 << 1;
const REC_FLAG_HAS_TRACES: u16 = 1 << 2;
const REC_FLAG_HAS_DELTAS: u16 = 1 << 3;
const REC_FLAG_HAS_FINALITY_DATA: u16 = 1 << 4;
const ALL_REC_FLAGS: u16 = REC_FLAG_HAS_PREV_BLOCK_ID
    | REC_FLAG_HAS_RAW_BLOCK
    | REC_FLAG_HAS_TRACES
    | REC_FLAG_HAS_DELTAS
    | REC_FLAG_HAS_FINALITY_DATA;

const MAX_CHUNK_COMPRESSED_BYTES: u64 = (MAX_ZSTD_SHIP_PAYLOAD_BYTES as u64) + 1024 * 1024;
/// Writer-side cap on the summed uncompressed payload of all streams in one chunk. The 1 MiB of
/// headroom up to [`MAX_CHUNK_COMPRESSED_BYTES`] covers chunk header/trailer, the metadata frame
/// (at most ~120 KiB at `MAX_FRAME_BLOCKS`) and Zstd framing (3 bytes per 128 KiB block plus
/// frame header and checksum; the encoder stores incompressible blocks raw).
pub(crate) const MAX_CHUNK_TOTAL_PAYLOAD_BYTES: usize = MAX_ZSTD_SHIP_PAYLOAD_BYTES;
const MAX_ZSTD_DECODER_WINDOW_BYTES: u64 = 64 * 1024 * 1024;
const MIN_ZSTD_DECODER_WINDOW_BYTES: u64 = 128 * 1024;
/// Standard RFC 8878 Zstandard frame magic (`0xFD2FB528` little-endian).
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// Bulk repack write buffer flush thresholds for `active.zseg` / `active.zidx`.
const BULK_DATA_BUF_FLUSH_BYTES: usize = 4 * 1024 * 1024;
const BULK_ZIDX_BUF_FLUSH_BYTES: usize = 256 * 1024;
/// Maximum retained thread-local scratch capacity per stream buffer before shrinking.
const MAX_RETAINED_SCRATCH_BYTES: usize = 4 * 1024 * 1024;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors raised by [`ZstdSegmentStore`] and low-level Zstd segment helpers.
#[derive(Debug, Error)]
pub enum ZstdSegmentError {
    /// Filesystem I/O failure.
    #[error("Zstd segment I/O error: {0}")]
    Io(#[from] io::Error),
    /// On-disk header, chunk, footer, CRC-32, index, WAL, or Zstd frame corruption.
    #[error("corrupt Zstd segment data: {0}")]
    Corrupt(String),
    /// Directory is locked by another writer process.
    #[error("Zstd segment directory is already locked by another writer: {0}")]
    Locked(PathBuf),
    /// Invalid configuration parameter.
    #[error("invalid Zstd segment configuration: {0}")]
    InvalidConfig(String),
    /// Attempted to append a non-contiguous block number.
    #[error("non-contiguous block append: expected block {expected}, got {actual}")]
    NonContiguous {
        /// Expected next sequential block number.
        expected: u32,
        /// Supplied block number.
        actual: u32,
    },
    /// Stored block ID did not match expected block ID.
    #[error("block ID mismatch: expected {expected}, got {actual}")]
    BlockIdMismatch {
        /// Expected block ID.
        expected: Checksum256,
        /// Observed block ID.
        actual: Checksum256,
    },
    /// Attempted to mutate a store opened in read-only mode.
    #[error("Zstd segment store is opened read-only")]
    ReadOnly,
    /// A record passed to the offline bulk commit path is not irreversible or not contiguous.
    #[error("bulk chunk rejected at block {block_num}: {detail}")]
    BulkChunkRejected {
        /// Offending block height.
        block_num: u32,
        /// Reason the writer refused the chunk.
        detail: String,
    },
    /// A single record carries more bytes than one chunk can hold and still be read back.
    #[error(
        "block {block_num} {stream} payload of {len} bytes exceeds the {limit}-byte per-chunk limit"
    )]
    RecordTooLarge {
        /// Block number of the rejected record.
        block_num: u32,
        /// Name of the oversized stream (`raw_block`, `traces`, `deltas`, `finality_data`, `total`).
        stream: &'static str,
        /// Rejected payload length in bytes.
        len: usize,
        /// Maximum payload length a single chunk accepts for that stream.
        limit: usize,
    },
}

/// Segment kind selecting between `ANTBLKZ2` block segments and `ANTSHPZ2` SHiP segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentKind {
    /// Signed-block segment (`ANTBLKZ2`, `.zblk` / `.zidx`, `blocks_tip.wal`).
    Blocks,
    /// Multi-stream SHiP segment (`ANTSHPZ2`, `.zseg` / `.zidx`, `ship_tip.wal`).
    Ship,
}

impl SegmentKind {
    /// Returns the 8-byte file header magic for this segment kind.
    #[must_use]
    pub const fn magic(self) -> [u8; 8] {
        match self {
            Self::Blocks => BLOCK_ZSEG_MAGIC,
            Self::Ship => SHIP_ZSEG_MAGIC,
        }
    }

    /// Returns the numeric kind tag used in `tip.wal` headers.
    #[must_use]
    const fn wal_kind_tag(self) -> u32 {
        match self {
            Self::Blocks => 1,
            Self::Ship => 2,
        }
    }

    /// Returns the filename prefix (`"blocks"` or `"ship"`).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Blocks => "blocks",
            Self::Ship => "ship",
        }
    }

    /// Returns the segment data file extension (`"zblk"` or `"zseg"`).
    #[must_use]
    pub const fn data_ext(self) -> &'static str {
        match self {
            Self::Blocks => "zblk",
            Self::Ship => "zseg",
        }
    }

    /// Operator guidance appended to errors when corruption is deeper than a torn tail.
    const fn repair_hint(self) -> &'static str {
        match self {
            Self::Blocks => crate::block_log::BLOCK_LOG_REPAIR_HINT,
            Self::Ship => crate::ship_store::SHIP_REPAIR_HINT,
        }
    }

    #[must_use]
    pub(crate) fn active_data_filename(self) -> String {
        format!("{}_active.{}", self.prefix(), self.data_ext())
    }

    #[must_use]
    pub(crate) fn active_index_filename(self) -> String {
        format!("{}_active.zidx", self.prefix())
    }

    #[must_use]
    pub(crate) fn tip_wal_filename(self) -> String {
        format!("{}_tip.wal", self.prefix())
    }

    #[must_use]
    fn rotated_data_filename(self, first_bn: u32, last_bn: u32) -> String {
        format!("{}-{first_bn}-{last_bn}.{}", self.prefix(), self.data_ext())
    }

    #[must_use]
    fn rotated_index_filename(self, first_bn: u32, last_bn: u32) -> String {
        format!("{}-{first_bn}-{last_bn}.zidx", self.prefix())
    }
}

/// Bitmask of columnar payload streams stored inside a chunk or requested by a reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct StreamMask(u16);

impl StreamMask {
    /// Empty mask (metadata only; no payload streams decompressed).
    pub const NONE: Self = Self(0);
    /// Raw `fc::raw`-encoded `signed_block` stream (`raw_zstd`).
    pub const RAW_BLOCK: Self = Self(1 << 0);
    /// Spring SHiP `transaction_trace[]` stream (`trace_zstd`).
    pub const TRACES: Self = Self(1 << 1);
    /// Spring SHiP `table_delta[]` stream (`delta_zstd`).
    pub const DELTAS: Self = Self(1 << 2);
    /// Spring SHiP `finality_data_t` stream (`finality_zstd`).
    pub const FINALITY_DATA: Self = Self(1 << 3);
    /// All four payload streams.
    pub const ALL: Self =
        Self(Self::RAW_BLOCK.0 | Self::TRACES.0 | Self::DELTAS.0 | Self::FINALITY_DATA.0);
    /// Standard SHiP streams without duplicate `raw_block` (`TRACES | DELTAS | FINALITY_DATA`).
    pub const SHIP_DEFAULT: Self = Self(Self::TRACES.0 | Self::DELTAS.0 | Self::FINALITY_DATA.0);

    /// Constructs a [`StreamMask`] from raw `u16` bits, rejecting unknown bits.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if (bits & !Self::ALL.0) != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Constructs a [`StreamMask`] from individual boolean flags.
    #[must_use]
    pub const fn from_flags(
        raw_block: bool,
        traces: bool,
        deltas: bool,
        finality_data: bool,
    ) -> Self {
        let mut bits = 0u16;
        if raw_block {
            bits |= Self::RAW_BLOCK.0;
        }
        if traces {
            bits |= Self::TRACES.0;
        }
        if deltas {
            bits |= Self::DELTAS.0;
        }
        if finality_data {
            bits |= Self::FINALITY_DATA.0;
        }
        Self(bits)
    }

    /// Returns the raw `u16` bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` if `self` contains all bits in `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` shares at least one bit with `other`.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the bitwise union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// Configuration for [`ZstdSegmentStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZstdSegmentConfig {
    /// Segment kind (`Blocks` = `ANTBLKZ2` or `Ship` = `ANTSHPZ2`).
    pub kind: SegmentKind,
    /// Optional directory for rotated sealed segments (relative to store `dir` or absolute).
    /// When `None`, defaults to `dir` for `Blocks` and `dir/retained` for `Ship`.
    pub retained_dir: Option<PathBuf>,
    /// Optional cold archival directory for evicted segments (`None` => `O(1)` `remove_file()`).
    pub archive_dir: Option<PathBuf>,
    /// Rotate sealed segment after appending `bn` when `bn % stride == 0` (`0` = unsegmented).
    pub stride: u32,
    /// Maximum number of sealed stride-sized segments retained (`None` = unlimited).
    ///
    /// With an effective stride, the limit counts completed stride buckets (sealed segments
    /// grouped by `(first_block_num - 1) / effective_stride`, excluding the bucket still being
    /// written), so the extra short segments created by early chunk splits (PRR-056) or manual
    /// sealing never shrink the retained history. Without a stride (`effective_stride == 0`,
    /// a single unrotated store) the whole history is one open bucket, so the count limit never
    /// evicts: the only sealed segments there come from early splits or an explicit seal.
    pub max_retained_files: Option<usize>,
    /// Sliding block retention window (`None` or `Some(0)` = unlimited).
    pub retain_blocks: Option<u32>,
    /// Number of blocks packed into each columnar Zstd chunk (power of 2 in `1..=1024`, default `64`).
    pub frame_blocks: u32,
    /// Zstd compression level (`0..=19`, default `3`; `0` = uncompressed RFC 8878 frame,
    /// `1..=19` = `ruzstd` `CompressionLevel::Fastest`).
    pub compression_level: u8,
    /// Enabled payload streams (blocks always force `RAW_BLOCK`).
    pub enabled_streams: StreamMask,
    /// Whether appends call `sync_data()` immediately (default `true`).
    pub sync_on_append: bool,
    /// Chunk-sealing and `tip.wal` trim durability strategy (default [`ZstdChunkSyncMode::Strict`]).
    pub chunk_sync: ZstdChunkSyncMode,
    /// Maximum open sealed segment FD handles retained in the LRU cache (default `8`).
    pub max_open_segments: usize,
    /// Maximum decoded chunks retained in the LRU cache (default `8`).
    pub chunk_cache_entries: usize,
    /// Maximum decoded bytes retained across the chunk LRU cache (default `32 MiB`).
    pub chunk_cache_bytes: usize,
    /// Hard decompression cap per stream frame (default `64 MiB` for Blocks, `256 MiB` for SHiP).
    pub max_decompressed_stream_bytes: usize,
    /// Open strictly read-only without acquiring `.antelope.lock` or modifying files.
    pub read_only: bool,
    /// How far crash recovery of the active segment and `tip.wal` may truncate on open
    /// (default [`TailRecoveryMode::Bounded`]; see [`crate::tail_recovery`]).
    pub tail_recovery: TailRecoveryMode,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl ZstdSegmentConfig {
    /// Default configuration for `ANTBLKZ2` block stride segments.
    #[must_use]
    pub fn blocks_default() -> Self {
        Self {
            kind: SegmentKind::Blocks,
            retained_dir: None,
            archive_dir: None,
            stride: DEFAULT_STRIDE,
            max_retained_files: None,
            retain_blocks: None,
            frame_blocks: DEFAULT_FRAME_BLOCKS,
            compression_level: 3,
            enabled_streams: StreamMask::RAW_BLOCK,
            sync_on_append: true,
            chunk_sync: ZstdChunkSyncMode::Strict,
            max_open_segments: DEFAULT_MAX_OPEN_SEGMENTS,
            chunk_cache_entries: DEFAULT_CHUNK_CACHE_ENTRIES,
            chunk_cache_bytes: DEFAULT_CHUNK_CACHE_BYTES,
            max_decompressed_stream_bytes: MAX_ZSTD_BLOCK_PAYLOAD_BYTES,
            read_only: false,
            tail_recovery: TailRecoveryMode::Bounded,
            page_cache: SealedPageCachePolicy::default(),
        }
    }

    /// Default configuration for `ANTSHPZ2` multi-stream SHiP stride segments
    /// (`store_raw_block = false` by default to eliminate duplicate block storage).
    #[must_use]
    pub fn ship_default() -> Self {
        Self {
            kind: SegmentKind::Ship,
            retained_dir: Some(PathBuf::from("retained")),
            archive_dir: None,
            stride: DEFAULT_STRIDE,
            max_retained_files: None,
            retain_blocks: None,
            frame_blocks: DEFAULT_FRAME_BLOCKS,
            compression_level: 3,
            enabled_streams: StreamMask::SHIP_DEFAULT,
            sync_on_append: true,
            chunk_sync: ZstdChunkSyncMode::Strict,
            max_open_segments: DEFAULT_MAX_OPEN_SEGMENTS,
            chunk_cache_entries: DEFAULT_CHUNK_CACHE_ENTRIES,
            chunk_cache_bytes: DEFAULT_CHUNK_CACHE_BYTES,
            max_decompressed_stream_bytes: MAX_ZSTD_SHIP_PAYLOAD_BYTES,
            read_only: false,
            tail_recovery: TailRecoveryMode::Bounded,
            page_cache: SealedPageCachePolicy::default(),
        }
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), ZstdSegmentError> {
        if self.frame_blocks == 0
            || self.frame_blocks > MAX_FRAME_BLOCKS
            || !self.frame_blocks.is_power_of_two()
        {
            return Err(ZstdSegmentError::InvalidConfig(format!(
                "frame_blocks must be a power of 2 in 1..={MAX_FRAME_BLOCKS}, got {}",
                self.frame_blocks
            )));
        }
        if self.compression_level > 19 {
            return Err(ZstdSegmentError::InvalidConfig(format!(
                "compression_level must be in 0..=19, got {}",
                self.compression_level
            )));
        }
        if self.max_open_segments == 0 {
            return Err(ZstdSegmentError::InvalidConfig(
                "max_open_segments must be >= 1".into(),
            ));
        }
        // Every chunk's metadata frame is decoded under the same per-stream cap, so a full
        // `frame_blocks` chunk must always be readable (PRR-056).
        let full_meta = expected_meta_uncompressed_len(self.kind, self.frame_blocks as u16);
        if self.max_decompressed_stream_bytes < full_meta {
            return Err(ZstdSegmentError::InvalidConfig(format!(
                "max_decompressed_stream_bytes must be >= {full_meta} (metadata size of a \
                 {}-block chunk), got {}",
                self.frame_blocks, self.max_decompressed_stream_bytes
            )));
        }
        Ok(())
    }

    /// Computes effective stride after applying the `retain_blocks` auto-clamp rule:
    /// when `retain_blocks` is set smaller than `stride`, clamps
    /// `effective_stride = min(stride, max(retain_blocks / 4, frame_blocks))`
    /// so disk usage stays bounded within `~1.25x retain_blocks` via `O(1)` segment eviction.
    #[must_use]
    pub fn effective_stride(&self) -> u32 {
        let retain = self.retain_blocks.filter(|&r| r > 0);
        match (self.stride, retain) {
            (0, None) => 0,
            (0, Some(r)) => (r / 4).max(self.frame_blocks),
            (s, None) => s,
            (s, Some(r)) if r < s => s.min((r / 4).max(self.frame_blocks)),
            (s, Some(_)) => s,
        }
    }

    #[must_use]
    pub(crate) fn resolved_retained_dir(&self, base_dir: &Path) -> PathBuf {
        match &self.retained_dir {
            None => base_dir.to_path_buf(),
            Some(p) if p.as_os_str().is_empty() => base_dir.to_path_buf(),
            Some(p) if p.is_absolute() => p.clone(),
            Some(p) => base_dir.join(p),
        }
    }

    #[must_use]
    fn resolved_archive_dir(&self, base_dir: &Path) -> Option<PathBuf> {
        self.archive_dir.as_ref().and_then(|p| {
            if p.as_os_str().is_empty() {
                None
            } else if p.is_absolute() {
                Some(p.clone())
            } else {
                Some(base_dir.join(p))
            }
        })
    }

    #[must_use]
    const fn effective_streams(&self) -> StreamMask {
        match self.kind {
            SegmentKind::Blocks => StreamMask::RAW_BLOCK,
            SegmentKind::Ship => self.enabled_streams,
        }
    }
}

/// Exact durable on-disk layout snapshot for offline repack `--resume` checkpointing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZstdWatermarkSnapshot {
    pub(crate) active_first_block: u32,
    pub(crate) active_last_block: u32,
    pub(crate) active_chunk_count: u64,
    pub(crate) active_stream_mask: u16,
    pub(crate) active_zseg_bytes: u64,
    pub(crate) active_zidx_bytes: u64,
    pub(crate) tip_wal_bytes: u64,
    pub(crate) retained_segments: Vec<(u32, u32, u64, u64)>,
}

/// Summary metrics reported by [`ZstdSegmentStore::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdSegmentStats {
    /// First physical block number stored (`0` when empty).
    pub first_block_num: u32,
    /// Inclusive first block number visible within the active retention window (`0` when empty).
    pub begin_block_num: u32,
    /// Exclusive one-past-last block number visible within the active retention window (`0` when empty).
    pub end_block_num: u32,
    /// Highest block number stored (`0` when empty).
    pub last_block_num: u32,
    /// Number of sealed rotated segments in `retained_dir`.
    pub sealed_segment_count: usize,
    /// Number of committed columnar chunks in the active segment.
    pub active_chunk_count: u64,
    /// Number of unsealed/reversible blocks currently residing in `tip.wal`.
    pub tip_block_count: u64,
    /// Total physical blocks across sealed segments, active chunks, and `tip.wal`.
    pub total_block_count: u64,
    /// Number of blocks currently visible inside `[begin_block_num, end_block_num)`.
    pub retained_block_count: u64,
    /// Total bytes occupied by sealed rotated segments (`.zblk`/`.zseg` + `.zidx`).
    pub sealed_bytes: u64,
    /// Current active segment data file size in bytes.
    pub active_zseg_bytes: u64,
    /// Current active segment `.zidx` file size in bytes.
    pub active_zidx_bytes: u64,
    /// Current `tip.wal` file size in bytes.
    pub tip_wal_bytes: u64,
    /// Total on-disk bytes across all files managed by this store.
    pub total_bytes: u64,
    /// Bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
    /// Number of `.zidx` files automatically rebuilt on open (`0` if clean).
    pub rebuilt_index_count: usize,
}

/// Read-path cache & selective decompression counters reported by [`ZstdSegmentStore::read_metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZstdReadMetrics {
    /// Number of chunk lookups served directly from the decoded-chunk LRU cache.
    pub chunk_cache_hits: u64,
    /// Number of chunk lookups that missed the decoded-chunk LRU cache.
    pub chunk_cache_misses: u64,
    /// Number of `meta_zstd` frames decompressed.
    pub meta_frames_decompressed: u64,
    /// Number of `raw_zstd` frames decompressed.
    pub raw_frames_decompressed: u64,
    /// Number of `trace_zstd` frames decompressed.
    pub trace_frames_decompressed: u64,
    /// Number of `delta_zstd` frames decompressed.
    pub delta_frames_decompressed: u64,
    /// Number of `finality_zstd` frames decompressed.
    pub finality_frames_decompressed: u64,
}

/// Summary returned by [`verify_sealed_segment`] after `O(1)` 32B header + 32B footer verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedSegmentSummary {
    /// Segment kind (`Blocks` or `Ship`).
    pub kind: SegmentKind,
    /// First block number stored in the segment.
    pub first_block_num: u32,
    /// Last block number stored in the segment.
    pub last_block_num: u32,
    /// Configured `frame_blocks` recorded in the 32-byte header.
    pub frame_blocks: u32,
    /// Total number of chunks recorded in the 32-byte sealed footer.
    pub total_chunks: u64,
    /// Union of stream masks present in the segment.
    pub stream_mask: StreamMask,
    /// Total segment file length in bytes.
    pub file_bytes: u64,
}

#[derive(Debug, Default)]
struct AtomicReadMetrics {
    chunk_cache_hits: AtomicU64,
    chunk_cache_misses: AtomicU64,
    meta_frames_decompressed: AtomicU64,
    raw_frames_decompressed: AtomicU64,
    trace_frames_decompressed: AtomicU64,
    delta_frames_decompressed: AtomicU64,
    finality_frames_decompressed: AtomicU64,
}

impl AtomicReadMetrics {
    fn snapshot(&self) -> ZstdReadMetrics {
        ZstdReadMetrics {
            chunk_cache_hits: self.chunk_cache_hits.load(Ordering::Relaxed),
            chunk_cache_misses: self.chunk_cache_misses.load(Ordering::Relaxed),
            meta_frames_decompressed: self.meta_frames_decompressed.load(Ordering::Relaxed),
            raw_frames_decompressed: self.raw_frames_decompressed.load(Ordering::Relaxed),
            trace_frames_decompressed: self.trace_frames_decompressed.load(Ordering::Relaxed),
            delta_frames_decompressed: self.delta_frames_decompressed.load(Ordering::Relaxed),
            finality_frames_decompressed: self.finality_frames_decompressed.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.chunk_cache_hits.store(0, Ordering::Relaxed);
        self.chunk_cache_misses.store(0, Ordering::Relaxed);
        self.meta_frames_decompressed.store(0, Ordering::Relaxed);
        self.raw_frames_decompressed.store(0, Ordering::Relaxed);
        self.trace_frames_decompressed.store(0, Ordering::Relaxed);
        self.delta_frames_decompressed.store(0, Ordering::Relaxed);
        self.finality_frames_decompressed
            .store(0, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Low-level RFC 8878 Zstandard compression & bomb-guarded decompression
// ---------------------------------------------------------------------------

/// Pure-Rust `ruzstd` RFC 8878 frame encoder (used for `level == 0` uncompressed frames,
/// `--no-default-features` fallback builds, and cross-codec parity testing).
pub(crate) fn zstd_compress_frame_ruzstd_into(input: &[u8], level: u8, output: &mut Vec<u8>) {
    output.clear();
    let zstd_level = if level == 0 {
        CompressionLevel::Uncompressed
    } else {
        CompressionLevel::Fastest
    };
    let needed = if level == 0 {
        input.len().saturating_add(64)
    } else {
        (input.len() / 2).max(64)
    };
    if output.capacity() < needed {
        output.reserve(needed - output.capacity());
    }
    let mut compressor = FrameCompressor::new(zstd_level);
    compressor.set_source(input);
    compressor.set_drain(output);
    compressor.compress();
}

#[cfg(feature = "libzstd")]
struct LibzstdCctxPool {
    cctx: zstd_safe::CCtx<'static>,
    cached_level: i32,
}

#[cfg(feature = "libzstd")]
struct LibzstdDctxPool {
    dctx: zstd_safe::DCtx<'static>,
    scratch: Vec<u8>,
}

#[cfg(feature = "libzstd")]
thread_local! {
    static LIBZSTD_CCTX: RefCell<LibzstdCctxPool> = RefCell::new({
        let mut cctx = zstd_safe::CCtx::create();
        cctx.set_parameter(zstd_safe::CParameter::ChecksumFlag(true))
            .expect("enable libzstd xxHash64 content checksum");
        cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(3))
            .expect("set initial libzstd compression level");
        LibzstdCctxPool {
            cctx,
            cached_level: 3,
        }
    });

    static LIBZSTD_DCTX: RefCell<LibzstdDctxPool> = RefCell::new(LibzstdDctxPool {
        dctx: zstd_safe::DCtx::create(),
        scratch: vec![0u8; 64 * 1024],
    });
}

/// Bundled `libzstd` (`zstd-sys =2.2.0+zstd.1.6.0`) RFC 8878 frame encoder with pooled `CCtx`
/// and xxHash64 content checksums. Level `0` emits a valid uncompressed RFC 8878 frame with
/// content checksum; levels `1..=19` use real `libzstd` compression levels.
#[cfg(feature = "libzstd")]
pub(crate) fn zstd_compress_frame_libzstd_into(input: &[u8], level: u8, output: &mut Vec<u8>) {
    if level == 0 {
        zstd_compress_frame_ruzstd_into(input, 0, output);
        return;
    }
    let clamped = i32::from(level.min(19));
    output.clear();
    let bound = zstd_safe::compress_bound(input.len());
    output.reserve(bound);
    LIBZSTD_CCTX.with(|cell| {
        let mut pool = cell.borrow_mut();
        pool.cctx
            .reset(zstd_safe::ResetDirective::SessionOnly)
            .expect("reset libzstd CCtx session");
        if pool.cached_level != clamped {
            pool.cctx
                .set_parameter(zstd_safe::CParameter::CompressionLevel(clamped))
                .expect("set libzstd compression level");
            // Keep level 19 within `MAX_ZSTD_DECODER_WINDOW_BYTES` (64 MiB = 2^26) so every
            // encoded frame is guaranteed decodable on both libzstd and ruzstd; lower levels use
            // their fast native default (`WindowLog(0)` <= 32 MiB).
            let max_wlog = if clamped >= 19 { 26 } else { 0 };
            pool.cctx
                .set_parameter(zstd_safe::CParameter::WindowLog(max_wlog))
                .expect("set libzstd window log cap");
            pool.cctx
                .set_parameter(zstd_safe::CParameter::ChecksumFlag(true))
                .expect("set libzstd checksum flag");
            pool.cached_level = clamped;
        }
        pool.cctx
            .compress2(output, input)
            .expect("libzstd compress2 into compress_bound buffer");
    });
}

/// Compresses `input` into `output` as a single standard RFC 8878 Zstandard frame with an
/// xxHash64 content checksum.
pub(crate) fn zstd_compress_frame_into(input: &[u8], level: u8, output: &mut Vec<u8>) {
    #[cfg(feature = "libzstd")]
    {
        zstd_compress_frame_libzstd_into(input, level, output);
    }
    #[cfg(not(feature = "libzstd"))]
    {
        zstd_compress_frame_ruzstd_into(input, level, output);
    }
}

/// Compresses `input` into a single standard RFC 8878 Zstandard frame with an xxHash64 content
/// checksum verified on decode.
///
/// Level `0` emits a valid uncompressed RFC 8878 frame; levels `1..=19` compress using bundled
/// `libzstd` when the default `libzstd` feature is enabled (or pure-Rust `ruzstd` under
/// `--no-default-features`).
#[must_use]
pub fn zstd_compress_frame(input: &[u8], level: u8) -> Vec<u8> {
    let mut output = Vec::new();
    zstd_compress_frame_into(input, level, &mut output);
    output
}

fn validate_zstd_frame_prefix(
    compressed: &[u8],
    max_bytes: usize,
    expected_len: Option<usize>,
) -> Result<(usize, u64), ZstdSegmentError> {
    if compressed.is_empty() {
        return Err(ZstdSegmentError::Corrupt("empty Zstd frame slice".into()));
    }
    if compressed.len() < 5 || compressed[0..4] != ZSTD_FRAME_MAGIC {
        return Err(ZstdSegmentError::Corrupt(
            "invalid Zstd frame magic header".into(),
        ));
    }
    if let Some(exp) = expected_len
        && exp > max_bytes
    {
        return Err(ZstdSegmentError::Corrupt(format!(
            "expected Zstd decompressed length {exp} exceeds hard limit {max_bytes}"
        )));
    }
    let cap = expected_len.map_or(max_bytes, |exp| exp.min(max_bytes));
    let max_window =
        (cap as u64).clamp(MIN_ZSTD_DECODER_WINDOW_BYTES, MAX_ZSTD_DECODER_WINDOW_BYTES);

    // Enforce exact RFC 8878 window-size bound before allocating or entering either decoder backend.
    let fhd = compressed[4];
    let single_segment = (fhd & 0x20) != 0;
    if !single_segment {
        let Some(&wd) = compressed.get(5) else {
            return Err(ZstdSegmentError::Corrupt(
                "truncated Zstd frame window descriptor".into(),
            ));
        };
        let exponent = u32::from(wd >> 3);
        let mantissa = u64::from(wd & 7);
        let window_base = 1u64
            .checked_shl(10 + exponent)
            .ok_or_else(|| ZstdSegmentError::Corrupt("Zstd frame window size overflow".into()))?;
        let window_size = window_base.saturating_add((window_base / 8).saturating_mul(mantissa));
        if window_size > max_window {
            return Err(ZstdSegmentError::Corrupt(format!(
                "Zstd decompression bomb rejected: frame window {window_size} exceeds limit of {max_window} bytes"
            )));
        }
    } else {
        // RFC 8878 §3.1.1.1.2: when Single_Segment_Flag == 1, Window_Size == Frame_Content_Size.
        let did_len: usize = match fhd & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let fcs_flag = fhd >> 6;
        let fcs_len: usize = match fcs_flag {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let fcs_off = 5 + did_len;
        let Some(fcs_bytes) = compressed.get(fcs_off..fcs_off + fcs_len) else {
            return Err(ZstdSegmentError::Corrupt(
                "truncated Zstd frame content size header".into(),
            ));
        };
        let fcs: u64 = match fcs_flag {
            0 => u64::from(fcs_bytes[0]),
            1 => u64::from(u16::from_le_bytes([fcs_bytes[0], fcs_bytes[1]])) + 256,
            2 => u64::from(u32::from_le_bytes([
                fcs_bytes[0],
                fcs_bytes[1],
                fcs_bytes[2],
                fcs_bytes[3],
            ])),
            _ => u64::from_le_bytes([
                fcs_bytes[0],
                fcs_bytes[1],
                fcs_bytes[2],
                fcs_bytes[3],
                fcs_bytes[4],
                fcs_bytes[5],
                fcs_bytes[6],
                fcs_bytes[7],
            ]),
        };
        if fcs > max_window {
            return Err(ZstdSegmentError::Corrupt(format!(
                "Zstd decompression bomb rejected: frame window {fcs} exceeds limit of {max_window} bytes"
            )));
        }
    }

    Ok((cap, max_window))
}

/// Pure-Rust `ruzstd` bomb-guarded RFC 8878 frame decoder.
#[cfg(any(test, not(feature = "libzstd")))]
pub(crate) fn zstd_decompress_frame_bounded_ruzstd(
    compressed: &[u8],
    max_bytes: usize,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, ZstdSegmentError> {
    let (cap, max_window) = validate_zstd_frame_prefix(compressed, max_bytes, expected_len)?;

    let decoder = StreamingDecoder::new_with_max_window_size(compressed, max_window)
        .map_err(|err| ZstdSegmentError::Corrupt(format!("invalid Zstd frame header: {err}")))?;
    let limit = (cap as u64).saturating_add(1);
    let mut limited = decoder.take(limit);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    limited
        .read_to_end(&mut out)
        .map_err(|err| ZstdSegmentError::Corrupt(format!("Zstd frame decode failed: {err}")))?;

    if out.len() > cap {
        return Err(ZstdSegmentError::Corrupt(format!(
            "Zstd decompression bomb rejected: output exceeded limit of {cap} bytes"
        )));
    }
    if let Some(exp) = expected_len
        && out.len() != exp
    {
        return Err(ZstdSegmentError::Corrupt(format!(
            "Zstd decompressed payload length mismatch: expected {exp}, got {}",
            out.len()
        )));
    }

    let inner = limited.into_inner();
    if !inner.decoder.is_finished() {
        return Err(ZstdSegmentError::Corrupt(
            "truncated Zstd frame (decoder did not reach end-of-frame)".into(),
        ));
    }
    if !inner.get_ref().is_empty() {
        return Err(ZstdSegmentError::Corrupt(format!(
            "trailing {} unconsumed byte(s) after Zstd frame",
            inner.get_ref().len()
        )));
    }
    // RFC 8878 Section 3.1.1.1.1: Frame_Content_Size is present when Single_Segment_Flag == 1
    // or Frame_Content_Size_Flag != 0. Reject frames whose declared size disagrees with decoded output.
    let fhd = compressed[4];
    let has_fcs = (fhd & 0x20) != 0 || (fhd >> 6) != 0;
    if has_fcs {
        let declared = inner.decoder.content_size();
        if declared != out.len() as u64 {
            return Err(ZstdSegmentError::Corrupt(format!(
                "Zstd declared frame content size mismatch: declared {declared}, decoded {}",
                out.len()
            )));
        }
    }
    if let Some(stored_checksum) = inner.decoder.get_checksum_from_data() {
        let computed = inner.decoder.get_calculated_checksum().ok_or_else(|| {
            ZstdSegmentError::Corrupt("missing calculated Zstd content checksum".into())
        })?;
        if stored_checksum != computed {
            return Err(ZstdSegmentError::Corrupt(format!(
                "Zstd content checksum mismatch: stored 0x{stored_checksum:08x}, computed 0x{computed:08x}"
            )));
        }
    }

    Ok(out)
}

/// Bundled `libzstd` bomb-guarded streaming RFC 8878 frame decoder.
///
/// Security invariant: NEVER sizes allocations from the frame header's declared
/// `Frame_Content_Size`. Streams through a fixed 64 KiB thread-local buffer against the exact
/// same hard byte cap, window bound, single-frame/zero-trailing-bytes check, and xxHash64
/// content-checksum verification as the `ruzstd` backend.
#[cfg(feature = "libzstd")]
pub(crate) fn zstd_decompress_frame_bounded_libzstd(
    compressed: &[u8],
    max_bytes: usize,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, ZstdSegmentError> {
    let (cap, max_window) = validate_zstd_frame_prefix(compressed, max_bytes, expected_len)?;
    // `validate_zstd_frame_prefix` already enforced the exact RFC 8878 `window_size <= max_window`
    // bound; set `WindowLogMax` to `ceil(log2(max_window))` so valid frames up to `max_window`
    // are always accepted by libzstd.
    let window_log = max_window
        .next_power_of_two()
        .trailing_zeros()
        .clamp(17, 26);

    LIBZSTD_DCTX.with(|cell| {
        let mut pool = cell.borrow_mut();
        let LibzstdDctxPool { dctx, scratch } = &mut *pool;
        dctx.reset(zstd_safe::ResetDirective::SessionAndParameters)
            .map_err(|code| {
                ZstdSegmentError::Corrupt(format!(
                    "libzstd DCtx reset failed: {}",
                    zstd_safe::get_error_name(code)
                ))
            })?;
        dctx.set_parameter(zstd_safe::DParameter::WindowLogMax(window_log))
            .map_err(|code| {
                ZstdSegmentError::Corrupt(format!(
                    "libzstd WindowLogMax failed: {}",
                    zstd_safe::get_error_name(code)
                ))
            })?;

        let mut in_buf = zstd_safe::InBuffer::around(compressed);
        let mut out = Vec::with_capacity(cap.min(64 * 1024));

        loop {
            let prev_in = in_buf.pos();
            let mut out_buf = zstd_safe::OutBuffer::around(&mut scratch[..]);
            let remaining = dctx
                .decompress_stream(&mut out_buf, &mut in_buf)
                .map_err(|code| {
                    let name = zstd_safe::get_error_name(code);
                    if name.contains("too much memory") {
                        ZstdSegmentError::Corrupt(format!(
                            "Zstd decompression bomb rejected: frame window exceeds limit of {max_window} bytes ({name})"
                        ))
                    } else {
                        ZstdSegmentError::Corrupt(format!("Zstd frame decode failed: {name}"))
                    }
                })?;
            let written = out_buf.as_slice();
            if out.len().saturating_add(written.len()) > cap {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "Zstd decompression bomb rejected: output exceeded limit of {cap} bytes"
                )));
            }
            out.extend_from_slice(written);

            if remaining == 0 {
                if in_buf.pos() != compressed.len() {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "trailing {} unconsumed byte(s) after Zstd frame",
                        compressed.len() - in_buf.pos()
                    )));
                }
                break;
            }
            if in_buf.pos() == prev_in && written.is_empty() {
                return Err(ZstdSegmentError::Corrupt(
                    "truncated Zstd frame (decoder did not reach end-of-frame)".into(),
                ));
            }
        }

        if let Some(exp) = expected_len
            && out.len() != exp
        {
            return Err(ZstdSegmentError::Corrupt(format!(
                "Zstd decompressed payload length mismatch: expected {exp}, got {}",
                out.len()
            )));
        }
        Ok(out)
    })
}

/// Decompresses a single RFC 8878 Zstandard frame with strict decompression-bomb protection.
///
/// Enforces:
/// - Non-empty input frame with standard RFC 8878 Zstd magic.
/// - Bounded Zstd window allocation (`<= 64 MiB`).
/// - Streaming decode strictly capped at `cap` (never allocating from untrusted declared content size).
/// - Exact output length verification when `expected_len` is supplied.
/// - Declared `Frame_Content_Size` verification when present in the frame header.
/// - Complete frame termination and zero trailing garbage bytes.
/// - Zstd content checksum verification whenever the frame carries a content checksum.
pub fn zstd_decompress_frame_bounded(
    compressed: &[u8],
    max_bytes: usize,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, ZstdSegmentError> {
    #[cfg(feature = "libzstd")]
    {
        zstd_decompress_frame_bounded_libzstd(compressed, max_bytes, expected_len)
    }
    #[cfg(not(feature = "libzstd"))]
    {
        zstd_decompress_frame_bounded_ruzstd(compressed, max_bytes, expected_len)
    }
}

// ---------------------------------------------------------------------------
// On-disk binary headers, footers, index entries, and metadata codecs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileHeader {
    kind: SegmentKind,
    flags: u32,
    first_block_num: u32,
    frame_blocks: u32,
    codec: u32,
}

impl FileHeader {
    fn encode(self) -> [u8; ZSEG_FILE_HEADER_BYTES] {
        let mut buf = [0u8; ZSEG_FILE_HEADER_BYTES];
        buf[0..8].copy_from_slice(&self.kind.magic());
        buf[8..12].copy_from_slice(&ZSEG_FORMAT_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..20].copy_from_slice(&self.first_block_num.to_le_bytes());
        buf[20..24].copy_from_slice(&self.frame_blocks.to_le_bytes());
        buf[24..28].copy_from_slice(&self.codec.to_le_bytes());
        let crc = crc32_ieee(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn decode(buf: &[u8; ZSEG_FILE_HEADER_BYTES]) -> Result<Self, ZstdSegmentError> {
        let kind = if buf[0..8] == BLOCK_ZSEG_MAGIC {
            SegmentKind::Blocks
        } else if buf[0..8] == SHIP_ZSEG_MAGIC {
            SegmentKind::Ship
        } else {
            return Err(ZstdSegmentError::Corrupt(
                "invalid Zstd segment file magic header".into(),
            ));
        };
        let stored_crc = u32::from_le_bytes(buf[28..32].try_into().expect("4 bytes"));
        let computed_crc = crc32_ieee(&buf[0..28]);
        if stored_crc != computed_crc {
            return Err(ZstdSegmentError::Corrupt(format!(
                "segment header CRC-32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            )));
        }
        let version = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        if version != ZSEG_FORMAT_VERSION {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unsupported Zstd segment version {version}"
            )));
        }
        let flags = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
        let allowed_flags = u32::from(StreamMask::ALL.bits()) | ZSEG_FLAG_SEALED;
        if (flags & !allowed_flags) != 0 {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unknown Zstd segment header flags 0x{flags:08x}"
            )));
        }
        let first_block_num = u32::from_le_bytes(buf[16..20].try_into().expect("4 bytes"));
        let frame_blocks = u32::from_le_bytes(buf[20..24].try_into().expect("4 bytes"));
        if frame_blocks == 0 || frame_blocks > MAX_FRAME_BLOCKS || !frame_blocks.is_power_of_two() {
            return Err(ZstdSegmentError::Corrupt(format!(
                "invalid frame_blocks {frame_blocks} in segment header"
            )));
        }
        let codec = u32::from_le_bytes(buf[24..28].try_into().expect("4 bytes"));
        if codec != ZSEG_CODEC_ZSTD {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unsupported Zstd segment codec {codec}"
            )));
        }
        Ok(Self {
            kind,
            flags,
            first_block_num,
            frame_blocks,
            codec,
        })
    }

    const fn is_sealed(self) -> bool {
        (self.flags & ZSEG_FLAG_SEALED) != 0
    }
}

/// One record inside a [`PreparedBulkChunk`], carrying the metadata needed to advance the
/// store's head, LIB, and stream ranges without `tip.wal`.
#[derive(Debug, Clone)]
pub(crate) struct BulkChunkEntry {
    pub(crate) block_num: u32,
    pub(crate) block_id: Checksum256,
    pub(crate) prev_block_id: Option<Checksum256>,
    pub(crate) last_irreversible: BlockPosition,
    pub(crate) has_raw_block: bool,
    pub(crate) has_traces: bool,
    pub(crate) has_deltas: bool,
    pub(crate) has_finality_data: bool,
    raw_len: usize,
    traces_len: usize,
    deltas_len: usize,
    finality_len: usize,
}

fn entry_stream_lens(entry: &BulkChunkEntry) -> [usize; 4] {
    [
        if entry.has_raw_block {
            entry.raw_len
        } else {
            0
        },
        if entry.has_traces {
            entry.traces_len
        } else {
            0
        },
        if entry.has_deltas {
            entry.deltas_len
        } else {
            0
        },
        if entry.has_finality_data {
            entry.finality_len
        } else {
            0
        },
    ]
}

/// A fully encoded columnar chunk produced off the writer thread for direct bulk commit.
#[derive(Debug, Clone)]
pub(crate) struct PreparedBulkChunk {
    kind: SegmentKind,
    first_bn: u32,
    last_bn: u32,
    block_count: u16,
    stream_mask: StreamMask,
    entries: Vec<BulkChunkEntry>,
    bytes: Vec<u8>,
}

impl ZstdSegmentStore {
    /// Validates one offline bulk record before it is queued for compression: block height,
    /// payload ceilings, and PRR-056 per-record chunk fit limits for `kind`.
    pub(crate) fn validate_bulk_record(
        kind: SegmentKind,
        record: &ShipBlockRecord,
        enabled_streams: StreamMask,
        max_stream_override: Option<usize>,
    ) -> Result<(), ZstdSegmentError> {
        if record.block_num == 0 {
            return Err(ZstdSegmentError::NonContiguous {
                expected: 1,
                actual: 0,
            });
        }
        let max_stream = max_stream_override.unwrap_or_else(|| bulk_max_stream_for_kind(kind));
        let lens = match kind {
            SegmentKind::Blocks => [record.raw_block.as_ref().map_or(0, Vec::len), 0, 0, 0],
            SegmentKind::Ship => [
                if enabled_streams.contains(StreamMask::RAW_BLOCK) {
                    record.raw_block.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::TRACES) {
                    record.traces.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::DELTAS) {
                    record.deltas.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::FINALITY_DATA) {
                    record.finality_data.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
            ],
        };
        check_record_fits_chunk(record.block_num, lens, max_stream)
    }
}

impl PreparedBulkChunk {
    pub(crate) fn entries(&self) -> &[BulkChunkEntry] {
        &self.entries
    }

    pub(crate) fn encoded_bytes(&self) -> usize {
        self.bytes.len()
    }
}

fn bulk_max_stream_for_kind(kind: SegmentKind) -> usize {
    match kind {
        SegmentKind::Blocks => MAX_ZSTD_BLOCK_PAYLOAD_BYTES,
        SegmentKind::Ship => MAX_ZSTD_SHIP_PAYLOAD_BYTES,
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkHeader {
    first_bn: u32,
    block_count: u16,
    stream_mask: StreamMask,
    meta_comp_len: u32,
    raw_comp_len: u32,
    trace_comp_len: u32,
    delta_comp_len: u32,
    finality_comp_len: u32,
}

impl ChunkHeader {
    fn encode(self) -> [u8; ZSEG_CHUNK_HEADER_BYTES] {
        let mut buf = [0u8; ZSEG_CHUNK_HEADER_BYTES];
        buf[0..4].copy_from_slice(&CHUNK_MAGIC);
        buf[4..8].copy_from_slice(&self.first_bn.to_le_bytes());
        buf[8..10].copy_from_slice(&self.block_count.to_le_bytes());
        buf[10..12].copy_from_slice(&self.stream_mask.bits().to_le_bytes());
        buf[12..16].copy_from_slice(&self.meta_comp_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.raw_comp_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.trace_comp_len.to_le_bytes());
        buf[24..28].copy_from_slice(&self.delta_comp_len.to_le_bytes());
        buf[28..32].copy_from_slice(&self.finality_comp_len.to_le_bytes());
        buf
    }

    fn decode(
        buf: &[u8; ZSEG_CHUNK_HEADER_BYTES],
        frame_blocks: u32,
    ) -> Result<Self, ZstdSegmentError> {
        if buf[0..4] != CHUNK_MAGIC {
            return Err(ZstdSegmentError::Corrupt(
                "invalid chunk magic header".into(),
            ));
        }
        let first_bn = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
        let block_count = u16::from_le_bytes(buf[8..10].try_into().expect("2 bytes"));
        let mask_raw = u16::from_le_bytes(buf[10..12].try_into().expect("2 bytes"));
        let Some(stream_mask) = StreamMask::from_bits(mask_raw) else {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unknown stream_mask bits 0x{mask_raw:04x} in chunk header"
            )));
        };
        if first_bn == 0 || block_count == 0 || u32::from(block_count) > frame_blocks {
            return Err(ZstdSegmentError::Corrupt(format!(
                "invalid chunk block range first_bn={first_bn}, block_count={block_count}, frame_blocks={frame_blocks}"
            )));
        }
        let meta_comp_len = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
        let raw_comp_len = u32::from_le_bytes(buf[16..20].try_into().expect("4 bytes"));
        let trace_comp_len = u32::from_le_bytes(buf[20..24].try_into().expect("4 bytes"));
        let delta_comp_len = u32::from_le_bytes(buf[24..28].try_into().expect("4 bytes"));
        let finality_comp_len = u32::from_le_bytes(buf[28..32].try_into().expect("4 bytes"));

        if meta_comp_len == 0 {
            return Err(ZstdSegmentError::Corrupt(
                "chunk header has zero meta_comp_len".into(),
            ));
        }
        let checks = [
            (StreamMask::RAW_BLOCK, raw_comp_len, "raw"),
            (StreamMask::TRACES, trace_comp_len, "trace"),
            (StreamMask::DELTAS, delta_comp_len, "delta"),
            (StreamMask::FINALITY_DATA, finality_comp_len, "finality"),
        ];
        for (bit, len, name) in checks {
            if stream_mask.contains(bit) != (len > 0) {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "chunk header stream_mask/length mismatch for {name}: mask={}, len={len}",
                    stream_mask.contains(bit)
                )));
            }
        }

        let hdr = Self {
            first_bn,
            block_count,
            stream_mask,
            meta_comp_len,
            raw_comp_len,
            trace_comp_len,
            delta_comp_len,
            finality_comp_len,
        };
        let _ = hdr.total_bytes()?;
        Ok(hdr)
    }

    fn total_bytes(self) -> Result<u32, ZstdSegmentError> {
        let sum = (ZSEG_CHUNK_HEADER_BYTES as u64)
            + u64::from(self.meta_comp_len)
            + u64::from(self.raw_comp_len)
            + u64::from(self.trace_comp_len)
            + u64::from(self.delta_comp_len)
            + u64::from(self.finality_comp_len)
            + (ZSEG_CHUNK_TRAILER_BYTES as u64);
        if sum > MAX_CHUNK_COMPRESSED_BYTES || sum > u64::from(u32::MAX) {
            return Err(ZstdSegmentError::Corrupt(format!(
                "chunk total byte size {sum} exceeds maximum {MAX_CHUNK_COMPRESSED_BYTES}"
            )));
        }
        Ok(sum as u32)
    }

    const fn meta_offset(self, chunk_offset: u64) -> u64 {
        chunk_offset + (ZSEG_CHUNK_HEADER_BYTES as u64)
    }

    const fn raw_offset(self, chunk_offset: u64) -> u64 {
        self.meta_offset(chunk_offset) + (self.meta_comp_len as u64)
    }

    const fn trace_offset(self, chunk_offset: u64) -> u64 {
        self.raw_offset(chunk_offset) + (self.raw_comp_len as u64)
    }

    const fn delta_offset(self, chunk_offset: u64) -> u64 {
        self.trace_offset(chunk_offset) + (self.trace_comp_len as u64)
    }

    const fn finality_offset(self, chunk_offset: u64) -> u64 {
        self.delta_offset(chunk_offset) + (self.delta_comp_len as u64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SealedFooter {
    total_chunks: u64,
    last_bn: u32,
    stream_mask: StreamMask,
    embedded_idx_off: u64,
}

impl SealedFooter {
    fn encode(self) -> [u8; ZSEG_FOOTER_BYTES] {
        let mut buf = [0u8; ZSEG_FOOTER_BYTES];
        buf[0..8].copy_from_slice(&self.total_chunks.to_le_bytes());
        buf[8..12].copy_from_slice(&self.last_bn.to_le_bytes());
        buf[12..16].copy_from_slice(&u32::from(self.stream_mask.bits()).to_le_bytes());
        buf[16..24].copy_from_slice(&self.embedded_idx_off.to_le_bytes());
        let crc = crc32_ieee(&buf[0..24]);
        buf[24..28].copy_from_slice(&crc.to_le_bytes());
        buf[28..32].copy_from_slice(&FOOTER_MAGIC);
        buf
    }

    fn decode(buf: &[u8; ZSEG_FOOTER_BYTES]) -> Result<Self, ZstdSegmentError> {
        if buf[28..32] != FOOTER_MAGIC {
            return Err(ZstdSegmentError::Corrupt(
                "invalid sealed segment footer magic (expected ENDZ)".into(),
            ));
        }
        let stored_crc = u32::from_le_bytes(buf[24..28].try_into().expect("4 bytes"));
        let computed_crc = crc32_ieee(&buf[0..24]);
        if stored_crc != computed_crc {
            return Err(ZstdSegmentError::Corrupt(format!(
                "sealed segment footer CRC-32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            )));
        }
        let total_chunks = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let last_bn = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        let mask_u32 = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
        let mask_u16 = u16::try_from(mask_u32).map_err(|_| {
            ZstdSegmentError::Corrupt(format!("invalid footer stream_mask 0x{mask_u32:08x}"))
        })?;
        let Some(stream_mask) = StreamMask::from_bits(mask_u16) else {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unknown footer stream_mask bits 0x{mask_u16:04x}"
            )));
        };
        let embedded_idx_off = u64::from_le_bytes(buf[16..24].try_into().expect("8 bytes"));
        Ok(Self {
            total_chunks,
            last_bn,
            stream_mask,
            embedded_idx_off,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZidxEntry {
    chunk_offset: u64,
    chunk_total_bytes: u32,
    block_count: u16,
    stream_mask: StreamMask,
}

impl ZidxEntry {
    fn encode(self) -> [u8; ZIDX_ENTRY_BYTES] {
        let mut buf = [0u8; ZIDX_ENTRY_BYTES];
        buf[0..8].copy_from_slice(&self.chunk_offset.to_le_bytes());
        buf[8..12].copy_from_slice(&self.chunk_total_bytes.to_le_bytes());
        buf[12..14].copy_from_slice(&self.block_count.to_le_bytes());
        buf[14..16].copy_from_slice(&self.stream_mask.bits().to_le_bytes());
        buf
    }

    fn decode(buf: &[u8; ZIDX_ENTRY_BYTES], frame_blocks: u32) -> Result<Self, ZstdSegmentError> {
        let chunk_offset = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
        let chunk_total_bytes = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        let block_count = u16::from_le_bytes(buf[12..14].try_into().expect("2 bytes"));
        let mask_raw = u16::from_le_bytes(buf[14..16].try_into().expect("2 bytes"));
        let Some(stream_mask) = StreamMask::from_bits(mask_raw) else {
            return Err(ZstdSegmentError::Corrupt(format!(
                "invalid stream_mask 0x{mask_raw:04x} in .zidx entry"
            )));
        };
        if chunk_offset < ZSEG_FILE_HEADER_BYTES as u64
            || (chunk_total_bytes as usize) < ZSEG_CHUNK_HEADER_BYTES + ZSEG_CHUNK_TRAILER_BYTES
            || block_count == 0
            || u32::from(block_count) > frame_blocks
        {
            return Err(ZstdSegmentError::Corrupt(format!(
                "invalid .zidx entry offset={chunk_offset} len={chunk_total_bytes} count={block_count}"
            )));
        }
        Ok(Self {
            chunk_offset,
            chunk_total_bytes,
            block_count,
            stream_mask,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TipWalHeader {
    kind: SegmentKind,
    flags: u32,
    first_block_num: u32,
    rewind_target_bn: u32,
}

impl TipWalHeader {
    fn encode(self) -> [u8; TIP_WAL_HEADER_BYTES] {
        let mut buf = [0u8; TIP_WAL_HEADER_BYTES];
        buf[0..8].copy_from_slice(&TIP_WAL_MAGIC);
        buf[8..12].copy_from_slice(&ZSEG_FORMAT_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&self.kind.wal_kind_tag().to_le_bytes());
        buf[16..20].copy_from_slice(&self.flags.to_le_bytes());
        buf[20..24].copy_from_slice(&self.first_block_num.to_le_bytes());
        buf[24..28].copy_from_slice(&self.rewind_target_bn.to_le_bytes());
        let crc = crc32_ieee(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn decode(
        buf: &[u8; TIP_WAL_HEADER_BYTES],
        expected_kind: SegmentKind,
    ) -> Result<Self, ZstdSegmentError> {
        if buf[0..8] != TIP_WAL_MAGIC {
            return Err(ZstdSegmentError::Corrupt(
                "invalid tip.wal magic header".into(),
            ));
        }
        let stored_crc = u32::from_le_bytes(buf[28..32].try_into().expect("4 bytes"));
        let computed_crc = crc32_ieee(&buf[0..28]);
        if stored_crc != computed_crc {
            return Err(ZstdSegmentError::Corrupt(format!(
                "tip.wal header CRC-32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            )));
        }
        let version = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
        if version != ZSEG_FORMAT_VERSION {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unsupported tip.wal version {version}"
            )));
        }
        let kind_tag = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
        if kind_tag != expected_kind.wal_kind_tag() {
            return Err(ZstdSegmentError::Corrupt(format!(
                "tip.wal kind mismatch: expected {}, got {kind_tag}",
                expected_kind.wal_kind_tag()
            )));
        }
        let flags = u32::from_le_bytes(buf[16..20].try_into().expect("4 bytes"));
        if (flags & !TIP_WAL_FLAG_REWIND) != 0 {
            return Err(ZstdSegmentError::Corrupt(format!(
                "unknown tip.wal flags 0x{flags:08x}"
            )));
        }
        let first_block_num = u32::from_le_bytes(buf[20..24].try_into().expect("4 bytes"));
        let rewind_target_bn = u32::from_le_bytes(buf[24..28].try_into().expect("4 bytes"));
        Ok(Self {
            kind: expected_kind,
            flags,
            first_block_num,
            rewind_target_bn,
        })
    }
}

/// Stored block id together with its optional raw signed-block payload.
type BlockIdAndRaw = (Checksum256, Option<Vec<u8>>);

/// Unified internal block/SHiP record stored in `tip.wal` and packed into columnar chunks.
#[derive(Debug, Clone)]
struct StoredRecord {
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Option<Checksum256>,
    last_irreversible: BlockPosition,
    raw_block: Option<Vec<u8>>,
    traces: Option<Vec<u8>>,
    deltas: Option<Vec<u8>>,
    finality_data: Option<Vec<u8>>,
}

impl StoredRecord {
    fn from_block(block_num: u32, block_id: Checksum256, raw_block: &[u8]) -> Self {
        Self {
            block_num,
            block_id,
            prev_block_id: None,
            last_irreversible: BlockPosition {
                block_num,
                block_id,
            },
            raw_block: Some(raw_block.to_vec()),
            traces: None,
            deltas: None,
            finality_data: None,
        }
    }

    fn from_ship(
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        enabled_streams: StreamMask,
    ) -> Self {
        Self {
            block_num: record.block_num,
            block_id: record.block_id,
            prev_block_id: record.prev_block_id,
            last_irreversible,
            raw_block: if enabled_streams.contains(StreamMask::RAW_BLOCK) {
                record.raw_block.clone()
            } else {
                None
            },
            traces: if enabled_streams.contains(StreamMask::TRACES) {
                record.traces.clone()
            } else {
                None
            },
            deltas: if enabled_streams.contains(StreamMask::DELTAS) {
                record.deltas.clone()
            } else {
                None
            },
            finality_data: if enabled_streams.contains(StreamMask::FINALITY_DATA) {
                record.finality_data.clone()
            } else {
                None
            },
        }
    }

    fn record_flags(&self) -> u16 {
        let mut flags = 0u16;
        if self.prev_block_id.is_some() {
            flags |= REC_FLAG_HAS_PREV_BLOCK_ID;
        }
        if self.raw_block.is_some() {
            flags |= REC_FLAG_HAS_RAW_BLOCK;
        }
        if self.traces.is_some() {
            flags |= REC_FLAG_HAS_TRACES;
        }
        if self.deltas.is_some() {
            flags |= REC_FLAG_HAS_DELTAS;
        }
        if self.finality_data.is_some() {
            flags |= REC_FLAG_HAS_FINALITY_DATA;
        }
        flags
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockMetaEntry {
    rec_flags: u16,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    last_irreversible: BlockPosition,
    raw_len: u32,
    traces_len: u32,
    deltas_len: u32,
    finality_len: u32,
    raw_offset: usize,
    traces_offset: usize,
    deltas_offset: usize,
    finality_offset: usize,
}

#[derive(Debug, Clone)]
struct DecodedChunkMeta {
    entries: Vec<BlockMetaEntry>,
    total_raw_bytes: usize,
    total_traces_bytes: usize,
    total_deltas_bytes: usize,
    total_finality_bytes: usize,
}

impl DecodedChunkMeta {
    fn decode(
        kind: SegmentKind,
        bytes: &[u8],
        expected_count: u16,
        stream_mask: StreamMask,
    ) -> Result<Self, ZstdSegmentError> {
        let count = usize::from(expected_count);
        match kind {
            SegmentKind::Blocks => {
                let expected_len = BLOCK_META_HEADER_BYTES + count * BLOCK_META_ENTRY_BYTES;
                if bytes.len() != expected_len {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "block chunk metadata size mismatch: expected {expected_len}, got {}",
                        bytes.len()
                    )));
                }
                let encoded_count = u16::from_le_bytes(bytes[0..2].try_into().expect("2 bytes"));
                let kind_tag = u16::from_le_bytes(bytes[2..4].try_into().expect("2 bytes"));
                if encoded_count != expected_count || kind_tag != BLOCK_META_KIND_TAG {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "block chunk metadata header mismatch: count={encoded_count} (expected {expected_count}), tag={kind_tag}"
                    )));
                }
                let mut entries = Vec::with_capacity(count);
                let mut raw_offset = 0usize;
                for i in 0..count {
                    let base = BLOCK_META_HEADER_BYTES + i * BLOCK_META_ENTRY_BYTES;
                    let block_id = Checksum256::from_bytes(
                        bytes[base..base + 32].try_into().expect("32 bytes"),
                    );
                    let raw_len = u32::from_le_bytes(
                        bytes[base + 32..base + 36].try_into().expect("4 bytes"),
                    );
                    let next_raw = raw_offset.checked_add(raw_len as usize).ok_or_else(|| {
                        ZstdSegmentError::Corrupt("raw_block length overflow".into())
                    })?;
                    entries.push(BlockMetaEntry {
                        rec_flags: REC_FLAG_HAS_RAW_BLOCK,
                        block_id,
                        prev_block_id: Checksum256::ZERO,
                        last_irreversible: BlockPosition::default(),
                        raw_len,
                        traces_len: 0,
                        deltas_len: 0,
                        finality_len: 0,
                        raw_offset,
                        traces_offset: 0,
                        deltas_offset: 0,
                        finality_offset: 0,
                    });
                    raw_offset = next_raw;
                }
                if !stream_mask.contains(StreamMask::RAW_BLOCK) {
                    return Err(ZstdSegmentError::Corrupt(
                        "block chunk missing RAW_BLOCK stream_mask bit".into(),
                    ));
                }
                Ok(Self {
                    entries,
                    total_raw_bytes: raw_offset,
                    total_traces_bytes: 0,
                    total_deltas_bytes: 0,
                    total_finality_bytes: 0,
                })
            }
            SegmentKind::Ship => {
                let expected_len = SHIP_META_HEADER_BYTES + count * SHIP_META_ENTRY_BYTES;
                if bytes.len() != expected_len {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "SHiP chunk metadata size mismatch: expected {expected_len}, got {}",
                        bytes.len()
                    )));
                }
                let encoded_count = u16::from_le_bytes(bytes[0..2].try_into().expect("2 bytes"));
                let kind_tag = u16::from_le_bytes(bytes[2..4].try_into().expect("2 bytes"));
                if encoded_count != expected_count || kind_tag != SHIP_META_KIND_TAG {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "SHiP chunk metadata header mismatch: count={encoded_count} (expected {expected_count}), tag={kind_tag}"
                    )));
                }
                let mut entries = Vec::with_capacity(count);
                let mut raw_offset = 0usize;
                let mut traces_offset = 0usize;
                let mut deltas_offset = 0usize;
                let mut finality_offset = 0usize;
                for i in 0..count {
                    let base = SHIP_META_HEADER_BYTES + i * SHIP_META_ENTRY_BYTES;
                    let rec_flags =
                        u16::from_le_bytes(bytes[base..base + 2].try_into().expect("2 bytes"));
                    let reserved =
                        u16::from_le_bytes(bytes[base + 2..base + 4].try_into().expect("2 bytes"));
                    if (rec_flags & !ALL_REC_FLAGS) != 0 || reserved != 0 {
                        return Err(ZstdSegmentError::Corrupt(format!(
                            "invalid SHiP meta flags 0x{rec_flags:04x} reserved=0x{reserved:04x}"
                        )));
                    }
                    let block_id = Checksum256::from_bytes(
                        bytes[base + 4..base + 36].try_into().expect("32 bytes"),
                    );
                    let prev_block_id = Checksum256::from_bytes(
                        bytes[base + 36..base + 68].try_into().expect("32 bytes"),
                    );
                    let lib_bn = u32::from_le_bytes(
                        bytes[base + 68..base + 72].try_into().expect("4 bytes"),
                    );
                    let lib_id = Checksum256::from_bytes(
                        bytes[base + 72..base + 104].try_into().expect("32 bytes"),
                    );
                    let raw_len = u32::from_le_bytes(
                        bytes[base + 104..base + 108].try_into().expect("4 bytes"),
                    );
                    let traces_len = u32::from_le_bytes(
                        bytes[base + 108..base + 112].try_into().expect("4 bytes"),
                    );
                    let deltas_len = u32::from_le_bytes(
                        bytes[base + 112..base + 116].try_into().expect("4 bytes"),
                    );
                    let finality_len = u32::from_le_bytes(
                        bytes[base + 116..base + 120].try_into().expect("4 bytes"),
                    );

                    if ((rec_flags & REC_FLAG_HAS_RAW_BLOCK) == 0 && raw_len != 0)
                        || ((rec_flags & REC_FLAG_HAS_TRACES) == 0 && traces_len != 0)
                        || ((rec_flags & REC_FLAG_HAS_DELTAS) == 0 && deltas_len != 0)
                        || ((rec_flags & REC_FLAG_HAS_FINALITY_DATA) == 0 && finality_len != 0)
                    {
                        return Err(ZstdSegmentError::Corrupt(
                            "non-zero stream length for absent SHiP stream in chunk metadata"
                                .into(),
                        ));
                    }
                    if ((rec_flags & REC_FLAG_HAS_RAW_BLOCK) != 0
                        && !stream_mask.contains(StreamMask::RAW_BLOCK))
                        || ((rec_flags & REC_FLAG_HAS_TRACES) != 0
                            && !stream_mask.contains(StreamMask::TRACES))
                        || ((rec_flags & REC_FLAG_HAS_DELTAS) != 0
                            && !stream_mask.contains(StreamMask::DELTAS))
                        || ((rec_flags & REC_FLAG_HAS_FINALITY_DATA) != 0
                            && !stream_mask.contains(StreamMask::FINALITY_DATA))
                    {
                        return Err(ZstdSegmentError::Corrupt(
                            "SHiP record stream flag set without matching chunk stream_mask bit"
                                .into(),
                        ));
                    }

                    let next_raw = raw_offset.checked_add(raw_len as usize).ok_or_else(|| {
                        ZstdSegmentError::Corrupt("raw_block length overflow".into())
                    })?;
                    let next_traces =
                        traces_offset
                            .checked_add(traces_len as usize)
                            .ok_or_else(|| {
                                ZstdSegmentError::Corrupt("traces length overflow".into())
                            })?;
                    let next_deltas =
                        deltas_offset
                            .checked_add(deltas_len as usize)
                            .ok_or_else(|| {
                                ZstdSegmentError::Corrupt("deltas length overflow".into())
                            })?;
                    let next_finality = finality_offset
                        .checked_add(finality_len as usize)
                        .ok_or_else(|| {
                            ZstdSegmentError::Corrupt("finality length overflow".into())
                        })?;

                    entries.push(BlockMetaEntry {
                        rec_flags,
                        block_id,
                        prev_block_id,
                        last_irreversible: BlockPosition {
                            block_num: lib_bn,
                            block_id: lib_id,
                        },
                        raw_len,
                        traces_len,
                        deltas_len,
                        finality_len,
                        raw_offset,
                        traces_offset,
                        deltas_offset,
                        finality_offset,
                    });
                    raw_offset = next_raw;
                    traces_offset = next_traces;
                    deltas_offset = next_deltas;
                    finality_offset = next_finality;
                }
                Ok(Self {
                    entries,
                    total_raw_bytes: raw_offset,
                    total_traces_bytes: traces_offset,
                    total_deltas_bytes: deltas_offset,
                    total_finality_bytes: finality_offset,
                })
            }
        }
    }

    fn approx_bytes(&self) -> usize {
        self.entries.len() * std::mem::size_of::<BlockMetaEntry>()
    }
}

fn expected_meta_uncompressed_len(kind: SegmentKind, block_count: u16) -> usize {
    let count = usize::from(block_count);
    match kind {
        SegmentKind::Blocks => BLOCK_META_HEADER_BYTES + count * BLOCK_META_ENTRY_BYTES,
        SegmentKind::Ship => SHIP_META_HEADER_BYTES + count * SHIP_META_ENTRY_BYTES,
    }
}

const STREAM_NAMES: [&str; 4] = ["raw_block", "traces", "deltas", "finality_data"];

/// Per-stream uncompressed lengths `[raw, traces, deltas, finality]` of a stored record.
fn stored_record_stream_lens(rec: &StoredRecord) -> [usize; 4] {
    [
        rec.raw_block.as_ref().map_or(0, Vec::len),
        rec.traces.as_ref().map_or(0, Vec::len),
        rec.deltas.as_ref().map_or(0, Vec::len),
        rec.finality_data.as_ref().map_or(0, Vec::len),
    ]
}

/// Per-stream uncompressed lengths `[raw, traces, deltas, finality]` of a `tip.wal` entry.
fn tip_entry_stream_lens(entry: &TipEntry) -> [usize; 4] {
    [
        entry.raw_len as usize,
        entry.traces_len as usize,
        entry.deltas_len as usize,
        entry.finality_len as usize,
    ]
}

/// Rejects a single record that could never be packed into a chunk the reader accepts:
/// every stream must fit `max_stream` bytes and all streams together
/// [`MAX_CHUNK_TOTAL_PAYLOAD_BYTES`] (PRR-056).
fn check_record_fits_chunk(
    block_num: u32,
    lens: [usize; 4],
    max_stream: usize,
) -> Result<(), ZstdSegmentError> {
    for (len, stream) in lens.into_iter().zip(STREAM_NAMES) {
        if len > max_stream {
            return Err(ZstdSegmentError::RecordTooLarge {
                block_num,
                stream,
                len,
                limit: max_stream,
            });
        }
    }
    let total = lens
        .iter()
        .fold(0usize, |acc, &len| acc.saturating_add(len));
    if total > MAX_CHUNK_TOTAL_PAYLOAD_BYTES {
        return Err(ZstdSegmentError::RecordTooLarge {
            block_num,
            stream: "total",
            len: total,
            limit: MAX_CHUNK_TOTAL_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// Returns how many leading records (given as per-stream lengths) fit in one chunk whose every
/// stream stays within `max_stream` decoded bytes (the reader's cap) and whose summed payload
/// stays within [`MAX_CHUNK_TOTAL_PAYLOAD_BYTES`] (PRR-056).
fn chunk_fit_count(lens: impl IntoIterator<Item = [usize; 4]>, max_stream: usize) -> usize {
    let mut sums = [0usize; 4];
    let mut total = 0usize;
    let mut count = 0usize;
    for rec in lens {
        let mut next = sums;
        for (sum, len) in next.iter_mut().zip(rec) {
            *sum = sum.saturating_add(len);
        }
        let next_total = rec.iter().fold(total, |acc, &len| acc.saturating_add(len));
        if next.iter().any(|&sum| sum > max_stream) || next_total > MAX_CHUNK_TOTAL_PAYLOAD_BYTES {
            break;
        }
        sums = next;
        total = next_total;
        count += 1;
    }
    count
}

/// Test-only record of durability-relevant operations (fsyncs and renames) in program order,
/// so regression tests can assert crash-safe ordering (PRR-055).
#[cfg(test)]
mod durability_trace {
    use std::cell::RefCell;

    thread_local! {
        static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(event: &'static str) {
        EVENTS.with(|e| e.borrow_mut().push(event));
    }

    pub(super) fn take() -> Vec<&'static str> {
        EVENTS.with(|e| std::mem::take(&mut *e.borrow_mut()))
    }
}

#[cfg(test)]
fn trace_durability(event: &'static str) {
    durability_trace::record(event);
}

/// Test-only access to the durability trace for crate-level integration tests.
#[cfg(test)]
pub(crate) fn take_durability_trace_for_test() -> Vec<&'static str> {
    durability_trace::take()
}

// Test-only count of `sync_data`/`sync_all` calls made through `ZstdSegmentStore::sync_all`,
// used to verify offline repack entry points still reach the final barrier. Thread-local so
// parallel tests cannot satisfy each other's assertion.
#[cfg(test)]
thread_local! {
    static SYNC_ALL_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_sync_all_calls_for_test() {
    SYNC_ALL_CALLS.set(0);
}

#[cfg(test)]
pub(crate) fn sync_all_calls_for_test() -> u64 {
    SYNC_ALL_CALLS.get()
}

#[cfg(not(test))]
#[inline]
fn trace_durability(_event: &'static str) {}

#[derive(Clone, Copy)]
struct ChunkRecordView<'a> {
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Option<Checksum256>,
    last_irreversible: BlockPosition,
    raw_block: Option<&'a [u8]>,
    traces: Option<&'a [u8]>,
    deltas: Option<&'a [u8]>,
    finality_data: Option<&'a [u8]>,
}

impl<'a> ChunkRecordView<'a> {
    fn from_stored(rec: &'a StoredRecord) -> Self {
        Self {
            block_num: rec.block_num,
            block_id: rec.block_id,
            prev_block_id: rec.prev_block_id,
            last_irreversible: rec.last_irreversible,
            raw_block: rec.raw_block.as_deref(),
            traces: rec.traces.as_deref(),
            deltas: rec.deltas.as_deref(),
            finality_data: rec.finality_data.as_deref(),
        }
    }

    fn from_ship(
        rec: &'a ShipBlockRecord,
        last_irreversible: BlockPosition,
        enabled_streams: StreamMask,
    ) -> Self {
        Self {
            block_num: rec.block_num,
            block_id: rec.block_id,
            prev_block_id: rec.prev_block_id,
            last_irreversible,
            raw_block: if enabled_streams.contains(StreamMask::RAW_BLOCK) {
                rec.raw_block.as_deref()
            } else {
                None
            },
            traces: if enabled_streams.contains(StreamMask::TRACES) {
                rec.traces.as_deref()
            } else {
                None
            },
            deltas: if enabled_streams.contains(StreamMask::DELTAS) {
                rec.deltas.as_deref()
            } else {
                None
            },
            finality_data: if enabled_streams.contains(StreamMask::FINALITY_DATA) {
                rec.finality_data.as_deref()
            } else {
                None
            },
        }
    }

    fn record_flags(&self) -> u16 {
        let mut flags = 0u16;
        if self.prev_block_id.is_some() {
            flags |= REC_FLAG_HAS_PREV_BLOCK_ID;
        }
        if self.raw_block.is_some() {
            flags |= REC_FLAG_HAS_RAW_BLOCK;
        }
        if self.traces.is_some() {
            flags |= REC_FLAG_HAS_TRACES;
        }
        if self.deltas.is_some() {
            flags |= REC_FLAG_HAS_DELTAS;
        }
        if self.finality_data.is_some() {
            flags |= REC_FLAG_HAS_FINALITY_DATA;
        }
        flags
    }

    fn stream_lens(&self) -> [usize; 4] {
        [
            self.raw_block.map_or(0, <[u8]>::len),
            self.traces.map_or(0, <[u8]>::len),
            self.deltas.map_or(0, <[u8]>::len),
            self.finality_data.map_or(0, <[u8]>::len),
        ]
    }
}

#[derive(Default)]
struct ChunkEncodeScratch {
    meta_plain: Vec<u8>,
    raw_buf: Vec<u8>,
    trace_buf: Vec<u8>,
    delta_buf: Vec<u8>,
    finality_buf: Vec<u8>,
    meta_zstd: Vec<u8>,
    raw_zstd: Vec<u8>,
    trace_zstd: Vec<u8>,
    delta_zstd: Vec<u8>,
    finality_zstd: Vec<u8>,
}

impl ChunkEncodeScratch {
    fn reset_and_trim(&mut self) {
        fn trim_buf(buf: &mut Vec<u8>) {
            buf.clear();
            if buf.capacity() > MAX_RETAINED_SCRATCH_BYTES {
                buf.shrink_to(MAX_RETAINED_SCRATCH_BYTES);
            }
        }
        trim_buf(&mut self.meta_plain);
        trim_buf(&mut self.raw_buf);
        trim_buf(&mut self.trace_buf);
        trim_buf(&mut self.delta_buf);
        trim_buf(&mut self.finality_buf);
        trim_buf(&mut self.meta_zstd);
        trim_buf(&mut self.raw_zstd);
        trim_buf(&mut self.trace_zstd);
        trim_buf(&mut self.delta_zstd);
        trim_buf(&mut self.finality_zstd);
    }
}

thread_local! {
    static CHUNK_ENCODE_SCRATCH: RefCell<ChunkEncodeScratch> =
        RefCell::new(ChunkEncodeScratch::default());
}

/// Packs `records` (`1..=frame_blocks`) into a complete serialized columnar Zstd chunk
/// (`[32B header][meta_zstd][raw_zstd][trace_zstd][delta_zstd][finality_zstd][8B trailer]`).
fn encode_chunk_frame(
    kind: SegmentKind,
    records: &[StoredRecord],
    compression_level: u8,
) -> Result<(ChunkHeader, Vec<u8>), ZstdSegmentError> {
    let views: Vec<ChunkRecordView<'_>> =
        records.iter().map(ChunkRecordView::from_stored).collect();
    encode_chunk_frame_views(kind, &views, compression_level)
}

fn encode_chunk_frame_views(
    kind: SegmentKind,
    records: &[ChunkRecordView<'_>],
    compression_level: u8,
) -> Result<(ChunkHeader, Vec<u8>), ZstdSegmentError> {
    if records.is_empty() || records.len() > MAX_FRAME_BLOCKS as usize {
        return Err(ZstdSegmentError::InvalidConfig(format!(
            "chunk record count {} out of range 1..={MAX_FRAME_BLOCKS}",
            records.len()
        )));
    }
    let first_bn = records[0].block_num;
    let block_count = records.len() as u16;
    let mut stream_mask = StreamMask::NONE;

    // Pre-compute exact stream totals so concatenation never reallocates.
    let mut raw_total = 0usize;
    let mut trace_total = 0usize;
    let mut delta_total = 0usize;
    let mut finality_total = 0usize;
    for rec in records {
        if let Some(b) = rec.raw_block {
            raw_total = raw_total.saturating_add(b.len());
        }
        if kind == SegmentKind::Ship {
            if let Some(b) = rec.traces {
                trace_total = trace_total.saturating_add(b.len());
            }
            if let Some(b) = rec.deltas {
                delta_total = delta_total.saturating_add(b.len());
            }
            if let Some(b) = rec.finality_data {
                finality_total = finality_total.saturating_add(b.len());
            }
        }
    }

    CHUNK_ENCODE_SCRATCH.with(|cell| {
        let mut s = cell.borrow_mut();
        s.reset_and_trim();
        let meta_expected = expected_meta_uncompressed_len(kind, block_count);
        s.meta_plain.reserve(meta_expected);
        s.raw_buf.reserve(raw_total);
        s.trace_buf.reserve(trace_total);
        s.delta_buf.reserve(delta_total);
        s.finality_buf.reserve(finality_total);

        s.meta_plain.extend_from_slice(&block_count.to_le_bytes());
        match kind {
            SegmentKind::Blocks => {
                s.meta_plain
                    .extend_from_slice(&BLOCK_META_KIND_TAG.to_le_bytes());
                stream_mask = StreamMask::RAW_BLOCK;
                for (idx, rec) in records.iter().enumerate() {
                    let expected_bn = first_bn.saturating_add(idx as u32);
                    if rec.block_num != expected_bn {
                        return Err(ZstdSegmentError::NonContiguous {
                            expected: expected_bn,
                            actual: rec.block_num,
                        });
                    }
                    let raw = rec.raw_block.unwrap_or(&[]);
                    let raw_len = u32::try_from(raw.len()).map_err(|_| {
                        ZstdSegmentError::Corrupt("raw_block length exceeds u32::MAX".into())
                    })?;
                    s.meta_plain.extend_from_slice(rec.block_id.as_bytes());
                    s.meta_plain.extend_from_slice(&raw_len.to_le_bytes());
                    s.raw_buf.extend_from_slice(raw);
                }
            }
            SegmentKind::Ship => {
                s.meta_plain
                    .extend_from_slice(&SHIP_META_KIND_TAG.to_le_bytes());
                for (idx, rec) in records.iter().enumerate() {
                    let expected_bn = first_bn.saturating_add(idx as u32);
                    if rec.block_num != expected_bn {
                        return Err(ZstdSegmentError::NonContiguous {
                            expected: expected_bn,
                            actual: rec.block_num,
                        });
                    }
                    let rec_flags = rec.record_flags();
                    let raw_len = match rec.raw_block {
                        Some(b) => {
                            stream_mask = stream_mask.union(StreamMask::RAW_BLOCK);
                            s.raw_buf.extend_from_slice(b);
                            u32::try_from(b.len()).map_err(|_| {
                                ZstdSegmentError::Corrupt(
                                    "raw_block length exceeds u32::MAX".into(),
                                )
                            })?
                        }
                        None => 0,
                    };
                    let traces_len = match rec.traces {
                        Some(b) => {
                            stream_mask = stream_mask.union(StreamMask::TRACES);
                            s.trace_buf.extend_from_slice(b);
                            u32::try_from(b.len()).map_err(|_| {
                                ZstdSegmentError::Corrupt("traces length exceeds u32::MAX".into())
                            })?
                        }
                        None => 0,
                    };
                    let deltas_len = match rec.deltas {
                        Some(b) => {
                            stream_mask = stream_mask.union(StreamMask::DELTAS);
                            s.delta_buf.extend_from_slice(b);
                            u32::try_from(b.len()).map_err(|_| {
                                ZstdSegmentError::Corrupt("deltas length exceeds u32::MAX".into())
                            })?
                        }
                        None => 0,
                    };
                    let finality_len = match rec.finality_data {
                        Some(b) => {
                            stream_mask = stream_mask.union(StreamMask::FINALITY_DATA);
                            s.finality_buf.extend_from_slice(b);
                            u32::try_from(b.len()).map_err(|_| {
                                ZstdSegmentError::Corrupt("finality length exceeds u32::MAX".into())
                            })?
                        }
                        None => 0,
                    };

                    s.meta_plain.extend_from_slice(&rec_flags.to_le_bytes());
                    s.meta_plain.extend_from_slice(&0u16.to_le_bytes());
                    s.meta_plain.extend_from_slice(rec.block_id.as_bytes());
                    s.meta_plain.extend_from_slice(
                        rec.prev_block_id.unwrap_or(Checksum256::ZERO).as_bytes(),
                    );
                    s.meta_plain
                        .extend_from_slice(&rec.last_irreversible.block_num.to_le_bytes());
                    s.meta_plain
                        .extend_from_slice(rec.last_irreversible.block_id.as_bytes());
                    s.meta_plain.extend_from_slice(&raw_len.to_le_bytes());
                    s.meta_plain.extend_from_slice(&traces_len.to_le_bytes());
                    s.meta_plain.extend_from_slice(&deltas_len.to_le_bytes());
                    s.meta_plain.extend_from_slice(&finality_len.to_le_bytes());
                }
            }
        }

        let ChunkEncodeScratch {
            meta_plain,
            raw_buf,
            trace_buf,
            delta_buf,
            finality_buf,
            meta_zstd,
            raw_zstd,
            trace_zstd,
            delta_zstd,
            finality_zstd,
        } = &mut *s;

        zstd_compress_frame_into(meta_plain, compression_level, meta_zstd);
        if stream_mask.contains(StreamMask::RAW_BLOCK) {
            zstd_compress_frame_into(raw_buf, compression_level, raw_zstd);
        }
        if stream_mask.contains(StreamMask::TRACES) {
            zstd_compress_frame_into(trace_buf, compression_level, trace_zstd);
        }
        if stream_mask.contains(StreamMask::DELTAS) {
            zstd_compress_frame_into(delta_buf, compression_level, delta_zstd);
        }
        if stream_mask.contains(StreamMask::FINALITY_DATA) {
            zstd_compress_frame_into(finality_buf, compression_level, finality_zstd);
        }

        let header = ChunkHeader {
            first_bn,
            block_count,
            stream_mask,
            meta_comp_len: u32::try_from(meta_zstd.len()).map_err(|_| {
                ZstdSegmentError::Corrupt("compressed meta frame exceeds u32::MAX".into())
            })?,
            raw_comp_len: u32::try_from(raw_zstd.len()).map_err(|_| {
                ZstdSegmentError::Corrupt("compressed raw_block frame exceeds u32::MAX".into())
            })?,
            trace_comp_len: u32::try_from(trace_zstd.len()).map_err(|_| {
                ZstdSegmentError::Corrupt("compressed traces frame exceeds u32::MAX".into())
            })?,
            delta_comp_len: u32::try_from(delta_zstd.len()).map_err(|_| {
                ZstdSegmentError::Corrupt("compressed deltas frame exceeds u32::MAX".into())
            })?,
            finality_comp_len: u32::try_from(finality_zstd.len()).map_err(|_| {
                ZstdSegmentError::Corrupt("compressed finality frame exceeds u32::MAX".into())
            })?,
        };
        let total_bytes = header.total_bytes()?;

        let mut frame = Vec::with_capacity(total_bytes as usize);
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(meta_zstd);
        frame.extend_from_slice(raw_zstd);
        frame.extend_from_slice(trace_zstd);
        frame.extend_from_slice(delta_zstd);
        frame.extend_from_slice(finality_zstd);

        let chunk_crc = crc32_ieee(&frame);
        frame.extend_from_slice(&chunk_crc.to_le_bytes());
        frame.extend_from_slice(&total_bytes.to_le_bytes());
        debug_assert_eq!(frame.len(), total_bytes as usize);

        Ok((header, frame))
    })
}

// ---------------------------------------------------------------------------
// Tip WAL record encoding & in-memory index entry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct TipEntry {
    file_offset: u64,
    record_len: u32,
    block_num: u32,
    rec_flags: u16,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    last_irreversible: BlockPosition,
    raw_len: u32,
    traces_len: u32,
    deltas_len: u32,
    finality_len: u32,
}

impl TipEntry {
    const fn has_flag(self, flag: u16) -> bool {
        (self.rec_flags & flag) != 0
    }
}

fn encode_tip_record(rec: &StoredRecord) -> Result<(Vec<u8>, TipEntry), ZstdSegmentError> {
    let rec_flags = rec.record_flags();
    let raw = rec.raw_block.as_deref().unwrap_or(&[]);
    let traces = rec.traces.as_deref().unwrap_or(&[]);
    let deltas = rec.deltas.as_deref().unwrap_or(&[]);
    let finality = rec.finality_data.as_deref().unwrap_or(&[]);

    let payload_len = raw
        .len()
        .checked_add(traces.len())
        .and_then(|n| n.checked_add(deltas.len()))
        .and_then(|n| n.checked_add(finality.len()))
        .ok_or_else(|| ZstdSegmentError::Corrupt("tip record payload overflow".into()))?;
    if payload_len > MAX_ZSTD_SHIP_PAYLOAD_BYTES {
        return Err(ZstdSegmentError::Corrupt(format!(
            "tip record payload {payload_len} exceeds limit {MAX_ZSTD_SHIP_PAYLOAD_BYTES}"
        )));
    }
    let total_len = TIP_RECORD_HEADER_BYTES + payload_len + TIP_RECORD_TRAILER_BYTES;
    let record_len = u32::try_from(total_len).map_err(|_| {
        ZstdSegmentError::Corrupt("tip record total length exceeds u32::MAX".into())
    })?;

    let mut hdr = [0u8; TIP_RECORD_HEADER_BYTES];
    hdr[0..4].copy_from_slice(&rec.block_num.to_le_bytes());
    hdr[4..8].copy_from_slice(&u32::from(rec_flags).to_le_bytes());
    hdr[8..40].copy_from_slice(rec.block_id.as_bytes());
    hdr[40..72].copy_from_slice(rec.prev_block_id.unwrap_or(Checksum256::ZERO).as_bytes());
    hdr[72..76].copy_from_slice(&rec.last_irreversible.block_num.to_le_bytes());
    hdr[76..108].copy_from_slice(rec.last_irreversible.block_id.as_bytes());
    hdr[108..112].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    hdr[112..116].copy_from_slice(&(traces.len() as u32).to_le_bytes());
    hdr[116..120].copy_from_slice(&(deltas.len() as u32).to_le_bytes());
    hdr[120..124].copy_from_slice(&(finality.len() as u32).to_le_bytes());
    hdr[124..128].copy_from_slice(&0u32.to_le_bytes());

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(raw);
    out.extend_from_slice(traces);
    out.extend_from_slice(deltas);
    out.extend_from_slice(finality);
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());

    let entry = TipEntry {
        file_offset: 0,
        record_len,
        block_num: rec.block_num,
        rec_flags,
        block_id: rec.block_id,
        prev_block_id: rec.prev_block_id.unwrap_or(Checksum256::ZERO),
        last_irreversible: rec.last_irreversible,
        raw_len: raw.len() as u32,
        traces_len: traces.len() as u32,
        deltas_len: deltas.len() as u32,
        finality_len: finality.len() as u32,
    };
    Ok((out, entry))
}

// ---------------------------------------------------------------------------
// Bounded LRU Caches (Open Segment FDs + Stream-Aware Decoded Chunks)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct OpenSegmentHandles {
    data: Arc<File>,
    zidx: Arc<File>,
}

#[derive(Debug)]
struct SegmentFdCache {
    max_entries: usize,
    entries: VecDeque<(u32, OpenSegmentHandles)>,
}

impl SegmentFdCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: VecDeque::with_capacity(max_entries.max(1)),
        }
    }

    fn get(&mut self, first_bn: u32) -> Option<OpenSegmentHandles> {
        let pos = self.entries.iter().position(|(k, _)| *k == first_bn)?;
        let item = self.entries.remove(pos)?;
        let cloned = item.1.clone();
        self.entries.push_back(item);
        Some(cloned)
    }

    fn insert(&mut self, first_bn: u32, handles: OpenSegmentHandles) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == first_bn) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back((first_bn, handles));
    }

    fn remove(&mut self, first_bn: u32) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == first_bn) {
            self.entries.remove(pos);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ChunkCacheKey {
    segment_first_bn: u32,
    chunk_idx: u64,
}

#[derive(Debug)]
struct DecodedChunkEntry {
    key: ChunkCacheKey,
    chunk_offset: u64,
    header: ChunkHeader,
    meta: DecodedChunkMeta,
    raw_stream: Option<Vec<u8>>,
    trace_stream: Option<Vec<u8>>,
    delta_stream: Option<Vec<u8>>,
    finality_stream: Option<Vec<u8>>,
    approx_bytes: usize,
}

impl DecodedChunkEntry {
    fn recompute_bytes(&mut self) {
        self.approx_bytes = self.meta.approx_bytes()
            + self.raw_stream.as_ref().map_or(0, Vec::len)
            + self.trace_stream.as_ref().map_or(0, Vec::len)
            + self.delta_stream.as_ref().map_or(0, Vec::len)
            + self.finality_stream.as_ref().map_or(0, Vec::len);
    }

    fn has_streams(&self, required: StreamMask) -> bool {
        let needed = required.intersection(self.header.stream_mask);
        (!needed.contains(StreamMask::RAW_BLOCK) || self.raw_stream.is_some())
            && (!needed.contains(StreamMask::TRACES) || self.trace_stream.is_some())
            && (!needed.contains(StreamMask::DELTAS) || self.delta_stream.is_some())
            && (!needed.contains(StreamMask::FINALITY_DATA) || self.finality_stream.is_some())
    }

    fn extract_block_id(&self, slot: usize) -> Result<Checksum256, ZstdSegmentError> {
        let entry =
            self.meta.entries.get(slot).ok_or_else(|| {
                ZstdSegmentError::Corrupt(format!("chunk slot {slot} out of bounds"))
            })?;
        Ok(entry.block_id)
    }

    fn extract_prev_block_id(&self, slot: usize) -> Result<Option<Checksum256>, ZstdSegmentError> {
        let entry =
            self.meta.entries.get(slot).ok_or_else(|| {
                ZstdSegmentError::Corrupt(format!("chunk slot {slot} out of bounds"))
            })?;
        if (entry.rec_flags & REC_FLAG_HAS_PREV_BLOCK_ID) != 0 {
            Ok(Some(entry.prev_block_id))
        } else {
            Ok(None)
        }
    }

    fn extract_raw_block(&self, slot: usize) -> Result<Option<Vec<u8>>, ZstdSegmentError> {
        let entry =
            self.meta.entries.get(slot).ok_or_else(|| {
                ZstdSegmentError::Corrupt(format!("chunk slot {slot} out of bounds"))
            })?;
        if (entry.rec_flags & REC_FLAG_HAS_RAW_BLOCK) == 0 {
            return Ok(None);
        }
        let buf = self.raw_stream.as_ref().ok_or_else(|| {
            ZstdSegmentError::Corrupt("raw_block stream not decoded in cached chunk".into())
        })?;
        let end = entry.raw_offset + entry.raw_len as usize;
        Ok(Some(buf[entry.raw_offset..end].to_vec()))
    }

    fn extract_ship_record(
        &self,
        block_num: u32,
        slot: usize,
        mask: StreamMask,
    ) -> Result<(ShipBlockRecord, BlockPosition), ZstdSegmentError> {
        let entry =
            self.meta.entries.get(slot).ok_or_else(|| {
                ZstdSegmentError::Corrupt(format!("chunk slot {slot} out of bounds"))
            })?;
        let prev_block_id = if (entry.rec_flags & REC_FLAG_HAS_PREV_BLOCK_ID) != 0 {
            Some(entry.prev_block_id)
        } else {
            None
        };
        let raw_block = if mask.contains(StreamMask::RAW_BLOCK)
            && (entry.rec_flags & REC_FLAG_HAS_RAW_BLOCK) != 0
        {
            let buf = self.raw_stream.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("raw_block stream missing in cached chunk".into())
            })?;
            Some(buf[entry.raw_offset..entry.raw_offset + entry.raw_len as usize].to_vec())
        } else {
            None
        };
        let traces = if mask.contains(StreamMask::TRACES)
            && (entry.rec_flags & REC_FLAG_HAS_TRACES) != 0
        {
            let buf = self.trace_stream.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("traces stream missing in cached chunk".into())
            })?;
            Some(buf[entry.traces_offset..entry.traces_offset + entry.traces_len as usize].to_vec())
        } else {
            None
        };
        let deltas = if mask.contains(StreamMask::DELTAS)
            && (entry.rec_flags & REC_FLAG_HAS_DELTAS) != 0
        {
            let buf = self.delta_stream.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("deltas stream missing in cached chunk".into())
            })?;
            Some(buf[entry.deltas_offset..entry.deltas_offset + entry.deltas_len as usize].to_vec())
        } else {
            None
        };
        let finality_data = if mask.contains(StreamMask::FINALITY_DATA)
            && (entry.rec_flags & REC_FLAG_HAS_FINALITY_DATA) != 0
        {
            let buf = self.finality_stream.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("finality stream missing in cached chunk".into())
            })?;
            Some(
                buf[entry.finality_offset..entry.finality_offset + entry.finality_len as usize]
                    .to_vec(),
            )
        } else {
            None
        };

        Ok((
            ShipBlockRecord {
                block_num,
                block_id: entry.block_id,
                prev_block_id,
                raw_block,
                traces,
                deltas,
                finality_data,
            },
            entry.last_irreversible,
        ))
    }
}

#[derive(Debug)]
struct ChunkLruCache {
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    entries: VecDeque<DecodedChunkEntry>,
}

impl ChunkLruCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            total_bytes: 0,
            entries: VecDeque::with_capacity(max_entries),
        }
    }

    fn take(&mut self, key: ChunkCacheKey) -> Option<DecodedChunkEntry> {
        let pos = self.entries.iter().position(|e| e.key == key)?;
        let entry = self.entries.remove(pos)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.approx_bytes);
        Some(entry)
    }

    fn put(&mut self, entry: DecodedChunkEntry) {
        if self.max_entries == 0 || self.max_bytes == 0 || entry.approx_bytes > self.max_bytes {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.key == entry.key)
            && let Some(old) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry.approx_bytes) > self.max_bytes
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(entry.approx_bytes);
        self.entries.push_back(entry);
    }

    fn invalidate_segment(&mut self, segment_first_bn: u32) {
        let mut idx = 0;
        while idx < self.entries.len() {
            if self.entries[idx].key.segment_first_bn == segment_first_bn {
                if let Some(removed) = self.entries.remove(idx) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.approx_bytes);
                }
            } else {
                idx += 1;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }
}

// ---------------------------------------------------------------------------
// Catalog metadata for sealed segments
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SealedSegmentMeta {
    first_block_num: u32,
    last_block_num: u32,
    total_chunks: u64,
    stream_mask: StreamMask,
    data_path: PathBuf,
    zidx_path: PathBuf,
    data_bytes: u64,
    zidx_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct StreamRanges {
    raw_block: Option<(u32, u32)>,
    trace: Option<(u32, u32)>,
    delta: Option<(u32, u32)>,
    finality: Option<(u32, u32)>,
}

// ---------------------------------------------------------------------------
// Public O(1) sealed-segment verifier
// ---------------------------------------------------------------------------

/// Verifies a sealed `.zblk` or `.zseg` segment in `O(1)` time by validating only its 32-byte
/// header CRC-32 and 32-byte trailing `"ENDZ"` footer CRC-32.
pub fn verify_sealed_segment(
    path: impl AsRef<Path>,
) -> Result<SealedSegmentSummary, ZstdSegmentError> {
    let mut file = File::open(path.as_ref())?;
    let file_bytes = file.metadata()?.len();
    let min_bytes = (ZSEG_FILE_HEADER_BYTES + ZSEG_FOOTER_BYTES) as u64;
    if file_bytes < min_bytes {
        return Err(ZstdSegmentError::Corrupt(format!(
            "sealed segment too short ({file_bytes} bytes < {min_bytes})"
        )));
    }
    let mut hdr_buf = [0u8; ZSEG_FILE_HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr_buf)?;
    let hdr = FileHeader::decode(&hdr_buf)?;
    if !hdr.is_sealed() {
        return Err(ZstdSegmentError::Corrupt(
            "segment header is missing ZSEG_FLAG_SEALED bit".into(),
        ));
    }
    if hdr.first_block_num == 0 {
        return Err(ZstdSegmentError::Corrupt(
            "sealed segment header has first_block_num == 0".into(),
        ));
    }

    let mut ftr_buf = [0u8; ZSEG_FOOTER_BYTES];
    file.seek(SeekFrom::Start(file_bytes - ZSEG_FOOTER_BYTES as u64))?;
    file.read_exact(&mut ftr_buf)?;
    let ftr = SealedFooter::decode(&ftr_buf)?;
    if ftr.total_chunks == 0 || ftr.last_bn < hdr.first_block_num {
        return Err(ZstdSegmentError::Corrupt(format!(
            "sealed segment footer inconsistent: total_chunks={}, first_bn={}, last_bn={}",
            ftr.total_chunks, hdr.first_block_num, ftr.last_bn
        )));
    }
    let total_blocks = u64::from(ftr.last_bn - hdr.first_block_num) + 1;
    let expected_chunks = total_blocks.div_ceil(u64::from(hdr.frame_blocks));
    if ftr.total_chunks != expected_chunks {
        return Err(ZstdSegmentError::Corrupt(format!(
            "sealed segment chunk count mismatch: footer has {}, expected {expected_chunks}",
            ftr.total_chunks
        )));
    }

    Ok(SealedSegmentSummary {
        kind: hdr.kind,
        first_block_num: hdr.first_block_num,
        last_block_num: ftr.last_bn,
        frame_blocks: hdr.frame_blocks,
        total_chunks: ftr.total_chunks,
        stream_mask: ftr.stream_mask,
        file_bytes,
    })
}

// ---------------------------------------------------------------------------
// ZstdSegmentStore
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ChunkReader {
    kind: SegmentKind,
    frame_blocks: u32,
    max_decompressed_stream_bytes: usize,
    chunk_cache: Mutex<ChunkLruCache>,
    metrics: AtomicReadMetrics,
}

/// Pins the file generation, never the store or its catalog. Block logs only append:
/// a WAL flush replaces the file, and rotation never rewrites committed chunks.
pub(crate) struct PinnedZstdBlock(PinnedSource);

enum PinnedSource {
    Tip {
        file: File,
        block_num: u32,
        id: Checksum256,
        offset: u64,
        len: u32,
    },
    Chunk {
        reader: Arc<ChunkReader>,
        data: Arc<File>,
        index: Arc<File>,
        key: ChunkCacheKey,
        slot: usize,
    },
}

impl PinnedZstdBlock {
    pub(crate) fn read(
        self,
        expected: Option<Checksum256>,
    ) -> Result<Option<Vec<u8>>, ZstdSegmentError> {
        match self.0 {
            PinnedSource::Tip {
                file,
                block_num,
                id,
                offset,
                len,
            } => {
                if expected.is_some_and(|wanted| wanted != id) {
                    return Ok(None);
                }
                let record = read_wal_record(&file, offset, len, block_num)?;
                if record.block_id != id {
                    return Err(ZstdSegmentError::Corrupt(format!(
                        "tip.wal ID mismatch at block {block_num}"
                    )));
                }
                Ok(record.raw_block)
            }
            PinnedSource::Chunk {
                reader,
                data,
                index,
                key,
                slot,
            } => {
                let mut entry = reader.load_metadata(key, || {
                    Ok((
                        SegmentFileRef::Borrowed(&data),
                        SegmentFileRef::Borrowed(&index),
                    ))
                })?;
                // Reject a different fork using metadata alone, even with the cache disabled.
                let raw = if let Some(id) = expected
                    && entry.extract_block_id(slot)? != id
                {
                    None
                } else {
                    reader.load_streams(&mut entry, StreamMask::RAW_BLOCK, || {
                        Ok(SegmentFileRef::Borrowed(&data))
                    })?;
                    entry.extract_raw_block(slot)?
                };
                reader.put_cached_chunk(entry);
                Ok(raw)
            }
        }
    }

    pub(crate) fn id(self) -> Result<Checksum256, ZstdSegmentError> {
        match self.0 {
            PinnedSource::Tip { id, .. } => Ok(id),
            PinnedSource::Chunk {
                reader,
                data,
                index,
                key,
                slot,
            } => {
                let entry = reader.load_metadata(key, || {
                    Ok((
                        SegmentFileRef::Borrowed(&data),
                        SegmentFileRef::Borrowed(&index),
                    ))
                })?;
                let id = entry.extract_block_id(slot)?;
                reader.put_cached_chunk(entry);
                Ok(id)
            }
        }
    }
}

fn read_wal_record(
    file: &File,
    offset: u64,
    len: u32,
    block_num: u32,
) -> Result<StoredRecord, ZstdSegmentError> {
    let mut raw = vec![0u8; len as usize];
    read_exact_at(file, offset, &mut raw)?;
    decode_and_verify_tip_record(&raw, block_num)
}

/// Multi-segment columnar Zstd storage engine supporting both `ANTBLKZ2` block logs and
/// `ANTSHPZ2` multi-stream SHiP archives with crash-safe `tip.wal`, `O(1)` sealed-segment
/// validation, fork-safe `truncate_from`, bounded LRU caches, and strict bomb defense.
#[derive(Debug, Default)]
struct BulkWriteState {
    data_start_offset: u64,
    data_buf: Vec<u8>,
    zidx_start_offset: u64,
    zidx_buf: Vec<u8>,
}

#[derive(Debug)]
pub struct ZstdSegmentStore {
    dir: PathBuf,
    retained_dir: PathBuf,
    archive_dir: Option<PathBuf>,
    config: ZstdSegmentConfig,
    effective_stride: u32,
    _writer_lock: Option<File>,
    sealed_segments: Vec<SealedSegmentMeta>,

    active_data_path: PathBuf,
    active_zidx_path: PathBuf,
    tip_wal_path: PathBuf,

    active_data_file: Option<File>,
    active_zidx_file: Option<File>,
    tip_wal_file: Option<File>,

    bulk_write_buf: Mutex<BulkWriteState>,
    has_buffered_bulk_writes: AtomicBool,

    active_first_block_num: u32,
    active_last_block_num: u32,
    active_chunk_count: u64,
    active_stream_mask: StreamMask,
    active_zseg_bytes: u64,
    active_zidx_bytes: u64,

    tip_entries: Vec<TipEntry>,
    tip_wal_bytes: u64,

    head: BlockPosition,
    last_irreversible: BlockPosition,
    stream_ranges: StreamRanges,
    truncated_tail_bytes: u64,
    rebuilt_index_count: usize,
    quarantined_tip_wal: Option<PathBuf>,

    fd_cache: Mutex<SegmentFdCache>,
    reader: Arc<ChunkReader>,
    active_prefix_evictor: ActivePrefixEvictor,
    page_cache_evictor: SealedSegmentEvictor,
    /// Set to `true` if a batched chunk `sync_data()` barrier fails after chunks were appended to
    /// `active.zseg`/`.zidx` and before `tip.wal` was trimmed. Fails closed on all subsequent
    /// writes/flushes so duplicate chunks can never be appended and `tip.wal` is never trimmed
    /// until startup recovery reconciles the active segment against `tip.wal`.
    sync_poisoned: bool,
    #[cfg(test)]
    fsync_count: AtomicU64,
    #[cfg(test)]
    fail_next_batched_sync: bool,
    #[cfg(test)]
    fail_batched_commit_at_index: Option<usize>,
}

impl Drop for ZstdSegmentStore {
    fn drop(&mut self) {
        if !self.config.read_only && !self.sync_poisoned {
            let _ = self.flush_bulk_write_buffers();
            if self.config.chunk_sync != ZstdChunkSyncMode::Strict {
                let _ = self.sync_all();
            }
        }
    }
}

impl ZstdSegmentStore {
    /// Opens an existing `native` v2 Zstd segment directory or creates a new one.
    ///
    /// Acquires an exclusive single-writer OS lock on `<dir>/.antelope.lock` (unless
    /// `config.read_only` is set), validates all sealed segments in `O(1)`, checks only the
    /// active segment tail and `tip.wal`, truncates any torn/corrupt tail left by a crash,
    /// and automatically rebuilds missing or out-of-sync `.zidx` files.
    pub fn open(
        dir: impl AsRef<Path>,
        config: ZstdSegmentConfig,
    ) -> Result<Self, ZstdSegmentError> {
        Self::open_with_writer_lock(dir.as_ref(), config, None)
    }

    pub(crate) fn open_with_writer_lock(
        dir: &Path,
        config: ZstdSegmentConfig,
        held_lock: Option<File>,
    ) -> Result<Self, ZstdSegmentError> {
        config.validate()?;
        let dir = dir.to_path_buf();
        let retained_dir = config.resolved_retained_dir(&dir);
        let archive_dir = config.resolved_archive_dir(&dir);
        let effective_stride = config.effective_stride();

        if !config.read_only {
            fs::create_dir_all(&dir)?;
            fs::create_dir_all(&retained_dir)?;
            if let Some(arch) = &archive_dir {
                fs::create_dir_all(arch)?;
            }
        }

        let writer_lock = match held_lock {
            Some(lock) => Some(lock),
            None if config.read_only => None,
            None => Some(acquire_dir_lock(&dir)?),
        };

        if !config.read_only {
            cleanup_stale_tmp_files(&dir);
            if retained_dir != dir {
                cleanup_stale_tmp_files(&retained_dir);
            }
            if let Some(arch) = &archive_dir {
                cleanup_stale_tmp_files(arch);
            }
        }

        let active_data_path = dir.join(config.kind.active_data_filename());
        let active_zidx_path = dir.join(config.kind.active_index_filename());
        let tip_wal_path = dir.join(config.kind.tip_wal_filename());

        let mut truncated_tail_bytes = 0u64;
        let mut rebuilt_index_count = 0usize;

        // 1. Discover & O(1)-validate all sealed segments in `retained_dir`.
        let mut sealed_segments =
            discover_sealed_segments(&retained_dir, &config, &mut rebuilt_index_count)?;

        // 2. Recover active segment (finishing an interrupted rotation if a valid sealed footer
        //    already sits at EOF of `active_data_path`).
        let mut active_state = recover_active_segment(
            &active_data_path,
            &active_zidx_path,
            &retained_dir,
            &config,
            &mut sealed_segments,
            &mut truncated_tail_bytes,
            &mut rebuilt_index_count,
        )?;

        // Validate strict contiguity between newest sealed segment and active segment.
        if let Some(last_sealed) = sealed_segments.last()
            && active_state.chunk_count > 0
            && active_state.first_block_num != last_sealed.last_block_num.saturating_add(1)
        {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment first_block_num {} is not contiguous after sealed segment ending at {}",
                active_state.first_block_num, last_sealed.last_block_num
            )));
        }

        // 3. Recover `tip.wal` (truncating any torn tail) and reconcile in-flight flush/rewind.
        if config.kind == SegmentKind::Blocks {
            recover_block_wal_handoff(&tip_wal_path, config.read_only)?;
        }
        let mut tip_state = recover_tip_wal(&tip_wal_path, &config, &mut truncated_tail_bytes)?;

        let active_prefix_evictor =
            ActivePrefixEvictor::new(config.page_cache, ZSEG_FILE_HEADER_BYTES as u64);
        let mut page_cache_evictor = SealedSegmentEvictor::new(config.page_cache);
        if !config.read_only {
            page_cache_evictor.seed_existing(
                sealed_segments
                    .iter()
                    .map(|seg| (seg.data_path.clone(), seg.data_bytes)),
                ZSEG_FILE_HEADER_BYTES as u64,
            );
        }

        let mut store = Self {
            dir,
            retained_dir,
            archive_dir,
            effective_stride,
            _writer_lock: writer_lock,
            sealed_segments,
            active_data_path,
            active_zidx_path,
            tip_wal_path,
            active_data_file: active_state.data_file.take(),
            active_zidx_file: active_state.zidx_file.take(),
            tip_wal_file: tip_state.file.take(),
            bulk_write_buf: Mutex::new(BulkWriteState::default()),
            has_buffered_bulk_writes: AtomicBool::new(false),
            active_first_block_num: active_state.first_block_num,
            active_last_block_num: active_state.last_block_num,
            active_chunk_count: active_state.chunk_count,
            active_stream_mask: active_state.stream_mask,
            active_zseg_bytes: active_state.zseg_bytes,
            active_zidx_bytes: active_state.zidx_bytes,
            tip_entries: tip_state.entries,
            tip_wal_bytes: tip_state.wal_bytes,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            stream_ranges: StreamRanges::default(),
            truncated_tail_bytes,
            rebuilt_index_count,
            quarantined_tip_wal: None,
            fd_cache: Mutex::new(SegmentFdCache::new(config.max_open_segments)),
            active_prefix_evictor,
            page_cache_evictor,
            sync_poisoned: false,
            #[cfg(test)]
            fsync_count: AtomicU64::new(0),
            #[cfg(test)]
            fail_next_batched_sync: false,
            #[cfg(test)]
            fail_batched_commit_at_index: None,
            reader: Arc::new(ChunkReader {
                kind: config.kind,
                frame_blocks: config.frame_blocks,
                max_decompressed_stream_bytes: config.max_decompressed_stream_bytes,
                chunk_cache: Mutex::new(ChunkLruCache::new(
                    config.chunk_cache_entries,
                    config.chunk_cache_bytes,
                )),
                metrics: AtomicReadMetrics::default(),
            }),
            config,
        };

        // Reconcile any interrupted cross-chunk rewind or interrupted chunk flush.
        if (tip_state.header_flags & TIP_WAL_FLAG_REWIND) != 0 {
            if store.config.read_only {
                return Err(ZstdSegmentError::Corrupt(
                    "tip.wal has unfinished rewind flag in read-only mode".into(),
                ));
            }
            let target_bn = if let Some(first_tip) = store.tip_entries.first() {
                first_tip.block_num
            } else {
                tip_state.rewind_target_bn
            };
            store.finish_interrupted_rewind(target_bn)?;
        } else if let Some(active_end) = store.committed_last_block_num()
            && !store.tip_entries.is_empty()
        {
            // If a normal chunk flush crashed after syncing `active.zseg` but before trimming
            // `tip.wal`, drop already-committed prefix blocks from `tip.wal`.
            let first_tip_bn = store.tip_entries[0].block_num;
            if first_tip_bn <= active_end {
                if !store.config.read_only {
                    let surviving: Vec<StoredRecord> = store
                        .read_all_tip_records()?
                        .into_iter()
                        .filter(|r| r.block_num > active_end)
                        .collect();
                    store.rewrite_tip_wal(&surviving, 0, 0)?;
                } else {
                    store.tip_entries.retain(|e| e.block_num > active_end);
                }
            }
        }

        // If a crash occurred right after committing a stride-boundary or partial final chunk
        // and before appending the sealed footer + rotating, finish rotating now so non-final
        // chunks in the active segment ALWAYS maintain `block_count == frame_blocks`.
        if !store.config.read_only && store.active_chunk_count > 0 {
            let last_zidx = store.read_active_zidx_entry(store.active_chunk_count - 1)?;
            let at_stride_boundary = store.effective_stride > 0
                && store
                    .active_last_block_num
                    .is_multiple_of(store.effective_stride);
            let partial_tail_chunk = u32::from(last_zidx.block_count) < store.config.frame_blocks;
            if at_stride_boundary || partial_tail_chunk {
                store.rotate_active_segment()?;
            }
        }

        // Verify contiguity of `tip.wal` after committed segments.
        if let (Some(committed_end), Some(first_tip)) =
            (store.committed_last_block_num(), store.tip_entries.first())
            && first_tip.block_num != committed_end.saturating_add(1)
        {
            let first_tip_bn = first_tip.block_num;
            if first_tip_bn <= committed_end || store.config.read_only {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "tip.wal first_block_num {first_tip_bn} is not contiguous after committed last \
                     block {committed_end}{}",
                    if store.config.read_only && first_tip_bn > committed_end {
                        "; open the store writable to quarantine the unusable tip.wal"
                    } else {
                        ""
                    }
                )));
            }
            // A crash lost the newest committed chunk(s) after `tip.wal` had already been trimmed
            // past them (stores written before PRR-055). The WAL records cannot be attached to
            // the committed data, so keep them aside for the operator and resume from the
            // committed end instead of refusing to open.
            store.quarantine_tip_wal(committed_end, first_tip_bn)?;
        }

        // Reconstruct `head`, `last_irreversible`, and exact per-stream block ranges in O(1).
        store.refresh_tip_positions()?;
        if !store.config.read_only {
            store.enforce_retention()?;
        }
        store.recompute_stream_ranges()?;

        Ok(store)
    }

    /// Opens an existing `native` v2 Zstd segment directory strictly read-only.
    pub fn open_read_only(
        dir: impl AsRef<Path>,
        mut config: ZstdSegmentConfig,
    ) -> Result<Self, ZstdSegmentError> {
        config.read_only = true;
        Self::open(dir, config)
    }

    /// Returns the root directory of this segment store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns where `open` moved a `tip.wal` that did not continue the committed segments,
    /// if it had to (see PRR-055). The quarantined file is left untouched for the operator.
    #[must_use]
    pub fn quarantined_tip_wal(&self) -> Option<&Path> {
        self.quarantined_tip_wal.as_deref()
    }

    /// Returns the store's active configuration.
    #[must_use]
    pub const fn config(&self) -> &ZstdSegmentConfig {
        &self.config
    }

    /// Returns the current head block position (`0` / zero hash when empty).
    #[must_use]
    pub const fn head(&self) -> BlockPosition {
        self.head
    }

    /// Returns the last irreversible block position recorded at the tip (`0` / zero hash when empty).
    #[must_use]
    pub const fn last_irreversible(&self) -> BlockPosition {
        self.last_irreversible
    }

    /// Returns the lowest physical block number stored (`None` when empty).
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        if let Some(seg) = self.sealed_segments.first() {
            Some(seg.first_block_num)
        } else if self.active_chunk_count > 0 {
            Some(self.active_first_block_num)
        } else {
            self.tip_entries.first().map(|e| e.block_num)
        }
    }

    /// Returns the highest block number stored (`None` when empty).
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        if let Some(tip) = self.tip_entries.last() {
            Some(tip.block_num)
        } else {
            self.committed_last_block_num()
        }
    }

    #[must_use]
    fn committed_last_block_num(&self) -> Option<u32> {
        if self.active_chunk_count > 0 {
            Some(self.active_last_block_num)
        } else {
            self.sealed_segments.last().map(|s| s.last_block_num)
        }
    }

    /// Returns adjacent visible `(prev_last_block_num, next_first_block_num)` pairs across sealed
    /// segments in `retained_dir` and the active segment / `tip.wal` boundary.
    ///
    /// Used at open time to verify cryptographic hash-chain continuity (`header.previous ==
    /// prev_block_id`) across retained/archive segments without placing identity sidecars outside
    /// writable `blocks_dir`.
    #[must_use]
    pub(crate) fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = self
            .sealed_segments
            .iter()
            .map(|s| (s.first_block_num, s.last_block_num))
            .collect();
        if self.active_chunk_count > 0 {
            ranges.push((self.active_first_block_num, self.active_last_block_num));
        }
        if let (Some(first), Some(last)) = (self.tip_entries.first(), self.tip_entries.last()) {
            ranges.push((first.block_num, last.block_num));
        }
        ranges
            .windows(2)
            .filter_map(|w| {
                let prev_last = w[0].1;
                let next_first = w[1].0;
                (next_first == prev_last.saturating_add(1)
                    && self.is_visible_block(prev_last)
                    && self.is_visible_block(next_first))
                .then_some((prev_last, next_first))
            })
            .collect()
    }

    /// Returns the inclusive first block number visible within the active retention window
    /// (`0` when empty).
    #[must_use]
    pub fn begin_block(&self) -> u32 {
        let (Some(first), Some(last)) = (self.first_block_num(), self.last_block_num()) else {
            return 0;
        };
        let total = u64::from(last - first) + 1;
        match self.config.retain_blocks.filter(|&r| r > 0) {
            Some(retain) if total > u64::from(retain) => {
                let win_start = u64::from(last) + 1 - u64::from(retain);
                (win_start as u32).max(first)
            }
            _ => first,
        }
    }

    /// Returns the exclusive one-past-last block number visible within the active retention
    /// window (`0` when empty).
    #[must_use]
    pub fn end_block(&self) -> u32 {
        match self.last_block_num() {
            Some(last) => last.saturating_add(1),
            None => 0,
        }
    }

    /// Returns the half-open `(begin, end)` block range containing inline raw blocks (`(0, 0)` when none).
    #[must_use]
    pub fn raw_block_range(&self) -> (u32, u32) {
        self.stream_ranges
            .raw_block
            .map_or((0, 0), |(first, last)| (first, last.saturating_add(1)))
    }

    /// Returns `true` when this SHiP store holds blocks and was written without inline
    /// `raw_block` payloads at `block_num` (e.g. a Spring-repacked `NativeV2` archive, or the
    /// pre-`raw_block` prefix of one before live blocks with `raw_block` were appended).
    #[must_use]
    pub fn archive_omits_raw_block_at(&self, block_num: u32) -> bool {
        if self.config.kind == SegmentKind::Blocks || self.last_block_num().is_none() {
            return false;
        }
        self.stream_ranges
            .raw_block
            .is_none_or(|(first_raw, _)| block_num < first_raw)
    }

    /// Returns the half-open `(begin, end)` block range containing traces (`(0, 0)` when none).
    #[must_use]
    pub fn trace_block_range(&self) -> (u32, u32) {
        self.stream_ranges
            .trace
            .map_or((0, 0), |(first, last)| (first, last.saturating_add(1)))
    }

    /// Returns the half-open `(begin, end)` block range containing table deltas (`(0, 0)` when none).
    #[must_use]
    pub fn delta_block_range(&self) -> (u32, u32) {
        self.stream_ranges
            .delta
            .map_or((0, 0), |(first, last)| (first, last.saturating_add(1)))
    }

    /// Returns the half-open `(begin, end)` block range containing finality data (`(0, 0)` when none).
    #[must_use]
    pub fn finality_data_block_range(&self) -> (u32, u32) {
        self.stream_ranges
            .finality
            .map_or((0, 0), |(first, last)| (first, last.saturating_add(1)))
    }

    /// Returns exact durable on-disk file sizes and segment layout for offline repack `--resume`.
    #[must_use]
    pub(crate) fn watermark_snapshot(&self) -> ZstdWatermarkSnapshot {
        let (
            active_first_block,
            active_last_block,
            active_chunk_count,
            active_stream_mask,
            active_zseg_bytes,
            active_zidx_bytes,
        ) = if self.active_chunk_count > 0 {
            (
                self.active_first_block_num,
                self.active_last_block_num,
                self.active_chunk_count,
                self.active_stream_mask.bits(),
                self.active_zseg_bytes,
                self.active_zidx_bytes,
            )
        } else {
            (0, 0, 0, 0, 0, 0)
        };
        let tip_wal_bytes = if self.tip_entries.is_empty() {
            0
        } else {
            self.tip_wal_bytes
        };
        let retained_segments = self
            .sealed_segments
            .iter()
            .map(|s| {
                (
                    s.first_block_num,
                    s.last_block_num,
                    s.data_bytes,
                    s.zidx_bytes,
                )
            })
            .collect();
        ZstdWatermarkSnapshot {
            active_first_block,
            active_last_block,
            active_chunk_count,
            active_stream_mask,
            active_zseg_bytes,
            active_zidx_bytes,
            tip_wal_bytes,
            retained_segments,
        }
    }

    /// Validates immutable `FileHeader` fields of an active `.zblk`/`.zseg` file being truncated
    /// back to a durable repack checkpoint and restores `flags` to `durable_stream_mask` (clearing
    /// any post-checkpoint stream bits or `ZSEG_FLAG_SEALED` set before a crash).
    pub(crate) fn sanitize_active_header_for_resume(
        path: &Path,
        kind: SegmentKind,
        expected_first_block: u32,
        expected_frame_blocks: u32,
        durable_stream_mask: u16,
    ) -> Result<(), ZstdSegmentError> {
        let Some(durable_mask) = StreamMask::from_bits(durable_stream_mask) else {
            return Err(ZstdSegmentError::Corrupt(format!(
                "invalid durable stream_mask 0x{durable_stream_mask:04x}"
            )));
        };
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        if len < ZSEG_FILE_HEADER_BYTES as u64 {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} shorter than header ({len} bytes)",
                path.display()
            )));
        }
        let mut hdr_buf = [0u8; ZSEG_FILE_HEADER_BYTES];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr_buf)?;
        let hdr = FileHeader::decode(&hdr_buf)?;
        if hdr.kind != kind {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} kind mismatch: expected {:?}, got {:?}",
                path.display(),
                kind,
                hdr.kind
            )));
        }
        if hdr.first_block_num != expected_first_block {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} first_block_num {} != durable watermark {}",
                path.display(),
                hdr.first_block_num,
                expected_first_block
            )));
        }
        if hdr.frame_blocks != expected_frame_blocks {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} frame_blocks {} != durable watermark {}",
                path.display(),
                hdr.frame_blocks,
                expected_frame_blocks
            )));
        }
        if hdr.codec != ZSEG_CODEC_ZSTD {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} unsupported codec {}",
                path.display(),
                hdr.codec
            )));
        }
        let on_disk_stream_bits = (hdr.flags & !ZSEG_FLAG_SEALED) as u16;
        if (on_disk_stream_bits & durable_stream_mask) != durable_stream_mask {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment {} header stream mask 0x{on_disk_stream_bits:04x} lost durable bits 0x{durable_stream_mask:04x}",
                path.display()
            )));
        }
        let expected_flags = u32::from(durable_mask.bits());
        if hdr.flags != expected_flags {
            let restored = FileHeader {
                kind,
                flags: expected_flags,
                first_block_num: expected_first_block,
                frame_blocks: expected_frame_blocks,
                codec: ZSEG_CODEC_ZSTD,
            };
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&restored.encode())?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// Returns a snapshot of storage statistics across all segments and `tip.wal`.
    #[must_use]
    pub fn stats(&self) -> ZstdSegmentStats {
        let first_block_num = self.first_block_num().unwrap_or(0);
        let last_block_num = self.last_block_num().unwrap_or(0);
        let begin_block_num = self.begin_block();
        let end_block_num = self.end_block();
        let total_block_count = if first_block_num == 0 {
            0
        } else {
            u64::from(last_block_num - first_block_num) + 1
        };
        let retained_block_count = if begin_block_num == 0 || end_block_num <= begin_block_num {
            0
        } else {
            u64::from(end_block_num - begin_block_num)
        };
        let sealed_bytes: u64 = self
            .sealed_segments
            .iter()
            .map(|s| s.data_bytes.saturating_add(s.zidx_bytes))
            .sum();
        let total_bytes = sealed_bytes
            .saturating_add(self.active_zseg_bytes)
            .saturating_add(self.active_zidx_bytes)
            .saturating_add(self.tip_wal_bytes);

        ZstdSegmentStats {
            first_block_num,
            begin_block_num,
            end_block_num,
            last_block_num,
            sealed_segment_count: self.sealed_segments.len(),
            active_chunk_count: self.active_chunk_count,
            tip_block_count: self.tip_entries.len() as u64,
            total_block_count,
            retained_block_count,
            sealed_bytes,
            active_zseg_bytes: self.active_zseg_bytes,
            active_zidx_bytes: self.active_zidx_bytes,
            tip_wal_bytes: self.tip_wal_bytes,
            total_bytes,
            truncated_tail_bytes: self.truncated_tail_bytes,
            rebuilt_index_count: self.rebuilt_index_count,
        }
    }

    /// Returns a snapshot of read-path LRU cache & per-stream decompression counters.
    #[must_use]
    pub fn read_metrics(&self) -> ZstdReadMetrics {
        self.reader.metrics.snapshot()
    }

    /// Resets read-path cache & decompression counters to zero.
    pub fn reset_read_metrics(&self) {
        self.reader.metrics.reset();
    }

    // -----------------------------------------------------------------------
    // Write / Append / Flush / Seal / Truncate API
    // -----------------------------------------------------------------------

    /// Appends one signed block to an `ANTBLKZ2` block segment store.
    ///
    /// Writes crash-safely to `blocks_tip.wal` (immediately readable), automatically seals a
    /// `frame_blocks` (64-block) Zstd chunk once enough contiguous blocks accumulate, and rotates
    /// the segment when a stride boundary is crossed.
    pub fn append_block(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_block: &[u8],
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        if self.config.kind != SegmentKind::Blocks {
            return Err(ZstdSegmentError::InvalidConfig(
                "append_block requires SegmentKind::Blocks".into(),
            ));
        }
        let rec = StoredRecord::from_block(block_num, block_id, raw_block);
        self.append_internal(&rec, block_num, sync)
    }

    /// Appends one SHiP block record to an `ANTSHPZ2` multi-stream store.
    ///
    /// Blocks above `last_irreversible.block_num` remain in `ship_tip.wal` so fork rewinds never
    /// rewrite sealed chunks. Once `frame_blocks` (or a stride boundary) of irreversible blocks
    /// (`<= last_irreversible.block_num`) accumulate at the front of `ship_tip.wal`, they are
    /// compressed into an immutable columnar Zstd chunk automatically.
    pub fn append_ship_record(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        if self.config.kind != SegmentKind::Ship {
            return Err(ZstdSegmentError::InvalidConfig(
                "append_ship_record requires SegmentKind::Ship".into(),
            ));
        }
        let rec =
            StoredRecord::from_ship(record, last_irreversible, self.config.effective_streams());
        self.append_internal(&rec, last_irreversible.block_num, sync)
    }

    /// Fork-aware SHiP append: if `record.block_num <= last_block_num()`, cleanly rewinds from
    /// `record.block_num` first via [`Self::truncate_from`] and then appends the new fork block.
    pub fn replace_or_append_ship_record(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        if self.config.kind != SegmentKind::Ship {
            return Err(ZstdSegmentError::InvalidConfig(
                "replace_or_append_ship_record requires SegmentKind::Ship".into(),
            ));
        }
        if record.block_num == 0 {
            return Err(ZstdSegmentError::NonContiguous {
                expected: 1,
                actual: 0,
            });
        }
        if let Some(last) = self.last_block_num()
            && record.block_num <= last
        {
            self.truncate_from(record.block_num)?;
        }
        self.append_ship_record(record, last_irreversible, sync)
    }

    /// Compresses a contiguous irreversible block range into a ready-to-commit chunk without
    /// touching the destination or `tip.wal` (offline repack only).
    ///
    /// `irreversible_up_to` is the highest block known irreversible; every record at or below it
    /// is accepted and recorded at its own block (matching the existing repack sink), while any
    /// record above it is refused.
    pub(crate) fn prepare_bulk_chunk(
        kind: SegmentKind,
        records: &[ShipBlockRecord],
        irreversible_up_to: u32,
        enabled_streams: StreamMask,
        compression_level: u8,
        max_stream_override: Option<usize>,
    ) -> Result<PreparedBulkChunk, ZstdSegmentError> {
        let mut views = Vec::with_capacity(records.len());
        for record in records {
            if record.block_num > irreversible_up_to {
                return Err(ZstdSegmentError::BulkChunkRejected {
                    block_num: record.block_num,
                    detail: format!(
                        "record block {} is above irreversible block {irreversible_up_to}",
                        record.block_num
                    ),
                });
            }
            let lib = BlockPosition {
                block_num: record.block_num,
                block_id: record.block_id,
            };
            views.push(ChunkRecordView::from_ship(record, lib, enabled_streams));
        }
        Self::prepare_bulk_chunk_from_views(kind, &views, compression_level, max_stream_override)
    }

    /// Number of leading records that fit one readable columnar chunk for `kind` (PRR-056),
    /// using the same per-stream and total byte limits as the writer.
    pub(crate) fn bulk_chunk_fit_count(
        kind: SegmentKind,
        records: &[ShipBlockRecord],
        enabled_streams: StreamMask,
        max_stream_override: Option<usize>,
    ) -> usize {
        let lens = records.iter().map(|rec| match kind {
            SegmentKind::Blocks => [rec.raw_block.as_ref().map_or(0, Vec::len), 0, 0, 0],
            SegmentKind::Ship => [
                if enabled_streams.contains(StreamMask::RAW_BLOCK) {
                    rec.raw_block.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::TRACES) {
                    rec.traces.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::DELTAS) {
                    rec.deltas.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
                if enabled_streams.contains(StreamMask::FINALITY_DATA) {
                    rec.finality_data.as_ref().map_or(0, Vec::len)
                } else {
                    0
                },
            ],
        });
        chunk_fit_count(
            lens,
            max_stream_override.unwrap_or_else(|| bulk_max_stream_for_kind(kind)),
        )
    }

    fn prepare_bulk_chunk_from_views(
        kind: SegmentKind,
        records: &[ChunkRecordView<'_>],
        compression_level: u8,
        max_stream_override: Option<usize>,
    ) -> Result<PreparedBulkChunk, ZstdSegmentError> {
        if records.is_empty() || records.len() > MAX_FRAME_BLOCKS as usize {
            return Err(ZstdSegmentError::InvalidConfig(format!(
                "bulk chunk record count {} out of range 1..={MAX_FRAME_BLOCKS}",
                records.len()
            )));
        }
        let max_stream = max_stream_override.unwrap_or_else(|| bulk_max_stream_for_kind(kind));
        for rec in records {
            if rec.last_irreversible.block_num < rec.block_num {
                return Err(ZstdSegmentError::BulkChunkRejected {
                    block_num: rec.block_num,
                    detail: format!(
                        "last_irreversible.block_num {} is behind record block {}",
                        rec.last_irreversible.block_num, rec.block_num
                    ),
                });
            }
            check_record_fits_chunk(rec.block_num, rec.stream_lens(), max_stream)?;
        }
        let fit = chunk_fit_count(records.iter().map(ChunkRecordView::stream_lens), max_stream);
        if fit != records.len() {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: records[fit].block_num,
                detail: format!(
                    "combined streams exceed a readable chunk (first {fit} of {} records fit)",
                    records.len()
                ),
            });
        }
        let (header, bytes) = encode_chunk_frame_views(kind, records, compression_level)?;
        Ok(PreparedBulkChunk {
            kind,
            first_bn: header.first_bn,
            last_bn: header.first_bn + u32::from(header.block_count) - 1,
            block_count: header.block_count,
            stream_mask: header.stream_mask,
            entries: records
                .iter()
                .map(|rec| BulkChunkEntry {
                    block_num: rec.block_num,
                    block_id: rec.block_id,
                    prev_block_id: rec.prev_block_id,
                    last_irreversible: rec.last_irreversible,
                    has_raw_block: rec.raw_block.is_some(),
                    has_traces: rec.traces.is_some(),
                    has_deltas: rec.deltas.is_some(),
                    has_finality_data: rec.finality_data.is_some(),
                    raw_len: rec.raw_block.map_or(0, <[u8]>::len),
                    traces_len: rec.traces.map_or(0, <[u8]>::len),
                    deltas_len: rec.deltas.map_or(0, <[u8]>::len),
                    finality_len: rec.finality_data.map_or(0, <[u8]>::len),
                })
                .collect(),
            bytes,
        })
    }

    /// Flushes any buffered offline bulk writes for `active.zseg` and `active.zidx` to the OS.
    ///
    /// Fast-paths via an atomic flag when empty so live single-block paths pay zero lock overhead.
    /// Always called before `sync_all()`, `rotate_active_segment()`, `finish_bulk_commit()`,
    /// `write_bulk_tip_tail()`, `truncate_from()`, active reads, and `Drop`.
    fn flush_bulk_write_buffers(&self) -> Result<(), ZstdSegmentError> {
        if !self.has_buffered_bulk_writes.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut state = self
            .bulk_write_buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.data_buf.is_empty() {
            let mut data_file = self.active_data_file.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("active data segment handle is not open".into())
            })?;
            data_file.seek(SeekFrom::Start(state.data_start_offset))?;
            data_file.write_all(&state.data_buf)?;
            state.data_buf.clear();
        }
        if !state.zidx_buf.is_empty() {
            let mut zidx_file = self.active_zidx_file.as_ref().ok_or_else(|| {
                ZstdSegmentError::Corrupt("active .zidx handle is not open".into())
            })?;
            zidx_file.seek(SeekFrom::Start(state.zidx_start_offset))?;
            zidx_file.write_all(&state.zidx_buf)?;
            state.zidx_buf.clear();
        }
        self.has_buffered_bulk_writes
            .store(false, Ordering::Release);
        Ok(())
    }

    /// Seals the final active segment after an offline bulk commit run.
    ///
    /// Unlike the live seal path, this never consults `tip.wal`; the caller has already
    /// committed every irreversible chunk. Returns `true` if a non-empty segment was rotated.
    pub(crate) fn finish_bulk_commit(&mut self, seal_tail: bool) -> Result<bool, ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        self.flush_bulk_write_buffers()?;
        if !self.tip_entries.is_empty() {
            return Err(ZstdSegmentError::InvalidConfig(
                "bulk finish requires an empty tip.wal (offline destination only)".into(),
            ));
        }
        let rotated = if seal_tail && self.active_chunk_count > 0 {
            self.rotate_active_segment()?;
            self.enforce_retention()?;
            true
        } else {
            false
        };
        if seal_tail {
            self.recompute_stream_ranges()?;
        }
        Ok(rotated)
    }

    /// Writes the final unsealed tail directly to `tip.wal` for offline destinations that keep
    /// a reversible/unsealed tail (`max_retained_files` set). All earlier chunks must already
    /// have been committed, and `tip.wal` must be empty. The resulting file is byte-identical
    /// to what the live append path would have left there.
    pub(crate) fn write_bulk_tip_tail(
        &mut self,
        records: &[ShipBlockRecord],
        enabled_streams: StreamMask,
    ) -> Result<(), ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        self.flush_bulk_write_buffers()?;
        if !self.tip_entries.is_empty() {
            return Err(ZstdSegmentError::InvalidConfig(
                "bulk tip tail requires an empty tip.wal".into(),
            ));
        }
        if records.is_empty() {
            self.rewrite_tip_wal(&[], 0, 0)?;
            return Ok(());
        }
        let expected = self
            .last_block_num()
            .map_or(records[0].block_num, |last| last.saturating_add(1));
        let max_stream = bulk_max_stream_for_kind(self.config.kind);
        let mut stored = Vec::with_capacity(records.len());
        for (idx, record) in records.iter().enumerate() {
            let expected_bn = expected.saturating_add(idx as u32);
            if record.block_num != expected_bn {
                return Err(ZstdSegmentError::NonContiguous {
                    expected: expected_bn,
                    actual: record.block_num,
                });
            }
            let lib = BlockPosition {
                block_num: record.block_num,
                block_id: record.block_id,
            };
            let rec = StoredRecord::from_ship(record, lib, enabled_streams);
            check_record_fits_chunk(rec.block_num, stored_record_stream_lens(&rec), max_stream)?;
            stored.push(rec);
        }
        self.rewrite_tip_wal(&stored, 0, 0)?;
        let entries = self.tip_entries.clone();
        for entry in &entries {
            self.head = BlockPosition {
                block_num: entry.block_num,
                block_id: entry.block_id,
            };
            self.last_irreversible = entry.last_irreversible;
            self.extend_stream_ranges_for_entry(*entry);
        }
        Ok(())
    }

    /// Writes a prepared bulk chunk directly into the active segment, skipping `tip.wal`.
    ///
    /// The caller supplies the single writer and commits chunks in block order; the store
    /// validates contiguity, segment kind, and the expected segment first block before writing.
    /// Returns `true` when the chunk ended the segment at a stride boundary (or PRR-056 short
    /// chunk split), so the caller must rotate before committing the next chunk.
    pub(crate) fn commit_bulk_chunk(
        &mut self,
        chunk: &PreparedBulkChunk,
    ) -> Result<bool, ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        if chunk.kind != self.config.kind {
            return Err(ZstdSegmentError::InvalidConfig(format!(
                "bulk chunk kind {:?} does not match store kind {:?}",
                chunk.kind, self.config.kind
            )));
        }
        if !self.tip_entries.is_empty() {
            return Err(ZstdSegmentError::InvalidConfig(
                "bulk commit requires an empty tip.wal (offline destination only)".into(),
            ));
        }
        let expected = self
            .last_block_num()
            .map_or(chunk.first_bn, |last| last.saturating_add(1));
        if self.last_block_num().is_some() && chunk.first_bn != expected {
            return Err(ZstdSegmentError::NonContiguous {
                expected,
                actual: chunk.first_bn,
            });
        }
        if self.last_block_num().is_none() && self.active_chunk_count > 0 {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: chunk.first_bn,
                detail: "store has active chunks but no last block".into(),
            });
        }
        if chunk.bytes.len() as u64 > MAX_CHUNK_COMPRESSED_BYTES {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: chunk.first_bn,
                detail: format!(
                    "encoded chunk {} bytes exceeds ceiling {MAX_CHUNK_COMPRESSED_BYTES}",
                    chunk.bytes.len()
                ),
            });
        }
        if chunk.block_count == 0 || u32::from(chunk.block_count) > self.config.frame_blocks {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: chunk.first_bn,
                detail: format!(
                    "chunk block_count {} exceeds frame_blocks {}",
                    chunk.block_count, self.config.frame_blocks
                ),
            });
        }
        if chunk.entries.len() != usize::from(chunk.block_count) {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: chunk.first_bn,
                detail: format!(
                    "chunk metadata lists {} entries but header declares {} blocks",
                    chunk.entries.len(),
                    chunk.block_count
                ),
            });
        }
        if self.effective_stride > 0 {
            let rem_to_stride =
                self.effective_stride - ((chunk.first_bn - 1) % self.effective_stride);
            if u32::from(chunk.block_count) > rem_to_stride {
                return Err(ZstdSegmentError::BulkChunkRejected {
                    block_num: chunk.first_bn,
                    detail: format!(
                        "chunk of {} blocks crosses stride boundary with {rem_to_stride} blocks remaining",
                        chunk.block_count
                    ),
                });
            }
        }
        // Validate against the store's own reader limit, not only the per-kind ceiling, so a
        // store opened with a smaller max_decompressed_stream_bytes cannot receive chunks its
        // own reader would refuse.
        let store_limit = self.config.max_decompressed_stream_bytes;
        let mut sums = [0usize; 4];
        let mut total = 0usize;
        for entry in &chunk.entries {
            let lens = entry_stream_lens(entry);
            for (sum, len) in sums.iter_mut().zip(lens) {
                *sum = sum.saturating_add(len);
            }
            total = total.saturating_add(lens.iter().sum::<usize>());
        }
        if sums.iter().any(|&sum| sum > store_limit) || total > MAX_CHUNK_TOTAL_PAYLOAD_BYTES {
            return Err(ZstdSegmentError::BulkChunkRejected {
                block_num: chunk.first_bn,
                detail: "chunk metadata exceeds the store's configured stream or total limit"
                    .into(),
            });
        }
        for entry in &chunk.entries {
            if entry.last_irreversible.block_num < entry.block_num {
                return Err(ZstdSegmentError::BulkChunkRejected {
                    block_num: entry.block_num,
                    detail: format!(
                        "last_irreversible.block_num {} is behind record block {}",
                        entry.last_irreversible.block_num, entry.block_num
                    ),
                });
            }
        }

        // Write active.zseg/active.zidx exactly as commit_chunk_with_sync(sync=false) does.
        let chunk_total_bytes = u32::try_from(chunk.bytes.len()).map_err(|_| {
            ZstdSegmentError::Corrupt("bulk chunk total length exceeds u32::MAX".into())
        })?;
        let is_first_chunk = self.active_chunk_count == 0;
        let new_first_bn = if is_first_chunk {
            chunk.first_bn
        } else {
            self.active_first_block_num
        };
        let new_stream_mask = self.active_stream_mask.union(chunk.stream_mask);
        let update_file_header = is_first_chunk || new_stream_mask != self.active_stream_mask;
        let file_hdr = FileHeader {
            kind: self.config.kind,
            flags: u32::from(new_stream_mask.bits()),
            first_block_num: new_first_bn,
            frame_blocks: self.config.frame_blocks,
            codec: ZSEG_CODEC_ZSTD,
        };
        // Buffer active.zseg / active.zidx appends in large sequential bursts (flushed before any
        // header rewrite, rotation, sync_all checkpoint, truncation, or active read) so bulk repack
        // collapses thousands of small writes into multi-megabyte sequential I/O.
        let chunk_offset = self.active_zseg_bytes;
        let zidx_entry = ZidxEntry {
            chunk_offset,
            chunk_total_bytes,
            block_count: chunk.block_count,
            stream_mask: chunk.stream_mask,
        };
        let zidx_offset = self.active_chunk_count * (ZIDX_ENTRY_BYTES as u64);
        let _ = self.ensure_active_data_open()?;
        let _ = self.ensure_active_zidx_open()?;
        if update_file_header {
            self.flush_bulk_write_buffers()?;
            let data_file = self.ensure_active_data_open()?;
            data_file.seek(SeekFrom::Start(0))?;
            data_file.write_all(&file_hdr.encode())?;
        }
        let should_flush = {
            let mut state = self
                .bulk_write_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.data_buf.is_empty() {
                state.data_start_offset = chunk_offset;
                if state.data_buf.capacity() < BULK_DATA_BUF_FLUSH_BYTES {
                    state.data_buf.reserve(BULK_DATA_BUF_FLUSH_BYTES);
                }
            } else {
                debug_assert_eq!(
                    state.data_start_offset + (state.data_buf.len() as u64),
                    chunk_offset
                );
            }
            state.data_buf.extend_from_slice(&chunk.bytes);

            if state.zidx_buf.is_empty() {
                state.zidx_start_offset = zidx_offset;
                if state.zidx_buf.capacity() < BULK_ZIDX_BUF_FLUSH_BYTES {
                    state.zidx_buf.reserve(BULK_ZIDX_BUF_FLUSH_BYTES);
                }
            } else {
                debug_assert_eq!(
                    state.zidx_start_offset + (state.zidx_buf.len() as u64),
                    zidx_offset
                );
            }
            state.zidx_buf.extend_from_slice(&zidx_entry.encode());
            self.has_buffered_bulk_writes.store(true, Ordering::Release);
            state.data_buf.len() >= BULK_DATA_BUF_FLUSH_BYTES
                || state.zidx_buf.len() >= BULK_ZIDX_BUF_FLUSH_BYTES
        };
        if should_flush {
            self.flush_bulk_write_buffers()?;
        }
        self.active_first_block_num = new_first_bn;
        self.active_last_block_num = chunk.last_bn;
        self.active_chunk_count += 1;
        self.active_stream_mask = new_stream_mask;
        self.active_zseg_bytes = chunk_offset.saturating_add(chunk.bytes.len() as u64);
        self.active_zidx_bytes = self.active_chunk_count * (ZIDX_ENTRY_BYTES as u64);

        // Update head, LIB, and per-stream ranges without touching `tip.wal`.
        for entry in &chunk.entries {
            self.head = BlockPosition {
                block_num: entry.block_num,
                block_id: entry.block_id,
            };
            self.last_irreversible = entry.last_irreversible;
            let tip = TipEntry {
                file_offset: 0,
                record_len: 0,
                block_num: entry.block_num,
                rec_flags: (if entry.prev_block_id.is_some() {
                    REC_FLAG_HAS_PREV_BLOCK_ID
                } else {
                    0
                }) | (if entry.has_raw_block {
                    REC_FLAG_HAS_RAW_BLOCK
                } else {
                    0
                }) | (if entry.has_traces {
                    REC_FLAG_HAS_TRACES
                } else {
                    0
                }) | (if entry.has_deltas {
                    REC_FLAG_HAS_DELTAS
                } else {
                    0
                }) | (if entry.has_finality_data {
                    REC_FLAG_HAS_FINALITY_DATA
                } else {
                    0
                }),
                block_id: entry.block_id,
                prev_block_id: entry.prev_block_id.unwrap_or(Checksum256::ZERO),
                last_irreversible: entry.last_irreversible,
                raw_len: 0,
                traces_len: 0,
                deltas_len: 0,
                finality_len: 0,
            };
            self.extend_stream_ranges_for_entry(tip);
        }

        // Mirror flush_ready_chunks rotation triggers: stride boundary or PRR-056 short chunk.
        let stride = self.effective_stride;
        let rotates = if stride > 0 {
            let rem_to_stride = stride - ((chunk.first_bn - 1) % stride);
            u32::from(chunk.block_count) >= rem_to_stride
        } else {
            false
        } || chunk.block_count < self.config.frame_blocks as u16;
        if rotates {
            self.rotate_active_segment()?;
            self.enforce_retention()?;
        }
        Ok(rotates)
    }

    /// Flushes any ready irreversible chunks in `tip.wal` with block numbers `<= up_to_block_num`.
    /// Returns the number of columnar Zstd chunks sealed into the active segment.
    pub fn flush_irreversible(&mut self, up_to_block_num: u32) -> Result<usize, ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.flush_ready_chunks(up_to_block_num)
    }

    /// Flushes all remaining blocks in `tip.wal` (even if `< frame_blocks`), appends the 32-byte
    /// sealed footer, marks `ZSEG_FLAG_SEALED`, and rotates the active segment into `retained_dir`.
    ///
    /// Returns `true` if a non-empty segment was sealed and rotated, or `false` if the active
    /// segment and `tip.wal` were both empty.
    pub fn seal_active_segment(&mut self) -> Result<bool, ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        if !self.tip_entries.is_empty() {
            let max_bn = self.tip_entries.last().map_or(0, |e| e.block_num);
            // First flush all full chunks / stride-bounded chunks cleanly.
            self.flush_ready_chunks(max_bn)?;
            // If a final partial tail remains in `tip.wal`, flush it as the segment's final chunk.
            if !self.tip_entries.is_empty() {
                let remaining = self.read_all_tip_records()?;
                self.commit_chunk(&remaining)?;
                self.rewrite_tip_wal(&[], 0, 0)?;
            }
        }
        if self.active_chunk_count == 0 {
            return Ok(false);
        }
        self.rotate_active_segment()?;
        self.enforce_retention()?;
        self.recompute_stream_ranges()?;
        Ok(true)
    }

    /// Fork-safe truncation removing all blocks with `block_num >= cut_block_num`.
    ///
    /// - If `cut_block_num` lies inside `tip.wal`, truncates `tip.wal` in place in `O(1)`.
    /// - If `cut_block_num` crosses back into an active segment chunk, crash-safely moves the
    ///   surviving prefix `[chunk.first_bn .. cut_block_num)` into `tip.wal` (using
    ///   `TIP_WAL_FLAG_REWIND` so a crash mid-truncate recovers cleanly), truncates `active.zseg`
    ///   and `active.zidx`, and invalidates stale cached chunks.
    /// - If `cut_block_num` crosses back into previously rotated sealed segments, drops or
    ///   unrotates affected segments cleanly.
    ///
    /// Returns the number of blocks removed.
    pub fn truncate_from(&mut self, cut_block_num: u32) -> Result<u64, ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        self.flush_bulk_write_buffers()?;
        let Some(last) = self.last_block_num() else {
            return Ok(0);
        };
        if cut_block_num == 0 || cut_block_num > last {
            return Ok(0);
        }
        let Some(first) = self.first_block_num() else {
            return Ok(0);
        };
        let effective_cut = cut_block_num.max(first);
        let removed = u64::from(last - effective_cut) + 1;

        // Fast path: rewind stays entirely within `tip.wal`.
        if let Some(first_tip) = self.tip_entries.first()
            && effective_cut >= first_tip.block_num
        {
            let keep_count = (effective_cut - first_tip.block_num) as usize;
            if keep_count == 0 {
                self.rewrite_tip_wal(&[], 0, 0)?;
            } else {
                let cut_offset = self.tip_entries[keep_count].file_offset;
                self.tip_entries.truncate(keep_count);
                let wal = self.ensure_tip_wal_open()?;
                wal.set_len(cut_offset)?;
                wal.sync_data()?;
                self.tip_wal_bytes = cut_offset;
            }
            self.refresh_tip_positions()?;
            self.recompute_stream_ranges()?;
            return Ok(removed);
        }

        // Cross-chunk / cross-segment rewind: clear caches first so no stale entries or FDs remain.
        self.clear_all_caches();

        // If `effective_cut` falls inside or before a sealed rotated segment, drop active + newer
        // sealed segments and unrotate the containing sealed segment back to active.
        if self
            .sealed_segments
            .last()
            .is_some_and(|last_sealed| effective_cut <= last_sealed.last_block_num)
        {
            self.reset_active_segment_empty()?;
            self.rewrite_tip_wal(&[], 0, 0)?;

            while let Some(seg) = self
                .sealed_segments
                .pop_if(|seg| seg.first_block_num >= effective_cut)
            {
                let _ = self.page_cache_evictor.remove_path(&seg.data_path);
                remove_file_if_exists(&seg.data_path)?;
                remove_file_if_exists(&seg.zidx_path)?;
            }

            if let Some(seg) = self
                .sealed_segments
                .pop_if(|seg| seg.last_block_num >= effective_cut)
            {
                self.unrotate_sealed_segment_to_active(seg)?;
            }
        }

        // Now `effective_cut` is either strictly above all remaining segments or inside `active`.
        if self.active_chunk_count > 0 && effective_cut <= self.active_last_block_num {
            if effective_cut <= self.active_first_block_num {
                self.rewrite_tip_wal(&[], 0, 0)?;
                self.reset_active_segment_empty()?;
            } else {
                let frame_blocks = self.config.frame_blocks;
                let chunk_idx =
                    u64::from((effective_cut - self.active_first_block_num) / frame_blocks);
                let chunk_first_bn = self
                    .active_first_block_num
                    .saturating_add((chunk_idx as u32) * frame_blocks);
                let zidx_entry = self.read_active_zidx_entry(chunk_idx)?;

                // Decode surviving prefix `[chunk_first_bn .. effective_cut)` into `tip.wal` with
                // `TIP_WAL_FLAG_REWIND` BEFORE truncating `active.zseg` so crashes are atomic!
                let mut surviving = Vec::new();
                if effective_cut > chunk_first_bn {
                    surviving = self.decode_chunk_prefix_records(
                        self.active_first_block_num,
                        chunk_idx,
                        zidx_entry,
                        (effective_cut - chunk_first_bn) as usize,
                    )?;
                }
                self.rewrite_tip_wal(&surviving, TIP_WAL_FLAG_REWIND, effective_cut)?;
                self.truncate_active_chunks_from(chunk_idx, zidx_entry.chunk_offset)?;
                self.clear_tip_wal_rewind_flag()?;
            }
        } else {
            // Cut landed cleanly right at the end of a sealed segment (or emptied the store).
            self.rewrite_tip_wal(&[], 0, 0)?;
        }

        self.clear_all_caches();
        self.refresh_tip_positions()?;
        self.recompute_stream_ranges()?;
        Ok(removed)
    }

    /// Durably syncs all active files (`active.zseg`, `active.zidx`, and `tip.wal`).
    pub fn sync_all(&self) -> Result<(), ZstdSegmentError> {
        if self.config.read_only {
            return Ok(());
        }
        #[cfg(test)]
        SYNC_ALL_CALLS.set(SYNC_ALL_CALLS.get().saturating_add(1));
        self.ensure_not_sync_poisoned()?;
        self.flush_bulk_write_buffers()?;
        if let Some(f) = &self.active_data_file {
            f.sync_all()?;
            self.record_fsync();
            record_durable_sync_for_test(f);
            self.active_prefix_evictor.advise_synced_prefix(
                f,
                self.active_zseg_bytes,
                Some(&self.active_data_path),
            );
        }
        if let Some(f) = &self.active_zidx_file {
            f.sync_all()?;
            self.record_fsync();
        }
        if let Some(f) = &self.tip_wal_file {
            f.sync_all()?;
            self.record_fsync();
        }
        if self.config.chunk_sync == ZstdChunkSyncMode::None {
            sync_parent_dir(&self.dir)?;
            self.record_fsync();
            if self.retained_dir != self.dir && self.retained_dir.exists() {
                sync_parent_dir(&self.retained_dir)?;
                self.record_fsync();
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn record_fsync(&self) {
        self.fsync_count.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(not(test))]
    #[inline]
    fn record_fsync(&self) {}

    /// Test-only counter of `sync_data`/`sync_all`/directory-`fsync` calls made by this store.
    #[cfg(test)]
    #[must_use]
    pub fn fsync_count(&self) -> u64 {
        self.fsync_count.load(Ordering::Relaxed)
    }

    /// Returns whether offline bulk Zstd chunk frames or `.zidx` entries are currently buffered
    /// in memory awaiting flush to disk.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn has_buffered_bulk_writes(&self) -> bool {
        self.has_buffered_bulk_writes.load(Ordering::Acquire)
    }

    /// Simulates an abrupt `SIGKILL` / power-loss abort by discarding any unflushed userspace
    /// bulk write buffers and disabling `Drop` flushing, so `Drop` cannot mask a missing flush
    /// in `sync_all()`.
    #[cfg(test)]
    pub(crate) fn discard_buffered_bulk_writes_for_crash_test(&mut self) {
        let mut state = self
            .bulk_write_buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.data_buf.clear();
        state.zidx_buf.clear();
        self.has_buffered_bulk_writes
            .store(false, Ordering::Release);
        self.sync_poisoned = true;
    }

    /// Test-only reset for [`Self::fsync_count`].
    #[cfg(test)]
    pub fn reset_fsync_count(&self) {
        self.fsync_count.store(0, Ordering::Relaxed);
    }

    /// Test-only helper that marks the store as sync-poisoned so subsequent `sync_all()` calls
    /// fail through the existing `ensure_not_sync_poisoned()` guard.
    #[cfg(test)]
    pub(crate) fn poison_sync_for_test(&mut self) {
        self.sync_poisoned = true;
    }

    /// Test-only failpoint that causes the next batched chunk `sync_data()` barrier to fail.
    #[cfg(test)]
    pub fn inject_next_batched_sync_failure(&mut self) {
        self.fail_next_batched_sync = true;
    }

    /// Test-only failpoint that causes the batched chunk loop to fail right before committing
    /// the chunk at zero-based index `chunk_index` (e.g. `1` = fail on the second chunk of a
    /// multi-chunk batch after the first chunk was already written to active files).
    #[cfg(test)]
    pub fn inject_batched_commit_failure_at(&mut self, chunk_index: usize) {
        self.fail_batched_commit_at_index = Some(chunk_index);
    }

    fn ensure_not_sync_poisoned(&self) -> Result<(), ZstdSegmentError> {
        if self.sync_poisoned {
            return Err(ZstdSegmentError::Io(io::Error::other(
                "ZstdSegmentStore is poisoned after a failed batched chunk fsync; refusing further writes or tip.wal trim until restart recovery",
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Read API (all `&self`, bounded LRU caches, selective stream decode)
    // -----------------------------------------------------------------------

    pub(crate) fn pin_block(
        &self,
        block_num: u32,
    ) -> Result<Option<PinnedZstdBlock>, ZstdSegmentError> {
        // SHiP can rewind in place, invalidating detached offsets and cached chunks.
        if self.config.kind != SegmentKind::Blocks {
            return Err(ZstdSegmentError::InvalidConfig(
                "pin_block requires SegmentKind::Blocks".into(),
            ));
        }
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        let source = if let Some(entry) = self.find_tip_entry(block_num) {
            let wal = self
                .tip_wal_file
                .as_ref()
                .ok_or_else(|| ZstdSegmentError::Corrupt("tip.wal handle is not open".into()))?;
            PinnedSource::Tip {
                file: pin_active_file(wal, || &self.tip_wal_path)?,
                block_num,
                id: entry.block_id,
                offset: entry.file_offset,
                len: entry.record_len,
            }
        } else {
            let Some((loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
                return Ok(None);
            };
            let (data, index) = self.open_segment_files(loc)?;
            PinnedSource::Chunk {
                reader: Arc::clone(&self.reader),
                data: data.pin(&self.active_data_path)?,
                index: index.pin(&self.active_zidx_path)?,
                key: ChunkCacheKey {
                    segment_first_bn: loc.first_bn(),
                    chunk_idx,
                },
                slot,
            }
        };
        Ok(Some(PinnedZstdBlock(source)))
    }

    /// Returns the stored 32-byte `block_id` for `block_num` in `O(1)` without decompressing
    /// any payload streams (decodes only `meta_zstd` on chunk cache miss).
    pub fn get_block_id(&self, block_num: u32) -> Result<Option<Checksum256>, ZstdSegmentError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if let Some(entry) = self.find_tip_entry(block_num) {
            return Ok(Some(entry.block_id));
        }
        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
            return Ok(None);
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, StreamMask::NONE)?;
        let id = entry.extract_block_id(slot)?;
        self.reader.put_cached_chunk(entry);
        Ok(Some(id))
    }

    /// Returns the stored 32-byte `prev_block_id` for `block_num` in `O(1)` without decompressing
    /// any payload streams.
    pub fn get_prev_block_id(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, ZstdSegmentError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if let Some(entry) = self.find_tip_entry(block_num) {
            return Ok(entry
                .has_flag(REC_FLAG_HAS_PREV_BLOCK_ID)
                .then_some(entry.prev_block_id));
        }
        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
            return Ok(None);
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, StreamMask::NONE)?;
        let prev = entry.extract_prev_block_id(slot)?;
        self.reader.put_cached_chunk(entry);
        Ok(prev)
    }

    /// Returns `(stored_block_id, raw_signed_block)` for `block_num` in a single chunk lookup.
    ///
    /// `raw_signed_block` is `None` when the block exists but was stored without the `RAW_BLOCK`
    /// stream. Unlike [`Self::get_block_id`] followed by [`Self::get_raw_block_by_num`], a
    /// committed block is located and decoded once, and the stored block id comes from the same
    /// chunk metadata that decoded the raw payload.
    pub fn get_block_id_and_raw_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<BlockIdAndRaw>, ZstdSegmentError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if let Some(entry) = self.find_tip_entry(block_num) {
            let raw = if entry.has_flag(REC_FLAG_HAS_RAW_BLOCK) {
                self.read_tip_record(entry)?.raw_block
            } else {
                None
            };
            return Ok(Some((entry.block_id, raw)));
        }
        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
            return Ok(None);
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, StreamMask::RAW_BLOCK)?;
        let block_id = entry.extract_block_id(slot)?;
        let raw = entry.extract_raw_block(slot)?;
        self.reader.put_cached_chunk(entry);
        Ok(Some((block_id, raw)))
    }

    /// Returns the raw signed-block bytes for `block_num`, or `None` if absent/outside retention.
    pub fn get_raw_block_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<Vec<u8>>, ZstdSegmentError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if let Some(entry) = self.find_tip_entry(block_num) {
            if !entry.has_flag(REC_FLAG_HAS_RAW_BLOCK) {
                return Ok(None);
            }
            let rec = self.read_tip_record(entry)?;
            return Ok(rec.raw_block);
        }
        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
            return Ok(None);
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, StreamMask::RAW_BLOCK)?;
        let raw = entry.extract_raw_block(slot)?;
        self.reader.put_cached_chunk(entry);
        Ok(raw)
    }

    /// Returns the raw signed-block bytes for `block_id` in `O(1)` with **zero RAM `HashMap`**:
    /// extracts `block_num` from `block_id[0..4]` big-endian, verifies `stored_id == block_id`
    /// via metadata-only lookup, and only decompresses `raw_zstd` on exact ID match.
    pub fn get_raw_block_by_id(
        &self,
        block_id: Checksum256,
    ) -> Result<Option<Vec<u8>>, ZstdSegmentError> {
        let block_num = u32::from_be_bytes(block_id.as_bytes()[0..4].try_into().expect("4 bytes"));
        if block_num == 0 || !self.is_visible_block(block_num) {
            return Ok(None);
        }
        let Some(stored_id) = self.get_block_id(block_num)? else {
            return Ok(None);
        };
        if stored_id != block_id {
            return Ok(None);
        }
        self.get_raw_block_by_num(block_num)
    }

    /// Reads all stored streams for `block_num` as a [`ShipBlockRecord`].
    pub fn get_ship_block(
        &self,
        block_num: u32,
    ) -> Result<Option<ShipBlockRecord>, ZstdSegmentError> {
        self.get_ship_block_streams(block_num, StreamMask::ALL)
    }

    /// Reads ONLY the streams requested in `mask` for `block_num` as a [`ShipBlockRecord`].
    ///
    /// Unrequested stream Zstd frames are **never read or decompressed**.
    pub fn get_ship_block_streams(
        &self,
        block_num: u32,
        mask: StreamMask,
    ) -> Result<Option<ShipBlockRecord>, ZstdSegmentError> {
        if !self.is_visible_block(block_num) {
            return Ok(None);
        }
        if let Some(entry) = self.find_tip_entry(block_num) {
            let rec = self.read_tip_record(entry)?;
            return Ok(Some(ShipBlockRecord {
                block_num: rec.block_num,
                block_id: rec.block_id,
                prev_block_id: rec.prev_block_id,
                raw_block: if mask.contains(StreamMask::RAW_BLOCK) {
                    rec.raw_block
                } else {
                    None
                },
                traces: if mask.contains(StreamMask::TRACES) {
                    rec.traces
                } else {
                    None
                },
                deltas: if mask.contains(StreamMask::DELTAS) {
                    rec.deltas
                } else {
                    None
                },
                finality_data: if mask.contains(StreamMask::FINALITY_DATA) {
                    rec.finality_data
                } else {
                    None
                },
            }));
        }

        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(block_num) else {
            return Ok(None);
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, mask)?;
        let (record, _lib) = entry.extract_ship_record(block_num, slot, mask)?;
        self.reader.put_cached_chunk(entry);
        Ok(Some(record))
    }

    /// Explicitly verifies the full chunk IEEE CRC-32 trailer (covering 32B chunk header + all
    /// compressed frames) for the committed chunk containing `block_num`.
    ///
    /// Returns `Ok(false)` if `block_num` is not present or still resides in `tip.wal` (whose
    /// records are verified individually via record CRC-32).
    pub fn verify_chunk_crc_at(&self, block_num: u32) -> Result<bool, ZstdSegmentError> {
        let Some((seg_loc, chunk_idx, _slot)) = self.locate_committed_block(block_num) else {
            return Ok(false);
        };
        let (data_file, zidx_file) = self.open_segment_files(seg_loc)?;
        let zidx = self.reader.read_zidx_entry(&zidx_file, chunk_idx)?;
        let mut raw_chunk = vec![0u8; zidx.chunk_total_bytes as usize];
        read_exact_at(&data_file, zidx.chunk_offset, &mut raw_chunk)?;
        verify_chunk_bytes(&raw_chunk, self.config.frame_blocks, zidx)?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Internal write / flush / rotation / retention helpers
    // -----------------------------------------------------------------------

    fn append_internal(
        &mut self,
        rec: &StoredRecord,
        flush_up_to_bn: u32,
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        if self.config.read_only {
            return Err(ZstdSegmentError::ReadOnly);
        }
        self.ensure_not_sync_poisoned()?;
        if rec.block_num == 0 {
            return Err(ZstdSegmentError::NonContiguous {
                expected: 1,
                actual: 0,
            });
        }
        if let Some(last) = self.last_block_num() {
            let expected = last.saturating_add(1);
            if rec.block_num != expected {
                return Err(ZstdSegmentError::NonContiguous {
                    expected,
                    actual: rec.block_num,
                });
            }
        }
        // A record must always fit a chunk by itself, or it could never be flushed readably.
        check_record_fits_chunk(
            rec.block_num,
            stored_record_stream_lens(rec),
            self.config.max_decompressed_stream_bytes,
        )?;

        let (encoded, mut entry) = encode_tip_record(rec)?;
        let do_sync = sync && self.config.sync_on_append;

        if self.tip_entries.is_empty() {
            let hdr = TipWalHeader {
                kind: self.config.kind,
                flags: 0,
                first_block_num: rec.block_num,
                rewind_target_bn: 0,
            };
            let wal = self.ensure_tip_wal_open()?;
            wal.seek(SeekFrom::Start(0))?;
            wal.write_all(&hdr.encode())?;
            wal.set_len(TIP_WAL_HEADER_BYTES as u64)?;
            self.tip_wal_bytes = TIP_WAL_HEADER_BYTES as u64;
        }

        let offset = self.tip_wal_bytes;
        entry.file_offset = offset;
        {
            let wal = self.ensure_tip_wal_open()?;
            wal.seek(SeekFrom::Start(offset))?;
            wal.write_all(&encoded)?;
            if do_sync {
                wal.sync_data()?;
                self.record_fsync();
            }
        }
        self.tip_wal_bytes = offset.saturating_add(encoded.len() as u64);
        self.tip_entries.push(entry);

        // Update head, LIB, and stream ranges incrementally.
        self.head = BlockPosition {
            block_num: rec.block_num,
            block_id: rec.block_id,
        };
        self.last_irreversible = rec.last_irreversible;
        self.extend_stream_ranges_for_entry(entry);

        // Seal any complete irreversible chunks (or stride-boundary final chunks) from `tip.wal`.
        // In `Batched` (`periodic`) mode, defer chunk sealing until the explicit periodic
        // `flush_irreversible()` barrier (or the bounded `tip.wal` safety cap) so hot-path
        // appends incur zero `fsync` stalls while still preserving strict `PRR-055` ordering.
        let effective_flush_bn = flush_up_to_bn.min(rec.block_num);
        if effective_flush_bn > 0 {
            let should_auto_flush = match self.config.chunk_sync {
                ZstdChunkSyncMode::Strict | ZstdChunkSyncMode::None => true,
                ZstdChunkSyncMode::Batched => {
                    self.tip_entries.len() >= BATCHED_TIP_WAL_MAX_BLOCKS
                        || self.tip_wal_bytes >= BATCHED_TIP_WAL_MAX_BYTES
                }
            };
            if should_auto_flush {
                self.flush_ready_chunks(effective_flush_bn)?;
            }
        }

        // Enforce retention if `retain_blocks` window advanced past an old sealed segment.
        self.enforce_retention()?;
        if self.config.retain_blocks.filter(|&r| r > 0).is_some() {
            self.recompute_stream_ranges()?;
        }

        Ok(())
    }

    fn flush_ready_chunks(&mut self, up_to_block_num: u32) -> Result<usize, ZstdSegmentError> {
        self.ensure_not_sync_poisoned()?;
        let mut flushed = 0usize;
        let frame_blocks = self.config.frame_blocks;
        let stride = self.effective_stride;
        let max_stream = self.config.max_decompressed_stream_bytes;
        let chunk_sync = self.config.chunk_sync;

        while !self.tip_entries.is_empty() {
            let mut cursor = 0usize;
            let mut batch_spans: Vec<(usize, usize)> = Vec::new();
            let mut batch_rotate_after = false;

            while cursor < self.tip_entries.len() {
                let first_tip = self.tip_entries[cursor];
                let tip_first_bn = first_tip.block_num;
                if tip_first_bn > up_to_block_num {
                    break;
                }
                let tip_last_bn = self
                    .tip_entries
                    .last()
                    .map_or(tip_first_bn, |e| e.block_num);
                let avail_irrev = (tip_last_bn.min(up_to_block_num) - tip_first_bn) + 1;

                let (chunk_target, triggers_rotate) = if stride > 0 {
                    let rem_to_stride = stride - ((tip_first_bn - 1) % stride);
                    if rem_to_stride <= frame_blocks {
                        (rem_to_stride, true)
                    } else {
                        (frame_blocks, false)
                    }
                } else {
                    (frame_blocks, false)
                };

                // Never pack more bytes into a chunk than the reader will decode (PRR-056).
                let remaining = self.tip_entries.len() - cursor;
                let window = (chunk_target as usize).min(remaining);
                let fit = chunk_fit_count(
                    self.tip_entries[cursor..cursor + window]
                        .iter()
                        .map(tip_entry_stream_lens),
                    max_stream,
                );
                let (split, rotate_after) = if fit < window {
                    if fit == 0 {
                        // Only reachable for a record written before per-record limits existed.
                        let head = self.tip_entries[cursor];
                        check_record_fits_chunk(
                            head.block_num,
                            tip_entry_stream_lens(&head),
                            max_stream,
                        )?;
                        return Err(ZstdSegmentError::Corrupt(format!(
                            "tip.wal block {} cannot be packed into a readable chunk",
                            head.block_num
                        )));
                    }
                    // The next record would overflow a stream: close this chunk early. A short chunk
                    // must be the last chunk of its segment, so rotate right after committing it.
                    if (avail_irrev as usize) < fit {
                        break;
                    }
                    (fit, true)
                } else {
                    if avail_irrev < chunk_target {
                        break;
                    }
                    (chunk_target as usize, triggers_rotate)
                };

                batch_spans.push((cursor, split));
                cursor += split;
                if rotate_after {
                    batch_rotate_after = true;
                    break;
                }
                if chunk_sync != ZstdChunkSyncMode::Batched {
                    break;
                }
            }

            if batch_spans.is_empty() {
                break;
            }

            match chunk_sync {
                ZstdChunkSyncMode::Strict | ZstdChunkSyncMode::None => {
                    let (start, split) = batch_spans[0];
                    let sync = chunk_sync == ZstdChunkSyncMode::Strict;
                    let to_seal = self.read_tip_records_range(start..start + split)?;
                    let leftover =
                        self.read_tip_records_range(start + split..self.tip_entries.len())?;
                    // In `Strict`, `commit_chunk_with_sync(..., true)` makes the chunk and its
                    // `.zidx` entry durable before the WAL is trimmed (PRR-055). In `None`, both
                    // rely on OS page cache during live sync (clean shutdown calls `sync_all()`).
                    self.commit_chunk_with_sync(&to_seal, sync)?;
                    self.rewrite_tip_wal_with_sync(&leftover, 0, 0, sync)?;
                    flushed += 1;
                }
                ZstdChunkSyncMode::Batched => {
                    // Write every ready chunk in this batch to active data + `.zidx`, then issue
                    // ONE PRR-055 `sync_data()` barrier on both files before trimming `tip.wal`.
                    // Once at least one chunk has been committed to active files, any error before
                    // `tip.wal` is trimmed (mid-batch read/write failure, `sync_data` failure, or
                    // WAL trim failure) poisons the store and fails closed so a subsequent retry
                    // or shutdown can never re-append committed chunks or drop unsynced WAL data.
                    let mut chunks_committed = 0usize;
                    let batch_res: Result<Vec<StoredRecord>, ZstdSegmentError> = (|| {
                        for &(start, split) in &batch_spans {
                            let to_seal = self.read_tip_records_range(start..start + split)?;
                            #[cfg(test)]
                            if let Some(fail_idx) = self.fail_batched_commit_at_index
                                && chunks_committed == fail_idx
                            {
                                self.fail_batched_commit_at_index = None;
                                return Err(ZstdSegmentError::Io(io::Error::other(
                                    "injected batched chunk commit failure",
                                )));
                            }
                            self.commit_chunk_with_sync(&to_seal, false)?;
                            chunks_committed += 1;
                            flushed += 1;
                        }
                        #[cfg(test)]
                        if self.fail_next_batched_sync {
                            self.fail_next_batched_sync = false;
                            return Err(ZstdSegmentError::Io(io::Error::other(
                                "injected batched chunk sync_data failure",
                            )));
                        }
                        if let Some(data_file) = &self.active_data_file {
                            data_file.sync_data()?;
                            self.record_fsync();
                            record_durable_sync_for_test(data_file);
                            trace_durability("sync active data");
                            self.active_prefix_evictor.advise_synced_prefix(
                                data_file,
                                self.active_zseg_bytes,
                                Some(&self.active_data_path),
                            );
                        }
                        if let Some(zidx_file) = &self.active_zidx_file {
                            zidx_file.sync_data()?;
                            self.record_fsync();
                            trace_durability("sync active zidx");
                        }
                        self.read_tip_records_range(cursor..self.tip_entries.len())
                    })(
                    );
                    let leftover = match batch_res {
                        Ok(leftover) => leftover,
                        Err(err) => {
                            if chunks_committed > 0 {
                                self.sync_poisoned = true;
                            }
                            return Err(err);
                        }
                    };
                    if let Err(err) = self.rewrite_tip_wal_with_sync(&leftover, 0, 0, true) {
                        self.sync_poisoned = true;
                        return Err(err);
                    }
                }
            }

            if batch_rotate_after {
                self.rotate_active_segment()?;
                self.enforce_retention()?;
            }
        }

        Ok(flushed)
    }

    /// Appends one chunk plus its `.zidx` entry and makes both durable (unless `chunk_sync == None`).
    ///
    /// Preserves `PRR-055` (`active.zseg` + `active.zidx` durable before `tip.wal` trim) in
    /// `Strict` and `Batched` modes.
    fn commit_chunk(&mut self, records: &[StoredRecord]) -> Result<(), ZstdSegmentError> {
        let sync = self.config.chunk_sync != ZstdChunkSyncMode::None;
        self.commit_chunk_with_sync(records, sync)
    }

    fn commit_chunk_with_sync(
        &mut self,
        records: &[StoredRecord],
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        self.flush_bulk_write_buffers()?;
        // Refuse to write a chunk the reader would reject as a decompression bomb (PRR-056).
        let max_stream = self.config.max_decompressed_stream_bytes;
        if chunk_fit_count(records.iter().map(stored_record_stream_lens), max_stream)
            != records.len()
        {
            return Err(ZstdSegmentError::Corrupt(format!(
                "refusing to write a {}-record chunk that exceeds the per-stream read limit of \
                 {max_stream} bytes or the per-chunk total of {MAX_CHUNK_TOTAL_PAYLOAD_BYTES} bytes",
                records.len()
            )));
        }
        let (chunk_hdr, chunk_bytes) =
            encode_chunk_frame(self.config.kind, records, self.config.compression_level)?;
        let chunk_total_bytes = chunk_hdr.total_bytes()?;

        let is_first_chunk = self.active_chunk_count == 0;
        let new_first_bn = if is_first_chunk {
            chunk_hdr.first_bn
        } else {
            self.active_first_block_num
        };
        let new_stream_mask = self.active_stream_mask.union(chunk_hdr.stream_mask);
        let update_file_header = is_first_chunk || new_stream_mask != self.active_stream_mask;
        let file_hdr = FileHeader {
            kind: self.config.kind,
            flags: u32::from(new_stream_mask.bits()),
            first_block_num: new_first_bn,
            frame_blocks: self.config.frame_blocks,
            codec: ZSEG_CODEC_ZSTD,
        };
        let chunk_offset = self.active_zseg_bytes;

        let new_zseg_bytes = chunk_offset.saturating_add(chunk_bytes.len() as u64);
        {
            let data_file = self.ensure_active_data_open()?;
            if update_file_header {
                data_file.seek(SeekFrom::Start(0))?;
                data_file.write_all(&file_hdr.encode())?;
            }
            data_file.seek(SeekFrom::Start(chunk_offset))?;
            data_file.write_all(&chunk_bytes)?;
            if sync {
                data_file.sync_data()?;
                record_durable_sync_for_test(data_file);
                trace_durability("sync active data");
            }
        }
        if sync {
            self.record_fsync();
            if let Some(data_file) = &self.active_data_file {
                self.active_prefix_evictor.advise_synced_prefix(
                    data_file,
                    new_zseg_bytes,
                    Some(&self.active_data_path),
                );
            }
        }

        let zidx_entry = ZidxEntry {
            chunk_offset,
            chunk_total_bytes,
            block_count: chunk_hdr.block_count,
            stream_mask: chunk_hdr.stream_mask,
        };
        let zidx_offset = self.active_chunk_count * (ZIDX_ENTRY_BYTES as u64);
        {
            let zidx_file = self.ensure_active_zidx_open()?;
            zidx_file.seek(SeekFrom::Start(zidx_offset))?;
            zidx_file.write_all(&zidx_entry.encode())?;
            if sync {
                zidx_file.sync_data()?;
                trace_durability("sync active zidx");
            }
        }
        if sync {
            self.record_fsync();
        }

        self.active_first_block_num = new_first_bn;
        self.active_last_block_num = chunk_hdr.first_bn + u32::from(chunk_hdr.block_count) - 1;
        self.active_chunk_count += 1;
        self.active_stream_mask = new_stream_mask;
        self.active_zseg_bytes = chunk_offset.saturating_add(chunk_bytes.len() as u64);
        self.active_zidx_bytes = self.active_chunk_count * (ZIDX_ENTRY_BYTES as u64);
        Ok(())
    }

    fn rotate_active_segment(&mut self) -> Result<(), ZstdSegmentError> {
        if self.active_chunk_count == 0 {
            return Ok(());
        }
        self.flush_bulk_write_buffers()?;
        let first_bn = self.active_first_block_num;
        let last_bn = self.active_last_block_num;
        let total_chunks = self.active_chunk_count;
        let stream_mask = self.active_stream_mask;

        // 1. Append 32-byte sealed footer, sync, then flip ZSEG_FLAG_SEALED in 32-byte header.
        let footer = SealedFooter {
            total_chunks,
            last_bn,
            stream_mask,
            embedded_idx_off: 0,
        };
        let sealed_hdr = FileHeader {
            kind: self.config.kind,
            flags: u32::from(stream_mask.bits()) | ZSEG_FLAG_SEALED,
            first_block_num: first_bn,
            frame_blocks: self.config.frame_blocks,
            codec: ZSEG_CODEC_ZSTD,
        };
        let dst_data = self
            .retained_dir
            .join(self.config.kind.rotated_data_filename(first_bn, last_bn));
        let dst_zidx = self
            .retained_dir
            .join(self.config.kind.rotated_index_filename(first_bn, last_bn));
        let advise_now = self.page_cache_evictor.advises_immediately();
        let remaining_seal = self.active_prefix_evictor.remaining_range_for_seal();

        // Always fsync completed sealed segments before `rename()` in every durability mode
        // (including `None`): stride rotations occur once per 1,000,000 blocks (~0% live overhead)
        // and syncing before rename prevents zero-filled sealed segments on disk after power loss.
        let active_zseg_bytes = self.active_zseg_bytes;
        let final_data_bytes = {
            let data_file = self.ensure_active_data_open()?;
            data_file.seek(SeekFrom::Start(active_zseg_bytes))?;
            data_file.write_all(&footer.encode())?;
            data_file.sync_data()?;
            data_file.seek(SeekFrom::Start(0))?;
            data_file.write_all(&sealed_hdr.encode())?;
            data_file.sync_all()?;
            record_durable_sync_for_test(data_file);
            active_zseg_bytes + (ZSEG_FOOTER_BYTES as u64)
        };
        self.record_fsync();
        self.record_fsync();
        if advise_now && let Some(data_file) = &self.active_data_file {
            advise_remaining_file(data_file, remaining_seal, Some(&dst_data));
        }
        let final_zidx_bytes = self.active_zidx_bytes;
        {
            let zidx_file = self.ensure_active_zidx_open()?;
            zidx_file.sync_all()?;
        };
        self.record_fsync();

        // 2. Close active handles BEFORE rename() (mandatory for Windows safety!).
        self.active_data_file = None;
        self.active_zidx_file = None;
        self.clear_all_caches();

        // 3. Rename data file first, then `.zidx`, and fsync parent dir on Unix.
        fs::create_dir_all(&self.retained_dir)?;

        move_file_cross_fs_safe(&self.active_data_path, &dst_data, advise_now)?;
        move_file_cross_fs_safe(&self.active_zidx_path, &dst_zidx, false)?;
        sync_parent_dir(&self.retained_dir)?;
        self.record_fsync();
        if self.retained_dir != self.dir {
            sync_parent_dir(&self.dir)?;
            self.record_fsync();
        }

        self.sealed_segments.push(SealedSegmentMeta {
            first_block_num: first_bn,
            last_block_num: last_bn,
            total_chunks,
            stream_mask,
            data_path: dst_data.clone(),
            zidx_path: dst_zidx,
            data_bytes: final_data_bytes,
            zidx_bytes: final_zidx_bytes,
        });

        if !advise_now {
            self.page_cache_evictor
                .record_sealed_file(dst_data, remaining_seal);
        }

        // 4. Reinitialize fresh empty active segment.
        self.reset_active_segment_empty()?;
        Ok(())
    }

    fn unrotate_sealed_segment_to_active(
        &mut self,
        seg: SealedSegmentMeta,
    ) -> Result<(), ZstdSegmentError> {
        self.flush_bulk_write_buffers()?;
        let _ = self.page_cache_evictor.remove_path(&seg.data_path);
        self.active_prefix_evictor.reset();
        self.active_data_file = None;
        self.active_zidx_file = None;
        self.clear_all_caches();

        // Strip 32-byte footer and clear ZSEG_FLAG_SEALED before moving back to active paths.
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&seg.data_path)?;
            let len = f.metadata()?.len();
            if len < (ZSEG_FILE_HEADER_BYTES + ZSEG_FOOTER_BYTES) as u64 {
                return Err(ZstdSegmentError::Corrupt(
                    "cannot unrotate truncated sealed segment".into(),
                ));
            }
            let unsealed_hdr = FileHeader {
                kind: self.config.kind,
                flags: u32::from(seg.stream_mask.bits()),
                first_block_num: seg.first_block_num,
                frame_blocks: self.config.frame_blocks,
                codec: ZSEG_CODEC_ZSTD,
            };
            f.set_len(len - ZSEG_FOOTER_BYTES as u64)?;
            f.seek(SeekFrom::Start(0))?;
            f.write_all(&unsealed_hdr.encode())?;
            f.sync_all()?;
        }

        remove_file_if_exists(&self.active_data_path)?;
        remove_file_if_exists(&self.active_zidx_path)?;
        move_file_cross_fs_safe(&seg.data_path, &self.active_data_path, false)?;
        move_file_cross_fs_safe(&seg.zidx_path, &self.active_zidx_path, false)?;
        sync_parent_dir(&self.dir)?;

        let data_file = open_rw_file(&self.active_data_path)?;
        let zidx_file = open_rw_file(&self.active_zidx_path)?;
        let data_len = data_file.metadata()?.len();
        let zidx_len = zidx_file.metadata()?.len();

        self.active_data_file = Some(data_file);
        self.active_zidx_file = Some(zidx_file);
        self.active_first_block_num = seg.first_block_num;
        self.active_last_block_num = seg.last_block_num;
        self.active_chunk_count = seg.total_chunks;
        self.active_stream_mask = seg.stream_mask;
        self.active_zseg_bytes = data_len;
        self.active_zidx_bytes = zidx_len;
        Ok(())
    }

    fn reset_active_segment_empty(&mut self) -> Result<(), ZstdSegmentError> {
        self.flush_bulk_write_buffers()?;
        self.active_data_file = None;
        self.active_zidx_file = None;

        let mut data_file = open_rw_file(&self.active_data_path)?;
        let hdr = FileHeader {
            kind: self.config.kind,
            flags: u32::from(self.config.effective_streams().bits()),
            first_block_num: 0,
            frame_blocks: self.config.frame_blocks,
            codec: ZSEG_CODEC_ZSTD,
        };
        data_file.set_len(0)?;
        data_file.seek(SeekFrom::Start(0))?;
        data_file.write_all(&hdr.encode())?;
        data_file.sync_all()?;
        self.record_fsync();

        let zidx_file = open_rw_file(&self.active_zidx_path)?;
        zidx_file.set_len(0)?;
        zidx_file.sync_all()?;
        self.record_fsync();

        self.active_data_file = Some(data_file);
        self.active_zidx_file = Some(zidx_file);
        self.active_first_block_num = 0;
        self.active_last_block_num = 0;
        self.active_chunk_count = 0;
        self.active_stream_mask = StreamMask::NONE;
        self.active_zseg_bytes = ZSEG_FILE_HEADER_BYTES as u64;
        self.active_zidx_bytes = 0;
        self.active_prefix_evictor.reset();
        Ok(())
    }

    fn truncate_active_chunks_from(
        &mut self,
        keep_chunks: u64,
        cut_data_offset: u64,
    ) -> Result<(), ZstdSegmentError> {
        if keep_chunks == 0 {
            return self.reset_active_segment_empty();
        }
        let zidx_cut = keep_chunks * (ZIDX_ENTRY_BYTES as u64);
        let last_entry = self.read_active_zidx_entry(keep_chunks - 1)?;
        let new_last_bn = self.active_first_block_num
            + ((keep_chunks as u32) - 1) * self.config.frame_blocks
            + u32::from(last_entry.block_count)
            - 1;

        {
            let data_file = self.ensure_active_data_open()?;
            data_file.set_len(cut_data_offset)?;
            data_file.sync_all()?;
        }
        {
            let zidx_file = self.ensure_active_zidx_open()?;
            zidx_file.set_len(zidx_cut)?;
            zidx_file.sync_all()?;
        }
        self.active_chunk_count = keep_chunks;
        self.active_last_block_num = new_last_bn;
        self.active_zseg_bytes = cut_data_offset;
        self.active_zidx_bytes = zidx_cut;
        self.active_prefix_evictor
            .clamp_on_truncate(cut_data_offset);
        // Recompute active_stream_mask union from surviving `.zidx` entries.
        let mut mask = StreamMask::NONE;
        for i in 0..keep_chunks {
            mask = mask.union(self.read_active_zidx_entry(i)?.stream_mask);
        }
        self.active_stream_mask = mask;
        Ok(())
    }

    fn finish_interrupted_rewind(&mut self, target_bn: u32) -> Result<(), ZstdSegmentError> {
        if self.active_chunk_count > 0 && target_bn <= self.active_last_block_num {
            if target_bn <= self.active_first_block_num {
                self.reset_active_segment_empty()?;
            } else {
                let frame_blocks = self.config.frame_blocks;
                let keep_chunks =
                    u64::from((target_bn - self.active_first_block_num) / frame_blocks);
                let zidx_entry = self.read_active_zidx_entry(keep_chunks)?;
                self.truncate_active_chunks_from(keep_chunks, zidx_entry.chunk_offset)?;
            }
        }
        self.clear_tip_wal_rewind_flag()?;
        Ok(())
    }

    /// Atomically replaces `tip.wal` with `records`: writes a temp file, fsyncs it, renames it
    /// over `tip.wal`, then fsyncs the directory, so the replacement is never observed torn or
    /// reordered ahead of earlier writes (PRR-055).
    fn rewrite_tip_wal(
        &mut self,
        records: &[StoredRecord],
        flags: u32,
        rewind_target_bn: u32,
    ) -> Result<(), ZstdSegmentError> {
        let sync = self.config.chunk_sync != ZstdChunkSyncMode::None;
        self.rewrite_tip_wal_with_sync(records, flags, rewind_target_bn, sync)
    }

    fn rewrite_tip_wal_with_sync(
        &mut self,
        records: &[StoredRecord],
        flags: u32,
        rewind_target_bn: u32,
        sync: bool,
    ) -> Result<(), ZstdSegmentError> {
        // The new chunk may already be durable. On any failure leave this
        // handle closed: only startup reconciliation can safely retry a trim.
        self.tip_wal_file = None;
        let tmp_name = format!(
            "{}.{}.tmp",
            self.config.kind.tip_wal_filename(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let tmp_path = self.dir.join(tmp_name);
        let first_bn = records.first().map_or(0, |r| r.block_num);
        let hdr = TipWalHeader {
            kind: self.config.kind,
            flags,
            first_block_num: first_bn,
            rewind_target_bn,
        };

        let mut new_entries = Vec::with_capacity(records.len());
        let mut cursor = TIP_WAL_HEADER_BYTES as u64;
        {
            let mut tmp_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            tmp_file.write_all(&hdr.encode())?;
            for rec in records {
                let (encoded, mut entry) = encode_tip_record(rec)?;
                entry.file_offset = cursor;
                tmp_file.write_all(&encoded)?;
                cursor = cursor.saturating_add(encoded.len() as u64);
                new_entries.push(entry);
            }
            if sync {
                tmp_file.sync_all()?;
                self.record_fsync();
                trace_durability("sync wal tmp");
            }
        }

        match install_tip_wal(&tmp_path, &self.tip_wal_path) {
            Ok(()) => {}
            #[cfg(windows)]
            Err(err)
                if self.config.kind == SegmentKind::Blocks
                    && matches!(err.raw_os_error(), Some(5 | 32)) =>
            {
                // ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION replacing
                // an open destination. Never wait for a remote reader.
                replace_pinned_block_wal(&tmp_path, &self.tip_wal_path)?;
            }
            Err(err) => return Err(err.into()),
        }
        trace_durability("rename wal");
        if sync {
            sync_parent_dir(&self.dir)?;
            self.record_fsync();
            trace_durability("sync dir");
        }
        self.tip_wal_file = Some(open_rw_file(&self.tip_wal_path)?);
        self.tip_entries = new_entries;
        self.tip_wal_bytes = cursor;
        Ok(())
    }

    /// Renames the current `tip.wal` to a free `<tip.wal>[.N].quarantine` name, logs it at error
    /// level, and starts a fresh empty WAL so the store continues from `committed_end`.
    fn quarantine_tip_wal(
        &mut self,
        committed_end: u32,
        first_tip_bn: u32,
    ) -> Result<(), ZstdSegmentError> {
        let tip_blocks = self.tip_entries.len();
        let last_tip_bn = self
            .tip_entries
            .last()
            .map_or(first_tip_bn, |e| e.block_num);
        let base = self.config.kind.tip_wal_filename();
        let mut dst = self.dir.join(format!("{base}.quarantine"));
        let mut seq = 1u32;
        while dst.exists() {
            dst = self.dir.join(format!("{base}.{seq}.quarantine"));
            seq = seq.saturating_add(1);
        }

        // Close the handle before rename (Windows-safe), then make the rename durable.
        self.tip_wal_file = None;
        fs::rename(&self.tip_wal_path, &dst)?;
        sync_parent_dir(&self.dir)?;
        self.tip_entries.clear();
        self.tip_wal_bytes = 0;
        self.rewrite_tip_wal(&[], 0, 0)?;

        tracing::error!(
            store = %self.dir.display(),
            quarantined = %dst.display(),
            committed_end,
            first_tip_bn,
            last_tip_bn,
            tip_blocks,
            "tip.wal does not continue the committed segments (blocks {} to {} are missing, \
             likely lost in a crash); moved it aside and resuming from committed block \
             {committed_end}",
            committed_end.saturating_add(1),
            first_tip_bn.saturating_sub(1),
        );
        self.quarantined_tip_wal = Some(dst);
        Ok(())
    }

    fn clear_tip_wal_rewind_flag(&mut self) -> Result<(), ZstdSegmentError> {
        let first_bn = self.tip_entries.first().map_or(0, |e| e.block_num);
        let hdr = TipWalHeader {
            kind: self.config.kind,
            flags: 0,
            first_block_num: first_bn,
            rewind_target_bn: 0,
        };
        let wal = self.ensure_tip_wal_open()?;
        wal.seek(SeekFrom::Start(0))?;
        wal.write_all(&hdr.encode())?;
        wal.sync_data()?;
        Ok(())
    }

    /// Number of retention units that `max_retained_files` limits.
    ///
    /// With an effective stride this is the number of distinct completed stride buckets among
    /// sealed segments: segments are grouped by `(first_block_num - 1) / effective_stride`, and
    /// the bucket that the next committed block falls into is not counted because it is still
    /// open (it matches the active segment of the pre-split layout). Early chunk splits only
    /// ever rotate inside one bucket (chunks never cross a stride boundary), so they add
    /// segments but never buckets (PRR-056).
    ///
    /// Without a stride the store is a single unrotated bucket that is always open, so this
    /// returns `0`: counting raw segments there would let early splits, which any producer can
    /// force with ~1 MiB blocks, evict history the operator chose to keep.
    fn retained_segment_units(&self) -> usize {
        let stride = self.effective_stride;
        if stride == 0 {
            return 0;
        }
        let bucket_of = |first_bn: u32| first_bn.saturating_sub(1) / stride;
        let open_bucket = self.committed_last_block_num().map(|last| last / stride);
        let mut units = 0usize;
        let mut prev_bucket = None;
        for seg in &self.sealed_segments {
            let bucket = bucket_of(seg.first_block_num);
            if Some(bucket) == open_bucket || Some(bucket) == prev_bucket {
                continue;
            }
            prev_bucket = Some(bucket);
            units += 1;
        }
        units
    }

    fn enforce_retention(&mut self) -> Result<(), ZstdSegmentError> {
        if self.config.read_only || self.sealed_segments.is_empty() {
            return Ok(());
        }
        let begin = self.begin_block();
        let max_files = self.config.max_retained_files;

        while let Some(oldest) = self.sealed_segments.first() {
            let expired_by_blocks = begin > 0 && oldest.last_block_num < begin;
            // Evicting one segment at a time while the bucket count stays above the limit
            // removes the whole oldest stride bucket before the count drops.
            let expired_by_count = max_files.is_some_and(|max| self.retained_segment_units() > max);
            if !expired_by_blocks && !expired_by_count {
                break;
            }
            let evicted = self.sealed_segments.remove(0);
            let remaining_warm = self.page_cache_evictor.remove_path(&evicted.data_path);
            self.evict_segment_from_caches(evicted.first_block_num);
            if let Some(arch_dir) = &self.archive_dir {
                fs::create_dir_all(arch_dir)?;
                let dst_data = arch_dir.join(
                    self.config
                        .kind
                        .rotated_data_filename(evicted.first_block_num, evicted.last_block_num),
                );
                let dst_zidx = arch_dir.join(
                    self.config
                        .kind
                        .rotated_index_filename(evicted.first_block_num, evicted.last_block_num),
                );
                let advise_archive = self.page_cache_evictor.is_enabled();
                let data_copied =
                    move_file_cross_fs_safe(&evicted.data_path, &dst_data, advise_archive)?;
                let _ = move_file_cross_fs_safe(&evicted.zidx_path, &dst_zidx, false)?;
                sync_parent_dir(arch_dir)?;
                if advise_archive
                    && !data_copied
                    && let Some(remaining) = remaining_warm
                {
                    advise_remaining_path(&dst_data, remaining);
                }
            } else {
                // Unlink data segment first so an interrupted eviction never leaves an orphan
                // data file without `.zidx`.
                remove_file_if_exists(&evicted.data_path)?;
                remove_file_if_exists(&evicted.zidx_path)?;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal read, cache, and range-tracking helpers
    // -----------------------------------------------------------------------

    fn is_visible_block(&self, block_num: u32) -> bool {
        let begin = self.begin_block();
        let end = self.end_block();
        begin > 0 && block_num >= begin && block_num < end
    }

    fn find_tip_entry(&self, block_num: u32) -> Option<TipEntry> {
        let first = self.tip_entries.first()?;
        if block_num < first.block_num {
            return None;
        }
        let idx = (block_num - first.block_num) as usize;
        self.tip_entries.get(idx).copied()
    }

    fn read_tip_record(&self, entry: TipEntry) -> Result<StoredRecord, ZstdSegmentError> {
        let file = self
            .tip_wal_file
            .as_ref()
            .ok_or_else(|| ZstdSegmentError::Corrupt("tip.wal handle is not open".into()))?;
        read_wal_record(file, entry.file_offset, entry.record_len, entry.block_num)
    }

    fn read_all_tip_records(&self) -> Result<Vec<StoredRecord>, ZstdSegmentError> {
        self.read_tip_records_range(0..self.tip_entries.len())
    }

    fn read_tip_records_range(
        &self,
        range: std::ops::Range<usize>,
    ) -> Result<Vec<StoredRecord>, ZstdSegmentError> {
        let mut out = Vec::with_capacity(range.len());
        for &entry in &self.tip_entries[range] {
            out.push(self.read_tip_record(entry)?);
        }
        Ok(out)
    }

    /// Locates a committed block across sealed segments and active segment in O(log S + 1).
    fn locate_committed_block(&self, block_num: u32) -> Option<(SegmentLocation, u64, usize)> {
        if self.active_chunk_count > 0
            && block_num >= self.active_first_block_num
            && block_num <= self.active_last_block_num
        {
            let rel = block_num - self.active_first_block_num;
            let chunk_idx = u64::from(rel / self.config.frame_blocks);
            let slot = (rel % self.config.frame_blocks) as usize;
            return Some((
                SegmentLocation::Active(self.active_first_block_num),
                chunk_idx,
                slot,
            ));
        }

        let seg_idx = self
            .sealed_segments
            .binary_search_by(|seg| {
                if block_num < seg.first_block_num {
                    std::cmp::Ordering::Greater
                } else if block_num > seg.last_block_num {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()?;
        let seg = &self.sealed_segments[seg_idx];
        let rel = block_num - seg.first_block_num;
        let chunk_idx = u64::from(rel / self.config.frame_blocks);
        let slot = (rel % self.config.frame_blocks) as usize;
        Some((
            SegmentLocation::Sealed {
                index: seg_idx,
                first_bn: seg.first_block_num,
            },
            chunk_idx,
            slot,
        ))
    }

    fn load_chunk_with_streams(
        &self,
        loc: SegmentLocation,
        chunk_idx: u64,
        requested_mask: StreamMask,
    ) -> Result<DecodedChunkEntry, ZstdSegmentError> {
        let key = ChunkCacheKey {
            segment_first_bn: loc.first_bn(),
            chunk_idx,
        };
        let mut entry = self
            .reader
            .load_metadata(key, || self.open_segment_files(loc))?;
        self.reader.load_streams(&mut entry, requested_mask, || {
            self.open_segment_files(loc).map(|(data, _)| data)
        })?;
        Ok(entry)
    }
}

impl ChunkReader {
    fn load_metadata<'a>(
        &self,
        key: ChunkCacheKey,
        open: impl FnOnce() -> Result<(SegmentFileRef<'a>, SegmentFileRef<'a>), ZstdSegmentError>,
    ) -> Result<DecodedChunkEntry, ZstdSegmentError> {
        let cached = {
            let mut cache = self
                .chunk_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.take(key)
        };

        if let Some(entry) = cached {
            self.metrics
                .chunk_cache_hits
                .fetch_add(1, Ordering::Relaxed);
            Ok(entry)
        } else {
            self.metrics
                .chunk_cache_misses
                .fetch_add(1, Ordering::Relaxed);
            let (data_file, zidx_file) = open()?;
            let zidx = self.read_zidx_entry(&zidx_file, key.chunk_idx)?;
            let mut hdr_buf = [0u8; ZSEG_CHUNK_HEADER_BYTES];
            read_exact_at(&data_file, zidx.chunk_offset, &mut hdr_buf)?;
            let header = ChunkHeader::decode(&hdr_buf, self.frame_blocks)?;
            if u64::from(header.first_bn)
                != u64::from(key.segment_first_bn) + key.chunk_idx * u64::from(self.frame_blocks)
            {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "unexpected chunk start block {}",
                    header.first_bn
                )));
            }
            if header.total_bytes()? != zidx.chunk_total_bytes
                || header.block_count != zidx.block_count
                || header.stream_mask != zidx.stream_mask
            {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "chunk header at offset {} disagrees with .zidx entry",
                    zidx.chunk_offset
                )));
            }

            let mut meta_comp = vec![0u8; header.meta_comp_len as usize];
            read_exact_at(
                &data_file,
                header.meta_offset(zidx.chunk_offset),
                &mut meta_comp,
            )?;
            let expected_meta_len = expected_meta_uncompressed_len(self.kind, header.block_count);
            let meta_plain = zstd_decompress_frame_bounded(
                &meta_comp,
                self.max_decompressed_stream_bytes,
                Some(expected_meta_len),
            )?;
            self.metrics
                .meta_frames_decompressed
                .fetch_add(1, Ordering::Relaxed);
            let meta = DecodedChunkMeta::decode(
                self.kind,
                &meta_plain,
                header.block_count,
                header.stream_mask,
            )?;

            Ok(DecodedChunkEntry {
                key,
                chunk_offset: zidx.chunk_offset,
                header,
                meta,
                raw_stream: None,
                trace_stream: None,
                delta_stream: None,
                finality_stream: None,
                approx_bytes: 0,
            })
        }
    }

    fn load_streams<'a>(
        &self,
        entry: &mut DecodedChunkEntry,
        requested_mask: StreamMask,
        open: impl FnOnce() -> Result<SegmentFileRef<'a>, ZstdSegmentError>,
    ) -> Result<(), ZstdSegmentError> {
        // Selectively read & decompress ONLY the newly requested stream frames!
        let needed = requested_mask.intersection(entry.header.stream_mask);
        if needed.bits() != 0 && !entry.has_streams(needed) {
            let data_file = open()?;
            let max_bytes = self.max_decompressed_stream_bytes;

            if needed.contains(StreamMask::RAW_BLOCK) && entry.raw_stream.is_none() {
                let mut comp = vec![0u8; entry.header.raw_comp_len as usize];
                read_exact_at(
                    &data_file,
                    entry.header.raw_offset(entry.chunk_offset),
                    &mut comp,
                )?;
                let plain = zstd_decompress_frame_bounded(
                    &comp,
                    max_bytes,
                    Some(entry.meta.total_raw_bytes),
                )?;
                self.metrics
                    .raw_frames_decompressed
                    .fetch_add(1, Ordering::Relaxed);
                entry.raw_stream = Some(plain);
            }

            if needed.contains(StreamMask::TRACES) && entry.trace_stream.is_none() {
                let mut comp = vec![0u8; entry.header.trace_comp_len as usize];
                read_exact_at(
                    &data_file,
                    entry.header.trace_offset(entry.chunk_offset),
                    &mut comp,
                )?;
                let plain = zstd_decompress_frame_bounded(
                    &comp,
                    max_bytes,
                    Some(entry.meta.total_traces_bytes),
                )?;
                self.metrics
                    .trace_frames_decompressed
                    .fetch_add(1, Ordering::Relaxed);
                entry.trace_stream = Some(plain);
            }

            if needed.contains(StreamMask::DELTAS) && entry.delta_stream.is_none() {
                let mut comp = vec![0u8; entry.header.delta_comp_len as usize];
                read_exact_at(
                    &data_file,
                    entry.header.delta_offset(entry.chunk_offset),
                    &mut comp,
                )?;
                let plain = zstd_decompress_frame_bounded(
                    &comp,
                    max_bytes,
                    Some(entry.meta.total_deltas_bytes),
                )?;
                self.metrics
                    .delta_frames_decompressed
                    .fetch_add(1, Ordering::Relaxed);
                entry.delta_stream = Some(plain);
            }

            if needed.contains(StreamMask::FINALITY_DATA) && entry.finality_stream.is_none() {
                let mut comp = vec![0u8; entry.header.finality_comp_len as usize];
                read_exact_at(
                    &data_file,
                    entry.header.finality_offset(entry.chunk_offset),
                    &mut comp,
                )?;
                let plain = zstd_decompress_frame_bounded(
                    &comp,
                    max_bytes,
                    Some(entry.meta.total_finality_bytes),
                )?;
                self.metrics
                    .finality_frames_decompressed
                    .fetch_add(1, Ordering::Relaxed);
                entry.finality_stream = Some(plain);
            }
        }

        Ok(())
    }

    fn put_cached_chunk(&self, mut entry: DecodedChunkEntry) {
        entry.recompute_bytes();
        let mut cache = self
            .chunk_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.put(entry);
    }

    fn read_zidx_entry(
        &self,
        zidx_file: &File,
        chunk_idx: u64,
    ) -> Result<ZidxEntry, ZstdSegmentError> {
        let mut buf = [0u8; ZIDX_ENTRY_BYTES];
        let offset = chunk_idx
            .checked_mul(ZIDX_ENTRY_BYTES as u64)
            .ok_or_else(|| ZstdSegmentError::Corrupt(".zidx offset overflow".into()))?;
        read_exact_at(zidx_file, offset, &mut buf)?;
        ZidxEntry::decode(&buf, self.frame_blocks)
    }
}

impl ZstdSegmentStore {
    fn decode_chunk_prefix_records(
        &self,
        segment_first_bn: u32,
        chunk_idx: u64,
        _zidx: ZidxEntry,
        keep_len: usize,
    ) -> Result<Vec<StoredRecord>, ZstdSegmentError> {
        let loc = SegmentLocation::Active(segment_first_bn);
        let entry = self.load_chunk_with_streams(loc, chunk_idx, StreamMask::ALL)?;
        let mut out = Vec::with_capacity(keep_len);
        for slot in 0..keep_len {
            let bn = entry.header.first_bn + (slot as u32);
            let (ship, lib) = entry.extract_ship_record(bn, slot, StreamMask::ALL)?;
            let last_irreversible = if self.config.kind == SegmentKind::Blocks {
                BlockPosition {
                    block_num: ship.block_num,
                    block_id: ship.block_id,
                }
            } else {
                lib
            };
            out.push(StoredRecord {
                block_num: ship.block_num,
                block_id: ship.block_id,
                prev_block_id: ship.prev_block_id,
                last_irreversible,
                raw_block: ship.raw_block,
                traces: ship.traces,
                deltas: ship.deltas,
                finality_data: ship.finality_data,
            });
        }
        Ok(out)
    }

    fn evict_segment_from_caches(&self, segment_first_bn: u32) {
        {
            let mut fds = self
                .fd_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            fds.remove(segment_first_bn);
        }
        {
            let mut chunks = self
                .reader
                .chunk_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            chunks.invalidate_segment(segment_first_bn);
        }
    }

    fn clear_all_caches(&self) {
        {
            let mut fds = self
                .fd_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            fds.clear();
        }
        {
            let mut chunks = self
                .reader
                .chunk_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            chunks.clear();
        }
    }

    fn open_segment_files(
        &self,
        loc: SegmentLocation,
    ) -> Result<(SegmentFileRef<'_>, SegmentFileRef<'_>), ZstdSegmentError> {
        match loc {
            SegmentLocation::Active(_) => {
                self.flush_bulk_write_buffers()?;
                let data = self.active_data_file.as_ref().ok_or_else(|| {
                    ZstdSegmentError::Corrupt("active data segment handle is not open".into())
                })?;
                let zidx = self.active_zidx_file.as_ref().ok_or_else(|| {
                    ZstdSegmentError::Corrupt("active .zidx handle is not open".into())
                })?;
                Ok((
                    SegmentFileRef::Borrowed(data),
                    SegmentFileRef::Borrowed(zidx),
                ))
            }
            SegmentLocation::Sealed { index, first_bn } => {
                let cached = {
                    let mut fds = self
                        .fd_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    fds.get(first_bn)
                };
                if let Some(handles) = cached {
                    return Ok((
                        SegmentFileRef::Owned(handles.data),
                        SegmentFileRef::Owned(handles.zidx),
                    ));
                }
                let seg = &self.sealed_segments[index];
                let data = Arc::new(File::open(&seg.data_path)?);
                let zidx = Arc::new(File::open(&seg.zidx_path)?);
                let handles = OpenSegmentHandles {
                    data: Arc::clone(&data),
                    zidx: Arc::clone(&zidx),
                };
                {
                    let mut fds = self
                        .fd_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    fds.insert(first_bn, handles);
                }
                Ok((SegmentFileRef::Owned(data), SegmentFileRef::Owned(zidx)))
            }
        }
    }

    fn read_active_zidx_entry(&self, chunk_idx: u64) -> Result<ZidxEntry, ZstdSegmentError> {
        self.flush_bulk_write_buffers()?;
        let zidx = self
            .active_zidx_file
            .as_ref()
            .ok_or_else(|| ZstdSegmentError::Corrupt("active .zidx handle is not open".into()))?;
        self.reader.read_zidx_entry(zidx, chunk_idx)
    }

    fn ensure_active_data_open(&mut self) -> Result<&mut File, ZstdSegmentError> {
        if self.active_data_file.is_none() {
            self.active_data_file = Some(open_rw_file(&self.active_data_path)?);
        }
        Ok(self.active_data_file.as_mut().expect("opened"))
    }

    fn ensure_active_zidx_open(&mut self) -> Result<&mut File, ZstdSegmentError> {
        if self.active_zidx_file.is_none() {
            self.active_zidx_file = Some(open_rw_file(&self.active_zidx_path)?);
        }
        Ok(self.active_zidx_file.as_mut().expect("opened"))
    }

    fn ensure_tip_wal_open(&mut self) -> Result<&mut File, ZstdSegmentError> {
        self.tip_wal_file.as_mut().ok_or_else(|| {
            ZstdSegmentError::Io(io::Error::other(
                "tip.wal replacement failed; reopen the store before writing",
            ))
        })
    }

    fn refresh_tip_positions(&mut self) -> Result<(), ZstdSegmentError> {
        if let Some(tip) = self.tip_entries.last() {
            self.head = BlockPosition {
                block_num: tip.block_num,
                block_id: tip.block_id,
            };
            self.last_irreversible = if self.config.kind == SegmentKind::Blocks {
                self.head
            } else {
                tip.last_irreversible
            };
            return Ok(());
        }
        let Some(last_bn) = self.committed_last_block_num() else {
            self.head = BlockPosition::default();
            self.last_irreversible = BlockPosition::default();
            return Ok(());
        };
        let Some((seg_loc, chunk_idx, slot)) = self.locate_committed_block(last_bn) else {
            self.head = BlockPosition::default();
            self.last_irreversible = BlockPosition::default();
            return Ok(());
        };
        let entry = self.load_chunk_with_streams(seg_loc, chunk_idx, StreamMask::NONE)?;
        let meta = entry.meta.entries[slot];
        self.head = BlockPosition {
            block_num: last_bn,
            block_id: meta.block_id,
        };
        self.last_irreversible = if self.config.kind == SegmentKind::Blocks {
            self.head
        } else {
            meta.last_irreversible
        };
        self.reader.put_cached_chunk(entry);
        Ok(())
    }

    fn extend_stream_ranges_for_entry(&mut self, entry: TipEntry) {
        let bn = entry.block_num;
        if entry.has_flag(REC_FLAG_HAS_RAW_BLOCK) {
            extend_range(&mut self.stream_ranges.raw_block, bn);
        }
        if entry.has_flag(REC_FLAG_HAS_TRACES) {
            extend_range(&mut self.stream_ranges.trace, bn);
        }
        if entry.has_flag(REC_FLAG_HAS_DELTAS) {
            extend_range(&mut self.stream_ranges.delta, bn);
        }
        if entry.has_flag(REC_FLAG_HAS_FINALITY_DATA) {
            extend_range(&mut self.stream_ranges.finality, bn);
        }
    }

    /// Recomputes exact per-stream `(first, last)` ranges within `[begin_block, end_block)` in
    /// `O(1)` by inspecting only boundary segment `.zidx` flags and boundary `meta_zstd` chunks.
    fn recompute_stream_ranges(&mut self) -> Result<(), ZstdSegmentError> {
        if self.config.kind == SegmentKind::Blocks {
            self.stream_ranges = StreamRanges::default();
            return Ok(());
        }
        let begin = self.begin_block();
        let Some(last) = self.last_block_num() else {
            self.stream_ranges = StreamRanges::default();
            return Ok(());
        };
        if begin == 0 || last < begin {
            self.stream_ranges = StreamRanges::default();
            return Ok(());
        }
        self.stream_ranges = StreamRanges {
            raw_block: self.find_stream_range(
                StreamMask::RAW_BLOCK,
                REC_FLAG_HAS_RAW_BLOCK,
                begin,
                last,
            )?,
            trace: self.find_stream_range(StreamMask::TRACES, REC_FLAG_HAS_TRACES, begin, last)?,
            delta: self.find_stream_range(StreamMask::DELTAS, REC_FLAG_HAS_DELTAS, begin, last)?,
            finality: self.find_stream_range(
                StreamMask::FINALITY_DATA,
                REC_FLAG_HAS_FINALITY_DATA,
                begin,
                last,
            )?,
        };
        Ok(())
    }

    fn find_stream_range(
        &self,
        stream_bit: StreamMask,
        rec_flag: u16,
        begin: u32,
        last: u32,
    ) -> Result<Option<(u32, u32)>, ZstdSegmentError> {
        let Some(first_bn) =
            self.find_first_block_with_stream(stream_bit, rec_flag, begin, last)?
        else {
            return Ok(None);
        };
        let last_bn = self
            .find_last_block_with_stream(stream_bit, rec_flag, first_bn, last)?
            .unwrap_or(first_bn);
        Ok(Some((first_bn, last_bn)))
    }

    fn find_first_block_with_stream(
        &self,
        stream_bit: StreamMask,
        rec_flag: u16,
        begin: u32,
        last: u32,
    ) -> Result<Option<u32>, ZstdSegmentError> {
        let frame_blocks = self.config.frame_blocks;

        // 1. Sealed segments overlapping [begin, last].
        for (idx, seg) in self.sealed_segments.iter().enumerate() {
            if seg.last_block_num < begin || !seg.stream_mask.contains(stream_bit) {
                continue;
            }
            if seg.first_block_num > last {
                break;
            }
            let loc = SegmentLocation::Sealed {
                index: idx,
                first_bn: seg.first_block_num,
            };
            let start_bn = begin.max(seg.first_block_num);
            let start_chunk = u64::from((start_bn - seg.first_block_num) / frame_blocks);
            if let Some(found) = self.scan_segment_forward_for_stream(
                loc,
                seg.first_block_num,
                seg.total_chunks,
                start_chunk,
                begin,
                last,
                stream_bit,
                rec_flag,
            )? {
                return Ok(Some(found));
            }
        }

        // 2. Active segment.
        if self.active_chunk_count > 0
            && self.active_last_block_num >= begin
            && self.active_first_block_num <= last
            && self.active_stream_mask.contains(stream_bit)
        {
            let loc = SegmentLocation::Active(self.active_first_block_num);
            let start_bn = begin.max(self.active_first_block_num);
            let start_chunk = u64::from((start_bn - self.active_first_block_num) / frame_blocks);
            if let Some(found) = self.scan_segment_forward_for_stream(
                loc,
                self.active_first_block_num,
                self.active_chunk_count,
                start_chunk,
                begin,
                last,
                stream_bit,
                rec_flag,
            )? {
                return Ok(Some(found));
            }
        }

        // 3. `tip.wal` (in-memory index).
        for entry in &self.tip_entries {
            if entry.block_num >= begin && entry.block_num <= last && entry.has_flag(rec_flag) {
                return Ok(Some(entry.block_num));
            }
        }

        Ok(None)
    }

    fn find_last_block_with_stream(
        &self,
        stream_bit: StreamMask,
        rec_flag: u16,
        min_bn: u32,
        last: u32,
    ) -> Result<Option<u32>, ZstdSegmentError> {
        // 1. `tip.wal` backwards.
        for entry in self.tip_entries.iter().rev() {
            if entry.block_num < min_bn {
                break;
            }
            if entry.block_num <= last && entry.has_flag(rec_flag) {
                return Ok(Some(entry.block_num));
            }
        }

        // 2. Active segment backwards.
        if self.active_chunk_count > 0
            && self.active_last_block_num >= min_bn
            && self.active_stream_mask.contains(stream_bit)
        {
            let loc = SegmentLocation::Active(self.active_first_block_num);
            if let Some(found) = self.scan_segment_backward_for_stream(
                loc,
                self.active_first_block_num,
                self.active_chunk_count,
                min_bn,
                last,
                stream_bit,
                rec_flag,
            )? {
                return Ok(Some(found));
            }
        }

        // 3. Sealed segments backwards.
        for (idx, seg) in self.sealed_segments.iter().enumerate().rev() {
            if seg.last_block_num < min_bn {
                break;
            }
            if !seg.stream_mask.contains(stream_bit) {
                continue;
            }
            let loc = SegmentLocation::Sealed {
                index: idx,
                first_bn: seg.first_block_num,
            };
            if let Some(found) = self.scan_segment_backward_for_stream(
                loc,
                seg.first_block_num,
                seg.total_chunks,
                min_bn,
                last,
                stream_bit,
                rec_flag,
            )? {
                return Ok(Some(found));
            }
        }

        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_segment_forward_for_stream(
        &self,
        loc: SegmentLocation,
        seg_first_bn: u32,
        total_chunks: u64,
        start_chunk: u64,
        min_bn: u32,
        max_bn: u32,
        stream_bit: StreamMask,
        rec_flag: u16,
    ) -> Result<Option<u32>, ZstdSegmentError> {
        let (_data_file, zidx_file) = self.open_segment_files(loc)?;
        let frame_blocks = self.config.frame_blocks;
        for chunk_idx in start_chunk..total_chunks {
            let chunk_first_bn = seg_first_bn + (chunk_idx as u32) * frame_blocks;
            if chunk_first_bn > max_bn {
                break;
            }
            let zidx = self.reader.read_zidx_entry(&zidx_file, chunk_idx)?;
            if !zidx.stream_mask.contains(stream_bit) {
                continue;
            }
            let chunk = self.load_chunk_with_streams(loc, chunk_idx, StreamMask::NONE)?;
            let mut found = None;
            for (slot, meta) in chunk.meta.entries.iter().enumerate() {
                let bn = chunk.header.first_bn + (slot as u32);
                if bn >= min_bn && bn <= max_bn && (meta.rec_flags & rec_flag) != 0 {
                    found = Some(bn);
                    break;
                }
            }
            self.reader.put_cached_chunk(chunk);
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_segment_backward_for_stream(
        &self,
        loc: SegmentLocation,
        seg_first_bn: u32,
        total_chunks: u64,
        min_bn: u32,
        max_bn: u32,
        stream_bit: StreamMask,
        rec_flag: u16,
    ) -> Result<Option<u32>, ZstdSegmentError> {
        let (_data_file, zidx_file) = self.open_segment_files(loc)?;
        let frame_blocks = self.config.frame_blocks;
        for chunk_idx in (0..total_chunks).rev() {
            let chunk_first_bn = seg_first_bn + (chunk_idx as u32) * frame_blocks;
            let zidx = self.reader.read_zidx_entry(&zidx_file, chunk_idx)?;
            let chunk_last_bn = chunk_first_bn + u32::from(zidx.block_count) - 1;
            if chunk_last_bn < min_bn {
                break;
            }
            if !zidx.stream_mask.contains(stream_bit) {
                continue;
            }
            let chunk = self.load_chunk_with_streams(loc, chunk_idx, StreamMask::NONE)?;
            let mut found = None;
            for (slot, meta) in chunk.meta.entries.iter().enumerate().rev() {
                let bn = chunk.header.first_bn + (slot as u32);
                if bn >= min_bn && bn <= max_bn && (meta.rec_flags & rec_flag) != 0 {
                    found = Some(bn);
                    break;
                }
            }
            self.reader.put_cached_chunk(chunk);
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy)]
enum SegmentLocation {
    Active(u32),
    Sealed { index: usize, first_bn: u32 },
}

impl SegmentLocation {
    const fn first_bn(self) -> u32 {
        match self {
            Self::Active(bn) | Self::Sealed { first_bn: bn, .. } => bn,
        }
    }
}

enum SegmentFileRef<'a> {
    Borrowed(&'a File),
    Owned(Arc<File>),
}

impl SegmentFileRef<'_> {
    // Active names can be reused after rotation. Sealed files already have
    // independent read-only handles in the catalog's bounded descriptor cache.
    fn pin(self, active_path: &Path) -> io::Result<Arc<File>> {
        match self {
            Self::Borrowed(file) => pin_active_file(file, || active_path).map(Arc::new),
            Self::Owned(file) => Ok(file),
        }
    }
}

impl std::ops::Deref for SegmentFileRef<'_> {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(f) => f,
            Self::Owned(f) => f,
        }
    }
}

// ---------------------------------------------------------------------------
// Startup discovery, O(1) validation, crash recovery & filesystem helpers
// ---------------------------------------------------------------------------

struct RecoveredActiveState {
    data_file: Option<File>,
    zidx_file: Option<File>,
    first_block_num: u32,
    last_block_num: u32,
    chunk_count: u64,
    stream_mask: StreamMask,
    zseg_bytes: u64,
    zidx_bytes: u64,
}

struct RecoveredTipState {
    file: Option<File>,
    entries: Vec<TipEntry>,
    wal_bytes: u64,
    header_flags: u32,
    rewind_target_bn: u32,
}

pub(crate) fn acquire_dir_lock(dir: &Path) -> Result<File, ZstdSegmentError> {
    let lock_path = dir.join(LOCK_FILENAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(ZstdSegmentError::Locked(lock_path)),
        Err(std::fs::TryLockError::Error(err)) => Err(ZstdSegmentError::Io(err)),
    }
}

fn open_rw_file(path: &Path) -> Result<File, ZstdSegmentError> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?)
}

#[cfg(all(windows, test))]
thread_local! {
    // One writer thread, one rename. The real fallback and every subsequent
    // operation still use the filesystem, including on NTFS CI runners.
    pub(crate) static DENY_NEXT_WAL_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn install_tip_wal(synced: &Path, wal: &Path) -> io::Result<()> {
    #[cfg(all(windows, test))]
    if DENY_NEXT_WAL_REPLACE.take() {
        return Err(io::Error::from_raw_os_error(5));
    }
    fs::rename(synced, wal)
}

/// The old generation still contains every record, including any suffix
/// beyond the durable chunk. Keep it recoverable until the new name exists.
/// Both renames target free names, which works with delete-sharing readers
/// even where replacing an open destination does not (Windows exFAT).
#[cfg(any(windows, test))]
fn replace_pinned_block_wal(synced: &Path, wal: &Path) -> io::Result<()> {
    let previous = wal.with_extension("wal.previous");
    fs::rename(wal, &previous)?;
    if let Err(install_error) = fs::rename(synced, wal) {
        // Preserve the canonical name for read-only tools and older builds.
        // If rollback also fails, startup can still restore the marker.
        if let Err(restore_error) = fs::rename(&previous, wal) {
            tracing::error!(path = %previous.display(), %restore_error, "failed restoring the previous block WAL");
        }
        return Err(install_error);
    }
    retire_previous_wal(&previous);
    Ok(())
}

// The synced replacement is already authoritative. A backup tool can hold
// the old generation without delete sharing; retry cleanup on writable open.
fn retire_previous_wal(previous: &Path) {
    if let Err(error) = crate::segment_catalog::retire_moved_file(previous) {
        tracing::warn!(path = %previous.display(), %error, "could not retire superseded block WAL");
    }
}

/// A restored generation goes through normal committed-prefix reconciliation.
/// Recognize the marker on every OS so a moved data directory also recovers.
fn recover_block_wal_handoff(wal: &Path, read_only: bool) -> Result<(), ZstdSegmentError> {
    let previous = wal.with_extension("wal.previous");
    if !previous.try_exists()? {
        return Ok(());
    }
    if !wal.try_exists()? {
        if read_only {
            return Err(ZstdSegmentError::Corrupt(
                "interrupted block WAL replacement; reopen writable to recover".into(),
            ));
        }
        fs::rename(previous, wal)?;
    } else if !read_only {
        retire_previous_wal(&previous);
    }
    Ok(())
}

fn cleanup_stale_tmp_files(dir: &Path) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".tmp") || name.starts_with(".tmp."))
            && path.is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn remove_file_if_exists(path: &Path) -> Result<(), ZstdSegmentError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ZstdSegmentError::Io(err)),
    }
}

/// Moves `src` to `dst`, falling back to temp-copy -> `sync_all()` -> atomic `rename()` ->
/// `remove_file()` when `src` and `dst` reside on different filesystems (`EXDEV` / `CrossesDevices`).
///
/// Returns `Ok(true)` when the cross-filesystem copy fallback executed, or `Ok(false)` on a
/// same-filesystem rename. When `advise_on_cross_fs` is `true` and the fallback executes, advises
/// `POSIX_FADV_DONTNEED` on the synced destination temp file and source file before closing them.
fn move_file_cross_fs_safe(
    src: &Path,
    dst: &Path,
    advise_on_cross_fs: bool,
) -> Result<bool, ZstdSegmentError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(false),
        Err(err) if is_cross_device_error(&err) => {
            let parent = dst.parent().unwrap_or_else(|| Path::new("."));
            let tmp_name = format!(
                ".tmp.move.{}.tmp",
                TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let tmp_path = parent.join(tmp_name);
            {
                let mut reader = File::open(src)?;
                let mut writer = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                io::copy(&mut reader, &mut writer)?;
                writer.sync_all()?;
                record_durable_sync_for_test(&writer);
                if advise_on_cross_fs {
                    advise_dontneed_file(&writer, 0, 0, Some(dst));
                    advise_dontneed_file(&reader, 0, 0, Some(src));
                }
            }
            fs::rename(&tmp_path, dst)?;
            sync_parent_dir(parent)?;
            crate::segment_catalog::retire_moved_file(src)?;
            Ok(true)
        }
        Err(err) => Err(ZstdSegmentError::Io(err)),
    }
}

fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::CrossesDevices {
        return true;
    }
    // Windows ERROR_NOT_SAME_DEVICE = 17; Unix EXDEV = 18 (Linux/macOS).
    matches!(err.raw_os_error(), Some(17 | 18))
}

fn sync_parent_dir(dir: &Path) -> Result<(), ZstdSegmentError> {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn parse_rotated_filename(name: &str, prefix: &str, ext: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix(prefix)?.strip_prefix('-')?;
    let body = rest.strip_suffix(ext)?.strip_suffix('.')?;
    let (start_s, end_s) = body.split_once('-')?;
    if start_s.is_empty() || end_s.is_empty() || end_s.contains('-') {
        return None;
    }
    let start: u32 = start_s.parse().ok()?;
    let end: u32 = end_s.parse().ok()?;
    if start == 0 || end < start {
        return None;
    }
    Some((start, end))
}

fn discover_sealed_segments(
    retained_dir: &Path,
    config: &ZstdSegmentConfig,
    rebuilt_index_count: &mut usize,
) -> Result<Vec<SealedSegmentMeta>, ZstdSegmentError> {
    if !retained_dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = config.kind.prefix();
    let ext = config.kind.data_ext();

    let mut discovered: Vec<(u32, u32, PathBuf)> = Vec::new();
    let mut orphan_zidx: Vec<(u32, u32, PathBuf)> = Vec::new();

    for entry in fs::read_dir(retained_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some((start, end)) = parse_rotated_filename(name, prefix, ext) {
            discovered.push((start, end, path));
        } else if let Some((start, end)) = parse_rotated_filename(name, prefix, "zidx") {
            orphan_zidx.push((start, end, path));
        }
    }

    // Clean up any `.zidx` whose paired data segment was already deleted.
    if !config.read_only {
        for (start, end, zidx_path) in orphan_zidx {
            let has_data = discovered.iter().any(|(s, e, _)| *s == start && *e == end);
            if !has_data {
                let _ = fs::remove_file(zidx_path);
            }
        }
    }

    discovered.sort_by_key(|(start, _, _)| *start);

    let mut segments = Vec::with_capacity(discovered.len());
    for (start, end, data_path) in discovered {
        let summary = verify_sealed_segment(&data_path)?;
        if summary.kind != config.kind {
            return Err(ZstdSegmentError::Corrupt(format!(
                "sealed segment {} kind mismatch: expected {:?}, got {:?}",
                data_path.display(),
                config.kind,
                summary.kind
            )));
        }
        if summary.frame_blocks != config.frame_blocks {
            return Err(ZstdSegmentError::Corrupt(format!(
                "sealed segment {} frame_blocks mismatch: header has {}, config has {}",
                data_path.display(),
                summary.frame_blocks,
                config.frame_blocks
            )));
        }
        if summary.first_block_num != start || summary.last_block_num != end {
            return Err(ZstdSegmentError::Corrupt(format!(
                "sealed segment {} filename range ({start}..={end}) disagrees with header/footer ({}..={})",
                data_path.display(),
                summary.first_block_num,
                summary.last_block_num
            )));
        }

        let zidx_path = retained_dir.join(config.kind.rotated_index_filename(start, end));
        let expected_zidx_bytes = summary.total_chunks * (ZIDX_ENTRY_BYTES as u64);
        let zidx_ok = fs::metadata(&zidx_path)
            .map(|m| m.is_file() && m.len() == expected_zidx_bytes)
            .unwrap_or(false);

        if !zidx_ok {
            if config.read_only {
                return Err(ZstdSegmentError::Corrupt(format!(
                    "sealed segment {} is missing or has invalid .zidx in read-only mode",
                    data_path.display()
                )));
            }
            rebuild_sealed_zidx(&data_path, &zidx_path, summary)?;
            *rebuilt_index_count += 1;
        }

        segments.push(SealedSegmentMeta {
            first_block_num: summary.first_block_num,
            last_block_num: summary.last_block_num,
            total_chunks: summary.total_chunks,
            stream_mask: summary.stream_mask,
            data_path,
            zidx_path,
            data_bytes: summary.file_bytes,
            zidx_bytes: expected_zidx_bytes,
        });
    }

    // Verify strict contiguity across sealed segments.
    for pair in segments.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if next.first_block_num != prev.last_block_num.saturating_add(1) {
            return Err(ZstdSegmentError::Corrupt(format!(
                "non-contiguous sealed segments: [{}..={}] followed by [{}..={}]",
                prev.first_block_num,
                prev.last_block_num,
                next.first_block_num,
                next.last_block_num
            )));
        }
    }

    Ok(segments)
}

fn rebuild_sealed_zidx(
    data_path: &Path,
    zidx_path: &Path,
    summary: SealedSegmentSummary,
) -> Result<(), ZstdSegmentError> {
    let mut data_file = File::open(data_path)?;
    let data_end = summary.file_bytes - (ZSEG_FOOTER_BYTES as u64);
    let mut cursor = ZSEG_FILE_HEADER_BYTES as u64;
    let mut expected_bn = summary.first_block_num;
    let mut entries = Vec::with_capacity(summary.total_chunks as usize);

    while cursor < data_end {
        let (hdr, chunk_total_bytes) =
            verify_chunk_at_offset(&mut data_file, cursor, data_end, summary.frame_blocks)?;
        if hdr.first_bn != expected_bn {
            return Err(ZstdSegmentError::Corrupt(format!(
                "sealed segment {} non-contiguous chunk during .zidx rebuild: expected {expected_bn}, got {}",
                data_path.display(),
                hdr.first_bn
            )));
        }
        entries.push(ZidxEntry {
            chunk_offset: cursor,
            chunk_total_bytes,
            block_count: hdr.block_count,
            stream_mask: hdr.stream_mask,
        });
        expected_bn = expected_bn.saturating_add(u32::from(hdr.block_count));
        cursor = cursor.saturating_add(u64::from(chunk_total_bytes));
    }

    if entries.len() as u64 != summary.total_chunks
        || expected_bn != summary.last_block_num.saturating_add(1)
    {
        return Err(ZstdSegmentError::Corrupt(format!(
            "sealed segment {} chunk count/end mismatch during .zidx rebuild",
            data_path.display()
        )));
    }

    let parent = zidx_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".tmp.zidx.{}.tmp",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        for entry in &entries {
            out.write_all(&entry.encode())?;
        }
        out.sync_all()?;
    }
    fs::rename(&tmp_path, zidx_path)?;
    sync_parent_dir(parent)?;
    Ok(())
}

fn recover_active_segment(
    active_data_path: &Path,
    active_zidx_path: &Path,
    retained_dir: &Path,
    config: &ZstdSegmentConfig,
    sealed_segments: &mut Vec<SealedSegmentMeta>,
    truncated_tail_bytes: &mut u64,
    rebuilt_index_count: &mut usize,
) -> Result<RecoveredActiveState, ZstdSegmentError> {
    if config.read_only && !active_data_path.exists() {
        return Ok(RecoveredActiveState {
            data_file: None,
            zidx_file: None,
            first_block_num: 0,
            last_block_num: 0,
            chunk_count: 0,
            stream_mask: StreamMask::NONE,
            zseg_bytes: 0,
            zidx_bytes: 0,
        });
    }

    let mut data_file = if config.read_only {
        File::open(active_data_path)?
    } else {
        open_rw_file(active_data_path)?
    };
    let mut zidx_file = if config.read_only {
        if active_zidx_path.exists() {
            Some(File::open(active_zidx_path)?)
        } else {
            None
        }
    } else {
        Some(open_rw_file(active_zidx_path)?)
    };

    let orig_data_len = data_file.metadata()?.len();
    if orig_data_len == 0 || orig_data_len < ZSEG_FILE_HEADER_BYTES as u64 {
        if orig_data_len > 0 {
            if config.read_only {
                return Err(ZstdSegmentError::Corrupt(
                    "torn active segment header in read-only mode".into(),
                ));
            }
            authorize_tail_truncation(
                &data_file,
                TornTail {
                    path: active_data_path,
                    valid_end: 0,
                    file_len: orig_data_len,
                    declared_record_end: None,
                },
                config.tail_recovery,
                config.kind.repair_hint(),
            )
            .map_err(map_tail_error)?;
            *truncated_tail_bytes = truncated_tail_bytes.saturating_add(orig_data_len);
        }
        if !config.read_only {
            let hdr = FileHeader {
                kind: config.kind,
                flags: u32::from(config.effective_streams().bits()),
                first_block_num: 0,
                frame_blocks: config.frame_blocks,
                codec: ZSEG_CODEC_ZSTD,
            };
            data_file.set_len(0)?;
            data_file.seek(SeekFrom::Start(0))?;
            data_file.write_all(&hdr.encode())?;
            data_file.sync_all()?;
            if let Some(zf) = &zidx_file {
                zf.set_len(0)?;
                zf.sync_all()?;
            }
        }
        return Ok(RecoveredActiveState {
            data_file: Some(data_file),
            zidx_file,
            first_block_num: 0,
            last_block_num: 0,
            chunk_count: 0,
            stream_mask: StreamMask::NONE,
            zseg_bytes: if config.read_only {
                orig_data_len
            } else {
                ZSEG_FILE_HEADER_BYTES as u64
            },
            zidx_bytes: 0,
        });
    }

    let mut hdr_buf = [0u8; ZSEG_FILE_HEADER_BYTES];
    data_file.seek(SeekFrom::Start(0))?;
    data_file.read_exact(&mut hdr_buf)?;
    let hdr = FileHeader::decode(&hdr_buf)?;
    if hdr.kind != config.kind {
        return Err(ZstdSegmentError::Corrupt(format!(
            "active segment magic mismatch: expected {:?}, got {:?}",
            config.kind, hdr.kind
        )));
    }
    if hdr.frame_blocks != config.frame_blocks {
        return Err(ZstdSegmentError::Corrupt(format!(
            "active segment frame_blocks {} disagrees with config {}",
            hdr.frame_blocks, config.frame_blocks
        )));
    }

    // Check if an interrupted rotation left a sealed footer at EOF of `active_data_path`.
    if orig_data_len >= (ZSEG_FILE_HEADER_BYTES + ZSEG_FOOTER_BYTES) as u64 {
        let mut ftr_buf = [0u8; ZSEG_FOOTER_BYTES];
        data_file.seek(SeekFrom::Start(orig_data_len - ZSEG_FOOTER_BYTES as u64))?;
        data_file.read_exact(&mut ftr_buf)?;
        if let Ok(footer) = SealedFooter::decode(&ftr_buf)
            && footer.total_chunks > 0
            && hdr.first_block_num > 0
            && footer.last_bn >= hdr.first_block_num
            && !config.read_only
        {
            // Ensure ZSEG_FLAG_SEALED is written in header, close handles, complete rotation!
            if !hdr.is_sealed() {
                let sealed_hdr = FileHeader {
                    flags: u32::from(footer.stream_mask.bits()) | ZSEG_FLAG_SEALED,
                    ..hdr
                };
                data_file.seek(SeekFrom::Start(0))?;
                data_file.write_all(&sealed_hdr.encode())?;
                data_file.sync_all()?;
            }
            drop(data_file);
            drop(zidx_file);

            fs::create_dir_all(retained_dir)?;
            let dst_data = retained_dir.join(
                config
                    .kind
                    .rotated_data_filename(hdr.first_block_num, footer.last_bn),
            );
            let dst_zidx = retained_dir.join(
                config
                    .kind
                    .rotated_index_filename(hdr.first_block_num, footer.last_bn),
            );
            move_file_cross_fs_safe(active_data_path, &dst_data, false)?;
            if active_zidx_path.exists() {
                move_file_cross_fs_safe(active_zidx_path, &dst_zidx, false)?;
            }
            let summary = verify_sealed_segment(&dst_data)?;
            let expected_zidx_bytes = summary.total_chunks * (ZIDX_ENTRY_BYTES as u64);
            let zidx_ok = fs::metadata(&dst_zidx)
                .map(|m| m.is_file() && m.len() == expected_zidx_bytes)
                .unwrap_or(false);
            if !zidx_ok {
                rebuild_sealed_zidx(&dst_data, &dst_zidx, summary)?;
                *rebuilt_index_count += 1;
            }
            sealed_segments.push(SealedSegmentMeta {
                first_block_num: summary.first_block_num,
                last_block_num: summary.last_block_num,
                total_chunks: summary.total_chunks,
                stream_mask: summary.stream_mask,
                data_path: dst_data,
                zidx_path: dst_zidx,
                data_bytes: summary.file_bytes,
                zidx_bytes: expected_zidx_bytes,
            });
            // Recurse once to initialize fresh empty active files.
            return recover_active_segment(
                active_data_path,
                active_zidx_path,
                retained_dir,
                config,
                sealed_segments,
                truncated_tail_bytes,
                rebuilt_index_count,
            );
        }
    }

    // Fast O(1) active tail check when `.zidx` is present and aligned.
    let orig_zidx_len = match &zidx_file {
        Some(zf) => zf.metadata()?.len(),
        None => 0,
    };

    if orig_data_len == ZSEG_FILE_HEADER_BYTES as u64 && orig_zidx_len == 0 {
        return Ok(RecoveredActiveState {
            data_file: Some(data_file),
            zidx_file,
            first_block_num: 0,
            last_block_num: 0,
            chunk_count: 0,
            stream_mask: StreamMask::NONE,
            zseg_bytes: orig_data_len,
            zidx_bytes: 0,
        });
    }

    let mut fast_path_ok = false;
    // `.zidx` changes are only applied after the tail decision below (PRR-057).
    let mut zidx_append: Vec<ZidxEntry> = Vec::new();
    let mut zidx_rewrite: Option<Vec<ZidxEntry>> = None;
    let mut valid_chunks = 0u64;
    let mut valid_data_end = ZSEG_FILE_HEADER_BYTES as u64;
    let mut first_bn = hdr.first_block_num;
    let mut last_bn = 0u32;
    let mut stream_mask =
        StreamMask::from_bits((hdr.flags & 0xFFFF) as u16).unwrap_or(StreamMask::NONE);

    // An explicit repair (PRR-057) skips the fast path and re-verifies every chunk.
    if config.tail_recovery == TailRecoveryMode::Bounded
        && let Some(zf) = &mut zidx_file
        && orig_zidx_len > 0
        && orig_zidx_len.is_multiple_of(ZIDX_ENTRY_BYTES as u64)
        && first_bn > 0
    {
        let num_idx = orig_zidx_len / (ZIDX_ENTRY_BYTES as u64);
        let mut last_idx_buf = [0u8; ZIDX_ENTRY_BYTES];
        zf.seek(SeekFrom::Start((num_idx - 1) * (ZIDX_ENTRY_BYTES as u64)))?;
        zf.read_exact(&mut last_idx_buf)?;
        if let Ok(last_entry) = ZidxEntry::decode(&last_idx_buf, config.frame_blocks)
            && let Ok((tail_hdr, tail_total)) = verify_chunk_at_offset(
                &mut data_file,
                last_entry.chunk_offset,
                orig_data_len,
                config.frame_blocks,
            )
        {
            let expected_tail_first_bn =
                first_bn.saturating_add(((num_idx - 1) as u32) * config.frame_blocks);
            if tail_hdr.first_bn == expected_tail_first_bn
                && tail_total == last_entry.chunk_total_bytes
                && tail_hdr.block_count == last_entry.block_count
                && tail_hdr.stream_mask == last_entry.stream_mask
            {
                fast_path_ok = true;
                valid_chunks = num_idx;
                valid_data_end = last_entry
                    .chunk_offset
                    .saturating_add(u64::from(last_entry.chunk_total_bytes));
                last_bn = tail_hdr.first_bn + u32::from(tail_hdr.block_count) - 1;

                // Check if any extra complete chunks were written after `.zidx` before crash.
                let mut extra_entries = Vec::new();
                while valid_data_end < orig_data_len {
                    let expected_next_bn = last_bn.saturating_add(1);
                    match verify_chunk_at_offset(
                        &mut data_file,
                        valid_data_end,
                        orig_data_len,
                        config.frame_blocks,
                    ) {
                        Ok((next_hdr, next_total)) if next_hdr.first_bn == expected_next_bn => {
                            extra_entries.push(ZidxEntry {
                                chunk_offset: valid_data_end,
                                chunk_total_bytes: next_total,
                                block_count: next_hdr.block_count,
                                stream_mask: next_hdr.stream_mask,
                            });
                            stream_mask = stream_mask.union(next_hdr.stream_mask);
                            last_bn = next_hdr.first_bn + u32::from(next_hdr.block_count) - 1;
                            valid_data_end = valid_data_end.saturating_add(u64::from(next_total));
                            valid_chunks += 1;
                        }
                        _ => break,
                    }
                }
                if !extra_entries.is_empty() {
                    if config.read_only {
                        return Err(ZstdSegmentError::Corrupt(
                            "active .zidx lags behind active segment in read-only mode".into(),
                        ));
                    }
                    zidx_append = extra_entries;
                }
            }
        }
    }

    if !fast_path_ok {
        // Fallback: walk active segment chunks from byte 32, stop at first torn/corrupt chunk,
        // and rebuild `.zidx`.
        let mut cursor = ZSEG_FILE_HEADER_BYTES as u64;
        let mut rebuilt = Vec::new();
        let mut scan_first_bn = 0u32;
        let mut scan_last_bn = 0u32;
        let mut scan_mask = StreamMask::NONE;

        while cursor < orig_data_len {
            let Ok((ch_hdr, ch_total)) =
                verify_chunk_at_offset(&mut data_file, cursor, orig_data_len, config.frame_blocks)
            else {
                break;
            };
            if rebuilt.is_empty() {
                if hdr.first_block_num != 0 && ch_hdr.first_bn != hdr.first_block_num {
                    break;
                }
                scan_first_bn = ch_hdr.first_bn;
            } else {
                let expected = scan_last_bn.saturating_add(1);
                if ch_hdr.first_bn != expected {
                    break;
                }
            }
            rebuilt.push(ZidxEntry {
                chunk_offset: cursor,
                chunk_total_bytes: ch_total,
                block_count: ch_hdr.block_count,
                stream_mask: ch_hdr.stream_mask,
            });
            scan_last_bn = ch_hdr.first_bn + u32::from(ch_hdr.block_count) - 1;
            scan_mask = scan_mask.union(ch_hdr.stream_mask);
            cursor = cursor.saturating_add(u64::from(ch_total));
        }

        if config.read_only
            && (cursor < orig_data_len
                || rebuilt.len() as u64 * ZIDX_ENTRY_BYTES as u64 != orig_zidx_len)
        {
            return Err(ZstdSegmentError::Corrupt(
                "active segment needs recovery/index rebuild in read-only mode".into(),
            ));
        }

        first_bn = scan_first_bn;
        last_bn = scan_last_bn;
        valid_chunks = rebuilt.len() as u64;
        valid_data_end = cursor;
        stream_mask = scan_mask;
        zidx_rewrite = Some(rebuilt);
    }

    if valid_data_end < orig_data_len {
        if config.read_only {
            return Err(ZstdSegmentError::Corrupt(format!(
                "active segment has {} torn trailing bytes in read-only mode",
                orig_data_len - valid_data_end
            )));
        }
        // Decide before touching `.zidx` or the data file: only a bounded torn tail may be
        // cut (after backing it up); deeper corruption fails closed (PRR-057).
        let expected_first_bn = if valid_chunks > 0 {
            Some(last_bn.saturating_add(1))
        } else if hdr.first_block_num != 0 {
            Some(hdr.first_block_num)
        } else {
            None
        };
        authorize_tail_truncation(
            &data_file,
            TornTail {
                path: active_data_path,
                valid_end: valid_data_end,
                file_len: orig_data_len,
                declared_record_end: chunk_declared_end(
                    &data_file,
                    valid_data_end,
                    orig_data_len,
                    config.frame_blocks,
                    expected_first_bn,
                ),
            },
            config.tail_recovery,
            config.kind.repair_hint(),
        )
        .map_err(map_tail_error)?;
    }

    if config.read_only && zidx_file.is_some() && zidx_rewrite.is_some() {
        return Err(ZstdSegmentError::Corrupt(
            "active .zidx is out of sync with the active segment in read-only mode".into(),
        ));
    }
    if !config.read_only
        && let Some(zf) = &mut zidx_file
    {
        if let Some(rebuilt) = &zidx_rewrite {
            zf.set_len(0)?;
            zf.seek(SeekFrom::Start(0))?;
            for e in rebuilt {
                zf.write_all(&e.encode())?;
            }
            zf.sync_all()?;
            *rebuilt_index_count += 1;
        } else if !zidx_append.is_empty() {
            zf.seek(SeekFrom::End(0))?;
            for e in &zidx_append {
                zf.write_all(&e.encode())?;
            }
            zf.sync_all()?;
            *rebuilt_index_count += 1;
        }
    }

    if valid_data_end < orig_data_len {
        *truncated_tail_bytes = truncated_tail_bytes.saturating_add(orig_data_len - valid_data_end);
        data_file.set_len(valid_data_end)?;
        if valid_chunks == 0 {
            let empty_hdr = FileHeader {
                kind: config.kind,
                flags: u32::from(config.effective_streams().bits()),
                first_block_num: 0,
                frame_blocks: config.frame_blocks,
                codec: ZSEG_CODEC_ZSTD,
            };
            data_file.seek(SeekFrom::Start(0))?;
            data_file.write_all(&empty_hdr.encode())?;
        }
        data_file.sync_all()?;
    }

    Ok(RecoveredActiveState {
        data_file: Some(data_file),
        zidx_file,
        first_block_num: first_bn,
        last_block_num: last_bn,
        chunk_count: valid_chunks,
        stream_mask,
        zseg_bytes: valid_data_end,
        zidx_bytes: valid_chunks * (ZIDX_ENTRY_BYTES as u64),
    })
}

fn map_tail_error(err: TailRecoveryError) -> ZstdSegmentError {
    match err {
        TailRecoveryError::Io(e) => ZstdSegmentError::Io(e),
        TailRecoveryError::Refused(msg) => ZstdSegmentError::Corrupt(msg),
    }
}

/// End offset declared by the chunk header at `offset` when it decodes and starts at
/// `expected_first_bn` (any block when `None`), even if that end lies past EOF (PRR-057).
fn chunk_declared_end(
    file: &File,
    offset: u64,
    file_end: u64,
    frame_blocks: u32,
    expected_first_bn: Option<u32>,
) -> Option<u64> {
    if offset.checked_add(ZSEG_CHUNK_HEADER_BYTES as u64)? > file_end {
        return None;
    }
    let mut hdr_buf = [0u8; ZSEG_CHUNK_HEADER_BYTES];
    crate::segment_catalog::read_exact_at(file, offset, &mut hdr_buf).ok()?;
    let hdr = ChunkHeader::decode(&hdr_buf, frame_blocks).ok()?;
    if expected_first_bn.is_some_and(|bn| bn != hdr.first_bn) {
        return None;
    }
    offset.checked_add(u64::from(hdr.total_bytes().ok()?))
}

fn verify_chunk_at_offset(
    file: &mut File,
    offset: u64,
    file_end: u64,
    frame_blocks: u32,
) -> Result<(ChunkHeader, u32), ZstdSegmentError> {
    let min_chunk = (ZSEG_CHUNK_HEADER_BYTES + ZSEG_CHUNK_TRAILER_BYTES) as u64;
    if offset.saturating_add(min_chunk) > file_end {
        return Err(ZstdSegmentError::Corrupt(
            "truncated chunk header at end of segment".into(),
        ));
    }
    let mut hdr_buf = [0u8; ZSEG_CHUNK_HEADER_BYTES];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut hdr_buf)?;
    let hdr = ChunkHeader::decode(&hdr_buf, frame_blocks)?;
    let total_bytes = hdr.total_bytes()?;
    if offset.saturating_add(u64::from(total_bytes)) > file_end {
        return Err(ZstdSegmentError::Corrupt(
            "truncated chunk payload at end of segment".into(),
        ));
    }
    let mut full = vec![0u8; total_bytes as usize];
    full[..ZSEG_CHUNK_HEADER_BYTES].copy_from_slice(&hdr_buf);
    file.read_exact(&mut full[ZSEG_CHUNK_HEADER_BYTES..])?;

    let zidx_synth = ZidxEntry {
        chunk_offset: offset,
        chunk_total_bytes: total_bytes,
        block_count: hdr.block_count,
        stream_mask: hdr.stream_mask,
    };
    verify_chunk_bytes(&full, frame_blocks, zidx_synth)?;
    Ok((hdr, total_bytes))
}

fn verify_chunk_bytes(
    raw_chunk: &[u8],
    frame_blocks: u32,
    expected: ZidxEntry,
) -> Result<ChunkHeader, ZstdSegmentError> {
    if raw_chunk.len() < ZSEG_CHUNK_HEADER_BYTES + ZSEG_CHUNK_TRAILER_BYTES
        || raw_chunk.len() != expected.chunk_total_bytes as usize
    {
        return Err(ZstdSegmentError::Corrupt(
            "chunk byte length mismatch".into(),
        ));
    }
    let hdr_buf: &[u8; ZSEG_CHUNK_HEADER_BYTES] = raw_chunk[..ZSEG_CHUNK_HEADER_BYTES]
        .try_into()
        .expect("32 bytes");
    let hdr = ChunkHeader::decode(hdr_buf, frame_blocks)?;
    let total_bytes = hdr.total_bytes()?;
    if total_bytes != expected.chunk_total_bytes
        || hdr.block_count != expected.block_count
        || hdr.stream_mask != expected.stream_mask
    {
        return Err(ZstdSegmentError::Corrupt(
            "chunk header metadata disagrees with .zidx entry".into(),
        ));
    }
    let trailer_start = raw_chunk.len() - ZSEG_CHUNK_TRAILER_BYTES;
    let stored_crc = u32::from_le_bytes(
        raw_chunk[trailer_start..trailer_start + 4]
            .try_into()
            .expect("4 bytes"),
    );
    let stored_total = u32::from_le_bytes(
        raw_chunk[trailer_start + 4..trailer_start + 8]
            .try_into()
            .expect("4 bytes"),
    );
    if stored_total != total_bytes {
        return Err(ZstdSegmentError::Corrupt(format!(
            "chunk trailer length mismatch: header {total_bytes}, trailer {stored_total}"
        )));
    }
    let computed_crc = crc32_ieee(&raw_chunk[..trailer_start]);
    if stored_crc != computed_crc {
        return Err(ZstdSegmentError::Corrupt(format!(
            "chunk CRC-32 mismatch at block {}: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}",
            hdr.first_bn
        )));
    }
    Ok(hdr)
}

fn recover_tip_wal(
    tip_wal_path: &Path,
    config: &ZstdSegmentConfig,
    truncated_tail_bytes: &mut u64,
) -> Result<RecoveredTipState, ZstdSegmentError> {
    if config.read_only && !tip_wal_path.exists() {
        return Ok(RecoveredTipState {
            file: None,
            entries: Vec::new(),
            wal_bytes: 0,
            header_flags: 0,
            rewind_target_bn: 0,
        });
    }

    let mut file = if config.read_only {
        File::open(tip_wal_path)?
    } else {
        open_rw_file(tip_wal_path)?
    };
    let orig_len = file.metadata()?.len();

    if orig_len == 0 || orig_len < TIP_WAL_HEADER_BYTES as u64 {
        if orig_len > 0 {
            if config.read_only {
                return Err(ZstdSegmentError::Corrupt(
                    "torn tip.wal header in read-only mode".into(),
                ));
            }
            authorize_tail_truncation(
                &file,
                TornTail {
                    path: tip_wal_path,
                    valid_end: 0,
                    file_len: orig_len,
                    declared_record_end: None,
                },
                config.tail_recovery,
                config.kind.repair_hint(),
            )
            .map_err(map_tail_error)?;
            *truncated_tail_bytes = truncated_tail_bytes.saturating_add(orig_len);
        }
        if !config.read_only {
            let hdr = TipWalHeader {
                kind: config.kind,
                flags: 0,
                first_block_num: 0,
                rewind_target_bn: 0,
            };
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&hdr.encode())?;
            file.sync_all()?;
        }
        return Ok(RecoveredTipState {
            file: Some(file),
            entries: Vec::new(),
            wal_bytes: if config.read_only {
                orig_len
            } else {
                TIP_WAL_HEADER_BYTES as u64
            },
            header_flags: 0,
            rewind_target_bn: 0,
        });
    }

    let mut hdr_buf = [0u8; TIP_WAL_HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr_buf)?;
    let hdr = TipWalHeader::decode(&hdr_buf, config.kind)?;

    let mut entries: Vec<TipEntry> = Vec::new();
    let mut cursor = TIP_WAL_HEADER_BYTES as u64;
    let min_rec = (TIP_RECORD_HEADER_BYTES + TIP_RECORD_TRAILER_BYTES) as u64;

    while cursor < orig_len {
        if cursor.saturating_add(min_rec) > orig_len {
            break;
        }
        file.seek(SeekFrom::Start(cursor))?;
        let mut rec_hdr = [0u8; TIP_RECORD_HEADER_BYTES];
        if file.read_exact(&mut rec_hdr).is_err() {
            break;
        }
        let Some(parsed) = parse_tip_record_header(&rec_hdr) else {
            break;
        };
        let payload_len = u64::from(parsed.raw_len)
            + u64::from(parsed.traces_len)
            + u64::from(parsed.deltas_len)
            + u64::from(parsed.finality_len);
        if payload_len > MAX_ZSTD_SHIP_PAYLOAD_BYTES as u64 {
            break;
        }
        let rec_total =
            (TIP_RECORD_HEADER_BYTES as u64) + payload_len + (TIP_RECORD_TRAILER_BYTES as u64);
        if cursor.saturating_add(rec_total) > orig_len {
            break;
        }

        if entries.is_empty() {
            if hdr.first_block_num != 0 && parsed.block_num != hdr.first_block_num {
                break;
            }
        } else {
            let expected = entries
                .last()
                .expect("non-empty")
                .block_num
                .saturating_add(1);
            if parsed.block_num != expected {
                break;
            }
        }

        let mut full = vec![0u8; rec_total as usize];
        full[..TIP_RECORD_HEADER_BYTES].copy_from_slice(&rec_hdr);
        if file
            .read_exact(&mut full[TIP_RECORD_HEADER_BYTES..])
            .is_err()
        {
            break;
        }
        let crc_pos = full.len() - TIP_RECORD_TRAILER_BYTES;
        let stored_crc = u32::from_le_bytes(full[crc_pos..].try_into().expect("4 bytes"));
        if crc32_ieee(&full[..crc_pos]) != stored_crc {
            break;
        }

        entries.push(TipEntry {
            file_offset: cursor,
            record_len: rec_total as u32,
            ..parsed
        });
        cursor = cursor.saturating_add(rec_total);
    }

    if cursor < orig_len {
        if config.read_only {
            return Err(ZstdSegmentError::Corrupt(format!(
                "tip.wal has {} torn trailing bytes in read-only mode",
                orig_len - cursor
            )));
        }
        let expected_bn = match entries.last() {
            Some(last) => Some(last.block_num.saturating_add(1)),
            None if hdr.first_block_num != 0 => Some(hdr.first_block_num),
            None => None,
        };
        authorize_tail_truncation(
            &file,
            TornTail {
                path: tip_wal_path,
                valid_end: cursor,
                file_len: orig_len,
                declared_record_end: tip_record_declared_end(&file, cursor, orig_len, expected_bn),
            },
            config.tail_recovery,
            config.kind.repair_hint(),
        )
        .map_err(map_tail_error)?;
        *truncated_tail_bytes = truncated_tail_bytes.saturating_add(orig_len - cursor);
        file.set_len(cursor)?;
        if entries.is_empty() && hdr.flags == 0 {
            let clean_hdr = TipWalHeader {
                kind: config.kind,
                flags: 0,
                first_block_num: 0,
                rewind_target_bn: 0,
            };
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&clean_hdr.encode())?;
        }
        file.sync_all()?;
    }

    Ok(RecoveredTipState {
        file: Some(file),
        entries,
        wal_bytes: cursor,
        header_flags: hdr.flags,
        rewind_target_bn: hdr.rewind_target_bn,
    })
}

/// End offset declared by the `tip.wal` record header at `offset` when it parses and carries
/// `expected_bn` (any block when `None`), even if that end lies past EOF (PRR-057).
fn tip_record_declared_end(
    file: &File,
    offset: u64,
    file_len: u64,
    expected_bn: Option<u32>,
) -> Option<u64> {
    if offset.checked_add(TIP_RECORD_HEADER_BYTES as u64)? > file_len {
        return None;
    }
    let mut rec_hdr = [0u8; TIP_RECORD_HEADER_BYTES];
    crate::segment_catalog::read_exact_at(file, offset, &mut rec_hdr).ok()?;
    let parsed = parse_tip_record_header(&rec_hdr)?;
    if expected_bn.is_some_and(|bn| bn != parsed.block_num) {
        return None;
    }
    let payload_len = u64::from(parsed.raw_len)
        + u64::from(parsed.traces_len)
        + u64::from(parsed.deltas_len)
        + u64::from(parsed.finality_len);
    if payload_len > MAX_ZSTD_SHIP_PAYLOAD_BYTES as u64 {
        return None;
    }
    offset.checked_add(
        (TIP_RECORD_HEADER_BYTES as u64) + payload_len + (TIP_RECORD_TRAILER_BYTES as u64),
    )
}

fn parse_tip_record_header(hdr: &[u8; TIP_RECORD_HEADER_BYTES]) -> Option<TipEntry> {
    let block_num = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
    let flags_u32 = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes"));
    let rec_flags = u16::try_from(flags_u32).ok()?;
    if block_num == 0 || (rec_flags & !ALL_REC_FLAGS) != 0 {
        return None;
    }
    let block_id = Checksum256::from_bytes(hdr[8..40].try_into().expect("32 bytes"));
    let prev_block_id = Checksum256::from_bytes(hdr[40..72].try_into().expect("32 bytes"));
    let lib_bn = u32::from_le_bytes(hdr[72..76].try_into().expect("4 bytes"));
    let lib_id = Checksum256::from_bytes(hdr[76..108].try_into().expect("32 bytes"));
    let raw_len = u32::from_le_bytes(hdr[108..112].try_into().expect("4 bytes"));
    let traces_len = u32::from_le_bytes(hdr[112..116].try_into().expect("4 bytes"));
    let deltas_len = u32::from_le_bytes(hdr[116..120].try_into().expect("4 bytes"));
    let finality_len = u32::from_le_bytes(hdr[120..124].try_into().expect("4 bytes"));
    let reserved = u32::from_le_bytes(hdr[124..128].try_into().expect("4 bytes"));
    if reserved != 0 {
        return None;
    }
    if ((rec_flags & REC_FLAG_HAS_RAW_BLOCK) == 0 && raw_len != 0)
        || ((rec_flags & REC_FLAG_HAS_TRACES) == 0 && traces_len != 0)
        || ((rec_flags & REC_FLAG_HAS_DELTAS) == 0 && deltas_len != 0)
        || ((rec_flags & REC_FLAG_HAS_FINALITY_DATA) == 0 && finality_len != 0)
    {
        return None;
    }
    Some(TipEntry {
        file_offset: 0,
        record_len: 0,
        block_num,
        rec_flags,
        block_id,
        prev_block_id,
        last_irreversible: BlockPosition {
            block_num: lib_bn,
            block_id: lib_id,
        },
        raw_len,
        traces_len,
        deltas_len,
        finality_len,
    })
}

fn decode_and_verify_tip_record(
    raw: &[u8],
    expected_block_num: u32,
) -> Result<StoredRecord, ZstdSegmentError> {
    if raw.len() < TIP_RECORD_HEADER_BYTES + TIP_RECORD_TRAILER_BYTES {
        return Err(ZstdSegmentError::Corrupt("tip.wal record too short".into()));
    }
    let crc_pos = raw.len() - TIP_RECORD_TRAILER_BYTES;
    let stored_crc = u32::from_le_bytes(raw[crc_pos..].try_into().expect("4 bytes"));
    let computed_crc = crc32_ieee(&raw[..crc_pos]);
    if stored_crc != computed_crc {
        return Err(ZstdSegmentError::Corrupt(format!(
            "tip.wal record CRC-32 mismatch at block {expected_block_num}"
        )));
    }
    let hdr_buf: &[u8; TIP_RECORD_HEADER_BYTES] = raw[..TIP_RECORD_HEADER_BYTES]
        .try_into()
        .expect("128 bytes");
    let parsed = parse_tip_record_header(hdr_buf).ok_or_else(|| {
        ZstdSegmentError::Corrupt(format!(
            "invalid tip.wal record header at block {expected_block_num}"
        ))
    })?;
    if parsed.block_num != expected_block_num {
        return Err(ZstdSegmentError::Corrupt(format!(
            "tip.wal block_num mismatch: expected {expected_block_num}, got {}",
            parsed.block_num
        )));
    }
    let payload = &raw[TIP_RECORD_HEADER_BYTES..crc_pos];
    let expected_payload_len = (parsed.raw_len as usize)
        + (parsed.traces_len as usize)
        + (parsed.deltas_len as usize)
        + (parsed.finality_len as usize);
    if payload.len() != expected_payload_len {
        return Err(ZstdSegmentError::Corrupt(format!(
            "tip.wal payload length mismatch at block {expected_block_num}"
        )));
    }
    let mut off = 0usize;
    let raw_block = if parsed.has_flag(REC_FLAG_HAS_RAW_BLOCK) {
        let end = off + parsed.raw_len as usize;
        let slice = payload[off..end].to_vec();
        off = end;
        Some(slice)
    } else {
        None
    };
    let traces = if parsed.has_flag(REC_FLAG_HAS_TRACES) {
        let end = off + parsed.traces_len as usize;
        let slice = payload[off..end].to_vec();
        off = end;
        Some(slice)
    } else {
        None
    };
    let deltas = if parsed.has_flag(REC_FLAG_HAS_DELTAS) {
        let end = off + parsed.deltas_len as usize;
        let slice = payload[off..end].to_vec();
        off = end;
        Some(slice)
    } else {
        None
    };
    let finality_data = if parsed.has_flag(REC_FLAG_HAS_FINALITY_DATA) {
        let end = off + parsed.finality_len as usize;
        let slice = payload[off..end].to_vec();
        Some(slice)
    } else {
        None
    };

    Ok(StoredRecord {
        block_num: parsed.block_num,
        block_id: parsed.block_id,
        prev_block_id: parsed
            .has_flag(REC_FLAG_HAS_PREV_BLOCK_ID)
            .then_some(parsed.prev_block_id),
        last_irreversible: parsed.last_irreversible,
        raw_block,
        traces,
        deltas,
        finality_data,
    })
}

fn extend_range(range: &mut Option<(u32, u32)>, block_num: u32) {
    match range {
        Some((first, last)) => {
            if block_num < *first {
                *first = block_num;
            }
            if block_num > *last {
                *last = block_num;
            }
        }
        None => *range = Some((block_num, block_num)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::time::Instant;
    use tempfile::TempDir;

    /// Constructs a canonical Antelope-shaped 32-byte `block_id` whose first 4 bytes are
    /// `block_num` in big-endian (matching Antelope's `block_id[0..4] == BE(block_num)` rule).
    fn fake_block_id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        for (i, slot) in bytes[4..].iter_mut().enumerate() {
            *slot = ((block_num as u8)
                .wrapping_mul(31)
                .wrapping_add(salt.wrapping_mul(17))
                .wrapping_add((i as u8).wrapping_mul(13)))
                ^ 0xA5;
        }
        Checksum256::from_bytes(bytes)
    }

    fn make_block_payload(block_num: u32, salt: u8) -> Vec<u8> {
        let mut raw = Vec::with_capacity(512);
        raw.extend_from_slice(&block_num.to_le_bytes());
        raw.extend_from_slice(fake_block_id(block_num, salt).as_bytes());
        raw.extend_from_slice(b"eosio.prods::producer_schedule_header_v2|savanna_qc_header|");
        for i in 0..8u8 {
            raw.extend_from_slice(b"eosio.token:transfer:{\"from\":\"waxworker111\",\"to\":\"market.wax\",\"quantity\":\"12.50000000 WAX\",\"memo\":\"order#");
            raw.extend_from_slice(&(block_num.wrapping_add(u32::from(i))).to_le_bytes());
            raw.push(salt);
            raw.extend_from_slice(b"\"}");
        }
        raw
    }

    /// Generates realistic, repetitive Antelope SHiP `ShipBlockRecord` payloads combining
    /// repetitive ABI/JSON/table-delta/finality structures with per-block varying hashes,
    /// block numbers, transaction IDs, nonces, and amounts.
    fn make_realistic_ship_record(block_num: u32, salt: u8) -> ShipBlockRecord {
        let block_id = fake_block_id(block_num, salt);
        let prev_block_id = if block_num > 1 {
            Some(fake_block_id(block_num - 1, salt))
        } else {
            None
        };
        let raw_block = make_block_payload(block_num, salt);

        let mut traces = Vec::with_capacity(4096);
        traces.extend_from_slice(b"ship_traces_v1|onblock|producer=eosriobrazil|");
        traces.extend_from_slice(&block_num.to_le_bytes());
        for tx_idx in 0..6u32 {
            // Mix realistic per-tx high-entropy 32-byte tx_id bytes with repetitive ABI/trace fields.
            let tx_id = fake_block_id(block_num.wrapping_mul(17).wrapping_add(tx_idx), salt ^ 0x5A);
            traces.extend_from_slice(b"|tx_trace_v0{id:");
            traces.extend_from_slice(tx_id.as_bytes());
            traces.extend_from_slice(
                b",status:executed,cpu_usage_us:245,net_usage_words:16,\
                  act:{account:\"eosio.token\",name:\"transfer\",\
                  auth:[{actor:\"atomicmarket\",permission:\"active\"}],\
                  data:{\"from\":\"atomicmarket\",\"to\":\"eosio.ramfee\",\
                  \"quantity\":\"0.0250 WAX\",\"memo\":\"AtomicMarket sale fee\"},\
                  receiver:\"eosio.token\",abi_sequence:14,code_sequence:9,\
                  console:\"\",global_seq:",
            );
            let gseq = u64::from(block_num) * 100 + u64::from(tx_idx);
            traces.extend_from_slice(&gseq.to_le_bytes());
            traces.push(salt);
            traces.extend_from_slice(b"}");
        }

        let mut deltas = Vec::with_capacity(4096);
        deltas.extend_from_slice(b"ship_deltas_v0|table_count=19|");
        for table in [
            "account_metadata",
            "global_property",
            "block_info",
            "contract_row:eosio.token:accounts",
            "contract_row:atomicassets:assets",
            "contract_row:atomicmarket:sales",
            "resource_usage",
        ] {
            deltas.extend_from_slice(b"table_delta_v0{name:\"");
            deltas.extend_from_slice(table.as_bytes());
            deltas.extend_from_slice(
                b"\",rows:[{present:1,scope:\"waxmarket111\",payer:\"atomicmarket\",\
                  primary_key:1099511627776,ram_bytes:32768,cpu_weight:5000000,\
                  net_weight:1000000,last_update_block:",
            );
            deltas.extend_from_slice(&block_num.to_le_bytes());
            deltas.push(salt);
            deltas.extend_from_slice(b"}]}");
        }

        let mut finality_data = Vec::with_capacity(1024);
        finality_data.extend_from_slice(
            b"savanna_finality_data_v1{major_version:1,minor_version:0,\
              active_finalizer_policy_gen:42,pending_finalizer_policy_gen:42,\
              qc_claim_block_num:",
        );
        finality_data.extend_from_slice(&block_num.saturating_sub(2).to_le_bytes());
        finality_data.extend_from_slice(
            b",finalizer_bitmask:0x001FFFFF,policy_digest:\
              8e4c9f01a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d,\
              block_digest:",
        );
        finality_data.extend_from_slice(block_id.as_bytes());
        finality_data.extend_from_slice(b"}");

        ShipBlockRecord {
            block_num,
            block_id,
            prev_block_id,
            raw_block: Some(raw_block),
            traces: Some(traces),
            deltas: Some(deltas),
            finality_data: Some(finality_data),
        }
    }

    #[test]
    fn binary_header_chunk_footer_and_zidx_sizes_match_spec() {
        assert_eq!(ZSEG_FILE_HEADER_BYTES, 32);
        assert_eq!(ZSEG_CHUNK_HEADER_BYTES, 32);
        assert_eq!(ZSEG_CHUNK_TRAILER_BYTES, 8);
        assert_eq!(ZSEG_FOOTER_BYTES, 32);
        assert_eq!(ZIDX_ENTRY_BYTES, 16);

        let fhdr = FileHeader {
            kind: SegmentKind::Ship,
            flags: u32::from(StreamMask::SHIP_DEFAULT.bits()) | ZSEG_FLAG_SEALED,
            first_block_num: 100_001,
            frame_blocks: 64,
            codec: ZSEG_CODEC_ZSTD,
        };
        let encoded_hdr = fhdr.encode();
        assert_eq!(&encoded_hdr[0..8], b"ANTSHPZ2");
        assert_eq!(FileHeader::decode(&encoded_hdr).unwrap(), fhdr);

        // Corrupting any byte in the 32B header fails CRC-32.
        let mut bad_hdr = encoded_hdr;
        bad_hdr[17] ^= 0x01;
        assert!(matches!(
            FileHeader::decode(&bad_hdr),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        let ftr = SealedFooter {
            total_chunks: 15_625,
            last_bn: 1_000_000,
            stream_mask: StreamMask::SHIP_DEFAULT,
            embedded_idx_off: 0,
        };
        let encoded_ftr = ftr.encode();
        assert_eq!(&encoded_ftr[28..32], b"ENDZ");
        assert_eq!(SealedFooter::decode(&encoded_ftr).unwrap(), ftr);

        let mut bad_ftr = encoded_ftr;
        bad_ftr[10] ^= 0x80;
        assert!(matches!(
            SealedFooter::decode(&bad_ftr),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        let zidx = ZidxEntry {
            chunk_offset: 32,
            chunk_total_bytes: 12_345,
            block_count: 64,
            stream_mask: StreamMask::ALL,
        };
        let encoded_zidx = zidx.encode();
        assert_eq!(ZidxEntry::decode(&encoded_zidx, 64).unwrap(), zidx);
    }

    #[test]
    fn blocks_segment_random_sequential_snapshot_forward_and_by_id_lookup() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 16;
        cfg.stride = 50; // intentionally not a multiple of frame_blocks (tests partial final chunk!)
        cfg.sync_on_append = false;

        // Snapshot-forward start at block 37 (neither frame-aligned nor stride-aligned).
        // First stride boundary is 50 (14 blocks: [37..=50]),
        // second is 100 (50 blocks: 16+16+16+2),
        // third is 150 (50 blocks: 16+16+16+2),
        // plus active chunks [151..=182] (2 chunks) and live tip [183..=191] (9 blocks in tip.wal).
        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 37u32..=191 {
                let id = fake_block_id(bn, 0x11);
                let payload = make_block_payload(bn, 0x11);
                store.append_block(bn, id, &payload, false).unwrap();
                // Immediately readable even while unsealed in `blocks_tip.wal`!
                assert_eq!(store.get_block_id(bn).unwrap(), Some(id));
                assert_eq!(store.get_raw_block_by_num(bn).unwrap(), Some(payload));
            }
            let st = store.stats();
            assert_eq!(st.first_block_num, 37);
            assert_eq!(st.last_block_num, 191);
            assert_eq!(st.sealed_segment_count, 3);
            assert_eq!(st.active_chunk_count, 2);
            assert_eq!(st.tip_block_count, 9);
            assert_eq!(st.total_block_count, 155);
            store.sync_all().unwrap();
        }

        // Verify sealed files on disk via O(1) header+footer verifier.
        for (start, end) in [(37, 50), (51, 100), (101, 150)] {
            let p = tmp.path().join(format!("blocks-{start}-{end}.zblk"));
            let summary = verify_sealed_segment(&p).unwrap();
            assert_eq!(summary.kind, SegmentKind::Blocks);
            assert_eq!(summary.first_block_num, start);
            assert_eq!(summary.last_block_num, end);
            assert_eq!(summary.frame_blocks, 16);
        }

        // Reopen and verify every single block sequentially AND via random access + by-ID O(1).
        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.first_block_num(), Some(37));
        assert_eq!(reopened.last_block_num(), Some(191));
        assert_eq!(reopened.head().block_num, 191);
        assert_eq!(reopened.last_irreversible().block_num, 191);

        // Sequential scan across all 3 sealed segments + active segment + tip.wal.
        for bn in 37u32..=191 {
            let expected_id = fake_block_id(bn, 0x11);
            let expected_raw = make_block_payload(bn, 0x11);
            assert_eq!(reopened.get_block_id(bn).unwrap(), Some(expected_id));
            assert_eq!(
                reopened.get_raw_block_by_num(bn).unwrap(),
                Some(expected_raw.clone())
            );
            assert_eq!(
                reopened.get_raw_block_by_id(expected_id).unwrap(),
                Some(expected_raw)
            );
            // Wrong hash with same leading BE block_num must return None without decompressing raw!
            let wrong_id = fake_block_id(bn, 0x99);
            assert_eq!(reopened.get_raw_block_by_id(wrong_id).unwrap(), None);
        }
        assert_eq!(reopened.get_raw_block_by_num(36).unwrap(), None);
        assert_eq!(reopened.get_raw_block_by_num(192).unwrap(), None);
        assert_eq!(
            reopened.get_raw_block_by_id(Checksum256::ZERO).unwrap(),
            None
        );

        // Random access jumps across segments.
        for bn in [191u32, 37, 100, 151, 50, 183, 73, 149, 150, 51, 182] {
            assert_eq!(
                reopened.get_raw_block_by_num(bn).unwrap(),
                Some(make_block_payload(bn, 0x11))
            );
            if bn <= 182 {
                assert!(reopened.verify_chunk_crc_at(bn).unwrap());
            } else {
                assert!(!reopened.verify_chunk_crc_at(bn).unwrap());
            }
        }
    }

    #[test]
    fn ship_selective_columnar_streams_lru_single_decompression_and_sparse_ranges() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::ALL;
        cfg.frame_blocks = 64;
        cfg.stride = 128;
        cfg.chunk_cache_entries = 4;
        cfg.sync_on_append = false;

        let make_sparse_record = |bn: u32| -> ShipBlockRecord {
            let mut rec = make_realistic_ship_record(bn, 0x22);
            // Sparse streams & empty `Some(vec![])` vs `None` distinction:
            // - traces present on all blocks; block 5 has `Some(vec![])` (empty present!)
            // - deltas present only for bn >= 10 and even blocks
            // - finality_data present only for bn >= 70
            if bn == 5 {
                rec.traces = Some(Vec::new());
            }
            if bn < 10 || !bn.is_multiple_of(2) {
                rec.deltas = None;
            }
            if bn < 70 {
                rec.finality_data = None;
            }
            rec
        };

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=210 {
                let rec = make_sparse_record(bn);
                // Keep 10 reversible blocks behind head (`lib = bn - 10`).
                let lib_bn = bn.saturating_sub(10);
                let lib = if lib_bn > 0 {
                    BlockPosition {
                        block_num: lib_bn,
                        block_id: fake_block_id(lib_bn, 0x22),
                    }
                } else {
                    BlockPosition::default()
                };
                store.append_ship_record(&rec, lib, false).unwrap();
            }
            // Blocks 1..=128 rotated as sealed segment 0 (2 chunks of 64),
            // blocks 129..=192 sealed as chunk 0 of active segment,
            // blocks 193..=210 (18 blocks: 8 irreversible + 10 reversible) sit in `ship_tip.wal`.
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 1);
            assert_eq!(st.active_chunk_count, 1);
            assert_eq!(st.tip_block_count, 18);
            assert_eq!(store.trace_block_range(), (1, 211));
            assert_eq!(store.delta_block_range(), (10, 211));
            assert_eq!(store.finality_data_block_range(), (70, 211));
            store.sync_all().unwrap();
        }

        // Reopen cold and prove selective decompression + LRU cache hit rate!
        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(store.trace_block_range(), (1, 211));
        assert_eq!(store.delta_block_range(), (10, 211));
        assert_eq!(store.finality_data_block_range(), (70, 211));

        // Clear cache and reset metrics before measuring chunk [65..=128].
        store.clear_all_caches();
        store.reset_read_metrics();

        // Read all 64 blocks [65..=128] requesting ONLY TRACES!
        for bn in 65u32..=128 {
            let got = store
                .get_ship_block_streams(bn, StreamMask::TRACES)
                .unwrap()
                .expect("block exists");
            let expected = make_sparse_record(bn);
            assert_eq!(got.block_id, expected.block_id);
            assert_eq!(got.prev_block_id, expected.prev_block_id);
            assert_eq!(got.traces, expected.traces);
            assert_eq!(got.raw_block, None);
            assert_eq!(got.deltas, None);
            assert_eq!(got.finality_data, None);
        }
        let m1 = store.read_metrics();
        assert_eq!(m1.chunk_cache_misses, 1, "chunk decoded once on miss");
        assert_eq!(
            m1.chunk_cache_hits, 63,
            "remaining 63 blocks served from LRU"
        );
        assert_eq!(m1.meta_frames_decompressed, 1);
        assert_eq!(m1.trace_frames_decompressed, 1);
        assert_eq!(
            m1.raw_frames_decompressed, 0,
            "raw_block MUST NOT decompress"
        );
        assert_eq!(
            m1.delta_frames_decompressed, 0,
            "deltas MUST NOT decompress"
        );
        assert_eq!(
            m1.finality_frames_decompressed, 0,
            "finality MUST NOT decompress"
        );

        // Now request ONLY DELTAS on block 80 (same chunk already in LRU cache!).
        let delta_80 = store
            .get_ship_block_streams(80, StreamMask::DELTAS)
            .unwrap()
            .expect("block 80");
        assert_eq!(delta_80.deltas, make_sparse_record(80).deltas);
        assert_eq!(delta_80.traces, None);
        let m2 = store.read_metrics();
        assert_eq!(m2.meta_frames_decompressed, 1, "meta reused from LRU");
        assert_eq!(
            m2.trace_frames_decompressed, 1,
            "traces not re-decompressed"
        );
        assert_eq!(m2.delta_frames_decompressed, 1, "only deltas inflated");
        assert_eq!(m2.raw_frames_decompressed, 0);
        assert_eq!(m2.finality_frames_decompressed, 0);

        // Verify empty `Some(vec![])` vs `None` distinction on block 5.
        let b5 = store.get_ship_block(5).unwrap().expect("block 5");
        assert_eq!(b5.traces, Some(Vec::new()));
        assert_eq!(b5.deltas, None);
        assert_eq!(b5.finality_data, None);

        // Verify full record equality across all 210 blocks (sealed + active + tip.wal).
        for bn in 1u32..=210 {
            assert_eq!(
                store.get_ship_block(bn).unwrap(),
                Some(make_sparse_record(bn))
            );
        }
    }

    #[test]
    fn lru_chunk_cache_respects_entry_and_byte_bounds() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 8;
        cfg.stride = 0; // unsegmented
        cfg.chunk_cache_entries = 2; // tiny entry bound
        cfg.chunk_cache_bytes = 64 * 1024;
        cfg.sync_on_append = false;

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        for bn in 1u32..=40 {
            store
                .append_block(
                    bn,
                    fake_block_id(bn, 0x33),
                    &make_block_payload(bn, 0x33),
                    false,
                )
                .unwrap();
        }
        store.clear_all_caches();
        store.reset_read_metrics();

        // Touch chunks 0, 1, 2 (exceeding max_entries = 2 -> evicts chunk 0).
        let _ = store.get_raw_block_by_num(1).unwrap().unwrap(); // chunk 0 miss
        let _ = store.get_raw_block_by_num(9).unwrap().unwrap(); // chunk 1 miss
        let _ = store.get_raw_block_by_num(17).unwrap().unwrap(); // chunk 2 miss (evicts 0)
        // Chunk 2 & 1 should still hit; chunk 0 should miss again.
        let _ = store.get_raw_block_by_num(18).unwrap().unwrap(); // chunk 2 hit
        let _ = store.get_raw_block_by_num(10).unwrap().unwrap(); // chunk 1 hit
        let _ = store.get_raw_block_by_num(2).unwrap().unwrap(); // chunk 0 miss (was evicted!)

        let m = store.read_metrics();
        assert_eq!(m.chunk_cache_hits, 2);
        assert_eq!(m.chunk_cache_misses, 4);

        let cache = store.reader.chunk_cache.lock().unwrap();
        assert!(cache.entries.len() <= 2);
        assert!(cache.total_bytes <= 64 * 1024);
    }

    #[test]
    fn detached_pin_rejects_rewindable_ship_even_on_a_miss() {
        let tmp = TempDir::new().unwrap();
        let store = ZstdSegmentStore::open(tmp.path(), ZstdSegmentConfig::ship_default()).unwrap();
        assert!(matches!(
            store.pin_block(1),
            Err(ZstdSegmentError::InvalidConfig(_))
        ));
    }

    #[test]
    fn sealed_block_pins_share_cached_pair_until_eviction() {
        let tmp = TempDir::new().unwrap();
        let mut config = ZstdSegmentConfig::blocks_default();
        config.frame_blocks = 2;
        config.stride = 2;
        config.max_retained_files = Some(1);
        let mut store = ZstdSegmentStore::open(tmp.path(), config).unwrap();
        let append = |store: &mut ZstdSegmentStore, n: u32| {
            store
                .append_block(n, fake_block_id(n, 7), &[n as u8], false)
                .unwrap();
        };
        append(&mut store, 1);
        append(&mut store, 2);
        let first = store.pin_block(1).unwrap().unwrap();
        let PinnedSource::Chunk { data, index, .. } = &first.0 else {
            panic!("expected sealed pair");
        };
        let log = Arc::downgrade(data);
        let idx = Arc::downgrade(index);
        let second = store.pin_block(2).unwrap().unwrap();
        // One cached pair plus two pins on the very same handles.
        assert_eq!((log.strong_count(), idx.strong_count()), (3, 3));
        assert_eq!(second.id().unwrap(), fake_block_id(2, 7));
        append(&mut store, 3);
        append(&mut store, 4);
        assert!(store.pin_block(1).unwrap().is_none());
        assert_eq!((log.strong_count(), idx.strong_count()), (1, 1));
        assert_eq!(first.read(None).unwrap(), Some(vec![1]));
        assert_eq!((log.strong_count(), idx.strong_count()), (0, 0));
    }

    #[test]
    fn pinned_zstd_id_miss_skips_raw_and_matching_reads_share_the_chunk_cache() {
        let tmp = TempDir::new().unwrap();
        let mut config = ZstdSegmentConfig::blocks_default();
        config.frame_blocks = 2;
        let mut store = ZstdSegmentStore::open(tmp.path(), config).unwrap();
        for n in 1..=2 {
            store
                .append_block(n, fake_block_id(n, 7), &[n as u8], false)
                .unwrap();
        }
        store.clear_all_caches();
        store.reset_read_metrics();
        let pin = |n| store.pin_block(n).unwrap().unwrap();
        assert_eq!(pin(1).read(Some(fake_block_id(1, 8))).unwrap(), None);
        assert_eq!(store.read_metrics().raw_frames_decompressed, 0);
        assert_eq!(
            pin(1).read(Some(fake_block_id(1, 7))).unwrap(),
            Some(vec![1])
        );
        assert_eq!(pin(2).read(None).unwrap(), Some(vec![2]));
        let metrics = store.read_metrics();
        assert_eq!(metrics.meta_frames_decompressed, 1);
        assert_eq!(metrics.raw_frames_decompressed, 1);
    }

    #[test]
    fn fork_rewind_across_tip_chunk_and_sealed_stride_boundaries() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::ALL;
        cfg.frame_blocks = 16;
        cfg.stride = 32; // sealed segments at 32 and 64
        cfg.sync_on_append = false;

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        // Append blocks 1..=90 with lib = bn (so 1..=32 sealed, 33..=64 sealed,
        // 65..=80 active chunk 0, 81..=90 in tip.wal).
        for bn in 1u32..=90 {
            let rec = make_realistic_ship_record(bn, 0x01);
            let lib = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            store.append_ship_record(&rec, lib, false).unwrap();
        }
        assert_eq!(store.stats().sealed_segment_count, 2);
        assert_eq!(store.stats().active_chunk_count, 1);
        assert_eq!(store.stats().tip_block_count, 10);

        // Warm LRU cache with blocks from chunk [65..=80] and segment [33..=64] to verify
        // invalidation on rewind!
        let old_75 = store.get_ship_block(75).unwrap().unwrap();
        assert_eq!(old_75.block_id, fake_block_id(75, 0x01));

        // 1. Rewind inside `tip.wal` only (90 -> 85).
        assert_eq!(store.truncate_from(86).unwrap(), 5);
        assert_eq!(store.last_block_num(), Some(85));
        assert_eq!(store.stats().active_chunk_count, 1);
        assert_eq!(store.stats().tip_block_count, 5);
        assert_eq!(store.get_ship_block(86).unwrap(), None);
        assert_eq!(
            store.get_ship_block(85).unwrap(),
            Some(make_realistic_ship_record(85, 0x01))
        );

        // 2. Rewind across active chunk boundary (cut at 72 inside active chunk [65..=80]).
        //    Blocks [65..=71] must move crash-safely into `tip.wal`, active chunks -> 0.
        assert_eq!(store.truncate_from(72).unwrap(), 14);
        assert_eq!(store.last_block_num(), Some(71));
        assert_eq!(store.stats().active_chunk_count, 0);
        assert_eq!(store.stats().tip_block_count, 7);
        assert_eq!(store.get_ship_block(72).unwrap(), None);
        for bn in 65u32..=71 {
            assert_eq!(
                store.get_ship_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x01))
            );
        }

        // Write a new fork (salt 0x02) from 72..=85 using `replace_or_append_ship_record`.
        for bn in 72u32..=85 {
            let rec = make_realistic_ship_record(bn, 0x02);
            let lib = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            store
                .replace_or_append_ship_record(&rec, lib, false)
                .unwrap();
        }
        // Chunk [65..=80] re-sealed with mixed fork (65..=71 old salt 0x01, 72..=80 new salt 0x02)!
        assert_eq!(store.stats().active_chunk_count, 1);
        assert_eq!(store.stats().tip_block_count, 5);
        assert_eq!(
            store.get_ship_block(75).unwrap().unwrap().block_id,
            fake_block_id(75, 0x02),
            "stale LRU cache entry must be invalidated after rewind"
        );

        // 3. Rewind across a sealed stride boundary (cut at 45 inside sealed segment [33..=64]!).
        assert_eq!(store.truncate_from(45).unwrap(), 41);
        assert_eq!(store.last_block_num(), Some(44));
        assert_eq!(store.stats().sealed_segment_count, 1); // only [1..=32] remains sealed
        assert_eq!(store.stats().active_chunk_count, 0); // [33..=44] moved to tip.wal
        assert_eq!(store.stats().tip_block_count, 12);

        // Append new fork (salt 0x03) from 45..=70 across the stride boundary 64 again!
        for bn in 45u32..=70 {
            let rec = make_realistic_ship_record(bn, 0x03);
            let lib = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            store.append_ship_record(&rec, lib, false).unwrap();
        }
        store.sync_all().unwrap();
        drop(store);

        // Reopen and verify all 70 blocks match their exact fork histories!
        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.last_block_num(), Some(70));
        assert_eq!(reopened.stats().sealed_segment_count, 2);
        for bn in 1u32..=44 {
            assert_eq!(
                reopened.get_ship_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x01))
            );
        }
        for bn in 45u32..=70 {
            assert_eq!(
                reopened.get_ship_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x03))
            );
        }
    }

    #[test]
    fn crash_recovery_torn_tip_torn_active_missing_zidx_and_interrupted_ops() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::ALL;
        cfg.frame_blocks = 16;
        cfg.stride = 32;
        cfg.sync_on_append = false;

        // Build 1 sealed segment [1..=32], 1 active chunk [33..=48], and 6 tip blocks [49..=54].
        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=54 {
                let rec = make_realistic_ship_record(bn, 0x44);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store.append_ship_record(&rec, lib, false).unwrap();
            }
            store.sync_all().unwrap();
        }

        // Inject 3 simultaneous crash defects:
        // (a) Append 73 torn garbage bytes to `ship_tip.wal`.
        let tip_path = tmp.path().join("ship_tip.wal");
        {
            let mut f = OpenOptions::new().append(true).open(&tip_path).unwrap();
            f.write_all(&[0xDEu8; 73]).unwrap();
        }
        // (b) Append 51 torn partial-chunk bytes to `ship_active.zseg`.
        let active_data_path = tmp.path().join("ship_active.zseg");
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&active_data_path)
                .unwrap();
            f.write_all(&[0xABu8; 51]).unwrap();
        }
        // (c) Delete BOTH sealed `.zidx` AND active `.zidx` to force automatic rebuild!
        let sealed_zidx_path = tmp.path().join("retained").join("ship-1-32.zidx");
        let active_zidx_path = tmp.path().join("ship_active.zidx");
        fs::remove_file(&sealed_zidx_path).unwrap();
        fs::remove_file(&active_zidx_path).unwrap();

        // Reopen: must recover cleanly with zero block loss!
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        let st = store.stats();
        assert_eq!(st.truncated_tail_bytes, 73 + 51);
        assert_eq!(st.rebuilt_index_count, 2);
        assert_eq!(st.first_block_num, 1);
        assert_eq!(st.last_block_num, 54);
        assert!(sealed_zidx_path.exists());
        assert!(active_zidx_path.exists());

        for bn in 1u32..=54 {
            assert_eq!(
                store.get_ship_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x44))
            );
        }

        // Now simulate interrupted cross-chunk rewind: write `TIP_WAL_FLAG_REWIND` with
        // surviving blocks [33..=40] while `ship_active.zseg` still contains chunk [33..=48]!
        let surviving: Vec<StoredRecord> = (33u32..=40)
            .map(|bn| {
                let rec = make_realistic_ship_record(bn, 0x44);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                StoredRecord::from_ship(&rec, lib, StreamMask::ALL)
            })
            .collect();
        store
            .rewrite_tip_wal(&surviving, TIP_WAL_FLAG_REWIND, 41)
            .unwrap();
        drop(store);

        let recovered = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(recovered.last_block_num(), Some(40));
        assert_eq!(recovered.stats().active_chunk_count, 0);
        assert_eq!(recovered.stats().tip_block_count, 8);
        for bn in 1u32..=40 {
            assert_eq!(
                recovered.get_ship_block(bn).unwrap(),
                Some(make_realistic_ship_record(bn, 0x44))
            );
        }
        assert_eq!(recovered.get_ship_block(41).unwrap(), None);
    }

    #[test]
    fn retention_eviction_archival_effective_stride_and_dir_lock() {
        // Verify `effective_stride()` auto-clamping per #477 Section 4.
        let mut clamp_cfg = ZstdSegmentConfig::ship_default();
        clamp_cfg.stride = 1_000_000;
        clamp_cfg.frame_blocks = 64;
        clamp_cfg.retain_blocks = Some(1_000);
        assert_eq!(clamp_cfg.effective_stride(), 250); // min(1_000_000, max(1000/4, 64))
        clamp_cfg.retain_blocks = Some(100);
        assert_eq!(clamp_cfg.effective_stride(), 64); // clamped floor = frame_blocks

        // Test cold `archive_dir` archival on eviction + single-writer `.antelope.lock`.
        let tmp = TempDir::new().unwrap();
        let archive_dir = tmp.path().join("cold_archive");
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 8;
        cfg.stride = 16;
        cfg.max_retained_files = Some(2);
        cfg.archive_dir = Some(archive_dir.clone());
        cfg.sync_on_append = false;

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();

        // Second writable open MUST fail with `Locked`; read-only open MUST succeed!
        assert!(matches!(
            ZstdSegmentStore::open(tmp.path(), cfg.clone()),
            Err(ZstdSegmentError::Locked(_))
        ));
        let ro = ZstdSegmentStore::open_read_only(tmp.path(), cfg.clone()).unwrap();
        assert_eq!(ro.last_block_num(), None);
        drop(ro);

        // Append 64 blocks -> rotates 4 segments: [1..=16], [17..=32], [33..=48], [49..=64].
        // With `max_retained_files = Some(2)`, oldest 2 segments must move to `cold_archive`!
        for bn in 1u32..=64 {
            store
                .append_block(
                    bn,
                    fake_block_id(bn, 0x55),
                    &make_block_payload(bn, 0x55),
                    false,
                )
                .unwrap();
        }
        assert_eq!(store.stats().sealed_segment_count, 2);
        assert_eq!(store.first_block_num(), Some(33));
        assert_eq!(store.last_block_num(), Some(64));
        assert!(archive_dir.join("blocks-1-16.zblk").exists());
        assert!(archive_dir.join("blocks-1-16.zidx").exists());
        assert!(archive_dir.join("blocks-17-32.zblk").exists());
        assert!(archive_dir.join("blocks-17-32.zidx").exists());
        assert!(!tmp.path().join("blocks-1-16.zblk").exists());
        assert!(tmp.path().join("blocks-33-48.zblk").exists());
        assert!(tmp.path().join("blocks-49-64.zblk").exists());
    }

    #[test]
    fn decompression_bomb_and_corrupt_frame_defense() {
        // 1. Classic decompression bomb: 2 MiB of zeros compresses into a tiny Zstd frame.
        let huge_zeros = vec![0u8; 2 * 1024 * 1024];
        let bomb_frame = zstd_compress_frame(&huge_zeros, 3);
        assert!(
            bomb_frame.len() < 4096,
            "bomb frame should be tiny, got {} bytes",
            bomb_frame.len()
        );

        // Bounded decompression with 4 KiB cap must reject immediately without OOM.
        let err = zstd_decompress_frame_bounded(&bomb_frame, 4096, None).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::Corrupt(ref msg) if msg.contains("bomb")),
            "expected bomb error, got: {err:?}"
        );

        // 2. Exact length mismatch (too small and too large).
        let small = zstd_compress_frame(b"hello antelope zstd segment", 3);
        assert!(matches!(
            zstd_decompress_frame_bounded(&small, 1024, Some(10)),
            Err(ZstdSegmentError::Corrupt(_))
        ));
        assert!(matches!(
            zstd_decompress_frame_bounded(&small, 1024, Some(100)),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        // 3. Truncated Zstd frame.
        let truncated = &small[..small.len() - 5];
        assert!(matches!(
            zstd_decompress_frame_bounded(truncated, 1024, None),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        // 4. Trailing garbage bytes after valid Zstd frame.
        let mut trailing = small.clone();
        trailing.push(0xFF);
        assert!(matches!(
            zstd_decompress_frame_bounded(&trailing, 1024, None),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        // 5. Corrupted Zstd frame payload (bit flip inside content checksum / stream).
        let mut flipped_cksum = small.clone();
        let last_idx = flipped_cksum.len() - 1;
        flipped_cksum[last_idx] ^= 0x01;
        assert!(matches!(
            zstd_decompress_frame_bounded(&flipped_cksum, 1024, None),
            Err(ZstdSegmentError::Corrupt(_))
        ));

        // 6. On-disk corruption inside a sealed chunk: flipping a byte in `trace_zstd` must be
        //    caught BOTH by selective stream read (Zstd xxHash64 checksum) AND by chunk CRC-32!
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::SHIP_DEFAULT;
        cfg.frame_blocks = 8;
        cfg.stride = 8;
        cfg.sync_on_append = false;

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=8 {
                let rec = make_realistic_ship_record(bn, 0x77);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store.append_ship_record(&rec, lib, false).unwrap();
            }
        }

        // Flip the last byte of `trace_zstd` inside `retained/ship-1-8.zseg` (its xxHash64 checksum).
        let seg_path = tmp.path().join("retained").join("ship-1-8.zseg");
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&seg_path)
                .unwrap();
            let mut ch_buf = [0u8; ZSEG_CHUNK_HEADER_BYTES];
            f.seek(SeekFrom::Start(ZSEG_FILE_HEADER_BYTES as u64))
                .unwrap();
            f.read_exact(&mut ch_buf).unwrap();
            let ch = ChunkHeader::decode(&ch_buf, 8).unwrap();
            let flip_off =
                ch.trace_offset(ZSEG_FILE_HEADER_BYTES as u64) + u64::from(ch.trace_comp_len) - 1;
            let mut byte = [0u8; 1];
            f.seek(SeekFrom::Start(flip_off)).unwrap();
            f.read_exact(&mut byte).unwrap();
            byte[0] ^= 0xFF;
            f.seek(SeekFrom::Start(flip_off)).unwrap();
            f.write_all(&byte).unwrap();
            f.sync_all().unwrap();
        }

        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        // Chunk CRC-32 catches the tamper.
        assert!(matches!(
            store.verify_chunk_crc_at(1),
            Err(ZstdSegmentError::Corrupt(_))
        ));
        // Selective trace read catches the tamper via Zstd content checksum!
        assert!(matches!(
            store.get_ship_block_streams(1, StreamMask::TRACES),
            Err(ZstdSegmentError::Corrupt(_))
        ));
        // Uncorrupted delta stream in the same chunk STILL reads cleanly!
        assert!(
            store
                .get_ship_block_streams(1, StreamMask::DELTAS)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn o1_startup_latency_across_many_sealed_segments() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.stride = 4;
        cfg.sync_on_append = false;

        // Create 50 sealed segments (200 blocks total).
        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=200 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x88),
                        &make_block_payload(bn, 0x88),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.stats().sealed_segment_count, 50);
        }

        // Open and verify all 50 sealed segments in O(1) per segment.
        let t0 = Instant::now();
        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(reopened.stats().sealed_segment_count, 50);
        assert_eq!(reopened.first_block_num(), Some(1));
        assert_eq!(reopened.last_block_num(), Some(200));
        // Spot-check first and last segment reads.
        assert_eq!(
            reopened.get_raw_block_by_num(1).unwrap(),
            Some(make_block_payload(1, 0x88))
        );
        assert_eq!(
            reopened.get_raw_block_by_num(200).unwrap(),
            Some(make_block_payload(200, 0x88))
        );
        eprintln!(
            "[zstd_segment] O(1) startup across 50 sealed segments took {:.2} ms",
            elapsed.as_secs_f64() * 1000.0
        );
    }

    #[test]
    fn real_shape_compression_ratio_benchmark_64block_columnar_zstd_vs_raw_and_single_block_zlib() {
        const NUM_BLOCKS: u32 = 256; // 4 full 64-block columnar Zstd chunks
        let records: Vec<ShipBlockRecord> = (1..=NUM_BLOCKS)
            .map(|bn| make_realistic_ship_record(bn, 0xAB))
            .collect();

        // 1. Measure raw uncompressed size (SHiP streams: traces + deltas + finality_data, matching
        //    Spring L0 stored-zlib baseline without duplicate raw_block) and single-block zlib fast.
        let mut raw_ship_bytes: u64 = 0;
        let mut single_block_zlib_bytes: u64 = 0;
        let mut raw_blk_bytes: u64 = 0;
        let mut single_block_blk_zlib_bytes: u64 = 0;

        for rec in &records {
            let traces = rec.traces.as_deref().unwrap_or(&[]);
            let deltas = rec.deltas.as_deref().unwrap_or(&[]);
            let finality = rec.finality_data.as_deref().unwrap_or(&[]);
            let blk = rec.raw_block.as_deref().unwrap_or(&[]);

            raw_ship_bytes += (traces.len() + deltas.len() + finality.len()) as u64;
            raw_blk_bytes += blk.len() as u64;

            // Single-block zlib fast (matching v1 ship_store.rs + 128B hdr + 4B crc + 80B idx)
            let mut ship_concat = Vec::with_capacity(traces.len() + deltas.len() + finality.len());
            ship_concat.extend_from_slice(traces);
            ship_concat.extend_from_slice(deltas);
            ship_concat.extend_from_slice(finality);
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&ship_concat).unwrap();
            let comp = enc.finish().unwrap();
            single_block_zlib_bytes += (128 + comp.len() + 4 + 80) as u64;

            // Single-block zlib fast for blocks
            let mut enc_b = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc_b.write_all(blk).unwrap();
            let comp_b = enc_b.finish().unwrap();
            single_block_blk_zlib_bytes += (40 + comp_b.len() + 4 + 44) as u64;
        }

        // 2. Write all 256 blocks to `ANTSHPZ2` (64-block columnar Zstd, default SHIP_DEFAULT).
        let ship_tmp = TempDir::new().unwrap();
        let mut ship_cfg = ZstdSegmentConfig::ship_default();
        ship_cfg.frame_blocks = 64;
        ship_cfg.stride = NUM_BLOCKS;
        ship_cfg.sync_on_append = false;
        let mut ship_store = ZstdSegmentStore::open(ship_tmp.path(), ship_cfg).unwrap();
        for rec in &records {
            let lib = BlockPosition {
                block_num: rec.block_num,
                block_id: rec.block_id,
            };
            ship_store.append_ship_record(rec, lib, false).unwrap();
        }
        let ship_stats = ship_store.stats();
        assert_eq!(ship_stats.sealed_segment_count, 1);
        assert_eq!(ship_stats.tip_block_count, 0);
        let zstd_ship_bytes = ship_stats.sealed_bytes;

        // 3. Write all 256 blocks to `ANTBLKZ2` (64-block Zstd).
        let blk_tmp = TempDir::new().unwrap();
        let mut blk_cfg = ZstdSegmentConfig::blocks_default();
        blk_cfg.frame_blocks = 64;
        blk_cfg.stride = NUM_BLOCKS;
        blk_cfg.sync_on_append = false;
        let mut blk_store = ZstdSegmentStore::open(blk_tmp.path(), blk_cfg).unwrap();
        for rec in &records {
            blk_store
                .append_block(
                    rec.block_num,
                    rec.block_id,
                    rec.raw_block.as_deref().unwrap(),
                    false,
                )
                .unwrap();
        }
        let blk_stats = blk_store.stats();
        assert_eq!(blk_stats.sealed_segment_count, 1);
        let zstd_blk_bytes = blk_stats.sealed_bytes;

        let ship_vs_raw = (raw_ship_bytes as f64) / (zstd_ship_bytes as f64);
        let ship_vs_zlib = (single_block_zlib_bytes as f64) / (zstd_ship_bytes as f64);
        let blk_vs_raw = (raw_blk_bytes as f64) / (zstd_blk_bytes as f64);
        let blk_vs_zlib = (single_block_blk_zlib_bytes as f64) / (zstd_blk_bytes as f64);

        eprintln!(
            "[zstd_segment bench: {NUM_BLOCKS} realistic SHiP blocks (64-block columnar Zstd)]\n\
             SHiP streams (traces+deltas+finality):\n\
               Uncompressed / Spring L0 : {raw_ship_bytes} B\n\
               Single-block zlib fast   : {single_block_zlib_bytes} B ({:.2}x vs raw)\n\
               ANTSHPZ2 64-blk Zstd+idx : {zstd_ship_bytes} B ({ship_vs_raw:.2}x vs raw, {ship_vs_zlib:.2}x vs single-block zlib)\n\
             Blocks (signed_block):\n\
               Uncompressed             : {raw_blk_bytes} B\n\
               Single-block zlib fast   : {single_block_blk_zlib_bytes} B ({:.2}x vs raw)\n\
               ANTBLKZ2 64-blk Zstd+idx : {zstd_blk_bytes} B ({blk_vs_raw:.2}x vs raw, {blk_vs_zlib:.2}x vs single-block zlib)",
            (raw_ship_bytes as f64) / (single_block_zlib_bytes as f64),
            (raw_blk_bytes as f64) / (single_block_blk_zlib_bytes as f64),
        );

        // Prove substantial cross-block shrinkage over BOTH uncompressed AND single-block zlib!
        assert!(
            ship_vs_raw >= 5.0,
            "expected >= 5x SHiP shrinkage vs uncompressed, got {ship_vs_raw:.2}x"
        );
        assert!(
            ship_vs_zlib >= 1.5,
            "expected >= 1.5x SHiP shrinkage vs single-block zlib, got {ship_vs_zlib:.2}x"
        );
        assert!(
            blk_vs_raw >= 4.0,
            "expected >= 4x block shrinkage vs uncompressed, got {blk_vs_raw:.2}x"
        );
        assert!(
            blk_vs_zlib >= 1.5,
            "expected >= 1.5x block shrinkage vs single-block zlib, got {blk_vs_zlib:.2}x"
        );
    }

    #[test]
    fn interrupted_rotation_and_interrupted_flush_recovery() {
        // Case A: Crash right after writing sealed 32-byte footer to active segment BEFORE rename.
        {
            let tmp = TempDir::new().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 8;
            cfg.stride = 16;
            cfg.sync_on_append = false;

            {
                let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
                for bn in 1u32..=8 {
                    store
                        .append_block(
                            bn,
                            fake_block_id(bn, 0x61),
                            &make_block_payload(bn, 0x61),
                            false,
                        )
                        .unwrap();
                }
                assert_eq!(store.stats().active_chunk_count, 1);
                // Simulate crash right after appending sealed footer to `blocks_active.zblk`!
                let footer = SealedFooter {
                    total_chunks: 1,
                    last_bn: 8,
                    stream_mask: StreamMask::RAW_BLOCK,
                    embedded_idx_off: 0,
                };
                let f = store.active_data_file.as_mut().unwrap();
                f.seek(SeekFrom::End(0)).unwrap();
                f.write_all(&footer.encode()).unwrap();
                f.sync_all().unwrap();
            }

            let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            assert_eq!(reopened.stats().sealed_segment_count, 1);
            assert_eq!(reopened.stats().active_chunk_count, 0);
            assert!(tmp.path().join("blocks-1-8.zblk").exists());
            for bn in 1u32..=8 {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x61))
                );
            }
        }

        // Case B: Crash right after committing chunk [1..=8] BEFORE trimming `tip.wal` ([1..=11]).
        {
            let tmp = TempDir::new().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 8;
            cfg.stride = 64;
            cfg.sync_on_append = false;

            {
                let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
                for bn in 1u32..=11 {
                    store
                        .append_block(
                            bn,
                            fake_block_id(bn, 0x62),
                            &make_block_payload(bn, 0x62),
                            false,
                        )
                        .unwrap();
                }
                // Re-populate `tip.wal` with [1..=11] to simulate crash before tip trim.
                let full_tip: Vec<StoredRecord> = (1u32..=11)
                    .map(|bn| {
                        StoredRecord::from_block(
                            bn,
                            fake_block_id(bn, 0x62),
                            &make_block_payload(bn, 0x62),
                        )
                    })
                    .collect();
                store.rewrite_tip_wal(&full_tip, 0, 0).unwrap();
            }

            let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            assert_eq!(reopened.stats().active_chunk_count, 1);
            assert_eq!(reopened.stats().tip_block_count, 3); // deduplicated to [9..=11]!
            assert_eq!(reopened.first_block_num(), Some(1));
            assert_eq!(reopened.last_block_num(), Some(11));
            for bn in 1u32..=11 {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x62))
                );
            }
        }

        // Case C: Crash right after committing a stride-boundary partial chunk [9..=12] BEFORE
        //         appending sealed footer + rotating (`stride = 12`, `frame_blocks = 8`).
        {
            let tmp = TempDir::new().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 8;
            cfg.stride = 12;
            cfg.sync_on_append = false;

            {
                let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
                for bn in 1u32..=8 {
                    store
                        .append_block(
                            bn,
                            fake_block_id(bn, 0x63),
                            &make_block_payload(bn, 0x63),
                            false,
                        )
                        .unwrap();
                }
                let partial: Vec<StoredRecord> = (9u32..=12)
                    .map(|bn| {
                        StoredRecord::from_block(
                            bn,
                            fake_block_id(bn, 0x63),
                            &make_block_payload(bn, 0x63),
                        )
                    })
                    .collect();
                store.commit_chunk(&partial).unwrap();
            }

            let mut reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            assert_eq!(reopened.stats().sealed_segment_count, 1);
            assert_eq!(reopened.stats().active_chunk_count, 0);
            assert!(tmp.path().join("blocks-1-12.zblk").exists());
            // Subsequent appends start cleanly on a fresh active segment!
            reopened
                .append_block(
                    13,
                    fake_block_id(13, 0x63),
                    &make_block_payload(13, 0x63),
                    false,
                )
                .unwrap();
            for bn in 1u32..=13 {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x63))
                );
            }
        }
    }

    #[test]
    fn on_disk_chunk_decompression_bomb_rejected_without_oom() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::TRACES;
        cfg.frame_blocks = 4;
        cfg.stride = 4;
        cfg.max_decompressed_stream_bytes = 4096;
        cfg.sync_on_append = false;

        // Craft an on-disk sealed segment whose `trace_zstd` frame inflates to 2 MiB of zeros
        // while `meta_zstd` claims each block has 16 bytes (total 64 bytes), WITH valid chunk CRC!
        let records: Vec<StoredRecord> = (1u32..=4)
            .map(|bn| {
                let mut rec = make_realistic_ship_record(bn, 0x91);
                rec.raw_block = None;
                rec.deltas = None;
                rec.finality_data = None;
                rec.traces = Some(vec![0xAA; 16]);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                StoredRecord::from_ship(&rec, lib, StreamMask::TRACES)
            })
            .collect();

        // Build genuine `meta_zstd` for 4x16B traces, paired with a 2 MiB zero bomb as `trace_zstd`.
        let (orig_hdr, orig_chunk) = encode_chunk_frame(SegmentKind::Ship, &records, 3).unwrap();
        let meta_start = ZSEG_CHUNK_HEADER_BYTES;
        let meta_end = meta_start + (orig_hdr.meta_comp_len as usize);
        let meta_zstd = &orig_chunk[meta_start..meta_end];
        let bomb_trace_zstd = zstd_compress_frame(&vec![0u8; 2 * 1024 * 1024], 3);

        let bomb_hdr = ChunkHeader {
            first_bn: 1,
            block_count: 4,
            stream_mask: StreamMask::TRACES,
            meta_comp_len: meta_zstd.len() as u32,
            raw_comp_len: 0,
            trace_comp_len: bomb_trace_zstd.len() as u32,
            delta_comp_len: 0,
            finality_comp_len: 0,
        };
        let total_bytes = bomb_hdr.total_bytes().unwrap();
        let mut chunk_buf = Vec::with_capacity(total_bytes as usize);
        chunk_buf.extend_from_slice(&bomb_hdr.encode());
        chunk_buf.extend_from_slice(meta_zstd);
        chunk_buf.extend_from_slice(&bomb_trace_zstd);
        let chunk_crc = crc32_ieee(&chunk_buf);
        chunk_buf.extend_from_slice(&chunk_crc.to_le_bytes());
        chunk_buf.extend_from_slice(&total_bytes.to_le_bytes());

        let ret_dir = tmp.path().join("retained");
        fs::create_dir_all(&ret_dir).unwrap();
        let seg_path = ret_dir.join("ship-1-4.zseg");
        let zidx_path = ret_dir.join("ship-1-4.zidx");
        {
            let mut f = File::create(&seg_path).unwrap();
            let fhdr = FileHeader {
                kind: SegmentKind::Ship,
                flags: u32::from(StreamMask::TRACES.bits()) | ZSEG_FLAG_SEALED,
                first_block_num: 1,
                frame_blocks: 4,
                codec: ZSEG_CODEC_ZSTD,
            };
            let fftr = SealedFooter {
                total_chunks: 1,
                last_bn: 4,
                stream_mask: StreamMask::TRACES,
                embedded_idx_off: 0,
            };
            f.write_all(&fhdr.encode()).unwrap();
            f.write_all(&chunk_buf).unwrap();
            f.write_all(&fftr.encode()).unwrap();
            f.sync_all().unwrap();
        }
        {
            let mut zf = File::create(&zidx_path).unwrap();
            let zidx = ZidxEntry {
                chunk_offset: ZSEG_FILE_HEADER_BYTES as u64,
                chunk_total_bytes: total_bytes,
                block_count: 4,
                stream_mask: StreamMask::TRACES,
            };
            zf.write_all(&zidx.encode()).unwrap();
            zf.sync_all().unwrap();
        }

        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        // Chunk CRC is valid (maliciously crafted chunk!), yet reading traces MUST abort on bomb!
        assert!(store.verify_chunk_crc_at(1).unwrap());
        let err = store
            .get_ship_block_streams(1, StreamMask::TRACES)
            .unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::Corrupt(ref msg) if msg.contains("bomb")),
            "expected decompression bomb error, got: {err:?}"
        );
    }

    #[test]
    fn read_only_mode_level0_uncompressed_seal_active_and_retain_blocks_unlink() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::SHIP_DEFAULT; // store_raw_block = false!
        cfg.frame_blocks = 8;
        cfg.stride = 32;
        cfg.compression_level = 0; // RFC 8878 uncompressed Zstd frames
        cfg.retain_blocks = Some(24); // retain_blocks < stride => effective_stride = min(32, max(6, 8)) = 8
        cfg.sync_on_append = false;
        assert_eq!(cfg.effective_stride(), 8);

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=36 {
                let rec = make_realistic_ship_record(bn, 0xC1);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store.append_ship_record(&rec, lib, false).unwrap();
            }
            // Explicit seal of partial active tail [33..=36] (4 blocks).
            assert!(store.seal_active_segment().unwrap());
            assert!(!store.seal_active_segment().unwrap()); // empty now -> false

            // Visible window is [13..=36]; expired segment [1..=8] must be O(1) unlinked!
            assert_eq!(store.begin_block(), 13);
            assert_eq!(store.end_block(), 37);
            assert!(!tmp.path().join("retained").join("ship-1-8.zseg").exists());
            assert!(tmp.path().join("retained").join("ship-9-16.zseg").exists());
            assert!(tmp.path().join("retained").join("ship-33-36.zseg").exists());
            // `store_raw_block = false` must omit raw_block completely.
            let b35 = store.get_ship_block(35).unwrap().unwrap();
            assert_eq!(b35.raw_block, None);
            assert!(b35.traces.is_some());
            assert!(b35.deltas.is_some());
            assert!(b35.finality_data.is_some());
        }

        // Open strictly read-only and verify reads succeed while mutations fail with `ReadOnly`.
        let mut ro = ZstdSegmentStore::open_read_only(tmp.path(), cfg.clone()).unwrap();
        assert_eq!(ro.begin_block(), 13);
        assert_eq!(ro.end_block(), 37);
        assert_eq!(ro.get_ship_block(12).unwrap(), None); // outside retention window
        assert!(ro.get_ship_block(13).unwrap().is_some());
        assert!(ro.get_ship_block(36).unwrap().is_some());
        assert!(matches!(
            ro.truncate_from(30),
            Err(ZstdSegmentError::ReadOnly)
        ));
        assert!(matches!(
            ro.seal_active_segment(),
            Err(ZstdSegmentError::ReadOnly)
        ));
        assert!(matches!(
            ro.flush_irreversible(36),
            Err(ZstdSegmentError::ReadOnly)
        ));
        drop(ro);

        // Corrupt a sealed segment footer -> startup MUST fail fast with `Corrupt`!
        let bad_seg = tmp.path().join("retained").join("ship-33-36.zseg");
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&bad_seg)
                .unwrap();
            let len = f.metadata().unwrap().len();
            f.seek(SeekFrom::Start(len - 6)).unwrap();
            f.write_all(&[0x00, 0x00]).unwrap();
            f.sync_all().unwrap();
        }
        assert!(matches!(
            ZstdSegmentStore::open(tmp.path(), cfg),
            Err(ZstdSegmentError::Corrupt(_))
        ));
    }

    // -----------------------------------------------------------------------
    // PRR-055: chunk durability before tip.wal trim; quarantine of a gapped tip.wal
    // -----------------------------------------------------------------------

    const DURABLE_FLUSH_SEQUENCE: [&str; 5] = [
        "sync active data",
        "sync active zidx",
        "sync wal tmp",
        "rename wal",
        "sync dir",
    ];

    #[test]
    fn block_wal_handoff_recovers_committed_prefix_and_live_suffix() {
        for installed in [false, true] {
            let tmp = TempDir::new().unwrap();
            let cfg = ZstdSegmentConfig::blocks_default();
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for n in 1..=3 {
                store
                    .append_block(n, fake_block_id(n, 7), &[n as u8], true)
                    .unwrap();
            }
            let records = store.read_all_tip_records().unwrap();
            store.commit_chunk(&records[..2]).unwrap();
            let wal = store.tip_wal_path.clone();
            let previous = wal.with_extension("wal.previous");
            // Crash on either side of installing the replacement. The durable
            // chunk must not be committed twice or lose the unflushed #3.
            if installed {
                fs::copy(&wal, &previous).unwrap();
                store.rewrite_tip_wal(&records[2..], 0, 0).unwrap();
                store
                    .append_block(4, fake_block_id(4, 7), &[4], true)
                    .unwrap();
            }
            drop(store);
            if !installed {
                fs::rename(&wal, &previous).unwrap();
                let mut ro = cfg.clone();
                ro.read_only = true;
                assert!(ZstdSegmentStore::open(tmp.path(), ro).is_err());
                assert!(previous.exists());
            }
            let mut reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            assert!(!previous.exists());
            let last = if installed { 4 } else { 3 };
            assert_eq!(reopened.last_block_num(), Some(last));
            assert_eq!(reopened.stats().tip_block_count, u64::from(last - 2));
            for n in 1..=last {
                assert_eq!(
                    reopened.get_raw_block_by_num(n).unwrap(),
                    Some(vec![n as u8])
                );
            }
            reopened
                .append_block(last + 1, fake_block_id(last + 1, 7), &[9], true)
                .unwrap();
            assert_eq!(
                reopened.get_raw_block_by_num(last + 1).unwrap(),
                Some(vec![9])
            );
        }
    }

    #[test]
    fn failed_wal_handoff_restores_the_original_name() {
        let tmp = TempDir::new().unwrap();
        let wal = tmp.path().join("blocks_tip.wal");
        fs::write(&wal, b"live tail").unwrap();
        let error = replace_pinned_block_wal(&tmp.path().join("missing"), &wal).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(fs::read(&wal).unwrap(), b"live tail");
        assert!(!wal.with_extension("wal.previous").exists());
    }

    #[cfg(windows)]
    #[test]
    fn wal_handoff_keeps_installed_tail_when_previous_is_locked() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = TempDir::new().unwrap();
        let cfg = ZstdSegmentConfig::blocks_default();
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        store
            .append_block(1, fake_block_id(1, 7), &[1], true)
            .unwrap();
        let previous = store.tip_wal_path.with_extension("wal.previous");
        fs::copy(&store.tip_wal_path, &previous).unwrap();
        store
            .append_block(2, fake_block_id(2, 7), &[2], true)
            .unwrap();
        drop(store);
        let held = OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&previous)
            .unwrap();
        retire_previous_wal(&previous);
        let mut live = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        assert!(previous.exists());
        assert_eq!(live.get_raw_block_by_num(2).unwrap(), Some(vec![2]));
        live.append_block(3, fake_block_id(3, 7), &[3], true)
            .unwrap();
        drop(live);
        drop(held);
        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert!(!previous.exists());
        assert_eq!(reopened.get_raw_block_by_num(3).unwrap(), Some(vec![3]));
    }

    #[test]
    fn successive_wal_handoffs_do_not_wait_for_older_readers() {
        let tmp = TempDir::new().unwrap();
        let wal = tmp.path().join("blocks_tip.wal");
        fs::write(&wal, [0]).unwrap();
        let mut readers = Vec::new();
        for n in 1..=3u8 {
            readers.push(File::open(&wal).unwrap());
            let next = tmp.path().join(format!("new-{n}"));
            fs::write(&next, [n]).unwrap();
            replace_pinned_block_wal(&next, &wal).unwrap();
        }
        for (i, mut reader) in readers.into_iter().enumerate() {
            let mut byte = [0];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [i as u8]);
        }
        assert_eq!(fs::read(&wal).unwrap(), [3]);
    }

    #[cfg(windows)]
    #[test]
    fn denied_wal_move_requires_reopen_and_never_duplicates_the_chunk() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 2;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        store
            .append_block(1, fake_block_id(1, 7), &[1], true)
            .unwrap();
        // Unlike our own readers this external handle denies FILE_SHARE_DELETE.
        let deny_delete = OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&store.tip_wal_path)
            .unwrap();
        assert!(matches!(
            store.append_block(2, fake_block_id(2, 7), &[2], true),
            Err(ZstdSegmentError::Io(_))
        ));
        drop(deny_delete);
        assert!(
            store
                .append_block(3, fake_block_id(3, 7), &[3], true)
                .is_err()
        );
        drop(store);
        let mut reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.stats().active_chunk_count, 1);
        assert_eq!(reopened.stats().tip_block_count, 0);
        assert!(reopened.verify_chunk_crc_at(2).unwrap());
        reopened
            .append_block(3, fake_block_id(3, 7), &[3], true)
            .unwrap();
        for n in 1..=3 {
            assert_eq!(
                reopened.get_raw_block_by_num(n).unwrap(),
                Some(vec![n as u8])
            );
        }
    }

    #[test]
    fn prr055_chunk_and_zidx_are_durable_before_tip_wal_is_trimmed_without_sync() {
        // Blocks store.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.sync_on_append = false;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        for bn in 1u32..=3 {
            let payload = make_block_payload(bn, 0x55);
            store
                .append_block(bn, fake_block_id(bn, 0x55), &payload, false)
                .unwrap();
        }
        let _ = durability_trace::take();
        // Block 4 completes a chunk while the caller asked for no per-append sync.
        let payload = make_block_payload(4, 0x55);
        store
            .append_block(4, fake_block_id(4, 0x55), &payload, false)
            .unwrap();
        assert_eq!(durability_trace::take(), DURABLE_FLUSH_SEQUENCE);
        let st = store.stats();
        assert_eq!(st.active_chunk_count, 1);
        assert_eq!(st.tip_block_count, 0);
        drop(store);

        // SHiP store shares the same flush path.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.frame_blocks = 4;
        cfg.sync_on_append = false;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        for bn in 1u32..=3 {
            let rec = make_realistic_ship_record(bn, 0x55);
            let lib = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            store.append_ship_record(&rec, lib, false).unwrap();
        }
        let _ = durability_trace::take();
        let rec = make_realistic_ship_record(4, 0x55);
        let lib = BlockPosition {
            block_num: 4,
            block_id: rec.block_id,
        };
        store.append_ship_record(&rec, lib, false).unwrap();
        assert_eq!(durability_trace::take(), DURABLE_FLUSH_SEQUENCE);
        assert_eq!(store.stats().active_chunk_count, 1);
    }

    #[test]
    fn issue63_chunk_sync_modes_reduce_fsyncs_and_preserve_prr055_and_clean_reopen() {
        let total_blocks = 24u32;
        let frame_blocks = 4u32;

        // 1. `Strict`: every 4-block chunk triggers the full PRR-055 fsync sequence (6 chunks x 4 fsyncs = 24).
        let strict_fsyncs = {
            let tmp = TempDir::new().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = frame_blocks;
            cfg.sync_on_append = false;
            cfg.chunk_sync = ZstdChunkSyncMode::Strict;
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            let _ = durability_trace::take();
            for bn in 1..=total_blocks {
                let payload = make_block_payload(bn, 0x63);
                store
                    .append_block(bn, fake_block_id(bn, 0x63), &payload, false)
                    .unwrap();
            }
            let trace = durability_trace::take();
            assert_eq!(trace.len(), 6 * DURABLE_FLUSH_SEQUENCE.len());
            assert_eq!(store.stats().active_chunk_count, 6);
            assert_eq!(store.stats().tip_block_count, 0);
            store.fsync_count()
        };
        assert_eq!(strict_fsyncs, 24);

        // 2. `Batched` (`periodic`): zero fsyncs during appends, then ONE PRR-055 barrier for all 6 chunks!
        let batched_tmp = TempDir::new().unwrap();
        let batched_fsyncs = {
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = frame_blocks;
            cfg.sync_on_append = false;
            cfg.chunk_sync = ZstdChunkSyncMode::Batched;
            let mut store = ZstdSegmentStore::open(batched_tmp.path(), cfg).unwrap();
            let _ = durability_trace::take();
            for bn in 1..=total_blocks {
                let payload = make_block_payload(bn, 0x63);
                store
                    .append_block(bn, fake_block_id(bn, 0x63), &payload, false)
                    .unwrap();
            }
            assert_eq!(
                store.fsync_count(),
                0,
                "Batched mode must perform zero fsyncs during live appends below cap"
            );
            assert!(durability_trace::take().is_empty());
            assert_eq!(store.stats().active_chunk_count, 0);
            assert_eq!(store.stats().tip_block_count, u64::from(total_blocks));
            // All blocks are already readable from `tip.wal` before flushing.
            for bn in 1..=total_blocks {
                assert_eq!(
                    store.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x63))
                );
            }

            // Explicit periodic barrier seals all 6 chunks with ONE PRR-055 fsync sequence (4 fsyncs).
            let flushed = store.flush_irreversible(total_blocks).unwrap();
            assert_eq!(flushed, 6);
            assert_eq!(
                durability_trace::take(),
                DURABLE_FLUSH_SEQUENCE,
                "Batched flush must preserve exact PRR-055 ordering"
            );
            assert_eq!(store.stats().active_chunk_count, 6);
            assert_eq!(store.stats().tip_block_count, 0);
            store.fsync_count()
        };
        assert_eq!(batched_fsyncs, 4);
        assert!(batched_fsyncs < strict_fsyncs);
        // Clean reopen verifies every block survived.
        {
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = frame_blocks;
            let reopened = ZstdSegmentStore::open(batched_tmp.path(), cfg).unwrap();
            assert_eq!(reopened.last_block_num(), Some(total_blocks));
            for bn in 1..=total_blocks {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x63))
                );
            }
        }

        // 3. `None`: zero fsyncs across appends AND chunk seals, then clean `sync_all()` + reopen recovers all blocks.
        let none_tmp = TempDir::new().unwrap();
        {
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = frame_blocks;
            cfg.sync_on_append = false;
            cfg.chunk_sync = ZstdChunkSyncMode::None;
            let mut store = ZstdSegmentStore::open(none_tmp.path(), cfg).unwrap();
            let _ = durability_trace::take();
            for bn in 1..=total_blocks {
                let payload = make_block_payload(bn, 0x63);
                store
                    .append_block(bn, fake_block_id(bn, 0x63), &payload, false)
                    .unwrap();
            }
            assert_eq!(
                store.fsync_count(),
                0,
                "None mode must perform zero live fsyncs during appends and chunk seals"
            );
            let trace = durability_trace::take();
            assert_eq!(trace, vec!["rename wal"; 6]);
            assert_eq!(store.stats().active_chunk_count, 6);
            assert_eq!(store.stats().tip_block_count, 0);

            // Clean shutdown calls `sync_all()` (syncing active files + parent dir).
            store.sync_all().unwrap();
            assert!(store.fsync_count() > 0);
        }
        {
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = frame_blocks;
            let reopened = ZstdSegmentStore::open(none_tmp.path(), cfg).unwrap();
            assert_eq!(reopened.last_block_num(), Some(total_blocks));
            for bn in 1..=total_blocks {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x63))
                );
            }
        }

        // 4. `Batched` crossing a stride rotation boundary splits batches cleanly at the stride.
        let stride_tmp = TempDir::new().unwrap();
        {
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 4;
            cfg.stride = 8;
            cfg.sync_on_append = false;
            cfg.chunk_sync = ZstdChunkSyncMode::Batched;
            let mut store = ZstdSegmentStore::open(stride_tmp.path(), cfg).unwrap();
            for bn in 1..=16u32 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x64),
                        &make_block_payload(bn, 0x64),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.fsync_count(), 0);
            let flushed = store.flush_irreversible(16).unwrap();
            assert_eq!(flushed, 4);
            assert_eq!(store.stats().sealed_segment_count, 2);
            for bn in 1..=16u32 {
                assert_eq!(
                    store.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x64))
                );
            }
        }
    }

    #[test]
    fn issue63_batched_fsync_failure_poisons_store_and_preserves_tip_wal() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.sync_on_append = false;
        cfg.chunk_sync = ZstdChunkSyncMode::Batched;

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1..=10u32 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x71),
                        &make_block_payload(bn, 0x71),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.stats().active_chunk_count, 0);
            assert_eq!(store.stats().tip_block_count, 10);

            store.inject_next_batched_sync_failure();
            let err = store
                .flush_irreversible(10)
                .expect_err("batched sync failure must propagate");
            assert!(err.to_string().contains("injected batched chunk sync_data"));

            // Chunks were written to active files, but `tip.wal` MUST NOT have been trimmed.
            let chunks_after_fail = store.stats().active_chunk_count;
            assert_eq!(chunks_after_fail, 2);
            assert_eq!(store.stats().tip_block_count, 10);

            // Subsequent flush, sync_all, or append MUST fail closed without duplicates or WAL trim.
            assert!(
                store
                    .flush_irreversible(10)
                    .expect_err("poisoned flush must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert!(
                store
                    .sync_all()
                    .expect_err("poisoned sync_all must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert!(
                store
                    .append_block(
                        11,
                        fake_block_id(11, 0x71),
                        &make_block_payload(11, 0x71),
                        false
                    )
                    .expect_err("poisoned append must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert_eq!(store.stats().active_chunk_count, chunks_after_fail);
            assert_eq!(store.stats().tip_block_count, 10);
        }

        // Reopening reconciles the already-written chunks against the untrimmed `tip.wal`
        // with zero duplicates and zero lost blocks.
        {
            let reopened = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            assert_eq!(reopened.stats().active_chunk_count, 2);
            assert_eq!(reopened.stats().tip_block_count, 2);
            assert_eq!(reopened.last_block_num(), Some(10));
            for bn in 1..=10u32 {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x71))
                );
            }
        }

        // Case 2: Mid-batch commit failure on the SECOND chunk (after chunk #1 was already
        // committed to active files) MUST also poison the store, keep `tip.wal` untrimmed, and
        // prevent a subsequent flush/shutdown from re-appending chunk #1.
        let tmp_mid = TempDir::new().unwrap();
        {
            let mut store = ZstdSegmentStore::open(tmp_mid.path(), cfg.clone()).unwrap();
            for bn in 1..=10u32 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x72),
                        &make_block_payload(bn, 0x72),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.stats().active_chunk_count, 0);
            assert_eq!(store.stats().tip_block_count, 10);

            // Fail right before chunk #2 (index 1), after chunk #1 (blocks 1..=4) is committed.
            store.inject_batched_commit_failure_at(1);
            let err = store
                .flush_irreversible(10)
                .expect_err("mid-batch chunk #2 failure must propagate");
            assert!(err.to_string().contains("injected batched chunk commit"));

            // Chunk #1 was written, chunk #2 was not, and `tip.wal` MUST remain untrimmed.
            assert_eq!(store.stats().active_chunk_count, 1);
            assert_eq!(store.stats().tip_block_count, 10);

            // Subsequent flush, sync_all (shutdown path), or append MUST fail closed without
            // duplicating chunk #1 or trimming `tip.wal`.
            assert!(
                store
                    .flush_irreversible(10)
                    .expect_err("poisoned flush must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert!(
                store
                    .sync_all()
                    .expect_err("poisoned sync_all must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert!(
                store
                    .append_block(
                        11,
                        fake_block_id(11, 0x72),
                        &make_block_payload(11, 0x72),
                        false
                    )
                    .expect_err("poisoned append must fail closed")
                    .to_string()
                    .contains("poisoned")
            );
            assert_eq!(store.stats().active_chunk_count, 1);
            assert_eq!(store.stats().tip_block_count, 10);
        }

        // Reopening reconciles chunk #1 (blocks 1..=4) against `tip.wal` (blocks 5..=10),
        // with zero duplicate chunks and zero lost blocks.
        {
            let reopened = ZstdSegmentStore::open(tmp_mid.path(), cfg).unwrap();
            assert_eq!(reopened.stats().active_chunk_count, 1);
            assert_eq!(reopened.stats().tip_block_count, 6);
            assert_eq!(reopened.last_block_num(), Some(10));
            for bn in 1..=10u32 {
                assert_eq!(
                    reopened.get_raw_block_by_num(bn).unwrap(),
                    Some(make_block_payload(bn, 0x72))
                );
            }
        }
    }

    #[test]
    fn issue63_none_mode_still_fsyncs_sealed_segment_rotation() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.stride = 8;
        cfg.sync_on_append = false;
        cfg.chunk_sync = ZstdChunkSyncMode::None;

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            // First 4 blocks complete a non-rotating chunk: zero fsyncs in `None` mode.
            for bn in 1..=4u32 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x72),
                        &make_block_payload(bn, 0x72),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.stats().active_chunk_count, 1);
            assert_eq!(store.stats().sealed_segment_count, 0);
            assert_eq!(
                store.fsync_count(),
                0,
                "non-rotation chunk seals in None mode must do 0 fsyncs"
            );

            // Blocks 5..=8 cross the stride boundary (8): sealed segment MUST be fsynced before rename.
            for bn in 5..=8u32 {
                store
                    .append_block(
                        bn,
                        fake_block_id(bn, 0x72),
                        &make_block_payload(bn, 0x72),
                        false,
                    )
                    .unwrap();
            }
            assert_eq!(store.stats().sealed_segment_count, 1);
            assert!(
                store.fsync_count() > 0,
                "stride rotation must fsync sealed segment before rename even in None mode"
            );
        }

        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.stats().sealed_segment_count, 1);
        assert_eq!(reopened.last_block_num(), Some(8));
        for bn in 1..=8u32 {
            assert_eq!(
                reopened.get_raw_block_by_num(bn).unwrap(),
                Some(make_block_payload(bn, 0x72))
            );
        }
    }

    #[test]
    fn prr055_tip_wal_starting_past_committed_end_is_quarantined_not_fatal() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.sync_on_append = false;
        let append = |store: &mut ZstdSegmentStore, bn: u32| {
            let payload = make_block_payload(bn, 0x56);
            store
                .append_block(bn, fake_block_id(bn, 0x56), &payload, false)
                .unwrap();
        };

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=10 {
                append(&mut store, bn);
            }
            let st = store.stats();
            assert_eq!(st.active_chunk_count, 2);
            assert_eq!(st.tip_block_count, 2);
            store.sync_all().unwrap();
        }

        // Simulate the pre-fix power-loss outcome: the trimmed `tip.wal` (starting at block 9)
        // reached the disk, but chunk [5..=8] and its `.zidx` entry did not.
        let data_path = tmp.path().join("blocks_active.zblk");
        let zidx_path = tmp.path().join("blocks_active.zidx");
        let wal_path = tmp.path().join("blocks_tip.wal");
        let zidx = fs::read(&zidx_path).unwrap();
        assert_eq!(zidx.len(), 2 * ZIDX_ENTRY_BYTES);
        let second_chunk_offset = u64::from_le_bytes(zidx[16..24].try_into().unwrap());
        OpenOptions::new()
            .write(true)
            .open(&data_path)
            .unwrap()
            .set_len(second_chunk_offset)
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&zidx_path)
            .unwrap()
            .set_len(ZIDX_ENTRY_BYTES as u64)
            .unwrap();
        let wal_bytes = fs::read(&wal_path).unwrap();

        // Read-only opens never modify files, so they still fail closed with a precise hint.
        let mut ro_cfg = cfg.clone();
        ro_cfg.read_only = true;
        let err = ZstdSegmentStore::open(tmp.path(), ro_cfg).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::Corrupt(ref msg) if msg.contains("quarantine")),
            "unexpected read-only error: {err:?}"
        );
        assert_eq!(fs::read(&wal_path).unwrap(), wal_bytes);

        // A writable open moves the unusable WAL aside and resumes from committed block 4.
        let quarantine_path = tmp.path().join("blocks_tip.wal.quarantine");
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        assert_eq!(store.last_block_num(), Some(4));
        assert_eq!(store.quarantined_tip_wal(), Some(quarantine_path.as_path()));
        assert_eq!(fs::read(&quarantine_path).unwrap(), wal_bytes);
        for bn in 1u32..=4 {
            assert_eq!(
                store.get_raw_block_by_num(bn).unwrap(),
                Some(make_block_payload(bn, 0x56))
            );
        }
        assert_eq!(store.get_raw_block_by_num(9).unwrap(), None);

        // Appending continues from block 5 and survives a clean reopen.
        for bn in 5u32..=10 {
            append(&mut store, bn);
        }
        drop(store);
        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(store.quarantined_tip_wal(), None);
        assert_eq!(store.last_block_num(), Some(10));
        for bn in 1u32..=10 {
            assert_eq!(
                store.get_raw_block_by_num(bn).unwrap(),
                Some(make_block_payload(bn, 0x56))
            );
        }
        assert!(quarantine_path.exists());
    }

    // -----------------------------------------------------------------------
    // PRR-056: writer chunk size never exceeds the reader's decompression cap
    // -----------------------------------------------------------------------

    /// Highly compressible (mostly RLE) payload of exactly `len` bytes tagged with `bn`.
    fn large_payload(bn: u32, len: usize) -> Vec<u8> {
        let mut v = vec![(bn as u8) ^ 0x3C; len];
        v[..4].copy_from_slice(&bn.to_le_bytes());
        v[len - 4..].copy_from_slice(&bn.to_be_bytes());
        v
    }

    #[test]
    fn prr056_sixty_four_blocks_of_one_mib_plus_one_round_trip_and_reopen() {
        const LEN: usize = 1024 * 1024 + 1;
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.sync_on_append = false;
        assert_eq!(cfg.frame_blocks, 64);
        assert_eq!(
            cfg.max_decompressed_stream_bytes,
            MAX_ZSTD_BLOCK_PAYLOAD_BYTES
        );
        let id = |bn: u32| fake_block_id(bn, 0x57);

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=64 {
                store
                    .append_block(bn, id(bn), &large_payload(bn, LEN), false)
                    .unwrap();
            }
            // 64 x (1 MiB + 1) exceeds the 64 MiB stream cap: the chunk closes after 63 blocks
            // as its segment's final chunk, and block 64 waits in `tip.wal`.
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 1);
            assert_eq!(st.tip_block_count, 1);
            assert_eq!(st.last_block_num, 64);
            for bn in [1u32, 63, 64] {
                assert_eq!(store.get_block_id(bn).unwrap(), Some(id(bn)));
                assert_eq!(
                    store.get_raw_block_by_num(bn).unwrap(),
                    Some(large_payload(bn, LEN))
                );
            }
            assert!(store.seal_active_segment().unwrap());
            store.sync_all().unwrap();
        }

        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        let st = store.stats();
        assert_eq!(st.sealed_segment_count, 2);
        assert_eq!(st.first_block_num, 1);
        assert_eq!(st.last_block_num, 64);
        for bn in 1u32..=64 {
            assert_eq!(store.get_block_id(bn).unwrap(), Some(id(bn)));
        }
        for bn in [2u32, 32, 64] {
            assert!(store.verify_chunk_crc_at(bn).unwrap());
            assert_eq!(
                store.get_raw_block_by_num(bn).unwrap(),
                Some(large_payload(bn, LEN))
            );
        }
    }

    #[test]
    fn prr056_maximum_size_block_fits_a_chunk_by_itself_and_larger_is_rejected() {
        const MAX: usize = MAX_ZSTD_BLOCK_PAYLOAD_BYTES;
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.sync_on_append = false;
        let id = |bn: u32| fake_block_id(bn, 0x59);

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            store
                .append_block(1, id(1), &make_block_payload(1, 0x59), false)
                .unwrap();
            store
                .append_block(2, id(2), &large_payload(2, MAX), false)
                .unwrap();
            store
                .append_block(3, id(3), &make_block_payload(3, 0x59), false)
                .unwrap();
            // Both neighbours of the maximum-size block force an early chunk close.
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 2);
            assert_eq!(st.tip_block_count, 1);

            // One byte more can never be packed readably: rejected before touching `tip.wal`.
            let err = store
                .append_block(4, id(4), &vec![0u8; MAX + 1], false)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ZstdSegmentError::RecordTooLarge {
                        block_num: 4,
                        stream: "raw_block",
                        len,
                        limit,
                    } if len == MAX + 1 && limit == MAX
                ),
                "unexpected error: {err:?}"
            );
            assert_eq!(store.last_block_num(), Some(3));
            store.sync_all().unwrap();
        }

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(store.last_block_num(), Some(3));
        assert!(store.verify_chunk_crc_at(2).unwrap());
        assert_eq!(
            store.get_raw_block_by_num(2).unwrap(),
            Some(large_payload(2, MAX))
        );
        for bn in [1u32, 3] {
            assert_eq!(
                store.get_raw_block_by_num(bn).unwrap(),
                Some(make_block_payload(bn, 0x59))
            );
        }
        store
            .append_block(4, id(4), &make_block_payload(4, 0x59), false)
            .unwrap();
        assert_eq!(store.last_block_num(), Some(4));
    }

    /// Small store whose stream cap forces an early chunk split (and segment rotation) every
    /// 27 blocks of `SPLIT_PAYLOAD_LEN` bytes, well inside one stride.
    const SPLIT_PAYLOAD_LEN: usize = 600;

    fn early_split_blocks_config(stride: u32, max_retained_files: usize) -> ZstdSegmentConfig {
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.stride = stride;
        cfg.frame_blocks = 64;
        cfg.max_retained_files = Some(max_retained_files);
        cfg.max_decompressed_stream_bytes = 16 * 1024;
        cfg.sync_on_append = false;
        cfg.validate().unwrap();
        cfg
    }

    #[test]
    fn prr056_early_splits_do_not_shrink_count_based_retention() {
        const STRIDE: u32 = 256;
        const LAST: u32 = 3 * STRIDE + 100;
        let tmp = TempDir::new().unwrap();
        let cfg = early_split_blocks_config(STRIDE, 2);
        let id = |bn: u32| fake_block_id(bn, 0x5A);

        let check = |store: &ZstdSegmentStore| {
            let st = store.stats();
            // Early splits produce many short segments per stride...
            assert!(st.sealed_segment_count > 6, "{st:?}");
            // ...but retention still keeps two completed strides (257..=768) plus the open one.
            assert_eq!(store.first_block_num(), Some(STRIDE + 1));
            assert_eq!(store.last_block_num(), Some(LAST));
            assert_eq!(store.get_block_id(STRIDE).unwrap(), None);
            for bn in [
                STRIDE + 1,
                STRIDE + 60,
                2 * STRIDE,
                2 * STRIDE + 1,
                3 * STRIDE,
                LAST,
            ] {
                assert_eq!(store.get_block_id(bn).unwrap(), Some(id(bn)), "block {bn}");
                assert_eq!(
                    store.get_raw_block_by_num(bn).unwrap(),
                    Some(large_payload(bn, SPLIT_PAYLOAD_LEN)),
                    "block {bn}"
                );
            }
        };

        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            for bn in 1u32..=LAST {
                store
                    .append_block(bn, id(bn), &large_payload(bn, SPLIT_PAYLOAD_LEN), false)
                    .unwrap();
            }
            check(&store);
            store.sync_all().unwrap();
        }
        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        check(&store);
    }

    #[test]
    fn prr056_early_splits_never_trigger_count_eviction_without_a_stride() {
        const LAST: u32 = 300;
        let tmp = TempDir::new().unwrap();
        let cfg = early_split_blocks_config(0, 1);
        assert_eq!(cfg.effective_stride(), 0);
        let id = |bn: u32| fake_block_id(bn, 0x5B);

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        for bn in 1u32..=LAST {
            store
                .append_block(bn, id(bn), &large_payload(bn, SPLIT_PAYLOAD_LEN), false)
                .unwrap();
        }
        assert!(store.stats().sealed_segment_count > 2);
        assert_eq!(store.first_block_num(), Some(1));
        for bn in [1u32, 27, 28, 150, LAST] {
            assert_eq!(store.get_block_id(bn).unwrap(), Some(id(bn)), "block {bn}");
        }
    }

    #[test]
    fn prr056_ship_chunks_split_on_stream_cap_only_once_prefix_is_irreversible() {
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::TRACES;
        cfg.frame_blocks = 8;
        cfg.sync_on_append = false;
        // The cap must at least hold the metadata frame of a full chunk.
        cfg.max_decompressed_stream_bytes = 100;
        assert!(matches!(
            cfg.validate(),
            Err(ZstdSegmentError::InvalidConfig(_))
        ));
        cfg.max_decompressed_stream_bytes = 4096;
        cfg.validate().unwrap();

        let rec = |bn: u32| ShipBlockRecord {
            block_num: bn,
            block_id: fake_block_id(bn, 0x58),
            prev_block_id: (bn > 1).then(|| fake_block_id(bn - 1, 0x58)),
            raw_block: None,
            traces: Some(vec![bn as u8; 1000]),
            deltas: None,
            finality_data: None,
        };
        let lib_at = |bn: u32| BlockPosition {
            block_num: bn,
            block_id: fake_block_id(bn, 0x58),
        };

        let tmp = TempDir::new().unwrap();
        {
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
            // Only 4 x 1000 trace bytes fit the 4096-byte cap, but LIB = 2 keeps them reversible.
            for bn in 1u32..=6 {
                store
                    .append_ship_record(&rec(bn), lib_at(bn.min(2)), false)
                    .unwrap();
            }
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 0);
            assert_eq!(st.active_chunk_count, 0);
            assert_eq!(st.tip_block_count, 6);

            // LIB reaches 4: the 4-block prefix is sealed early as its segment's final chunk.
            store.append_ship_record(&rec(7), lib_at(4), false).unwrap();
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 1);
            assert_eq!(st.tip_block_count, 3);

            for bn in 8u32..=12 {
                store
                    .append_ship_record(&rec(bn), lib_at(bn), false)
                    .unwrap();
            }
            let st = store.stats();
            assert_eq!(st.sealed_segment_count, 2);
            assert_eq!(st.tip_block_count, 4);
            store.sync_all().unwrap();
        }

        let store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(store.last_block_num(), Some(12));
        for bn in 1u32..=12 {
            assert_eq!(store.get_ship_block(bn).unwrap(), Some(rec(bn)));
        }
        assert!(store.verify_chunk_crc_at(1).unwrap());
        assert!(store.verify_chunk_crc_at(5).unwrap());
    }

    #[test]
    fn bulk_store_rejects_non_contiguous_wal_nonempty_oversized_and_stride_crossing_chunks() {
        let record = |bn: u32| ShipBlockRecord {
            block_num: bn,
            block_id: fake_block_id(bn, 0xB1),
            prev_block_id: None,
            raw_block: Some(make_block_payload(bn, 0xB1)),
            traces: None,
            deltas: None,
            finality_data: None,
        };
        let chunk_of = |first: u32, count: u32| {
            let records: Vec<_> = (first..first + count).map(record).collect();
            ZstdSegmentStore::prepare_bulk_chunk(
                SegmentKind::Blocks,
                &records,
                first + count - 1,
                StreamMask::RAW_BLOCK,
                3,
                None,
            )
            .unwrap()
        };

        // 1. Non-contiguous chunk: store already holds blocks 1..=2, chunk starts at 4.
        let tmp = TempDir::new().unwrap();
        let mut store =
            ZstdSegmentStore::open(tmp.path(), ZstdSegmentConfig::blocks_default()).unwrap();
        store.commit_bulk_chunk(&chunk_of(1, 2)).unwrap();
        let gap = chunk_of(4, 2);
        let err = store.commit_bulk_chunk(&gap).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::NonContiguous { .. }),
            "{err}"
        );

        // 2. Non-empty tip.wal: commit refuses while a live append left an entry in WAL.
        let tmp = TempDir::new().unwrap();
        let mut store =
            ZstdSegmentStore::open(tmp.path(), ZstdSegmentConfig::blocks_default()).unwrap();
        store
            .append_block(
                1,
                fake_block_id(1, 0xB1),
                &make_block_payload(1, 0xB1),
                false,
            )
            .unwrap();
        let err = store.commit_bulk_chunk(&chunk_of(2, 1)).unwrap_err();
        assert!(matches!(err, ZstdSegmentError::InvalidConfig(_)), "{err}");

        // 3. frame_blocks cap and stride-boundary crossing.
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.stride = 8;
        cfg.sync_on_append = false;
        let tmp = TempDir::new().unwrap();
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        // frame_blocks=4: a 5-record chunk is rejected.
        let oversized = ZstdSegmentStore::prepare_bulk_chunk(
            SegmentKind::Blocks,
            &(1..=5).map(record).collect::<Vec<_>>(),
            5,
            StreamMask::RAW_BLOCK,
            3,
            None,
        )
        .unwrap();
        let err = store.commit_bulk_chunk(&oversized).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::BulkChunkRejected { .. }),
            "{err}"
        );
        // stride=8, frame_blocks=4: 5 blocks crossing the boundary if committed at block 6.
        let first = chunk_of(1, 4);
        store.commit_bulk_chunk(&first).unwrap();
        // Now active segment has 1..4; a 4-block chunk 5..8 hits stride 8 exactly (valid),
        // so craft a chunk crossing: first chunk 1..4 at stride 8; chunk 5..8 is fine. Use
        // stride=6 so block 5..8 crosses the stride boundary at 6.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.stride = 6;
        cfg.sync_on_append = false;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        store.commit_bulk_chunk(&chunk_of(1, 4)).unwrap();
        let crossing = chunk_of(5, 4);
        let err = store.commit_bulk_chunk(&crossing).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::BulkChunkRejected { .. }),
            "{err}"
        );

        // 4. prepare_bulk_chunk refuses a record above irreversible_up_to.
        let err = ZstdSegmentStore::prepare_bulk_chunk(
            SegmentKind::Blocks,
            &[record(5)],
            4,
            StreamMask::RAW_BLOCK,
            3,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::BulkChunkRejected { .. }),
            "{err}"
        );

        // 5. Store configured with a smaller max_decompressed_stream_bytes refuses chunks whose
        // metadata exceeds that limit even though the per-kind ceiling is larger.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.max_decompressed_stream_bytes = 1024;
        cfg.sync_on_append = false;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        let big_chunk = chunk_of(1, 2);
        let err = store.commit_bulk_chunk(&big_chunk).unwrap_err();
        assert!(
            matches!(err, ZstdSegmentError::BulkChunkRejected { .. }),
            "{err}"
        );

        // 6. finish_bulk_commit leaves an empty header-only tip.wal so a destination reopens
        // through the normal open with no recovery action.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 64;
        cfg.sync_on_append = false;
        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        store.commit_bulk_chunk(&chunk_of(1, 2)).unwrap();
        store.finish_bulk_commit(true).unwrap();
        store.sync_all().unwrap();
        drop(store);
        let wal = fs::read(tmp.path().join("blocks_tip.wal")).unwrap();
        assert_eq!(wal.len(), TIP_WAL_HEADER_BYTES);
        let reopened = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.last_block_num(), Some(2));
    }
}

#[cfg(test)]
mod prr057_tests {
    use super::*;
    use crate::tail_recovery::TORN_TAIL_BACKUP_INFIX;
    use tempfile::TempDir;

    const LEN: usize = 256 * 1024;

    fn id(bn: u32) -> Checksum256 {
        let mut bytes = [0x3C; 32];
        bytes[0..4].copy_from_slice(&bn.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    /// Incompressible payload so the active segment is as large as the raw data.
    fn payload(bn: u32) -> Vec<u8> {
        let mut x = 0xD1B5_4A32_D192_ED03u64 ^ u64::from(bn);
        (0..LEN)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x as u8) | 1
            })
            .collect()
    }

    fn cfg() -> ZstdSegmentConfig {
        let mut cfg = ZstdSegmentConfig::blocks_default();
        cfg.frame_blocks = 4;
        cfg.stride = 0;
        cfg.sync_on_append = false;
        cfg
    }

    fn backups(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().contains(TORN_TAIL_BACKUP_INFIX))
            .collect()
    }

    #[test]
    fn prr057_active_segment_torn_tail_is_backed_up_and_deep_corruption_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        {
            let mut store = ZstdSegmentStore::open(dir, cfg()).unwrap();
            for bn in 1..=32 {
                store.append_block(bn, id(bn), &payload(bn), false).unwrap();
            }
            store.sync_all().unwrap();
        }
        let data_path = dir.join("blocks_active.zblk");
        let zidx_path = dir.join("blocks_active.zidx");
        let clean_len = fs::metadata(&data_path).unwrap().len();
        assert!(clean_len > 6 * 1024 * 1024, "{clean_len}");

        // (1) Torn partial chunk at EOF: truncated after a backup, blocks intact.
        let torn = [0xABu8; 51];
        OpenOptions::new()
            .append(true)
            .open(&data_path)
            .unwrap()
            .write_all(&torn)
            .unwrap();
        {
            let store = ZstdSegmentStore::open(dir, cfg()).unwrap();
            assert_eq!(store.stats().truncated_tail_bytes, 51);
            assert_eq!(store.last_block_num(), Some(32));
        }
        assert_eq!(fs::metadata(&data_path).unwrap().len(), clean_len);
        let found = backups(dir);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(fs::read(&found[0]).unwrap(), torn);
        fs::remove_file(&found[0]).unwrap();

        // (2) Bit rot in an early chunk with `.zidx` lost: the rebuild scan stops there with
        // megabytes of valid chunks after it. Open must fail closed and leave the data alone.
        // Inside the second chunk (chunks hold four ~256 KiB blocks each).
        let rot_at = clean_len * 3 / 16;
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&data_path)
                .unwrap();
            let mut b = [0u8; 1];
            f.seek(SeekFrom::Start(rot_at)).unwrap();
            f.read_exact(&mut b).unwrap();
            f.seek(SeekFrom::Start(rot_at)).unwrap();
            f.write_all(&[b[0] ^ 0x55]).unwrap();
        }
        fs::remove_file(&zidx_path).unwrap();
        let corrupted = fs::read(&data_path).unwrap();
        let err = ZstdSegmentStore::open(dir, cfg()).expect_err("deep corruption fails closed");
        let msg = err.to_string();
        assert!(matches!(err, ZstdSegmentError::Corrupt(_)), "{msg}");
        assert!(msg.contains("blocks repair"), "{msg}");
        assert_eq!(
            fs::read(&data_path).unwrap(),
            corrupted,
            "segment untouched"
        );
        assert!(backups(dir).is_empty());

        // (3) Explicit repair mode truncates at the damaged chunk.
        let mut repair = cfg();
        repair.tail_recovery = TailRecoveryMode::Repair;
        let store = ZstdSegmentStore::open(dir, repair).expect("repair open");
        let last = store
            .last_block_num()
            .expect("blocks before the damage survive");
        assert!((4..32).contains(&last) && last.is_multiple_of(4), "{last}");
        assert_eq!(
            store.get_raw_block_by_num(last).unwrap(),
            Some(payload(last))
        );
    }

    /// Crafts a valid RFC 8878 raw-block Zstd frame with explicit Frame_Header_Descriptor,
    /// optional Window_Descriptor, and optional Frame_Content_Size (which may intentionally lie).
    fn craft_raw_zstd_frame(
        payload: &[u8],
        single_segment: bool,
        window_descriptor: Option<u8>,
        declared_fcs: Option<(u8, u64)>,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&ZSTD_FRAME_MAGIC);
        let fcs_flag = declared_fcs.map_or(0u8, |(flag, _)| flag);
        let fhd = (fcs_flag << 6) | (u8::from(single_segment) << 5);
        frame.push(fhd);
        if !single_segment {
            frame.push(
                window_descriptor.expect("window descriptor required when single_segment=false"),
            );
        }
        if let Some((flag, fcs)) = declared_fcs {
            match flag {
                0 => {
                    assert!(single_segment);
                    frame.push(fcs as u8);
                }
                1 => frame.extend_from_slice(&((fcs - 256) as u16).to_le_bytes()),
                2 => frame.extend_from_slice(&(fcs as u32).to_le_bytes()),
                3 => frame.extend_from_slice(&fcs.to_le_bytes()),
                _ => unreachable!(),
            }
        }
        // Single raw last block: Last_Block=1 (bit 0), Block_Type=0 (Raw, bits 1..2), Block_Size=(len << 3)
        let block_hdr: u32 = 1 | ((payload.len() as u32) << 3);
        frame.extend_from_slice(&block_hdr.to_le_bytes()[0..3]);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn zstd_backends_agree_on_valid_and_adversarial_corpus() {
        let decode_both = |frame: &[u8],
                           max_bytes: usize,
                           expected_len: Option<usize>|
         -> Vec<Result<Vec<u8>, String>> {
            let ruzstd_res = zstd_decompress_frame_bounded_ruzstd(frame, max_bytes, expected_len)
                .map_err(|e| e.to_string());
            #[cfg(feature = "libzstd")]
            {
                let libzstd_res =
                    zstd_decompress_frame_bounded_libzstd(frame, max_bytes, expected_len)
                        .map_err(|e| e.to_string());
                vec![ruzstd_res, libzstd_res]
            }
            #[cfg(not(feature = "libzstd"))]
            {
                vec![ruzstd_res]
            }
        };

        // 1. Valid corpus across edge sizes, entropy classes, and compression levels 0..=19.
        let random_64k: Vec<u8> = (0u32..65_536)
            .map(|i| ((i.wrapping_mul(2_654_435_761).wrapping_add(17)) >> 24) as u8)
            .collect();
        let structured_180k: Vec<u8> = (0u32..180_000)
            .map(|i| {
                if i % 37 == 0 {
                    (i & 0xFF) as u8
                } else {
                    b"antelope-ship-delta-"[(i % 20) as usize]
                }
            })
            .collect();
        let valid_inputs: Vec<&[u8]> = vec![
            b"",
            b"x",
            b"antelope-rust-zstd",
            &[0xABu8; 4096],
            &random_64k,
            &structured_180k,
        ];

        for input in &valid_inputs {
            for &level in &[0u8, 1, 3, 6, 9, 15, 19] {
                let mut ruzstd_frame = Vec::new();
                zstd_compress_frame_ruzstd_into(input, level, &mut ruzstd_frame);
                for res in decode_both(&ruzstd_frame, 512 * 1024, Some(input.len())) {
                    assert_eq!(res.expect("valid ruzstd frame must decode"), *input);
                }
                for res in decode_both(&ruzstd_frame, 512 * 1024, None) {
                    assert_eq!(
                        res.expect("valid ruzstd frame (no expected_len) must decode"),
                        *input
                    );
                }

                #[cfg(feature = "libzstd")]
                {
                    let mut libzstd_frame = Vec::new();
                    zstd_compress_frame_libzstd_into(input, level, &mut libzstd_frame);
                    for res in decode_both(&libzstd_frame, 512 * 1024, Some(input.len())) {
                        assert_eq!(
                            res.expect("valid libzstd frame must decode on both backends"),
                            *input
                        );
                    }
                    for res in decode_both(&libzstd_frame, 512 * 1024, None) {
                        assert_eq!(
                            res.expect("valid libzstd frame (no expected_len) must decode"),
                            *input
                        );
                    }
                }
            }
        }

        // 2. Shared adversarial corpus — EVERY backend MUST reject EVERY case without OOM.
        let sample = b"antelope-adversarial-parity-sample-payload-0123456789";
        let valid_frame = zstd_compress_frame(sample, 3);

        // 2a. Empty, short, bad magic, and Zstd skippable frame.
        let skippable_frame = [0x50, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00, 1, 2, 3, 4];
        for bad in [
            &[][..],
            &[0x28, 0xB5, 0x2F][..],
            &[0, 0, 0, 0, 0, 0][..],
            &skippable_frame[..],
        ] {
            for res in decode_both(bad, 4096, None) {
                assert!(
                    res.is_err(),
                    "expected rejection for malformed prefix len={}",
                    bad.len()
                );
            }
        }

        // 2b. Every truncation prefix 0..valid_frame.len().
        for cut in 0..valid_frame.len() {
            for res in decode_both(&valid_frame[..cut], 4096, None) {
                assert!(
                    res.is_err(),
                    "expected rejection for truncated frame cut={cut}"
                );
            }
        }

        // 2c. Trailing garbage byte and concatenated second valid frame.
        let mut trailing = valid_frame.clone();
        trailing.push(0x00);
        let mut concat = valid_frame.clone();
        concat.extend_from_slice(&valid_frame);
        for bad in [&trailing[..], &concat[..]] {
            for res in decode_both(bad, 4096, None) {
                assert!(
                    res.is_err(),
                    "expected rejection for trailing/concatenated frame"
                );
            }
        }

        // 2d. Corrupted trailing xxHash64 content checksum and corrupted compressed body.
        let mut bad_cksum = valid_frame.clone();
        *bad_cksum.last_mut().unwrap() ^= 0x01;
        for res in decode_both(&bad_cksum, 4096, None) {
            assert!(res.is_err(), "expected rejection for bad xxHash64 checksum");
        }
        let mut bad_body = valid_frame.clone();
        let mid = valid_frame.len() / 2;
        bad_body[mid] ^= 0x80;
        for res in decode_both(&bad_body, 4096, None) {
            assert!(res.is_err(), "expected rejection for corrupted frame body");
        }

        // 2e. Wrong expected_len (too small, too large, and exceeding max_bytes).
        for exp in [Some(sample.len() - 1), Some(sample.len() + 1), Some(5000)] {
            for res in decode_both(&valid_frame, 4096, exp) {
                assert!(res.is_err(), "expected rejection for expected_len={exp:?}");
            }
        }

        // 2f. Oversized decompression bombs under 4 KiB cap (exercises BOTH window-limit guard AND
        //     streaming `out.len() > cap` guard on both backends):
        //   - 2 MiB zeros encoded by default backend (single-segment window > 128 KiB under libzstd)
        //   - 2 MiB zeros encoded by ruzstd (multi-segment 128 KiB window -> hits streaming byte cap)
        //   - 64 KiB zeros encoded by default backend (64 KiB window <= 128 KiB -> hits streaming byte cap)
        let bomb_2m_default = zstd_compress_frame(&vec![0u8; 2 * 1024 * 1024], 3);
        let mut bomb_2m_ruzstd = Vec::new();
        zstd_compress_frame_ruzstd_into(&vec![0u8; 2 * 1024 * 1024], 3, &mut bomb_2m_ruzstd);
        let bomb_64k_streaming = zstd_compress_frame(&vec![0u8; 64 * 1024], 3);
        for (label, bomb) in [
            ("2m_default", &bomb_2m_default),
            ("2m_ruzstd", &bomb_2m_ruzstd),
            ("64k_streaming", &bomb_64k_streaming),
        ] {
            for res in decode_both(bomb, 4096, None) {
                let err = res.expect_err(&format!("bomb {label} must be rejected under 4 KiB cap"));
                assert!(
                    err.contains("bomb"),
                    "bomb {label} should report bomb rejection, got: {err}"
                );
            }
        }

        // 2g. Lying declared Frame_Content_Size (NEVER allocate from declared size!):
        //   - Multi-segment with 128 KiB window (wd = 7 << 3 = 0x38), 8-byte FCS = 100 GiB, actual 16 B.
        //   - Multi-segment with 128 KiB window, 4-byte FCS = 17 (actual 16 B).
        //   - Multi-segment with 128 KiB window, 4-byte FCS = 15 (actual 16 B).
        //   - Single-segment with 8-byte FCS = 100 GiB, actual 16 B.
        let tiny_payload = b"sixteen-bytes!!!";
        let lying_100gib_multi = craft_raw_zstd_frame(
            tiny_payload,
            false,
            Some(7 << 3),
            Some((3, 100u64 * 1024 * 1024 * 1024)),
        );
        let lying_plus1 = craft_raw_zstd_frame(tiny_payload, false, Some(7 << 3), Some((2, 17)));
        let lying_minus1 = craft_raw_zstd_frame(tiny_payload, false, Some(7 << 3), Some((2, 15)));
        let lying_100gib_single = craft_raw_zstd_frame(
            tiny_payload,
            true,
            None,
            Some((3, 100u64 * 1024 * 1024 * 1024)),
        );
        for (label, frame) in [
            ("lying_100gib_multi", &lying_100gib_multi),
            ("lying_plus1", &lying_plus1),
            ("lying_minus1", &lying_minus1),
            ("lying_100gib_single", &lying_100gib_single),
        ] {
            for res in decode_both(frame, 4096, None) {
                assert!(
                    res.is_err(),
                    "lying Frame_Content_Size ({label}) must fail closed"
                );
            }
        }

        // 2h. Oversized Window_Descriptor (1 MiB window = exponent 10 -> wd = 10 << 3) under 4 KiB cap (max_window = 128 KiB).
        let huge_window_frame = craft_raw_zstd_frame(tiny_payload, false, Some(10 << 3), None);
        for res in decode_both(&huge_window_frame, 4096, None) {
            assert!(res.is_err(), "oversized Window_Descriptor must fail closed");
        }
    }

    #[test]
    fn buffered_bulk_writes_flush_on_sync_rotation_read_and_reopen() {
        let make_id = |bn: u32, salt: u8| {
            let mut b = [salt; 32];
            b[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(b)
        };
        let make_rec = |bn: u32, salt: u8| ShipBlockRecord {
            block_num: bn,
            block_id: make_id(bn, salt),
            prev_block_id: (bn > 1).then(|| make_id(bn - 1, salt)),
            raw_block: None,
            traces: Some(vec![bn as u8; 256]),
            deltas: Some(vec![salt; 512]),
            finality_data: Some(vec![0xF0; 64]),
        };

        let tmp = TempDir::new().unwrap();
        let mut cfg = ZstdSegmentConfig::ship_default();
        cfg.enabled_streams = StreamMask::SHIP_DEFAULT;
        cfg.frame_blocks = 8;
        cfg.stride = 24;
        cfg.sync_on_append = false;
        cfg.chunk_sync = ZstdChunkSyncMode::None;

        let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
        // Commit 1 small chunk (< 4 MiB buffer threshold): stays buffered until sync/read/rotate.
        let recs1: Vec<_> = (1u32..=8).map(|bn| make_rec(bn, 0x51)).collect();
        let chunk1 = ZstdSegmentStore::prepare_bulk_chunk(
            SegmentKind::Ship,
            &recs1,
            8,
            StreamMask::SHIP_DEFAULT,
            3,
            None,
        )
        .unwrap();
        assert!(!store.commit_bulk_chunk(&chunk1).unwrap());
        assert!(
            store.has_buffered_bulk_writes.load(Ordering::Acquire),
            "small chunk should be buffered before flush"
        );

        // sync_all MUST flush buffers to disk BEFORE fsync so on-disk sizes match watermark exactly.
        store.sync_all().unwrap();
        assert!(!store.has_buffered_bulk_writes.load(Ordering::Acquire));
        let wm = store.watermark_snapshot();
        assert_eq!(
            fs::metadata(&store.active_data_path).unwrap().len(),
            wm.active_zseg_bytes
        );
        assert_eq!(
            fs::metadata(&store.active_zidx_path).unwrap().len(),
            wm.active_zidx_bytes
        );

        // Commit chunk 2 (buffered) and read immediately from the active segment: read MUST flush first!
        let recs2: Vec<_> = (9u32..=16).map(|bn| make_rec(bn, 0x51)).collect();
        let chunk2 = ZstdSegmentStore::prepare_bulk_chunk(
            SegmentKind::Ship,
            &recs2,
            16,
            StreamMask::SHIP_DEFAULT,
            3,
            None,
        )
        .unwrap();
        assert!(!store.commit_bulk_chunk(&chunk2).unwrap());
        assert!(store.has_buffered_bulk_writes.load(Ordering::Acquire));
        assert_eq!(
            store.get_ship_block(12).unwrap().unwrap().block_id,
            make_id(12, 0x51)
        );
        assert!(!store.has_buffered_bulk_writes.load(Ordering::Acquire));

        // Commit chunk 3 hitting stride boundary 24: rotation MUST flush before sealing & renaming!
        let recs3: Vec<_> = (17u32..=24).map(|bn| make_rec(bn, 0x51)).collect();
        let chunk3 = ZstdSegmentStore::prepare_bulk_chunk(
            SegmentKind::Ship,
            &recs3,
            24,
            StreamMask::SHIP_DEFAULT,
            3,
            None,
        )
        .unwrap();
        assert!(store.commit_bulk_chunk(&chunk3).unwrap());
        assert!(!store.has_buffered_bulk_writes.load(Ordering::Acquire));
        store.finish_bulk_commit(true).unwrap();
        store.sync_all().unwrap();
        drop(store);

        let reopened = ZstdSegmentStore::open_read_only(tmp.path(), cfg).unwrap();
        assert_eq!(reopened.first_block_num(), Some(1));
        assert_eq!(reopened.last_block_num(), Some(24));
        for bn in 1u32..=24 {
            assert_eq!(
                reopened.get_ship_block(bn).unwrap().unwrap().block_id,
                make_id(bn, 0x51)
            );
        }
    }

    #[test]
    fn page_cache_advice_fires_only_for_sealed_segments_past_recency_window() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        let make_block_id = |bn: u32, salt: u8| -> Checksum256 {
            let mut b = [salt; 32];
            b[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(b)
        };
        let make_payload = |bn: u32, salt: u8| -> Vec<u8> {
            let mut buf = vec![salt; 256];
            buf[0..4].copy_from_slice(&bn.to_le_bytes());
            buf
        };
        let make_ship_rec = |bn: u32, salt: u8| -> ShipBlockRecord {
            let incompressible = |tag: u64| -> Vec<u8> {
                let mut x = 0x2545_F491_4F6C_DD1Du64 ^ (u64::from(bn) << 8) ^ tag ^ u64::from(salt);
                let mut buf = Vec::with_capacity(4 * 1024);
                for _ in 0..(4 * 1024) {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    buf.push(x as u8);
                }
                buf[0..4].copy_from_slice(&bn.to_le_bytes());
                buf
            };
            ShipBlockRecord {
                block_num: bn,
                block_id: make_block_id(bn, salt),
                prev_block_id: (bn > 1).then(|| make_block_id(bn - 1, salt)),
                raw_block: Some(incompressible(1)),
                traces: Some(incompressible(2)),
                deltas: Some(incompressible(3)),
                finality_data: Some(incompressible(4)),
            }
        };

        let assert_no_wal_or_index = |log: &[crate::page_cache::RecordedAdvice], dir: &Path| {
            #[cfg(unix)]
            let wal_id = file_identity_of_path(&dir.join("blocks_tip.wal"))
                .or_else(|| file_identity_of_path(&dir.join("ship_tip.wal")));
            #[cfg(unix)]
            let zidx_id = file_identity_of_path(&dir.join("blocks_active.zidx"))
                .or_else(|| file_identity_of_path(&dir.join("ship_active.zidx")));
            #[cfg(not(unix))]
            let _ = dir;
            for entry in log {
                let name = entry
                    .path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                assert!(
                    !name.ends_with("_tip.wal") && !name.ends_with(".zidx"),
                    "WAL or index file must never be advised: {name}"
                );
                #[cfg(unix)]
                {
                    if let Some(wid) = wal_id {
                        assert_ne!(entry.file_id, Some(wid), "WAL handle must never be advised");
                    }
                    if let Some(zid) = zidx_id {
                        assert_ne!(
                            entry.file_id,
                            Some(zid),
                            "index handle must never be advised"
                        );
                    }
                }
            }
        };

        // 0. Default config is disabled (`evict_sealed_page_cache = false`): zero advice calls.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            assert!(!cfg.page_cache.evict_sealed_page_cache);
            cfg.frame_blocks = 2;
            cfg.stride = 4;
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();

            reset_advice_log_for_test();
            for bn in 1u32..=16 {
                let id = make_block_id(bn, 0xC3);
                store
                    .append_block(bn, id, &make_payload(bn, 0xC3), true)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
            }
            assert!(take_advice_log_for_test().is_empty());
        }

        // 1. N = 0 (immediate) with small segment (< tail window): advises data file only
        //    immediately after durable sync on seal, strictly after sync_epoch advances.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 2;
            cfg.stride = 4;
            cfg.page_cache = SealedPageCachePolicy::immediate();
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();

            reset_advice_log_for_test();
            for bn in 1u32..=3 {
                let id = make_block_id(bn, 0xA1);
                store
                    .append_block(bn, id, &make_payload(bn, 0xA1), true)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
            }
            assert!(take_advice_log_for_test().is_empty());

            let active_path = tmp.path().join("blocks_active.zblk");
            let syncs_before = durable_sync_count_for_path_for_test(&active_path);
            let id4 = make_block_id(4, 0xA1);
            store
                .append_block(4, id4, &make_payload(4, 0xA1), true)
                .unwrap();
            store.flush_irreversible(4).unwrap();
            let log = take_advice_log_for_test();
            assert_no_wal_or_index(&log, tmp.path());
            assert_eq!(log.len(), 1, "only data file advised (tiny .zidx skipped)");
            let sealed_path = tmp.path().join("blocks-1-4.zblk");
            assert_eq!(log[0].file_id, file_identity_of_path(&sealed_path));
            assert_eq!(log[0].offset, 0);
            assert_eq!(log[0].len, 0);
            assert!(
                log[0].file_sync_count > syncs_before,
                "advice must execute strictly after durable sync of this exact data file"
            );
        }

        // 2. Active synced-prefix incremental range advice + tail window + bounded rotation suffix
        //    + strict post-sync ordering (ZstdChunkSyncMode::None emits zero advice until sync_all).
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 2;
            cfg.stride = 16;
            cfg.compression_level = 1;
            cfg.chunk_sync = ZstdChunkSyncMode::None;
            cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(0, 8 * 1024);
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();

            // Incompressible pseudo-random payload so each 2-block zstd frame stays ~10 KiB.
            let large_payload = |bn: u32| -> Vec<u8> {
                let mut x = 0x2545_F491_4F6C_DD1Du64 ^ u64::from(bn);
                let mut buf = Vec::with_capacity(5 * 1024);
                for _ in 0..(5 * 1024) {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    buf.push(x as u8);
                }
                buf[0..4].copy_from_slice(&bn.to_le_bytes());
                buf
            };

            // In `ZstdChunkSyncMode::None`, flushing 4 chunks (~40 KiB) performs zero durable syncs,
            // so ZERO advice may fire before `sync_all()`.
            let active_path = tmp.path().join("blocks_active.zblk");
            reset_advice_log_for_test();
            let syncs_before_unsynced = durable_sync_count_for_path_for_test(&active_path);
            for bn in 1u32..=8 {
                store
                    .append_block(bn, make_block_id(bn, 0xD4), &large_payload(bn), false)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
            }
            assert_eq!(
                durable_sync_count_for_path_for_test(&active_path),
                syncs_before_unsynced
            );
            assert!(
                take_advice_log_for_test().is_empty(),
                "unsynced active chunks must never be advised"
            );

            // Explicit durable `sync_all()` advances THIS file's sync count and advises
            // [4096 .. target_end), keeping page 0 header [0..4096) and trailing 8 KiB tail warm.
            let active_id = file_identity_of_path(&active_path);
            store.sync_all().unwrap();
            let sync1_log = take_advice_log_for_test();
            assert_no_wal_or_index(&sync1_log, tmp.path());
            assert_eq!(sync1_log.len(), 1);
            assert_eq!(sync1_log[0].file_id, active_id);
            assert_eq!(sync1_log[0].offset, PAGE_CACHE_ALIGN_BYTES);
            assert!(sync1_log[0].len >= PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(sync1_log[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
            assert_eq!(sync1_log[0].file_sync_count, syncs_before_unsynced + 1);
            let first_advised_end = sync1_log[0].offset + sync1_log[0].len;
            assert!(
                first_advised_end <= store.active_zseg_bytes.saturating_sub(8 * 1024),
                "tail window must stay warm"
            );

            // Grow active segment further and sync_all() again -> strictly contiguous next slice!
            let syncs_before_sync2 = durable_sync_count_for_path_for_test(&active_path);
            for bn in 9u32..=14 {
                store
                    .append_block(bn, make_block_id(bn, 0xD4), &large_payload(bn), false)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
            }
            assert!(take_advice_log_for_test().is_empty());
            store.sync_all().unwrap();
            let sync2_log = take_advice_log_for_test();
            assert_eq!(sync2_log.len(), 1);
            assert_eq!(sync2_log[0].file_id, active_id);
            assert_eq!(sync2_log[0].offset, first_advised_end);
            assert!(sync2_log[0].len >= PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(sync2_log[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
            assert_eq!(sync2_log[0].file_sync_count, syncs_before_sync2 + 1);
            let second_advised_end = sync2_log[0].offset + sync2_log[0].len;
            assert!(
                second_advised_end <= store.active_zseg_bytes.saturating_sub(8 * 1024),
                "second active-prefix slice must preserve trailing tail window"
            );

            // Blocks 15..=16 hit stride=16 and rotate: rotation must advise ONLY header [0, 4096)
            // and remaining unadvised suffix [second_advised_end, EOF) — never the whole prefix!
            let syncs_before_rot = durable_sync_count_for_path_for_test(&active_path);
            for bn in 15u32..=16 {
                store
                    .append_block(bn, make_block_id(bn, 0xD4), &large_payload(bn), false)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
            }
            let rot_log = take_advice_log_for_test();
            assert_no_wal_or_index(&rot_log, tmp.path());
            assert_eq!(rot_log.len(), 2);
            assert_eq!(rot_log[0].offset, 0);
            assert_eq!(rot_log[0].len, PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(rot_log[0].file_sync_count, syncs_before_rot + 1);
            assert_eq!(rot_log[1].offset, second_advised_end);
            assert_eq!(rot_log[1].len, 0);
            assert_eq!(rot_log[1].file_sync_count, syncs_before_rot + 1);
        }

        // 3. N = 2 (recency window): holds 2 newest sealed segments warm (SHiP),
        //    advises segment 1's bounded range when segment 3 seals after reopen (never whole-file
        //    `(0, 0)`), and excludes unrotated segments.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::ship_default();
            cfg.frame_blocks = 2;
            cfg.stride = 4;
            cfg.compression_level = 1;
            cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(2, 8 * 1024);

            let append_ship_irrev = |store: &mut ZstdSegmentStore, bn: u32| {
                let rec = make_ship_rec(bn, 0xB2);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store.append_ship_record(&rec, lib, true).unwrap();
                store.flush_irreversible(bn).unwrap();
            };

            let seg1_path = tmp.path().join("retained").join("ship-1-4.zseg");
            let seg2_path = tmp.path().join("retained").join("ship-5-8.zseg");
            {
                let mut store = ZstdSegmentStore::open(tmp.path(), cfg.clone()).unwrap();
                reset_advice_log_for_test();
                for bn in 1u32..=8 {
                    append_ship_irrev(&mut store, bn);
                }
                let pre_reopen = take_advice_log_for_test();
                assert_no_wal_or_index(&pre_reopen, tmp.path());
                assert!(
                    pre_reopen
                        .iter()
                        .all(|e| e.path.as_deref() != Some(seg1_path.as_path())
                            && e.path.as_deref() != Some(seg2_path.as_path())),
                    "in-window sealed segments 1 and 2 must remain warm"
                );
            }

            // Reopen: seeding existing sealed segments on open must issue ZERO advice and
            // reconstruct bounded `RemainingSealRange` from each segment's file length.
            reset_advice_log_for_test();
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();
            assert!(
                take_advice_log_for_test().is_empty(),
                "reopening store must not advise existing segments"
            );

            // Seal segment 3 (9..=12): segment 1 (1..=4) ages out and must advise ONLY its bounded
            // range (`[0, 4096)` header + `[suffix_offset, EOF)`), NOT whole-file `(0, 0)`.
            let seg1_id = file_identity_of_path(&seg1_path);
            let seg1_len = fs::metadata(&seg1_path).unwrap().len();
            let expected_seg1_range =
                crate::page_cache::RemainingSealRange::bounded_for_existing_file(
                    seg1_len,
                    ZSEG_FILE_HEADER_BYTES as u64,
                    8 * 1024,
                );
            assert!(
                expected_seg1_range.suffix_offset > expected_seg1_range.protected_prefix,
                "fixture segment 1 ({seg1_len} B) must exceed header + 8 KiB tail"
            );
            for bn in 9u32..=12 {
                append_ship_irrev(&mut store, bn);
            }
            let log3 = take_advice_log_for_test();
            assert_no_wal_or_index(&log3, tmp.path());
            let seg1_entries: Vec<_> = log3
                .iter()
                .filter(|e| e.file_id == seg1_id && e.path.as_deref() == Some(seg1_path.as_path()))
                .collect();
            assert_eq!(
                seg1_entries.len(),
                2,
                "post-reopen eviction of segment 1 must advise bounded header + suffix"
            );
            assert_eq!(seg1_entries[0].offset, 0);
            assert_eq!(seg1_entries[0].len, PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(seg1_entries[1].offset, expected_seg1_range.suffix_offset);
            assert_eq!(seg1_entries[1].len, 0);

            // Seal segment 4 (13..=16): segment 2 (5..=8) ages out with its bounded range.
            let seg2_id = file_identity_of_path(&seg2_path);
            let seg2_len = fs::metadata(&seg2_path).unwrap().len();
            let expected_seg2_range =
                crate::page_cache::RemainingSealRange::bounded_for_existing_file(
                    seg2_len,
                    ZSEG_FILE_HEADER_BYTES as u64,
                    8 * 1024,
                );
            for bn in 13u32..=16 {
                append_ship_irrev(&mut store, bn);
            }
            let log4 = take_advice_log_for_test();
            assert_no_wal_or_index(&log4, tmp.path());
            let seg2_entries: Vec<_> = log4
                .iter()
                .filter(|e| e.file_id == seg2_id && e.path.as_deref() == Some(seg2_path.as_path()))
                .collect();
            assert_eq!(seg2_entries.len(), 2);
            assert_eq!(seg2_entries[0].offset, 0);
            assert_eq!(seg2_entries[0].len, PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(seg2_entries[1].offset, expected_seg2_range.suffix_offset);
            assert_eq!(seg2_entries[1].len, 0);

            // Fork rewind across segment 4 (unrotates seg 4 back to active) must never advise seg 4.
            store.truncate_from(14).unwrap();
            assert!(take_advice_log_for_test().is_empty());
        }
    }

    #[test]
    fn live_append_strict_and_batched_advise_synced_active_prefix_per_file_sync() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        let make_block_id = |bn: u32, salt: u8| -> Checksum256 {
            let mut b = [salt; 32];
            b[0..4].copy_from_slice(&bn.to_be_bytes());
            b[4..8].copy_from_slice(&bn.to_le_bytes());
            Checksum256(b)
        };
        let incompressible = |bn: u32, salt: u64| -> Vec<u8> {
            let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ (u64::from(bn) << 16) ^ salt;
            let mut buf = Vec::with_capacity(5 * 1024);
            for _ in 0..(5 * 1024) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(x as u8);
            }
            buf[0..4].copy_from_slice(&bn.to_le_bytes());
            buf
        };

        const TAIL: u64 = 8 * 1024;

        // 1. Live `ZstdChunkSyncMode::Strict` per-chunk commit path.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 2;
            cfg.stride = 32;
            cfg.compression_level = 1;
            cfg.chunk_sync = ZstdChunkSyncMode::Strict;
            cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(2, TAIL);
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();

            let active_path = tmp.path().join("blocks_active.zblk");
            let active_id = file_identity_of_path(&active_path);
            let mut expected_offset = PAGE_CACHE_ALIGN_BYTES;
            let mut advice_events = 0usize;

            reset_advice_log_for_test();
            for bn in 1u32..=12 {
                let syncs_before = durable_sync_count_for_path_for_test(&active_path);
                store
                    .append_block(bn, make_block_id(bn, 0x31), &incompressible(bn, 1), true)
                    .unwrap();
                store.flush_irreversible(bn).unwrap();
                let syncs_after = durable_sync_count_for_path_for_test(&active_path);
                let log = take_advice_log_for_test();
                if !bn.is_multiple_of(2) {
                    // Odd block has not completed a 2-block chunk yet -> no data-file sync/advice.
                    assert_eq!(syncs_after, syncs_before);
                    assert!(log.is_empty());
                } else {
                    // Even block completes one chunk -> exactly one strict `sync_data()` on active data.
                    assert_eq!(syncs_after, syncs_before + 1);
                    for entry in &log {
                        assert_eq!(entry.file_id, active_id);
                        assert_eq!(entry.offset, expected_offset);
                        assert!(entry.len >= PAGE_CACHE_ALIGN_BYTES);
                        assert_eq!(entry.len % PAGE_CACHE_ALIGN_BYTES, 0);
                        assert!(
                            entry.offset + entry.len
                                <= store.active_zseg_bytes.saturating_sub(TAIL),
                            "advised end {} must stay <= synced_len {} - tail {}",
                            entry.offset + entry.len,
                            store.active_zseg_bytes,
                            TAIL
                        );
                        assert_eq!(entry.file_sync_count, syncs_before + 1);
                        expected_offset += entry.len;
                        advice_events += 1;
                    }
                }
            }
            assert!(
                advice_events >= 4,
                "strict live appends must emit incremental active-prefix advice, got {advice_events}"
            );
        }

        // 2. Live `ZstdChunkSyncMode::Batched` multi-chunk barrier path.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = ZstdSegmentConfig::blocks_default();
            cfg.frame_blocks = 2;
            cfg.stride = 32;
            cfg.compression_level = 1;
            cfg.chunk_sync = ZstdChunkSyncMode::Batched;
            cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(2, TAIL);
            let mut store = ZstdSegmentStore::open(tmp.path(), cfg).unwrap();

            let active_path = tmp.path().join("blocks_active.zblk");
            let active_id = file_identity_of_path(&active_path);
            let mut expected_offset = PAGE_CACHE_ALIGN_BYTES;

            reset_advice_log_for_test();
            for batch in [1u32..=6, 7u32..=12] {
                let syncs_before = durable_sync_count_for_path_for_test(&active_path);
                let last_bn = *batch.end();
                for bn in batch {
                    store
                        .append_block(bn, make_block_id(bn, 0x32), &incompressible(bn, 2), false)
                        .unwrap();
                }
                // Nothing flushed to active data yet -> zero syncs and zero advice.
                assert_eq!(
                    durable_sync_count_for_path_for_test(&active_path),
                    syncs_before
                );
                assert!(take_advice_log_for_test().is_empty());

                // Single batched flush commits 3 chunks and issues ONE `sync_data()` barrier.
                store.flush_irreversible(last_bn).unwrap();
                let syncs_after = durable_sync_count_for_path_for_test(&active_path);
                assert_eq!(syncs_after, syncs_before + 1);

                let log = take_advice_log_for_test();
                assert_eq!(log.len(), 1);
                assert_eq!(log[0].file_id, active_id);
                assert_eq!(log[0].offset, expected_offset);
                assert!(log[0].len >= PAGE_CACHE_ALIGN_BYTES);
                assert_eq!(log[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
                assert!(
                    log[0].offset + log[0].len <= store.active_zseg_bytes.saturating_sub(TAIL),
                    "batched advised end {} must stay <= synced_len {} - tail {}",
                    log[0].offset + log[0].len,
                    store.active_zseg_bytes,
                    TAIL
                );
                assert_eq!(log[0].file_sync_count, syncs_before + 1);
                expected_offset += log[0].len;
            }
        }
    }
}
