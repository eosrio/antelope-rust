//! Byte-exact `AntelopeIO/spring` (`e6a99f68b`) compatible `blocks.log` / `blocks.index`
//! storage engine with multi-TB stride segmentation, zero-RAM `O(1)` `block_id` lookup, and
//! `O(1)` crash recovery.
//!
//! # Spring On-Disk Format (100% Safe Rust, Zero `unsafe`)
//! - **Versions & Pruned Flag:** Leading `u32 LE` at offset `0`. Bit 31 (`0x8000_0000`) marks a
//!   pruned log (`is_pruned`); effective version is `raw & 0x7FFF_FFFF` (`1`, `2`, or `3` ONLY —
//!   Spring has no v4).
//! - **Preambles:**
//!   - **v1** (`first = 1` implicit): `[0..4] ver=1`, `[4..4+G] fc::raw(genesis_state)` (no
//!     `first_block_num`, no `npos`).
//!   - **v2:** `[0..4] ver=2`, `[4..8] first_block_num`, `[8..8+G] fc::raw(genesis_state)`,
//!     `[8+G..16+G] u64 LE npos (u64::MAX)`.
//!   - **v3 (`first == 1`):** same as v2 with `ver = 3`.
//!   - **v3 (`first > 1`):** `[0..4] ver=3`, `[4..8] first_block_num`, `[8..40] 32B chain_id`,
//!     `[40..48] u64 LE npos (u64::MAX)` (exact 48 bytes).
//! - **Record Framing:** `[fc::raw(signed_block)][u64 LE record_start_offset]`. Fast `block_num`
//!   probe reads 4 bytes at `pos + 14`: `u32::from_be_bytes(raw[14..18]) + 1`.
//! - **Pruned RO Mode:** `ver |= 0x8000_0000`, sparse hole-punched prefix before the earliest
//!   retained block, and a 4-byte `u32 LE num_blocks_in_log` trailer at `EOF - 4`.
//! - **`blocks.index`:** Fixed 8-byte `u64 LE` log offsets indexed at
//!   `(block_num - index_base_block_num) * 8`. Record length is derived from
//!   `next_pos - pos - 8` (or `end_of_block_pos - pos - 8` for the last block).
//! - **Zero RAM `id_to_num`:** In Antelope, `block_id[0..4]` big-endian IS `block_num`, so
//!   `get_raw_block_by_id` extracts `block_num`, performs an `O(1)` segment + index read, and
//!   verifies `BlockHeader::block_id()` matches `block_id` using 0 bytes of per-block RAM.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_primitives::{
    BlockHeader, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, SignedBlock,
    WirePublicKey,
};
use sha2::{Digest, Sha256};

use crate::block_log::{
    BLOCK_LOG_MAGIC, BLOCK_LOG_REPAIR_HINT, BlockLogError, BlockLogStats, map_tail_error,
    pin_active_file,
};
use crate::page_cache::{ActivePrefixEvictor, SealedPageCachePolicy, record_durable_sync_for_test};
use crate::segment_catalog::{
    DEFAULT_FD_CACHE_CAP, DirLock, FdCacheStats, SegmentCatalog, SegmentCatalogConfig,
    SegmentCatalogError, SegmentMeta, read_exact_at, resolve_catalog_dir, resolve_optional_dir,
    sync_dir,
};
use crate::tail_recovery::{
    TailRecoveryError, TailRecoveryMode, TornTail, authorize_tail_truncation,
};

/// Minimum supported Spring `blocks.log` format version (`1`).
pub const SPRING_BLOCK_LOG_MIN_VERSION: u32 = 1;

/// Maximum supported Spring `blocks.log` format version (`3` — Spring has no v4).
pub const SPRING_BLOCK_LOG_MAX_VERSION: u32 = 3;

/// Version written by [`SpringBlockLog`] when creating new writable `blocks.log` files (`3`).
pub const SPRING_BLOCK_LOG_WRITE_VERSION: u32 = 3;

/// Bit 31 (`0x8000_0000`) of the leading `u32 LE` version word marking a pruned Spring log.
pub const SPRING_PRUNED_VERSION_FLAG: u32 = 0x8000_0000;

/// Spring `block_log::npos` sentinel (`u64::MAX`), used both as the v2/v3 preamble totem and as
/// a "not found" offset sentinel.
pub const SPRING_BLOCK_LOG_NPOS: u64 = u64::MAX;

/// Exact byte length of a Spring v3 preamble when `first_block_num > 1` (`48` bytes).
pub const SPRING_V3_CHAIN_ID_PREAMBLE_BYTES: u64 = 48;

/// Byte length of each fixed entry in Spring `blocks.index` (`8` bytes, `u64 LE`).
pub const SPRING_INDEX_ENTRY_BYTES: usize = 8;

/// Byte offset within `fc::raw(signed_block)` where `previous[0..4]` (big-endian `block_num - 1`)
/// begins: `timestamp(4) + producer(8) + confirmed(2) = 14`.
pub const SPRING_BLOCK_NUM_PROBE_OFFSET: usize = 14;

/// Minimum bytes required inside a `fc::raw(signed_block)` to perform the fast `block_num` probe.
const MIN_BLOCK_PROBE_BYTES: usize = SPRING_BLOCK_NUM_PROBE_OFFSET + 4;

/// Maximum accepted raw `fc::raw(signed_block)` payload size (`64 MiB`).
pub const MAX_SPRING_BLOCK_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum bytes read from file start while parsing a Spring preamble (`64 KiB`).
const MAX_PREAMBLE_READ_BYTES: usize = 64 * 1024;

/// Initial slice size read when decoding only `BlockHeader` for `get_block_id_by_num`.
const HEADER_PROBE_SLICE_BYTES: usize = 4096;

/// Native v2 Zstd block segment magic (rejected with a clear error if opened in Spring mode).
const NATIVE_ZSTD_BLOCK_MAGIC: [u8; 8] = *b"ANTBLKZ2";

static REBUILD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exact 17-field Spring `eosio::chain::chain_config_v0` (`chain_config.hpp:16-59`, fixed 68 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringChainConfigV0 {
    /// Maximum block NET usage in bytes.
    pub max_block_net_usage: u64,
    /// Target block NET usage percentage (`percent_100 = 10_000`).
    pub target_block_net_usage_pct: u32,
    /// Maximum transaction NET usage in bytes.
    pub max_transaction_net_usage: u32,
    /// Base per-transaction NET usage overhead.
    pub base_per_transaction_net_usage: u32,
    /// NET usage leeway.
    pub net_usage_leeway: u32,
    /// Context-free discount numerator.
    pub context_free_discount_net_usage_num: u32,
    /// Context-free discount denominator.
    pub context_free_discount_net_usage_den: u32,
    /// Maximum block CPU usage in microseconds.
    pub max_block_cpu_usage: u32,
    /// Target block CPU usage percentage (`percent_100 = 10_000`).
    pub target_block_cpu_usage_pct: u32,
    /// Maximum transaction CPU usage in microseconds.
    pub max_transaction_cpu_usage: u32,
    /// Minimum transaction CPU usage in microseconds.
    pub min_transaction_cpu_usage: u32,
    /// Maximum transaction lifetime in seconds.
    pub max_transaction_lifetime: u32,
    /// Deferred transaction expiration window in seconds.
    pub deferred_trx_expiration_window: u32,
    /// Maximum transaction delay in seconds.
    pub max_transaction_delay: u32,
    /// Maximum inline action payload size in bytes.
    pub max_inline_action_size: u32,
    /// Maximum inline action recursion depth.
    pub max_inline_action_depth: u16,
    /// Maximum authority recursion depth.
    pub max_authority_depth: u16,
}

impl Default for SpringChainConfigV0 {
    fn default() -> Self {
        Self {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1_000,
            max_transaction_net_usage: 524_288,
            base_per_transaction_net_usage: 12,
            net_usage_leeway: 500,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
            max_block_cpu_usage: 200_000,
            target_block_cpu_usage_pct: 1_000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            max_transaction_lifetime: 3_600,
            deferred_trx_expiration_window: 600,
            max_transaction_delay: 3_888_000,
            max_inline_action_size: 524_288,
            max_inline_action_depth: 4,
            max_authority_depth: 6,
        }
    }
}

impl FcEncode for SpringChainConfigV0 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.max_block_net_usage.fc_encode(writer)?;
        self.target_block_net_usage_pct.fc_encode(writer)?;
        self.max_transaction_net_usage.fc_encode(writer)?;
        self.base_per_transaction_net_usage.fc_encode(writer)?;
        self.net_usage_leeway.fc_encode(writer)?;
        self.context_free_discount_net_usage_num.fc_encode(writer)?;
        self.context_free_discount_net_usage_den.fc_encode(writer)?;
        self.max_block_cpu_usage.fc_encode(writer)?;
        self.target_block_cpu_usage_pct.fc_encode(writer)?;
        self.max_transaction_cpu_usage.fc_encode(writer)?;
        self.min_transaction_cpu_usage.fc_encode(writer)?;
        self.max_transaction_lifetime.fc_encode(writer)?;
        self.deferred_trx_expiration_window.fc_encode(writer)?;
        self.max_transaction_delay.fc_encode(writer)?;
        self.max_inline_action_size.fc_encode(writer)?;
        self.max_inline_action_depth.fc_encode(writer)?;
        self.max_authority_depth.fc_encode(writer)
    }
}

impl FcDecode for SpringChainConfigV0 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            max_block_net_usage: u64::fc_decode(reader)?,
            target_block_net_usage_pct: u32::fc_decode(reader)?,
            max_transaction_net_usage: u32::fc_decode(reader)?,
            base_per_transaction_net_usage: u32::fc_decode(reader)?,
            net_usage_leeway: u32::fc_decode(reader)?,
            context_free_discount_net_usage_num: u32::fc_decode(reader)?,
            context_free_discount_net_usage_den: u32::fc_decode(reader)?,
            max_block_cpu_usage: u32::fc_decode(reader)?,
            target_block_cpu_usage_pct: u32::fc_decode(reader)?,
            max_transaction_cpu_usage: u32::fc_decode(reader)?,
            min_transaction_cpu_usage: u32::fc_decode(reader)?,
            max_transaction_lifetime: u32::fc_decode(reader)?,
            deferred_trx_expiration_window: u32::fc_decode(reader)?,
            max_transaction_delay: u32::fc_decode(reader)?,
            max_inline_action_size: u32::fc_decode(reader)?,
            max_inline_action_depth: u16::fc_decode(reader)?,
            max_authority_depth: u16::fc_decode(reader)?,
        })
    }
}

/// Exact Spring `eosio::chain::genesis_state` (`genesis_state.hpp`) embedded inside Spring v1,
/// v2, and v3 (`first_block_num == 1`) `blocks.log` preambles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringGenesisState {
    /// Microseconds since Unix epoch (`fc::time_point`, `i64` LE).
    pub initial_timestamp_us: i64,
    /// Initial `eosio` public key (`fc::crypto::public_key`).
    pub initial_key: WirePublicKey,
    /// Initial 17-field `chain_config_v0`.
    pub initial_configuration: SpringChainConfigV0,
}

impl SpringGenesisState {
    /// Computes canonical Antelope `chain_id = SHA-256(fc::raw::pack(genesis_state))`.
    pub fn compute_chain_id(&self) -> Result<Checksum256, CodecError> {
        let bytes = self.to_fc_bytes()?;
        Ok(sha256_bytes(&bytes))
    }
}

impl FcEncode for SpringGenesisState {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.initial_timestamp_us.fc_encode(writer)?;
        self.initial_key.fc_encode(writer)?;
        self.initial_configuration.fc_encode(writer)
    }
}

impl FcDecode for SpringGenesisState {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            initial_timestamp_us: i64::fc_decode(reader)?,
            initial_key: WirePublicKey::fc_decode(reader)?,
            initial_configuration: SpringChainConfigV0::fc_decode(reader)?,
        })
    }
}

/// Parsed Spring `blocks.log` preamble (`v1`, `v2`, `v3`, optionally pruned via bit 31).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringPreamble {
    /// Effective format version (`1`, `2`, or `3` with bit 31 masked off).
    pub version: u32,
    /// `true` iff bit 31 (`0x8000_0000`) was set on the leading `u32 LE` version word.
    pub is_pruned: bool,
    /// Original `first_block_num` recorded in the preamble (`1` implicitly for v1).
    pub first_block_num: u32,
    /// Chain ID (stored directly in v3 when `first_block_num > 1`, or `SHA-256(genesis_bytes)`
    /// for v1, v2, and v3 when `first_block_num == 1`).
    pub chain_id: Checksum256,
    /// Raw `fc::raw(genesis_state)` bytes when present (v1, v2, and v3 `first_block_num == 1`).
    pub genesis_bytes: Option<Vec<u8>>,
    /// Exact byte offset where block records begin (immediately after `genesis_state` in v1, or
    /// immediately after the 8-byte `npos` totem in v2/v3).
    pub header_end_pos: u64,
}

/// Configuration for opening a [`SpringBlockLog`] in read-write or read-only mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringBlockLogConfig {
    /// Primary `blocks/` directory containing active `blocks.log`, `blocks.index`, and
    /// `.antelope.lock`.
    pub dir: PathBuf,
    /// Relative (to `dir`) or absolute directory for rotated `blocks-<start>-<end>.log/.index`
    /// segments. Empty path (`""`) resolves to `dir` (Spring default).
    pub retained_dir: PathBuf,
    /// Optional relative (to `dir`) or absolute cold archive directory. `None` or empty path
    /// unlinks evicted segments in `O(1)`.
    pub archive_dir: Option<PathBuf>,
    /// Stride length in blocks (`0` disables automatic stride rotation).
    pub stride: u32,
    /// Maximum number of retained rotated segments (`None` = unlimited).
    pub max_retained_files: Option<usize>,
    /// Maximum open read-only segment OS file handles cached simultaneously (default `16`).
    pub fd_cache_cap: usize,
    /// Chain ID used when creating new v3 `blocks.log` files (`first_block_num > 1`) and
    /// verified against existing files when non-zero.
    pub chain_id: Option<Checksum256>,
    /// Optional raw `fc::raw(genesis_state)` bytes required if creating a brand-new v3 log
    /// starting at block `1`.
    pub genesis_bytes: Option<Vec<u8>>,
    /// How far read-write crash recovery of the active `blocks.log` may truncate (default
    /// [`TailRecoveryMode::Bounded`]; see [`crate::tail_recovery`]).
    pub tail_recovery: TailRecoveryMode,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl SpringBlockLogConfig {
    /// Creates a configuration targeting `dir` with Spring defaults (`retained_dir = ""`,
    /// `archive_dir = None`, `stride = 1_000_000`, unlimited retained files, `fd_cache_cap = 16`).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            retained_dir: PathBuf::new(),
            archive_dir: None,
            stride: 1_000_000,
            max_retained_files: None,
            fd_cache_cap: DEFAULT_FD_CACHE_CAP,
            chain_id: None,
            genesis_bytes: None,
            tail_recovery: TailRecoveryMode::Bounded,
            page_cache: SealedPageCachePolicy::default(),
        }
    }

    /// Sets `chain_id` for v3 creation and consistency validation.
    #[must_use]
    pub const fn with_chain_id(mut self, chain_id: Checksum256) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Sets `genesis_bytes` and derives `chain_id = SHA-256(genesis_bytes)` from a
    /// [`SpringGenesisState`].
    pub fn with_genesis(mut self, genesis: &SpringGenesisState) -> Result<Self, BlockLogError> {
        let raw = genesis.to_fc_bytes()?;
        self.chain_id = Some(sha256_bytes(&raw));
        self.genesis_bytes = Some(raw);
        Ok(self)
    }

    fn to_catalog_config(&self) -> SegmentCatalogConfig {
        SegmentCatalogConfig {
            base_dir: self.dir.clone(),
            retained_dir: resolve_catalog_dir(&self.dir, &self.retained_dir),
            archive_dir: resolve_optional_dir(&self.dir, self.archive_dir.as_deref()),
            prefix: "blocks".to_owned(),
            log_ext: "log".to_owned(),
            idx_ext: "index".to_owned(),
            stride: self.stride,
            max_retained_files: self.max_retained_files,
            fd_cache_cap: self.fd_cache_cap,
            page_cache: self.page_cache,
        }
    }
}

/// Extended Spring-specific diagnostics reported by [`SpringBlockLog::spring_stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringBlockLogStats {
    /// Standard [`BlockLogStats`] aggregated across retained + active segments.
    pub base: BlockLogStats,
    /// Number of retained rotated segments currently mounted.
    pub retained_segment_count: usize,
    /// Active `blocks.log` size in bytes (`0` when no active file exists).
    pub active_log_bytes: u64,
    /// Active `blocks.index` size in bytes (`0` when no active file exists).
    pub active_index_bytes: u64,
    /// Sum of `.log` bytes across all retained segments.
    pub retained_log_bytes: u64,
    /// Sum of `.index` bytes across all retained segments.
    pub retained_index_bytes: u64,
    /// Bounded LRU open-FD cache statistics.
    pub fd_cache: FdCacheStats,
    /// Number of `.index` files rebuilt during startup recovery.
    pub rebuilt_index_count: usize,
    /// Whether the active log is in Spring pruned read-only mode.
    pub active_is_pruned: bool,
}

/// Exact durable on-disk layout snapshot for offline repack `--resume` checkpointing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpringBlocksWatermarkSnapshot {
    pub(crate) active_first_block: u32,
    pub(crate) active_last_block: u32,
    pub(crate) active_log_bytes: u64,
    pub(crate) active_index_bytes: u64,
    pub(crate) retained_segments: Vec<(u32, u32, u64, u64)>,
}

#[derive(Debug)]
struct ActiveSpringSegment {
    log_file: File,
    index_file: Option<File>,
    preamble: SpringPreamble,
    /// Earliest block number still readable (`== preamble.first_block_num` unless pruned).
    available_first_block_num: u32,
    /// Number of readable blocks currently present in this active segment (`0` if empty).
    block_count: u64,
    /// Logical end of block records (`file_len` when non-pruned, `file_len - 4` when pruned).
    end_of_block_pos: u64,
    /// Total file size of `blocks.log` on disk (`end_of_block_pos + 4` when pruned).
    log_bytes: u64,
    /// Block number mapped to entry 0 of `index_file` (typically `preamble.first_block_num`).
    index_base_block_num: u32,
    /// Exact on-disk byte length of `blocks.index` (`0` if using `in_memory_offsets`).
    index_bytes: u64,
    /// In-memory offset fallback used only in RO mode when `blocks.index` is absent or corrupt.
    in_memory_offsets: Option<Vec<u64>>,
}

impl ActiveSpringSegment {
    const fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.available_first_block_num)
        }
    }

    const fn last_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(
                self.available_first_block_num
                    .saturating_add((self.block_count - 1) as u32),
            )
        }
    }
}

#[derive(Debug, Clone)]
struct SealedSegmentInfo {
    preamble: SpringPreamble,
    /// Earliest block number still readable in this segment (`== seg.first_block_num` normally,
    /// or `last_block_num - num_blocks_in_log + 1` if pruned).
    available_first_block_num: u32,
    /// Highest block number in this segment (`0` when pruned with `0` retained blocks).
    last_block_num: u32,
    /// Number of readable blocks in this segment.
    block_count: u64,
    /// Logical end of block records (`file_len` when non-pruned, `file_len - 4` when pruned).
    end_of_block_pos: u64,
    /// Block number corresponding to index entry 0 on disk.
    index_base_block_num: u32,
    /// In-memory offset fallback used only in RO mode when companion `.index` is absent.
    in_memory_offsets: Option<Vec<u64>>,
}

#[derive(Clone, Copy)]
struct RecordBounds {
    index_base: u32,
    last: u32,
    header_end: u64,
    end: u64,
}

impl RecordBounds {
    fn span(
        self,
        block_num: u32,
        index: Option<&File>,
        offsets: Option<&[u64]>,
    ) -> Result<(u64, u64), BlockLogError> {
        let pos = read_offset_from_source(index, offsets, self.index_base, block_num)?;
        let next = if block_num == self.last {
            // The next index entry may be written concurrently. Use the published end.
            self.end
        } else {
            read_offset_from_source(index, offsets, self.index_base, block_num + 1)?
        };
        validate_record_span(pos, next, self.header_end, self.end, block_num)
    }
}

enum PinnedSpan {
    Disk(Arc<File>, RecordBounds),
    Memory(u64, u64),
}

pub(crate) struct PinnedSpringBlock {
    log: Arc<File>,
    span: PinnedSpan,
}

impl PinnedSpringBlock {
    fn span(&self, block_num: u32) -> Result<(u64, u64), BlockLogError> {
        match &self.span {
            PinnedSpan::Disk(index, bounds) => bounds.span(block_num, Some(index), None),
            PinnedSpan::Memory(pos, len) => Ok((*pos, *len)),
        }
    }

    pub(crate) fn read(
        self,
        block_num: u32,
        expected: Option<Checksum256>,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        let (pos, len) = self.span(block_num)?;
        let raw = read_and_verify_record(&self.log, pos, len, block_num)?;
        if let Some(id) = expected
            && compute_block_id_from_raw(&raw)? != id
        {
            return Ok(None);
        }
        Ok(Some(raw))
    }

    pub(crate) fn id(self, block_num: u32) -> Result<Checksum256, BlockLogError> {
        let (pos, len) = self.span(block_num)?;
        read_block_id_at(&self.log, pos, len, block_num)
    }
}

enum SpringLocation<'a> {
    Active(&'a ActiveSpringSegment),
    Sealed(&'a SegmentMeta),
}

struct SpringRecord<'a> {
    location: SpringLocation<'a>,
    bounds: RecordBounds,
    offsets: Option<&'a [u64]>,
}

/// Spring-compatible stride-segmented block log supporting v1/v2/v3 + pruned RO logs and full
/// v3 RW appends, stride rotation, archival/pruning, zero-RAM `block_id` lookups, and `O(1)`
/// startup crash recovery.
#[derive(Debug)]
pub struct SpringBlockLog {
    dir: PathBuf,
    read_only: bool,
    config: SpringBlockLogConfig,
    /// Exclusive `.antelope.lock` held for the lifetime of an RW instance (`None` in RO mode).
    _dir_lock: Option<DirLock>,
    catalog: SegmentCatalog,
    /// Keyed by `SegmentMeta::first_block_num`.
    sealed_info: BTreeMap<u32, SealedSegmentInfo>,
    active: Option<ActiveSpringSegment>,
    /// Effective chain ID discovered from config or opened segments.
    chain_id: Option<Checksum256>,
    /// Effective genesis bytes discovered from config or opened v1/v2/v3(first==1) logs.
    genesis_bytes: Option<Vec<u8>>,
    /// Highest block number ever rotated in this session (preserves contiguity even when
    /// `max_retained_files == Some(0)` evicts every rotated segment immediately).
    last_rotated_block_num: Option<u32>,
    /// Bytes truncated during startup torn-tail recovery (`0` when clean).
    truncated_tail_bytes: u64,
    /// Count of `.index` files rebuilt during startup recovery.
    rebuilt_index_count: usize,
    /// Lock-free tracker for incremental synced-prefix `POSIX_FADV_DONTNEED` on active `blocks.log`.
    active_prefix_evictor: ActivePrefixEvictor,
}

impl SpringBlockLog {
    /// Opens a Spring `blocks/` directory in read-write mode, acquiring `<dir>/.antelope.lock`,
    /// verifying retained segments and the active tail in `O(1)`, auto-truncating any torn tail,
    /// and rebuilding any missing or corrupt `.index` files via backward `u64` jump pointers.
    pub fn open_rw(config: SpringBlockLogConfig) -> Result<Self, BlockLogError> {
        Self::open_internal(config, false)
    }

    /// Opens a Spring `blocks/` directory in strictly read-only mode (never acquires
    /// `.antelope.lock`, never creates directories, never truncates or writes files).
    ///
    /// Supports reading Spring v1, v2, v3, and pruned (`ver |= 0x8000_0000`) logs as well as
    /// rotated stride segments.
    pub fn open_ro(config: SpringBlockLogConfig) -> Result<Self, BlockLogError> {
        Self::open_internal(config, true)
    }

    fn open_internal(config: SpringBlockLogConfig, read_only: bool) -> Result<Self, BlockLogError> {
        let dir = config.dir.clone();
        let dir_lock = if read_only {
            None
        } else {
            fs::create_dir_all(&dir)?;
            Some(DirLock::acquire(&dir).map_err(map_catalog_error)?)
        };

        // Validate configured genesis_bytes upfront if provided.
        let mut chain_id = config.chain_id;
        let mut genesis_bytes = config.genesis_bytes.clone();
        if let Some(ref gbytes) = genesis_bytes {
            let _ = SpringGenesisState::from_fc_bytes_exact(gbytes, "SpringGenesisState")?;
            let derived = sha256_bytes(gbytes);
            if let Some(cid) = chain_id {
                if cid != derived {
                    return Err(BlockLogError::Corrupt(format!(
                        "configured chain_id {cid} does not match genesis_bytes digest {derived}"
                    )));
                }
            } else {
                chain_id = Some(derived);
            }
        }

        let catalog_config = config.to_catalog_config();
        #[cfg(windows)]
        if !read_only {
            crate::segment_catalog::cleanup_retired_files(&dir);
            if catalog_config.retained_dir != dir {
                crate::segment_catalog::cleanup_retired_files(&catalog_config.retained_dir);
            }
        }
        let mut catalog = SegmentCatalog::open(catalog_config).map_err(map_catalog_error)?;
        let mut sealed_info: BTreeMap<u32, SealedSegmentInfo> = BTreeMap::new();
        let mut rebuilt_index_count = 0usize;

        // Validate every rotated segment in O(1) (preamble + tail check), auto-rebuilding any
        // orphan `.index` left behind by a crash between renaming `.log` and `.index`.
        let seg_metas: Vec<SegmentMeta> = catalog.segments().to_vec();
        for seg in &seg_metas {
            let (info, rebuilt) = inspect_or_heal_sealed_segment(
                &catalog,
                seg,
                read_only,
                &mut chain_id,
                &mut genesis_bytes,
            )?;
            if rebuilt {
                rebuilt_index_count += 1;
                let idx_len = fs::metadata(&seg.index_path)?.len();
                catalog.mark_index_present(seg.first_block_num, idx_len);
            }
            sealed_info.insert(seg.first_block_num, info);
        }

        let active_log_path = dir.join("blocks.log");
        let active_idx_path = dir.join("blocks.index");
        let mut truncated_tail_bytes = 0u64;

        let active = match fs::metadata(&active_log_path) {
            Ok(meta) if meta.len() == 0 => {
                if !read_only {
                    // Empty 0-byte placeholder file: remove stale index if any and defer v3
                    // preamble creation until first append determines `first_block_num`.
                    let _ = fs::remove_file(&active_log_path);
                    let _ = fs::remove_file(&active_idx_path);
                }
                None
            }
            Ok(_) => {
                let (seg, trunc, rebuilt) = open_existing_active_segment(
                    &active_log_path,
                    &active_idx_path,
                    read_only,
                    config.tail_recovery,
                    &mut chain_id,
                    &mut genesis_bytes,
                )?;
                truncated_tail_bytes = trunc;
                if rebuilt {
                    rebuilt_index_count += 1;
                }
                // Verify active segment does not overlap or precede newest retained segment.
                if let (Some(last_ret), Some(act_first)) =
                    (catalog.last_block_num(), seg.first_block_num())
                    && act_first <= last_ret
                {
                    return Err(BlockLogError::Corrupt(format!(
                        "active Spring blocks.log starts at {act_first} which overlaps retained segment ending at {last_ret}"
                    )));
                }
                Some(seg)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // If a previous rotation crashed after moving `.log` and before moving `.index`,
                // clean up the stale leftover active `blocks.index` once retained segments are OK.
                if !read_only && active_idx_path.exists() {
                    let _ = fs::remove_file(&active_idx_path);
                }
                None
            }
            Err(e) => return Err(BlockLogError::Io(e)),
        };

        let last_rotated_block_num = catalog.last_block_num();
        let active_protected_prefix = active.as_ref().map_or(0, |seg| seg.preamble.header_end_pos);
        let active_prefix_evictor =
            ActivePrefixEvictor::new(config.page_cache, active_protected_prefix);

        Ok(Self {
            dir,
            read_only,
            config,
            _dir_lock: dir_lock,
            catalog,
            sealed_info,
            active,
            chain_id,
            genesis_bytes,
            last_rotated_block_num,
            truncated_tail_bytes,
            rebuilt_index_count,
            active_prefix_evictor,
        })
    }

    /// Returns the primary `blocks/` directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the configuration used to open this Spring block log.
    #[must_use]
    pub const fn config(&self) -> &SpringBlockLogConfig {
        &self.config
    }

    /// Returns `true` if opened via [`SpringBlockLog::open_ro`].
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the chain ID discovered from config or log preambles, if known.
    #[must_use]
    pub const fn chain_id(&self) -> Option<Checksum256> {
        self.chain_id
    }

    /// Returns the raw `fc::raw(genesis_state)` bytes if known.
    #[must_use]
    pub fn genesis_bytes(&self) -> Option<&[u8]> {
        self.genesis_bytes.as_deref()
    }

    /// Returns the active `blocks.log` preamble, if an active log file is currently open.
    #[must_use]
    pub fn active_preamble(&self) -> Option<&SpringPreamble> {
        self.active.as_ref().map(|a| &a.preamble)
    }

    /// Returns the underlying stride [`SegmentCatalog`].
    #[must_use]
    pub const fn catalog(&self) -> &SegmentCatalog {
        &self.catalog
    }

    /// Returns the earliest readable block number across retained and active segments.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        for seg in self.catalog.segments() {
            if let Some(info) = self.sealed_info.get(&seg.first_block_num)
                && info.block_count > 0
            {
                return Some(info.available_first_block_num);
            }
        }
        self.active.as_ref().and_then(|a| a.first_block_num())
    }

    /// Returns the highest readable block number across retained and active segments.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        if let Some(act_last) = self.active.as_ref().and_then(|a| a.last_block_num()) {
            return Some(act_last);
        }
        for seg in self.catalog.segments().iter().rev() {
            if let Some(info) = self.sealed_info.get(&seg.first_block_num)
                && info.block_count > 0
            {
                return Some(info.last_block_num);
            }
        }
        None
    }

    /// Returns total readable blocks currently stored across retained and active segments.
    #[must_use]
    pub fn block_count(&self) -> u64 {
        let sealed_blocks: u64 = self.sealed_info.values().map(|s| s.block_count).sum();
        let active_blocks = self.active.as_ref().map_or(0, |a| a.block_count);
        sealed_blocks + active_blocks
    }

    /// Returns adjacent `(prev_last_block_num, next_first_block_num)` pairs across all retained
    /// Spring segments and the transition into the active `blocks.log`.
    ///
    /// Used at open time to verify cryptographic hash-chain continuity (`header.previous ==
    /// prev_block_id`) across retained segments in addition to per-segment preamble `chain_id`
    /// reconciliation.
    #[must_use]
    pub(crate) fn segment_boundary_heights(&self) -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = self
            .catalog
            .segments()
            .iter()
            .filter_map(|seg| {
                self.sealed_info
                    .get(&seg.first_block_num)
                    .filter(|info| info.block_count > 0)
                    .map(|info| (info.available_first_block_num, info.last_block_num))
            })
            .collect();
        if let Some(ref active) = self.active
            && let (Some(f), Some(l)) = (active.first_block_num(), active.last_block_num())
        {
            ranges.push((f, l));
        }
        ranges
            .windows(2)
            .filter_map(|w| {
                let prev_last = w[0].1;
                let next_first = w[1].0;
                (next_first == prev_last.saturating_add(1)).then_some((prev_last, next_first))
            })
            .collect()
    }

    /// Returns aggregated [`BlockLogStats`] across retained and active segments.
    #[must_use]
    pub fn stats(&self) -> BlockLogStats {
        let active_log_bytes = self.active.as_ref().map_or(0, |a| a.log_bytes);
        let active_index_bytes = self.active.as_ref().map_or(0, |a| a.index_bytes);
        BlockLogStats {
            first_block_num: self.first_block_num().unwrap_or(0),
            last_block_num: self.last_block_num().unwrap_or(0),
            block_count: self.block_count(),
            log_bytes: self.catalog.total_log_bytes() + active_log_bytes,
            index_bytes: self.catalog.total_index_bytes() + active_index_bytes,
            truncated_tail_bytes: self.truncated_tail_bytes,
        }
    }

    /// Returns extended Spring diagnostics including segment counts, FD cache stats, and rebuild
    /// counts.
    #[must_use]
    pub fn spring_stats(&self) -> SpringBlockLogStats {
        let active_log_bytes = self.active.as_ref().map_or(0, |a| a.log_bytes);
        let active_index_bytes = self.active.as_ref().map_or(0, |a| a.index_bytes);
        SpringBlockLogStats {
            base: self.stats(),
            retained_segment_count: self.catalog.len(),
            active_log_bytes,
            active_index_bytes,
            retained_log_bytes: self.catalog.total_log_bytes(),
            retained_index_bytes: self.catalog.total_index_bytes(),
            fd_cache: self.catalog.fd_cache_stats(),
            rebuilt_index_count: self.rebuilt_index_count,
            active_is_pruned: self.active.as_ref().is_some_and(|a| a.preamble.is_pruned),
        }
    }

    fn expected_next_block_num(&self) -> Option<u32> {
        if let Some(active) = &self.active {
            if active.block_count == 0 {
                return Some(active.preamble.first_block_num);
            }
            let delta = u32::try_from(active.block_count).ok()?;
            return active.available_first_block_num.checked_add(delta);
        }
        if let Some(last) = self.last_block_num() {
            return last.checked_add(1);
        }
        self.last_rotated_block_num.and_then(|n| n.checked_add(1))
    }

    /// Appends a raw `fc::raw`-encoded signed block durably (`sync_data` on both `.log` and
    /// `.index`), rotating to `retained_dir` automatically when `block_num % stride == 0`.
    pub fn append_raw(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
    ) -> Result<(), BlockLogError> {
        self.append_raw_with_sync(block_num, block_id, raw_signed_block, true)
    }

    /// Appends a raw `fc::raw`-encoded signed block, optionally skipping per-block `sync_data()`
    /// while preserving strict stride-rotation durability (`sync_all` always runs before rotation).
    pub fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
        if self.read_only {
            return Err(BlockLogError::Corrupt(
                "SpringBlockLog is opened read-only".into(),
            ));
        }
        if block_num == 0 {
            return Err(BlockLogError::Corrupt(
                "block_num must be >= 1 in SpringBlockLog".into(),
            ));
        }
        if raw_signed_block.len() > MAX_SPRING_BLOCK_PAYLOAD_BYTES {
            return Err(BlockLogError::Corrupt(format!(
                "block payload {} bytes exceeds {} byte ceiling",
                raw_signed_block.len(),
                MAX_SPRING_BLOCK_PAYLOAD_BYTES
            )));
        }

        // Verify the payload is a valid Spring `fc::raw(signed_block)` header matching
        // `(block_num, block_id)` so fast `pos+14` probing and zero-RAM `block_id` lookups always
        // hold byte-for-byte.
        let probed_bn = probe_block_num(raw_signed_block).ok_or_else(|| {
            BlockLogError::Corrupt(
                "raw signed block too short for Spring pos+14 block_num probe".into(),
            )
        })?;
        if probed_bn != block_num {
            return Err(BlockLogError::Corrupt(format!(
                "raw signed block header encodes block_num {probed_bn}, expected {block_num}"
            )));
        }
        let computed_id = compute_block_id_from_raw(raw_signed_block)?;
        if computed_id != block_id {
            return Err(BlockLogError::BlockIdMismatch {
                expected: block_id,
                actual: computed_id,
            });
        }

        if let Some(expected) = self.expected_next_block_num()
            && block_num != expected
        {
            return Err(BlockLogError::NonContiguous {
                expected,
                actual: block_num,
            });
        }

        // Lazily initialize active v3 `blocks.log` + `blocks.index` on first block of a segment.
        if self.active.is_none() {
            let active = self.create_new_active_v3(block_num)?;
            self.active = Some(active);
        }

        let active = self.active.as_mut().expect("active initialized");
        let record_offset = active.end_of_block_pos;

        // Buffer `[fc::raw(signed_block)][u64 LE record_start_offset]` -> single `write_all`.
        let mut framed = Vec::with_capacity(raw_signed_block.len() + SPRING_INDEX_ENTRY_BYTES);
        framed.extend_from_slice(raw_signed_block);
        framed.extend_from_slice(&record_offset.to_le_bytes());

        let new_end_pos = record_offset + (framed.len() as u64);
        active.log_file.seek(SeekFrom::Start(record_offset))?;
        active.log_file.write_all(&framed)?;
        if sync {
            active.log_file.sync_data()?;
            record_durable_sync_for_test(&active.log_file);
            if self.active_prefix_evictor.is_enabled() {
                let active_log_path = self.dir.join("blocks.log");
                self.active_prefix_evictor.advise_synced_prefix(
                    &active.log_file,
                    new_end_pos,
                    Some(&active_log_path),
                );
            }
        }

        let idx_file = active.index_file.as_mut().ok_or_else(|| {
            BlockLogError::Corrupt("writable Spring active log missing index handle".into())
        })?;
        let idx_offset =
            u64::from(block_num - active.index_base_block_num) * (SPRING_INDEX_ENTRY_BYTES as u64);
        idx_file.seek(SeekFrom::Start(idx_offset))?;
        idx_file.write_all(&record_offset.to_le_bytes())?;
        if sync {
            idx_file.sync_data()?;
        }

        active.end_of_block_pos = new_end_pos;
        active.log_bytes = active.end_of_block_pos;
        active.block_count += 1;
        active.index_bytes = idx_offset + (SPRING_INDEX_ENTRY_BYTES as u64);

        if self.catalog.should_rotate(block_num) {
            self.rotate_active_segment()?;
        }

        Ok(())
    }

    /// Decodes a raw `fc::raw`-encoded [`SignedBlock`] to extract `(block_num, block_id)` and
    /// appends it durably.
    pub fn append_signed_block(
        &mut self,
        raw_signed_block: &[u8],
    ) -> Result<(u32, Checksum256), BlockLogError> {
        let block = SignedBlock::from_fc_bytes_exact(raw_signed_block, "SignedBlock")?;
        let block_num = block.block_num();
        let block_id = block.block_id()?;
        self.append_raw(block_num, block_id, raw_signed_block)?;
        Ok((block_num, block_id))
    }

    /// Returns exact durable on-disk file sizes for offline repack `--resume` checkpointing.
    #[must_use]
    pub(crate) fn watermark_snapshot(&self) -> SpringBlocksWatermarkSnapshot {
        let (active_first_block, active_last_block, active_log_bytes, active_index_bytes) =
            match &self.active {
                Some(active) if active.block_count > 0 => (
                    active.first_block_num().unwrap_or(0),
                    active.last_block_num().unwrap_or(0),
                    active.log_bytes,
                    active.index_bytes,
                ),
                _ => (0, 0, 0, 0),
            };
        let retained_segments = self
            .catalog
            .segments()
            .iter()
            .map(|seg| {
                (
                    seg.first_block_num,
                    seg.last_block_num,
                    seg.log_bytes,
                    seg.index_bytes,
                )
            })
            .collect();
        SpringBlocksWatermarkSnapshot {
            active_first_block,
            active_last_block,
            active_log_bytes,
            active_index_bytes,
            retained_segments,
        }
    }

    /// Durably flushes active `blocks.log` and `blocks.index` to disk.
    pub fn sync_all(&self) -> Result<(), BlockLogError> {
        if self.read_only {
            return Ok(());
        }
        if let Some(active) = &self.active {
            active.log_file.sync_all()?;
            record_durable_sync_for_test(&active.log_file);
            if self.active_prefix_evictor.is_enabled() {
                let active_log_path = self.dir.join("blocks.log");
                self.active_prefix_evictor.advise_synced_prefix(
                    &active.log_file,
                    active.log_bytes,
                    Some(&active_log_path),
                );
            }
            if let Some(idx) = &active.index_file {
                idx.sync_all()?;
            }
        }
        Ok(())
    }

    fn create_new_active_v3(
        &mut self,
        first_block_num: u32,
    ) -> Result<ActiveSpringSegment, BlockLogError> {
        let active_log_path = self.dir.join("blocks.log");
        let active_idx_path = self.dir.join("blocks.index");

        let mut log_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&active_log_path)?;
        let index_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&active_idx_path)?;
        index_file.sync_all()?;

        let preamble = write_v3_preamble_two_phase(
            &mut log_file,
            first_block_num,
            self.chain_id,
            self.genesis_bytes.as_deref(),
        )?;
        sync_dir(&self.dir)?;

        if self.chain_id.is_none() {
            self.chain_id = Some(preamble.chain_id);
        }
        if self.genesis_bytes.is_none() && preamble.genesis_bytes.is_some() {
            self.genesis_bytes = preamble.genesis_bytes.clone();
        }

        self.active_prefix_evictor
            .reset_with_protected_prefix(preamble.header_end_pos);

        Ok(ActiveSpringSegment {
            log_file,
            index_file: Some(index_file),
            available_first_block_num: preamble.first_block_num,
            block_count: 0,
            end_of_block_pos: preamble.header_end_pos,
            log_bytes: preamble.header_end_pos,
            index_base_block_num: preamble.first_block_num,
            index_bytes: 0,
            in_memory_offsets: None,
            preamble,
        })
    }

    fn rotate_active_segment(&mut self) -> Result<(), BlockLogError> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        let Some(first_bn) = active.first_block_num() else {
            self.active = Some(active);
            return Ok(());
        };
        let Some(last_bn) = active.last_block_num() else {
            self.active = Some(active);
            return Ok(());
        };

        let index_file = active.index_file.ok_or_else(|| {
            BlockLogError::Corrupt("cannot rotate active segment without index file handle".into())
        })?;
        let sealed_info = SealedSegmentInfo {
            preamble: active.preamble,
            available_first_block_num: active.available_first_block_num,
            last_block_num: last_bn,
            block_count: active.block_count,
            end_of_block_pos: active.end_of_block_pos,
            index_base_block_num: active.index_base_block_num,
            in_memory_offsets: None,
        };

        let active_log_path = self.dir.join("blocks.log");
        let active_idx_path = self.dir.join("blocks.index");
        let remaining_seal = self.active_prefix_evictor.remaining_range_for_seal();

        // Windows-safe rotation: active `File` handles are moved by value, `sync_all()`'d, and
        // explicitly closed BEFORE renaming `.log` then `.index`.
        let outcome = self
            .catalog
            .rotate_active_files_with_remaining(
                active.log_file,
                index_file,
                &active_log_path,
                &active_idx_path,
                first_bn,
                last_bn,
                remaining_seal,
            )
            .map_err(map_catalog_error)?;
        self.active_prefix_evictor.reset();

        self.sealed_info.insert(first_bn, sealed_info);
        for evicted in &outcome.evicted {
            self.sealed_info.remove(&evicted.meta.first_block_num);
        }
        self.last_rotated_block_num = Some(last_bn);
        Ok(())
    }

    fn locate(&self, block_num: u32) -> Option<SpringRecord<'_>> {
        if block_num == 0 {
            return None;
        }
        if let Some(active) = &self.active
            && let (Some(first), Some(last)) = (active.first_block_num(), active.last_block_num())
            && block_num >= first
            && block_num <= last
        {
            return Some(SpringRecord {
                location: SpringLocation::Active(active),
                bounds: RecordBounds {
                    index_base: active.index_base_block_num,
                    last,
                    header_end: active.preamble.header_end_pos,
                    end: active.end_of_block_pos,
                },
                offsets: active.in_memory_offsets.as_deref(),
            });
        }
        let seg = self.catalog.find_segment(block_num)?;
        let info = self.sealed_info.get(&seg.first_block_num)?;
        if info.block_count == 0
            || block_num < info.available_first_block_num
            || block_num > info.last_block_num
        {
            return None;
        }
        Some(SpringRecord {
            location: SpringLocation::Sealed(seg),
            bounds: RecordBounds {
                index_base: info.index_base_block_num,
                last: info.last_block_num,
                header_end: info.preamble.header_end_pos,
                end: info.end_of_block_pos,
            },
            offsets: info.in_memory_offsets.as_deref(),
        })
    }

    pub(crate) fn pin_block(
        &self,
        block_num: u32,
    ) -> Result<Option<PinnedSpringBlock>, BlockLogError> {
        let Some(record) = self.locate(block_num) else {
            return Ok(None);
        };
        let log = match record.location {
            SpringLocation::Active(active) => Arc::new(pin_active_file(&active.log_file, || {
                self.dir.join("blocks.log")
            })?),
            SpringLocation::Sealed(seg) => self
                .catalog
                .open_segment_log(seg)
                .map_err(map_catalog_error)?,
        };
        let span = if record.offsets.is_some() {
            // A read-only mount may have rebuilt the whole index in RAM. Copy only this span.
            let (pos, len) = record.bounds.span(block_num, None, record.offsets)?;
            PinnedSpan::Memory(pos, len)
        } else {
            let index = match record.location {
                SpringLocation::Active(active) => {
                    let index = active.index_file.as_ref().ok_or_else(|| {
                        BlockLogError::Corrupt(format!(
                            "missing index handle for block {block_num}"
                        ))
                    })?;
                    Arc::new(pin_active_file(index, || self.dir.join("blocks.index"))?)
                }
                SpringLocation::Sealed(seg) => self
                    .catalog
                    .open_segment_index(seg)
                    .map_err(map_catalog_error)?
                    .ok_or_else(|| {
                        BlockLogError::Corrupt(format!(
                            "missing sealed index for block {block_num}"
                        ))
                    })?,
            };
            PinnedSpan::Disk(index, record.bounds)
        };
        Ok(Some(PinnedSpringBlock { log, span }))
    }

    fn read_record<T>(
        &self,
        block_num: u32,
        read: impl FnOnce(&File, u64, u64, u32) -> Result<T, BlockLogError>,
    ) -> Result<Option<T>, BlockLogError> {
        let Some(record) = self.locate(block_num) else {
            return Ok(None);
        };
        let log_handle;
        let index_handle;
        let (log, index) = match record.location {
            SpringLocation::Active(active) => (&active.log_file, active.index_file.as_ref()),
            SpringLocation::Sealed(seg) => {
                log_handle = self
                    .catalog
                    .open_segment_log(seg)
                    .map_err(map_catalog_error)?;
                index_handle = if record.offsets.is_some() {
                    None
                } else {
                    self.catalog
                        .open_segment_index(seg)
                        .map_err(map_catalog_error)?
                };
                (log_handle.as_ref(), index_handle.as_deref())
            }
        };
        let (pos, raw_len) = record.bounds.span(block_num, index, record.offsets)?;
        read(log, pos, raw_len, block_num).map(Some)
    }

    /// Reads the raw `fc::raw`-encoded `SignedBlock` bytes for `block_num` in `O(log S)` segment
    /// search + `O(1)` index seek.
    pub fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        self.read_record(block_num, read_and_verify_record)
    }

    /// Reads up to `count` contiguous raw `SignedBlock` payloads starting at `first_bn` using
    /// batched index + contiguous log slab `pread`s (1 index read + 1 log read per segment run
    /// when entries are laid out sequentially within 16 MiB), preserving identical trailing-offset
    /// and header `block_num` checks as [`Self::get_raw_block_by_num`].
    pub fn read_raw_blocks_batch(
        &self,
        first_bn: u32,
        count: u32,
    ) -> Result<Vec<Option<Vec<u8>>>, BlockLogError> {
        const MAX_SLAB_BYTES: u64 = 16 * 1024 * 1024;
        let mut results = Vec::with_capacity(count as usize);
        if count == 0 {
            return Ok(results);
        }
        let mut cur = first_bn;
        let mut remaining = count;
        while remaining > 0 {
            let Some(record) = self.locate(cur) else {
                results.push(None);
                cur = cur.saturating_add(1);
                remaining -= 1;
                continue;
            };
            let run_len = remaining.min(record.bounds.last.saturating_sub(cur).saturating_add(1));
            let log_handle;
            let index_handle;
            let (log, index) = match record.location {
                SpringLocation::Active(active) => (&active.log_file, active.index_file.as_ref()),
                SpringLocation::Sealed(seg) => {
                    log_handle = self
                        .catalog
                        .open_segment_log(seg)
                        .map_err(map_catalog_error)?;
                    index_handle = if record.offsets.is_some() {
                        None
                    } else {
                        self.catalog
                            .open_segment_index(seg)
                            .map_err(map_catalog_error)?
                    };
                    (log_handle.as_ref(), index_handle.as_deref())
                }
            };

            let has_next_in_seg = cur.saturating_add(run_len) <= record.bounds.last;
            let need_offsets = (run_len as usize) + usize::from(has_next_in_seg);
            let offsets_opt: Option<Vec<u64>> = if let Some(mem) = record.offsets {
                let rel0 = (cur - record.bounds.index_base) as usize;
                mem.get(rel0..rel0 + need_offsets).map(|s| s.to_vec())
            } else if let Some(idx_file) = index {
                let rel0 = u64::from(cur - record.bounds.index_base);
                let mut idx_bytes = vec![0u8; need_offsets * SPRING_INDEX_ENTRY_BYTES];
                if read_exact_at(
                    idx_file,
                    rel0 * (SPRING_INDEX_ENTRY_BYTES as u64),
                    &mut idx_bytes,
                )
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
            } else {
                None
            };

            if let Some(offsets) = offsets_opt {
                let mut spans = Vec::with_capacity(run_len as usize);
                let mut contiguous = true;
                for i in 0..run_len as usize {
                    let bn = cur.saturating_add(i as u32);
                    let pos = offsets[i];
                    let next_pos = if i + 1 < run_len as usize || has_next_in_seg {
                        offsets[i + 1]
                    } else {
                        record.bounds.end
                    };
                    let (valid_pos, raw_len) = validate_record_span(
                        pos,
                        next_pos,
                        record.bounds.header_end,
                        record.bounds.end,
                        bn,
                    )?;
                    if i > 0 {
                        let (prev_pos, prev_raw_len): (u64, u64) = spans[i - 1];
                        if prev_pos + prev_raw_len + (SPRING_INDEX_ENTRY_BYTES as u64) != valid_pos
                        {
                            contiguous = false;
                            break;
                        }
                    }
                    spans.push((valid_pos, raw_len));
                }
                if contiguous && !spans.is_empty() {
                    let base = spans[0].0;
                    let (last_pos, last_len) = spans[spans.len() - 1];
                    let slab_end = last_pos + last_len + (SPRING_INDEX_ENTRY_BYTES as u64);
                    if slab_end > base && slab_end - base <= MAX_SLAB_BYTES {
                        let mut slab = vec![0u8; (slab_end - base) as usize];
                        read_exact_at(log, base, &mut slab)?;
                        for (i, &(pos, raw_len)) in spans.iter().enumerate() {
                            let expected_bn = cur.saturating_add(i as u32);
                            let rel = (pos - base) as usize;
                            let rlen = raw_len as usize;
                            let stored_pos = u64::from_le_bytes(
                                slab[rel + rlen..rel + rlen + SPRING_INDEX_ENTRY_BYTES]
                                    .try_into()
                                    .expect("8 bytes"),
                            );
                            if stored_pos != pos {
                                return Err(BlockLogError::Corrupt(format!(
                                    "Spring trailing offset mismatch reading block {expected_bn}: expected {pos}, got {stored_pos}"
                                )));
                            }
                            let raw = &slab[rel..rel + rlen];
                            let probed = probe_block_num(raw).ok_or_else(|| {
                                BlockLogError::Corrupt(format!(
                                    "truncated block {expected_bn} at offset {pos}"
                                ))
                            })?;
                            if probed != expected_bn {
                                return Err(BlockLogError::Corrupt(format!(
                                    "Spring block_num mismatch at offset {pos}: expected {expected_bn}, probed {probed}"
                                )));
                            }
                            results.push(Some(raw.to_vec()));
                        }
                        cur = cur.saturating_add(run_len);
                        remaining -= run_len;
                        continue;
                    }
                }
            }

            for offset in 0..run_len {
                results.push(self.get_raw_block_by_num(cur.saturating_add(offset))?);
            }
            cur = cur.saturating_add(run_len);
            remaining -= run_len;
        }
        Ok(results)
    }

    /// Computes the canonical `block_id` for `block_num` in `O(1)` I/O by reading only the
    /// `BlockHeader` prefix (never decoding transactions).
    pub fn get_block_id_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, BlockLogError> {
        self.read_record(block_num, read_block_id_at)
    }

    /// Zero-RAM `O(1)` lookup by `block_id`: extracts `block_num = u32::from_be_bytes(id[0..4])`,
    /// performs an `O(1)` index lookup, and verifies the stored block's computed `BlockHeader` ID
    /// matches `block_id` (no in-memory `id_to_num` `HashMap`).
    pub fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        let block_num = BlockHeader::num_from_id(block_id);
        if block_num == 0 {
            return Ok(None);
        }
        let Some(raw) = self.get_raw_block_by_num(block_num)? else {
            return Ok(None);
        };
        let stored_id = compute_block_id_from_raw(&raw)?;
        if stored_id == *block_id {
            Ok(Some(raw))
        } else {
            Ok(None)
        }
    }

    /// Reads and decodes a [`SignedBlock`] by `block_num`.
    pub fn get_signed_block_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<SignedBlock>, BlockLogError> {
        let Some(raw) = self.get_raw_block_by_num(block_num)? else {
            return Ok(None);
        };
        Ok(Some(SignedBlock::from_fc_bytes_exact(&raw, "SignedBlock")?))
    }

    /// Reads and decodes a [`SignedBlock`] by `block_id` using zero-RAM `O(1)` lookup.
    pub fn get_signed_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<SignedBlock>, BlockLogError> {
        let Some(raw) = self.get_raw_block_by_id(block_id)? else {
            return Ok(None);
        };
        Ok(Some(SignedBlock::from_fc_bytes_exact(&raw, "SignedBlock")?))
    }
}

/// Fast Spring `block_num` probe directly from raw `fc::raw(signed_block)` bytes at offset `+14`:
/// `u32::from_be_bytes(raw[14..18]) + 1`.
#[must_use]
pub fn probe_block_num(raw_signed_block: &[u8]) -> Option<u32> {
    if raw_signed_block.len() < MIN_BLOCK_PROBE_BYTES {
        return None;
    }
    let prev_bn = u32::from_be_bytes([
        raw_signed_block[SPRING_BLOCK_NUM_PROBE_OFFSET],
        raw_signed_block[SPRING_BLOCK_NUM_PROBE_OFFSET + 1],
        raw_signed_block[SPRING_BLOCK_NUM_PROBE_OFFSET + 2],
        raw_signed_block[SPRING_BLOCK_NUM_PROBE_OFFSET + 3],
    ]);
    prev_bn.checked_add(1)
}

/// Computes canonical `block_id` by decoding only the leading [`BlockHeader`] from raw
/// `fc::raw(signed_block)` bytes (skipping signature, transactions, and block extensions).
pub fn compute_block_id_from_raw(raw_signed_block: &[u8]) -> Result<Checksum256, BlockLogError> {
    let mut reader = FcReader::new(raw_signed_block);
    let header = BlockHeader::fc_decode(&mut reader)?;
    Ok(header.block_id()?)
}

/// Parses a Spring v1/v2/v3 (or pruned bit-31) preamble from offset `0` of `file`.
pub fn parse_spring_preamble(file: &File, file_len: u64) -> Result<SpringPreamble, BlockLogError> {
    if file_len < 4 {
        return Err(BlockLogError::Corrupt(format!(
            "Spring blocks.log too short ({file_len} bytes) for 4-byte version header"
        )));
    }

    let read_len = usize::try_from(file_len.min(MAX_PREAMBLE_READ_BYTES as u64))
        .unwrap_or(MAX_PREAMBLE_READ_BYTES);
    let mut buf = vec![0u8; read_len];
    read_exact_at(file, 0, &mut buf)?;

    if buf.len() >= 8 && (buf[0..8] == BLOCK_LOG_MAGIC || buf[0..8] == NATIVE_ZSTD_BLOCK_MAGIC) {
        return Err(BlockLogError::Corrupt(
            "detected native antelope-rust block log header where Spring blocks.log was configured"
                .into(),
        ));
    }

    let raw_ver = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
    let is_pruned = (raw_ver & SPRING_PRUNED_VERSION_FLAG) != 0;
    let version = raw_ver & !SPRING_PRUNED_VERSION_FLAG;

    if version == 0 {
        return Err(BlockLogError::Corrupt(
            "incomplete Spring blocks.log preamble (version 0)".into(),
        ));
    }
    if !(SPRING_BLOCK_LOG_MIN_VERSION..=SPRING_BLOCK_LOG_MAX_VERSION).contains(&version) {
        return Err(BlockLogError::Corrupt(format!(
            "unsupported Spring blocks.log version {version} (supported: {SPRING_BLOCK_LOG_MIN_VERSION}..={SPRING_BLOCK_LOG_MAX_VERSION})"
        )));
    }

    match version {
        1 => {
            let mut reader = FcReader::new(&buf[4..]);
            let _genesis = SpringGenesisState::fc_decode(&mut reader)?;
            let g_len = reader.position();
            let genesis_bytes = buf[4..4 + g_len].to_vec();
            let chain_id = sha256_bytes(&genesis_bytes);
            Ok(SpringPreamble {
                version,
                is_pruned,
                first_block_num: 1,
                chain_id,
                genesis_bytes: Some(genesis_bytes),
                header_end_pos: (4 + g_len) as u64,
            })
        }
        2 => {
            if buf.len() < 16 {
                return Err(BlockLogError::Corrupt(
                    "truncated Spring v2 blocks.log preamble".into(),
                ));
            }
            let first_block_num = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
            if first_block_num == 0 {
                return Err(BlockLogError::Corrupt(
                    "Spring v2 preamble has invalid first_block_num = 0".into(),
                ));
            }
            let mut reader = FcReader::new(&buf[8..]);
            let _genesis = SpringGenesisState::fc_decode(&mut reader)?;
            let g_len = reader.position();
            let totem_off = 8 + g_len;
            if buf.len() < totem_off + 8 {
                return Err(BlockLogError::Corrupt(
                    "truncated Spring v2 preamble before npos totem".into(),
                ));
            }
            let totem = u64::from_le_bytes(buf[totem_off..totem_off + 8].try_into().expect("8B"));
            if totem != SPRING_BLOCK_LOG_NPOS {
                return Err(BlockLogError::Corrupt(format!(
                    "invalid Spring v2 preamble totem 0x{totem:016x} (expected npos 0x{:016x})",
                    SPRING_BLOCK_LOG_NPOS
                )));
            }
            let genesis_bytes = buf[8..8 + g_len].to_vec();
            let chain_id = sha256_bytes(&genesis_bytes);
            Ok(SpringPreamble {
                version,
                is_pruned,
                first_block_num,
                chain_id,
                genesis_bytes: Some(genesis_bytes),
                header_end_pos: (totem_off + 8) as u64,
            })
        }
        3 => {
            if buf.len() < 8 {
                return Err(BlockLogError::Corrupt(
                    "truncated Spring v3 blocks.log preamble".into(),
                ));
            }
            let first_block_num = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
            if first_block_num == 0 {
                return Err(BlockLogError::Corrupt(
                    "Spring v3 preamble has invalid first_block_num = 0".into(),
                ));
            }
            if first_block_num == 1 {
                let mut reader = FcReader::new(&buf[8..]);
                let _genesis = SpringGenesisState::fc_decode(&mut reader)?;
                let g_len = reader.position();
                let totem_off = 8 + g_len;
                if buf.len() < totem_off + 8 {
                    return Err(BlockLogError::Corrupt(
                        "truncated Spring v3 genesis preamble before npos totem".into(),
                    ));
                }
                let totem =
                    u64::from_le_bytes(buf[totem_off..totem_off + 8].try_into().expect("8B"));
                if totem != SPRING_BLOCK_LOG_NPOS {
                    return Err(BlockLogError::Corrupt(format!(
                        "invalid Spring v3 genesis preamble totem 0x{totem:016x}"
                    )));
                }
                let genesis_bytes = buf[8..8 + g_len].to_vec();
                let chain_id = sha256_bytes(&genesis_bytes);
                Ok(SpringPreamble {
                    version,
                    is_pruned,
                    first_block_num: 1,
                    chain_id,
                    genesis_bytes: Some(genesis_bytes),
                    header_end_pos: (totem_off + 8) as u64,
                })
            } else {
                if buf.len() < SPRING_V3_CHAIN_ID_PREAMBLE_BYTES as usize {
                    return Err(BlockLogError::Corrupt(
                        "truncated Spring v3 chain_id preamble (expected 48 bytes)".into(),
                    ));
                }
                let chain_id = Checksum256::from_bytes(buf[8..40].try_into().expect("32 bytes"));
                let totem = u64::from_le_bytes(buf[40..48].try_into().expect("8 bytes"));
                if totem != SPRING_BLOCK_LOG_NPOS {
                    return Err(BlockLogError::Corrupt(format!(
                        "invalid Spring v3 chain_id preamble totem 0x{totem:016x}"
                    )));
                }
                Ok(SpringPreamble {
                    version,
                    is_pruned,
                    first_block_num,
                    chain_id,
                    genesis_bytes: None,
                    header_end_pos: SPRING_V3_CHAIN_ID_PREAMBLE_BYTES,
                })
            }
        }
        _ => unreachable!("version already checked to be in 1..=3"),
    }
}

/// Two-phase crash-safe Spring v3 preamble write (`ver=0 -> sync_all -> ver=3 -> sync_all`),
/// matching `AntelopeIO/spring` `block_log.cpp:139`.
fn write_v3_preamble_two_phase(
    file: &mut File,
    first_block_num: u32,
    chain_id: Option<Checksum256>,
    genesis_bytes: Option<&[u8]>,
) -> Result<SpringPreamble, BlockLogError> {
    if first_block_num == 0 {
        return Err(BlockLogError::Corrupt(
            "first_block_num must be >= 1 for Spring v3 preamble".into(),
        ));
    }

    let (buf, effective_chain_id, stored_genesis) = if first_block_num == 1 {
        let gbytes = genesis_bytes.ok_or_else(|| {
            BlockLogError::Corrupt(
                "genesis_bytes required to create Spring v3 blocks.log starting at block 1".into(),
            )
        })?;
        let _ = SpringGenesisState::from_fc_bytes_exact(gbytes, "SpringGenesisState")?;
        let derived = sha256_bytes(gbytes);
        if let Some(cid) = chain_id
            && cid != derived
        {
            return Err(BlockLogError::Corrupt(format!(
                "chain_id {cid} disagrees with genesis_bytes digest {derived}"
            )));
        }
        let mut out = Vec::with_capacity(16 + gbytes.len());
        out.extend_from_slice(&0u32.to_le_bytes()); // Phase 1: ver = 0
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(gbytes);
        out.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
        (out, derived, Some(gbytes.to_vec()))
    } else {
        let cid = chain_id.unwrap_or(Checksum256::ZERO);
        let mut out = Vec::with_capacity(SPRING_V3_CHAIN_ID_PREAMBLE_BYTES as usize);
        out.extend_from_slice(&0u32.to_le_bytes()); // Phase 1: ver = 0
        out.extend_from_slice(&first_block_num.to_le_bytes());
        out.extend_from_slice(cid.as_bytes());
        out.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
        debug_assert_eq!(out.len(), SPRING_V3_CHAIN_ID_PREAMBLE_BYTES as usize);
        (out, cid, None)
    };

    // Phase 1: write full preamble with version = 0 and sync durably.
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&buf)?;
    file.sync_all()?;

    // Phase 2: commit version = 3 at byte 0 and sync durably.
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&SPRING_BLOCK_LOG_WRITE_VERSION.to_le_bytes())?;
    file.sync_all()?;

    Ok(SpringPreamble {
        version: SPRING_BLOCK_LOG_WRITE_VERSION,
        is_pruned: false,
        first_block_num,
        chain_id: effective_chain_id,
        genesis_bytes: stored_genesis,
        header_end_pos: buf.len() as u64,
    })
}

fn inspect_or_heal_sealed_segment(
    catalog: &SegmentCatalog,
    seg: &SegmentMeta,
    read_only: bool,
    chain_id: &mut Option<Checksum256>,
    genesis_bytes: &mut Option<Vec<u8>>,
) -> Result<(SealedSegmentInfo, bool), BlockLogError> {
    let log_file = catalog.open_segment_log(seg).map_err(map_catalog_error)?;
    let file_len = log_file.metadata()?.len();
    let preamble = parse_spring_preamble(&log_file, file_len)?;
    reconcile_chain_identity(&preamble, chain_id, genesis_bytes)?;

    if preamble.is_pruned {
        let (avail_first, last_bn, count, end_of_block_pos, idx_base, in_mem) =
            inspect_pruned_log(&log_file, file_len, &preamble, &seg.index_path)?;
        if count > 0 && last_bn != seg.last_block_num {
            return Err(BlockLogError::Corrupt(format!(
                "pruned segment {} ends at block {last_bn}, filename declares {}",
                seg.log_path.display(),
                seg.last_block_num
            )));
        }
        return Ok((
            SealedSegmentInfo {
                preamble,
                available_first_block_num: avail_first,
                last_block_num: last_bn,
                block_count: count,
                end_of_block_pos,
                index_base_block_num: idx_base,
                in_memory_offsets: in_mem,
            },
            false,
        ));
    }

    if preamble.first_block_num != seg.first_block_num {
        return Err(BlockLogError::Corrupt(format!(
            "segment {} preamble first_block_num {} disagrees with filename {}",
            seg.log_path.display(),
            preamble.first_block_num,
            seg.first_block_num
        )));
    }

    let expected_count = seg.block_span();
    let expected_idx_bytes = expected_count * (SPRING_INDEX_ENTRY_BYTES as u64);

    // O(1) index validation: check file size, entry[0], penultimate link, and tail entry.
    if seg.has_index
        && let Some(idx_file) = catalog.open_segment_index(seg).map_err(map_catalog_error)?
    {
        let idx_len = idx_file.metadata()?.len();
        if idx_len == expected_idx_bytes
            && verify_index_ends_o1(
                &log_file,
                file_len,
                &idx_file,
                &preamble,
                expected_count,
                false,
            )?
        {
            return Ok((
                SealedSegmentInfo {
                    preamble,
                    available_first_block_num: seg.first_block_num,
                    last_block_num: seg.last_block_num,
                    block_count: expected_count,
                    end_of_block_pos: file_len,
                    index_base_block_num: seg.first_block_num,
                    in_memory_offsets: None,
                },
                false,
            ));
        }
    }

    // Missing or mismatched index on a sealed segment: rebuild via backward `u64` jump pointers
    // WITHOUT full-decoding old blocks.
    let offsets = rebuild_offsets_backward(&log_file, file_len, &preamble)?;
    if offsets.len() as u64 != expected_count {
        return Err(BlockLogError::Corrupt(format!(
            "sealed segment {} contains {} blocks, filename expects {expected_count}",
            seg.log_path.display(),
            offsets.len()
        )));
    }

    if !read_only {
        catalog.fd_cache().evict_path(&seg.index_path);
        write_index_file_atomic(&seg.index_path, &offsets)?;
        Ok((
            SealedSegmentInfo {
                preamble,
                available_first_block_num: seg.first_block_num,
                last_block_num: seg.last_block_num,
                block_count: expected_count,
                end_of_block_pos: file_len,
                index_base_block_num: seg.first_block_num,
                in_memory_offsets: None,
            },
            true,
        ))
    } else {
        Ok((
            SealedSegmentInfo {
                preamble,
                available_first_block_num: seg.first_block_num,
                last_block_num: seg.last_block_num,
                block_count: expected_count,
                end_of_block_pos: file_len,
                index_base_block_num: seg.first_block_num,
                in_memory_offsets: Some(offsets),
            },
            false,
        ))
    }
}

#[allow(clippy::too_many_lines)]
fn open_existing_active_segment(
    log_path: &Path,
    idx_path: &Path,
    read_only: bool,
    recovery: TailRecoveryMode,
    chain_id: &mut Option<Checksum256>,
    genesis_bytes: &mut Option<Vec<u8>>,
) -> Result<(ActiveSpringSegment, u64, bool), BlockLogError> {
    let log_file = if read_only {
        File::open(log_path)?
    } else {
        OpenOptions::new().read(true).write(true).open(log_path)?
    };
    let orig_log_len = log_file.metadata()?.len();
    let preamble = parse_spring_preamble(&log_file, orig_log_len)?;
    reconcile_chain_identity(&preamble, chain_id, genesis_bytes)?;

    if preamble.is_pruned {
        if !read_only {
            return Err(BlockLogError::Corrupt(
                "pruned Spring blocks.log (bit 31 set) is supported in read-only mode only".into(),
            ));
        }
        let (avail_first, _last_bn, count, end_of_block_pos, idx_base, in_mem) =
            inspect_pruned_log(&log_file, orig_log_len, &preamble, idx_path)?;
        let (index_file, index_bytes) = if in_mem.is_some() {
            (None, 0)
        } else {
            let f = File::open(idx_path)?;
            let len = f.metadata()?.len();
            (Some(f), len)
        };
        return Ok((
            ActiveSpringSegment {
                log_file,
                index_file,
                available_first_block_num: avail_first,
                block_count: count,
                end_of_block_pos,
                log_bytes: orig_log_len,
                index_base_block_num: idx_base,
                index_bytes,
                in_memory_offsets: in_mem,
                preamble,
            },
            0,
            false,
        ));
    }

    // Empty active log (preamble only, 0 blocks).
    if orig_log_len == preamble.header_end_pos {
        let index_file = if read_only {
            None
        } else {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(idx_path)?;
            if f.metadata()?.len() != 0 {
                f.set_len(0)?;
                f.sync_all()?;
            }
            Some(f)
        };
        return Ok((
            ActiveSpringSegment {
                log_file,
                index_file,
                available_first_block_num: preamble.first_block_num,
                block_count: 0,
                end_of_block_pos: preamble.header_end_pos,
                log_bytes: preamble.header_end_pos,
                index_base_block_num: preamble.first_block_num,
                index_bytes: 0,
                in_memory_offsets: None,
                preamble,
            },
            0,
            false,
        ));
    }

    // Open companion `blocks.index` (create if RW, optional if RO).
    let mut index_file = if read_only {
        match File::open(idx_path) {
            Ok(f) => Some(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(BlockLogError::Io(e)),
        }
    } else {
        Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(idx_path)?,
        )
    };

    // An explicit repair (PRR-057) skips Tiers 1-3 and fully decodes every block (Tier 4),
    // like Spring's `repair_log`; the original files were backed up before.
    let bounded = recovery == TailRecoveryMode::Bounded;

    // Tier 1: O(1) clean-tail verification when `blocks.index` exists and is 8-byte aligned.
    if bounded && let Some(ref idx_f) = index_file {
        let orig_idx_len = idx_f.metadata()?.len();
        if orig_idx_len > 0 && orig_idx_len.is_multiple_of(SPRING_INDEX_ENTRY_BYTES as u64) {
            let count = orig_idx_len / (SPRING_INDEX_ENTRY_BYTES as u64);
            if verify_index_ends_o1(&log_file, orig_log_len, idx_f, &preamble, count, true)? {
                return Ok((
                    ActiveSpringSegment {
                        log_file,
                        index_file,
                        available_first_block_num: preamble.first_block_num,
                        block_count: count,
                        end_of_block_pos: orig_log_len,
                        log_bytes: orig_log_len,
                        index_base_block_num: preamble.first_block_num,
                        index_bytes: orig_idx_len,
                        in_memory_offsets: None,
                        preamble,
                    },
                    0,
                    false,
                ));
            }
        }
    }

    // Tier 2 (RW O(1) torn-tail recovery via `index.last()`):
    // When `blocks.index` has a valid prefix, unwind any trailing corrupt index entries, decode
    // the last indexed block to locate its exact boundary, recover any complete unindexed blocks
    // following it, and truncate a bounded torn tail on `blocks.log` + `blocks.index` (after
    // backing it up). If the bytes after the last decodable block are not a bounded torn tail,
    // nothing is modified here and the index is rebuilt by Tier 3 instead (PRR-057).
    if !read_only
        && bounded
        && let Some(ref mut idx_f) = index_file
        && let Some(recovered) =
            try_recover_torn_tail_via_index(&log_file, orig_log_len, idx_f, &preamble)?
    {
        let authorized = if recovered.valid_log_end < orig_log_len {
            authorize_tail_truncation(
                &log_file,
                TornTail {
                    path: log_path,
                    valid_end: recovered.valid_log_end,
                    file_len: orig_log_len,
                    declared_record_end: None,
                },
                recovery,
                BLOCK_LOG_REPAIR_HINT,
            )
        } else {
            Ok(None)
        };
        match authorized {
            Ok(_) => {
                let RecoveredTail {
                    valid_count,
                    valid_log_end,
                    mut idx_mutated,
                    extra_offsets,
                } = recovered;
                if !extra_offsets.is_empty() {
                    idx_mutated = true;
                    let write_start = (valid_count - extra_offsets.len() as u64)
                        * (SPRING_INDEX_ENTRY_BYTES as u64);
                    idx_f.seek(SeekFrom::Start(write_start))?;
                    let mut buf =
                        Vec::with_capacity(extra_offsets.len() * SPRING_INDEX_ENTRY_BYTES);
                    for off in extra_offsets {
                        buf.extend_from_slice(&off.to_le_bytes());
                    }
                    idx_f.write_all(&buf)?;
                }
                let truncated_tail_bytes = orig_log_len - valid_log_end;
                if truncated_tail_bytes > 0 {
                    log_file.set_len(valid_log_end)?;
                    log_file.sync_all()?;
                }
                let valid_idx_bytes = valid_count * (SPRING_INDEX_ENTRY_BYTES as u64);
                if idx_mutated || idx_f.metadata()?.len() != valid_idx_bytes {
                    idx_f.set_len(valid_idx_bytes)?;
                    idx_f.sync_all()?;
                }
                return Ok((
                    ActiveSpringSegment {
                        log_file,
                        index_file,
                        available_first_block_num: preamble.first_block_num,
                        block_count: valid_count,
                        end_of_block_pos: valid_log_end,
                        log_bytes: valid_log_end,
                        index_base_block_num: preamble.first_block_num,
                        index_bytes: valid_idx_bytes,
                        in_memory_offsets: None,
                        preamble,
                    },
                    truncated_tail_bytes,
                    idx_mutated,
                ));
            }
            Err(TailRecoveryError::Refused(_)) => {}
            Err(TailRecoveryError::Io(e)) => return Err(BlockLogError::Io(e)),
        }
    }

    // Tier 3: Missing or totally corrupt `blocks.index` — rebuild via backward `u64` jump
    // pointers WITHOUT full-decoding old blocks!
    if bounded && let Ok(offsets) = rebuild_offsets_backward(&log_file, orig_log_len, &preamble) {
        let count = offsets.len() as u64;
        if read_only {
            return Ok((
                ActiveSpringSegment {
                    log_file,
                    index_file: None,
                    available_first_block_num: preamble.first_block_num,
                    block_count: count,
                    end_of_block_pos: orig_log_len,
                    log_bytes: orig_log_len,
                    index_base_block_num: preamble.first_block_num,
                    index_bytes: 0,
                    in_memory_offsets: Some(offsets),
                    preamble,
                },
                0,
                false,
            ));
        }

        // Drop old handle before atomic replace on Windows, then reopen RW.
        drop(index_file);
        write_index_file_atomic(idx_path, &offsets)?;
        let rebuilt_idx = OpenOptions::new().read(true).write(true).open(idx_path)?;
        let idx_bytes = count * (SPRING_INDEX_ENTRY_BYTES as u64);
        return Ok((
            ActiveSpringSegment {
                log_file,
                index_file: Some(rebuilt_idx),
                available_first_block_num: preamble.first_block_num,
                block_count: count,
                end_of_block_pos: orig_log_len,
                log_bytes: orig_log_len,
                index_base_block_num: preamble.first_block_num,
                index_bytes: idx_bytes,
                in_memory_offsets: None,
                preamble,
            },
            0,
            true,
        ));
    }

    // Tier 4 (RW fallback): BOTH `blocks.index` missing/corrupt AND `blocks.log` has a torn tail.
    if read_only {
        return Err(BlockLogError::ReadOnlyRecoveryRequired(
            "Spring blocks.log has corrupt tail or unreadable index in read-only mode".into(),
        ));
    }

    let (offsets, valid_log_end) = recover_forward_scan(&log_file, orig_log_len, &preamble)?;
    // Only a bounded torn tail may be cut; deeper corruption fails closed untouched (PRR-057).
    authorize_tail_truncation(
        &log_file,
        TornTail {
            path: log_path,
            valid_end: valid_log_end,
            file_len: orig_log_len,
            declared_record_end: None,
        },
        recovery,
        BLOCK_LOG_REPAIR_HINT,
    )
    .map_err(map_tail_error)?;
    let truncated_tail_bytes = orig_log_len - valid_log_end;
    if truncated_tail_bytes > 0 {
        log_file.set_len(valid_log_end)?;
        log_file.sync_all()?;
    }
    drop(index_file);
    write_index_file_atomic(idx_path, &offsets)?;
    let rebuilt_idx = OpenOptions::new().read(true).write(true).open(idx_path)?;
    let count = offsets.len() as u64;
    let idx_bytes = count * (SPRING_INDEX_ENTRY_BYTES as u64);
    Ok((
        ActiveSpringSegment {
            log_file,
            index_file: Some(rebuilt_idx),
            available_first_block_num: preamble.first_block_num,
            block_count: count,
            end_of_block_pos: valid_log_end,
            log_bytes: valid_log_end,
            index_base_block_num: preamble.first_block_num,
            index_bytes: idx_bytes,
            in_memory_offsets: None,
            preamble,
        },
        truncated_tail_bytes,
        true,
    ))
}

/// Inspects a Spring pruned `blocks.log` (`ver |= 0x8000_0000`) without ever reading into its
/// sparse hole-punched prefix `[header_end_pos .. pos(available_first))`.
///
/// Returns `(available_first_block_num, last_block_num, block_count, end_of_block_pos,
/// index_base_block_num, in_memory_offsets)`.
#[allow(clippy::type_complexity)]
fn inspect_pruned_log(
    log_file: &File,
    file_len: u64,
    preamble: &SpringPreamble,
    idx_path: &Path,
) -> Result<(u32, u32, u64, u64, u32, Option<Vec<u64>>), BlockLogError> {
    if file_len < preamble.header_end_pos + 4 {
        return Err(BlockLogError::Corrupt(
            "pruned Spring blocks.log too short for 4-byte num_blocks_in_log trailer".into(),
        ));
    }
    let end_of_block_pos = file_len - 4;
    let mut trailer = [0u8; 4];
    read_exact_at(log_file, end_of_block_pos, &mut trailer)?;
    let num_blocks_in_log = u32::from_le_bytes(trailer);

    if num_blocks_in_log == 0 {
        return Ok((preamble.first_block_num, 0, 0, end_of_block_pos, 0, None));
    }

    // Read the single tail block via trailing `u64 LE` offset at `end_of_block_pos - 8`.
    if end_of_block_pos < preamble.header_end_pos + 8 {
        return Err(BlockLogError::Corrupt(
            "pruned Spring blocks.log too short for trailing block offset".into(),
        ));
    }
    let last_pos = read_u64_le_at(log_file, end_of_block_pos - 8)?;
    let last_bn = verify_record_at(log_file, last_pos, end_of_block_pos, None, true)?;
    let available_first = last_bn
        .checked_sub(num_blocks_in_log - 1)
        .ok_or_else(|| {
            BlockLogError::Corrupt(format!(
                "pruned Spring trailer num_blocks_in_log {num_blocks_in_log} exceeds last_block_num {last_bn}"
            ))
        })?;
    if available_first < preamble.first_block_num {
        return Err(BlockLogError::Corrupt(format!(
            "pruned Spring available_first {available_first} precedes preamble first_block_num {}",
            preamble.first_block_num
        )));
    }

    let full_span = u64::from(last_bn - preamble.first_block_num) + 1;
    let full_idx_bytes = full_span * (SPRING_INDEX_ENTRY_BYTES as u64);
    let compact_idx_bytes = u64::from(num_blocks_in_log) * (SPRING_INDEX_ENTRY_BYTES as u64);

    if let Ok(idx_file) = File::open(idx_path) {
        let idx_len = idx_file.metadata()?.len();
        // Layout A (canonical Spring): hole-punched index starting at `preamble.first_block_num`.
        if idx_len == full_idx_bytes
            && verify_pruned_index_bounds(
                log_file,
                &idx_file,
                preamble,
                available_first,
                last_bn,
                last_pos,
                end_of_block_pos,
                preamble.first_block_num,
            )?
        {
            return Ok((
                available_first,
                last_bn,
                u64::from(num_blocks_in_log),
                end_of_block_pos,
                preamble.first_block_num,
                None,
            ));
        }

        // Layout B (compact pruned index): index starting directly at `available_first`.
        if idx_len == compact_idx_bytes
            && verify_pruned_index_bounds(
                log_file,
                &idx_file,
                preamble,
                available_first,
                last_bn,
                last_pos,
                end_of_block_pos,
                available_first,
            )?
        {
            return Ok((
                available_first,
                last_bn,
                u64::from(num_blocks_in_log),
                end_of_block_pos,
                available_first,
                None,
            ));
        }
    }

    // Missing or unrecognized `.index` on pruned RO log: walk backward EXACTLY `num_blocks_in_log`
    // pointers from `end_of_block_pos` without ever touching the sparse hole before `available_first`.
    let offsets = rebuild_pruned_offsets_backward(
        log_file,
        end_of_block_pos,
        preamble,
        num_blocks_in_log,
        last_bn,
    )?;
    Ok((
        available_first,
        last_bn,
        u64::from(num_blocks_in_log),
        end_of_block_pos,
        available_first,
        Some(offsets),
    ))
}

#[allow(clippy::too_many_arguments)]
fn verify_pruned_index_bounds(
    log_file: &File,
    idx_file: &File,
    preamble: &SpringPreamble,
    available_first: u32,
    last_bn: u32,
    expected_last_pos: u64,
    end_of_block_pos: u64,
    index_base: u32,
) -> Result<bool, BlockLogError> {
    let last_idx_off = u64::from(last_bn - index_base) * (SPRING_INDEX_ENTRY_BYTES as u64);
    let idx_last_pos = read_u64_le_at(idx_file, last_idx_off)?;
    if idx_last_pos != expected_last_pos {
        return Ok(false);
    }

    let first_idx_off = u64::from(available_first - index_base) * (SPRING_INDEX_ENTRY_BYTES as u64);
    let first_pos = read_u64_le_at(idx_file, first_idx_off)?;
    if first_pos < preamble.header_end_pos
        || first_pos.saturating_add((MIN_BLOCK_PROBE_BYTES as u64) + 8) > end_of_block_pos
    {
        return Ok(false);
    }
    let Some(probed) = probe_block_num_at_file(log_file, first_pos)? else {
        return Ok(false);
    };
    Ok(probed == available_first)
}

fn rebuild_pruned_offsets_backward(
    log_file: &File,
    end_of_block_pos: u64,
    preamble: &SpringPreamble,
    num_blocks_in_log: u32,
    last_bn: u32,
) -> Result<Vec<u64>, BlockLogError> {
    let mut rev = Vec::with_capacity(num_blocks_in_log as usize);
    let mut cursor = end_of_block_pos;
    let mut expected_bn = last_bn;

    for step in 0..num_blocks_in_log {
        if cursor < preamble.header_end_pos + 8 {
            return Err(BlockLogError::Corrupt(
                "pruned backward walk underflowed header boundary".into(),
            ));
        }
        let pos = read_u64_le_at(log_file, cursor - 8)?;
        if pos < preamble.header_end_pos
            || pos.saturating_add((MIN_BLOCK_PROBE_BYTES as u64) + 8) > cursor
        {
            return Err(BlockLogError::Corrupt(format!(
                "corrupt backward offset {pos} at step {step} in pruned Spring log"
            )));
        }
        let raw_len = cursor - pos - 8;
        if raw_len > MAX_SPRING_BLOCK_PAYLOAD_BYTES as u64 {
            return Err(BlockLogError::Corrupt(format!(
                "pruned block payload {raw_len} exceeds {} byte ceiling",
                MAX_SPRING_BLOCK_PAYLOAD_BYTES
            )));
        }
        let Some(probed) = probe_block_num_at_file(log_file, pos)? else {
            return Err(BlockLogError::Corrupt(
                "failed pos+14 block_num probe during pruned backward walk".into(),
            ));
        };
        if probed != expected_bn {
            return Err(BlockLogError::Corrupt(format!(
                "pruned backward walk expected block {expected_bn}, probed {probed}"
            )));
        }
        rev.push(pos);
        cursor = pos;
        if step + 1 < num_blocks_in_log {
            expected_bn = expected_bn.checked_sub(1).ok_or_else(|| {
                BlockLogError::Corrupt("block number underflow in pruned backward walk".into())
            })?;
        }
    }

    rev.reverse();
    Ok(rev)
}

/// O(1) verification of a non-pruned `blocks.log` + `blocks.index` pair.
///
/// Checks ONLY:
/// 1. `index[0] == preamble.header_end_pos` (and fast-probes `first_block_num`).
/// 2. If `count >= 2`: `index[count - 2]` equals the trailing `u64` at `last_pos - 8`.
/// 3. `index[count - 1]` points to the tail record ending at `log_len`, with matching trailing
///    `u64` offset, matching `block_num`, and (when `full_decode_tail`) exact `SignedBlock` decode.
fn verify_index_ends_o1(
    log_file: &File,
    log_len: u64,
    idx_file: &File,
    preamble: &SpringPreamble,
    count: u64,
    full_decode_tail: bool,
) -> Result<bool, BlockLogError> {
    if count == 0 {
        return Ok(log_len == preamble.header_end_pos);
    }

    let first_pos = read_u64_le_at(idx_file, 0)?;
    if first_pos != preamble.header_end_pos {
        return Ok(false);
    }
    if first_pos.saturating_add((MIN_BLOCK_PROBE_BYTES as u64) + 8) > log_len {
        return Ok(false);
    }
    if probe_block_num_at_file(log_file, first_pos)? != Some(preamble.first_block_num) {
        return Ok(false);
    }

    let last_idx_off = (count - 1) * (SPRING_INDEX_ENTRY_BYTES as u64);
    let last_pos = read_u64_le_at(idx_file, last_idx_off)?;
    if last_pos < preamble.header_end_pos
        || last_pos.saturating_add((MIN_BLOCK_PROBE_BYTES as u64) + 8) > log_len
    {
        return Ok(false);
    }

    if count >= 2 {
        let prev_idx_off = (count - 2) * (SPRING_INDEX_ENTRY_BYTES as u64);
        let prev_pos = read_u64_le_at(idx_file, prev_idx_off)?;
        if last_pos < preamble.header_end_pos + 8 {
            return Ok(false);
        }
        let stored_prev = read_u64_le_at(log_file, last_pos - 8)?;
        if stored_prev != prev_pos {
            return Ok(false);
        }
    }

    let Some(delta) = u32::try_from(count - 1).ok() else {
        return Ok(false);
    };
    let Some(expected_last_bn) = preamble.first_block_num.checked_add(delta) else {
        return Ok(false);
    };
    Ok(verify_record_at(
        log_file,
        last_pos,
        log_len,
        Some(expected_last_bn),
        full_decode_tail,
    )
    .is_ok())
}

/// Attempts `O(1)` torn-tail recovery using `blocks.index` tail entries.
///
/// Handles:
/// - Torn garbage appended to `blocks.log` after the last indexed block,
/// - Torn/partial trailing bytes appended to `blocks.index` simultaneously,
/// - Complete blocks written to `blocks.log` right before a crash prior to updating `blocks.index`.
///
/// Result of index-anchored Tier 2 recovery, computed without modifying any file.
#[derive(Debug)]
struct RecoveredTail {
    /// Number of blocks verified (indexed prefix plus complete unindexed blocks after it).
    valid_count: u64,
    /// End offset of the last verified block.
    valid_log_end: u64,
    /// Whether the existing index prefix has to be trimmed (torn or corrupt trailing entries).
    idx_mutated: bool,
    /// Offsets of complete unindexed blocks to append to `blocks.index`.
    extra_offsets: Vec<u64>,
}

/// Returns `Ok(Some(RecoveredTail))` when index-anchored recovery finds an anchor, or `Ok(None)`
/// if `blocks.index` is empty or completely unusable (triggering Tier 3 backward-pointer
/// rebuild). Never writes: the caller decides whether the tail may be truncated (PRR-057) and
/// only then appends `extra_offsets` and trims the files.
fn try_recover_torn_tail_via_index(
    log_file: &File,
    orig_log_len: u64,
    idx_file: &File,
    preamble: &SpringPreamble,
) -> Result<Option<RecoveredTail>, BlockLogError> {
    let orig_idx_len = idx_file.metadata()?.len();
    let aligned_entries = orig_idx_len / (SPRING_INDEX_ENTRY_BYTES as u64);
    if aligned_entries == 0 {
        return Ok(None);
    }

    // Quick sanity check on entry 0: if index entry 0 doesn't match header_end_pos, rebuild fresh.
    let first_pos = read_u64_le_at(idx_file, 0)?;
    if first_pos != preamble.header_end_pos {
        return Ok(None);
    }

    let mut idx_mutated = !orig_idx_len.is_multiple_of(SPRING_INDEX_ENTRY_BYTES as u64);
    let mut candidate_count = aligned_entries;

    // Unwind from `index.last()` until we find the highest indexed entry whose `SignedBlock` +
    // trailing `u64` offset is intact on disk. Normally succeeds on the very first step (O(1))!
    let mut anchor: Option<(u64, u64)> = None;
    while candidate_count > 0 {
        let entry_pos = read_u64_le_at(
            idx_file,
            (candidate_count - 1) * (SPRING_INDEX_ENTRY_BYTES as u64),
        )?;
        let Some(expected_bn) = u32::try_from(candidate_count - 1)
            .ok()
            .and_then(|d| preamble.first_block_num.checked_add(d))
        else {
            candidate_count -= 1;
            idx_mutated = true;
            continue;
        };

        if entry_pos >= preamble.header_end_pos
            && entry_pos < orig_log_len
            && let Some(rec_end) =
                decode_complete_record_at(log_file, entry_pos, orig_log_len, expected_bn)?
        {
            // If `candidate_count >= 2`, also check the penultimate backward link.
            let prev_ok = if candidate_count >= 2 {
                let prev_pos = read_u64_le_at(
                    idx_file,
                    (candidate_count - 2) * (SPRING_INDEX_ENTRY_BYTES as u64),
                )?;
                entry_pos >= preamble.header_end_pos + 8
                    && read_u64_le_at(log_file, entry_pos - 8)? == prev_pos
            } else {
                entry_pos == preamble.header_end_pos
            };
            if prev_ok {
                anchor = Some((candidate_count, rec_end));
                break;
            }
        }
        candidate_count -= 1;
        idx_mutated = true;
    }

    let Some((mut valid_count, mut cursor)) = anchor else {
        return Ok(None);
    };

    // Check whether any complete unindexed blocks were written to `blocks.log` immediately after
    // `anchor` before a crash (e.g. crash between `blocks.log` write and `blocks.index` write).
    let mut extra_offsets = Vec::new();
    while cursor < orig_log_len {
        let Some(next_bn) = u32::try_from(valid_count)
            .ok()
            .and_then(|d| preamble.first_block_num.checked_add(d))
        else {
            break;
        };
        let Some(rec_end) = decode_complete_record_at(log_file, cursor, orig_log_len, next_bn)?
        else {
            break;
        };
        extra_offsets.push(cursor);
        valid_count += 1;
        cursor = rec_end;
    }

    Ok(Some(RecoveredTail {
        valid_count,
        valid_log_end: cursor,
        idx_mutated,
        extra_offsets,
    }))
}

/// Rebuilds the complete offset vector for a clean non-pruned `blocks.log` by walking backward
/// through trailing `u64 LE` jump pointers without full-decoding old blocks.
///
/// Only the single tail block is full-decoded (`SignedBlock::from_fc_bytes_exact`); every older
/// block reads ONLY 8 bytes (trailing `u64` offset) + 4 bytes (fast `block_num` probe at `pos+14`).
fn rebuild_offsets_backward(
    log_file: &File,
    log_len: u64,
    preamble: &SpringPreamble,
) -> Result<Vec<u64>, BlockLogError> {
    if log_len == preamble.header_end_pos {
        return Ok(Vec::new());
    }
    if log_len < preamble.header_end_pos + 8 {
        return Err(BlockLogError::Corrupt(
            "blocks.log shorter than preamble + 8-byte trailer".into(),
        ));
    }

    let mut rev_offsets = Vec::new();
    let mut cursor = log_len;
    let mut next_expected_bn: Option<u32> = None;

    while cursor > preamble.header_end_pos {
        if cursor < preamble.header_end_pos + 8 {
            return Err(BlockLogError::Corrupt(
                "backward jump pointer walk underflowed preamble boundary".into(),
            ));
        }
        let pos = read_u64_le_at(log_file, cursor - 8)?;
        if pos < preamble.header_end_pos
            || pos.saturating_add((MIN_BLOCK_PROBE_BYTES as u64) + 8) > cursor
        {
            return Err(BlockLogError::Corrupt(format!(
                "corrupt backward offset {pos} at cursor {cursor}"
            )));
        }
        let raw_len = cursor - pos - 8;
        if raw_len > MAX_SPRING_BLOCK_PAYLOAD_BYTES as u64 {
            return Err(BlockLogError::Corrupt(format!(
                "block payload {raw_len} exceeds {} byte ceiling",
                MAX_SPRING_BLOCK_PAYLOAD_BYTES
            )));
        }

        // Full-decode ONLY the single tail block; older blocks use fast `pos+14` probe only!
        let bn = if rev_offsets.is_empty() {
            verify_record_at(log_file, pos, cursor, None, true)?
        } else {
            let Some(probed) = probe_block_num_at_file(log_file, pos)? else {
                return Err(BlockLogError::Corrupt(
                    "failed pos+14 fast block_num probe during backward rebuild".into(),
                ));
            };
            probed
        };

        if let Some(expected) = next_expected_bn
            && bn != expected
        {
            return Err(BlockLogError::Corrupt(format!(
                "non-contiguous block {bn} during backward index rebuild (expected {expected})"
            )));
        }

        rev_offsets.push(pos);
        cursor = pos;
        next_expected_bn = bn.checked_sub(1);
    }

    rev_offsets.reverse();

    // Verify block 0's fast-probed block number matches `preamble.first_block_num`.
    if let Some(&first_pos) = rev_offsets.first() {
        let first_bn = probe_block_num_at_file(log_file, first_pos)?.ok_or_else(|| {
            BlockLogError::Corrupt("failed pos+14 probe on first block during rebuild".into())
        })?;
        if first_bn != preamble.first_block_num {
            return Err(BlockLogError::Corrupt(format!(
                "rebuilt first block {first_bn} disagrees with preamble first_block_num {}",
                preamble.first_block_num
            )));
        }
    }

    Ok(rev_offsets)
}

/// Forward fallback recovery used only when BOTH `blocks.index` is missing/corrupt AND
/// `blocks.log` has a torn tail that prevents backward traversal from `EOF`.
fn recover_forward_scan(
    log_file: &File,
    orig_log_len: u64,
    preamble: &SpringPreamble,
) -> Result<(Vec<u64>, u64), BlockLogError> {
    let mut offsets = Vec::new();
    let mut cursor = preamble.header_end_pos;
    let mut expected_bn = preamble.first_block_num;

    while cursor < orig_log_len {
        let Some(rec_end) = decode_complete_record_at(log_file, cursor, orig_log_len, expected_bn)?
        else {
            break;
        };
        offsets.push(cursor);
        cursor = rec_end;
        let Some(next_bn) = expected_bn.checked_add(1) else {
            break;
        };
        expected_bn = next_bn;
    }

    Ok((offsets, cursor))
}

/// Decodes a complete `[fc::raw(signed_block)][u64 LE start_offset]` starting at `start` without
/// knowing its end beforehand, returning `Ok(Some(record_end))` iff both the `SignedBlock` and
/// its trailing `u64 LE == start` and `block_num == expected_bn` are intact within `file_len`.
fn decode_complete_record_at(
    log_file: &File,
    start: u64,
    file_len: u64,
    expected_bn: u32,
) -> Result<Option<u64>, BlockLogError> {
    if start >= file_len {
        return Ok(None);
    }
    let avail = file_len - start;
    if avail < (MIN_BLOCK_PROBE_BYTES as u64) + 8 {
        return Ok(None);
    }
    if probe_block_num_at_file(log_file, start)? != Some(expected_bn) {
        return Ok(None);
    }

    // Incrementally grow the read window so tiny blocks near EOF never allocate 64 MiB while
    // large multi-MB blocks still decode cleanly.
    let max_window = avail.min((MAX_SPRING_BLOCK_PAYLOAD_BYTES + 8) as u64) as usize;
    let mut window = max_window.min(64 * 1024);

    loop {
        let mut buf = vec![0u8; window];
        read_exact_at(log_file, start, &mut buf)?;
        let mut reader = FcReader::new(&buf);
        match SignedBlock::fc_decode(&mut reader) {
            Ok(block) => {
                let consumed = reader.position();
                if consumed > MAX_SPRING_BLOCK_PAYLOAD_BYTES {
                    return Ok(None);
                }
                if block.block_num() != expected_bn {
                    return Ok(None);
                }
                let trailer_start = start + (consumed as u64);
                if trailer_start + 8 > file_len {
                    return Ok(None);
                }
                let stored_start = if consumed + 8 <= buf.len() {
                    u64::from_le_bytes(buf[consumed..consumed + 8].try_into().expect("8 bytes"))
                } else {
                    read_u64_le_at(log_file, trailer_start)?
                };
                if stored_start != start {
                    return Ok(None);
                }
                return Ok(Some(trailer_start + 8));
            }
            Err(CodecError::UnexpectedEof { .. }) if window < max_window => {
                window = (window * 2).min(max_window);
            }
            Err(_) => return Ok(None),
        }
    }
}

/// Verifies a record occupying `[start .. end_exclusive)` (payload `[start .. end_exclusive - 8)`
/// + trailing `u64 LE start` at `[end_exclusive - 8 .. end_exclusive)`).
fn verify_record_at(
    log_file: &File,
    start: u64,
    end_exclusive: u64,
    expected_bn: Option<u32>,
    full_decode: bool,
) -> Result<u32, BlockLogError> {
    if end_exclusive < start.saturating_add(8) {
        return Err(BlockLogError::Corrupt(format!(
            "record span [{start}..{end_exclusive}) smaller than 8-byte trailing offset"
        )));
    }
    let raw_len = end_exclusive - start - 8;
    if raw_len < MIN_BLOCK_PROBE_BYTES as u64 || raw_len > MAX_SPRING_BLOCK_PAYLOAD_BYTES as u64 {
        return Err(BlockLogError::Corrupt(format!(
            "invalid Spring block payload length {raw_len} at offset {start}"
        )));
    }

    let stored_start = read_u64_le_at(log_file, end_exclusive - 8)?;
    if stored_start != start {
        return Err(BlockLogError::Corrupt(format!(
            "trailing offset mismatch at {start}: stored {stored_start}"
        )));
    }

    let probed = probe_block_num_at_file(log_file, start)?.ok_or_else(|| {
        BlockLogError::Corrupt(format!(
            "failed pos+14 fast block_num probe at offset {start}"
        ))
    })?;
    if let Some(exp) = expected_bn
        && probed != exp
    {
        return Err(BlockLogError::Corrupt(format!(
            "block_num probe mismatch at {start}: expected {exp}, got {probed}"
        )));
    }

    if full_decode {
        let mut raw = vec![0u8; raw_len as usize];
        read_exact_at(log_file, start, &mut raw)?;
        let decoded = SignedBlock::from_fc_bytes_exact(&raw, "SignedBlock")?;
        if decoded.block_num() != probed {
            return Err(BlockLogError::Corrupt(format!(
                "decoded block_num {} disagrees with fast probe {probed}",
                decoded.block_num()
            )));
        }
    }

    Ok(probed)
}

fn read_offset_from_source(
    idx_file: Option<&File>,
    in_memory_offsets: Option<&[u64]>,
    index_base: u32,
    block_num: u32,
) -> Result<u64, BlockLogError> {
    let rel = block_num.checked_sub(index_base).ok_or_else(|| {
        BlockLogError::Corrupt(format!(
            "block {block_num} precedes index base {index_base}"
        ))
    })?;
    if let Some(offsets) = in_memory_offsets {
        return offsets.get(rel as usize).copied().ok_or_else(|| {
            BlockLogError::Corrupt(format!(
                "in-memory index out of bounds for block {block_num}"
            ))
        });
    }
    let f = idx_file.ok_or_else(|| {
        BlockLogError::Corrupt(format!("missing index handle for block {block_num}"))
    })?;
    read_u64_le_at(f, u64::from(rel) * (SPRING_INDEX_ENTRY_BYTES as u64))
}

fn validate_record_span(
    pos: u64,
    next_pos: u64,
    header_end_pos: u64,
    end_of_block_pos: u64,
    block_num: u32,
) -> Result<(u64, u64), BlockLogError> {
    if pos == SPRING_BLOCK_LOG_NPOS || pos < header_end_pos || next_pos > end_of_block_pos {
        return Err(BlockLogError::Corrupt(format!(
            "out-of-bounds Spring index span [{pos}..{next_pos}) for block {block_num}"
        )));
    }
    let raw_len = next_pos
        .checked_sub(pos)
        .and_then(|span| span.checked_sub(8))
        .ok_or_else(|| {
            BlockLogError::Corrupt(format!(
                "underflowed Spring index span [{pos}..{next_pos}) for block {block_num}"
            ))
        })?;
    if raw_len < MIN_BLOCK_PROBE_BYTES as u64 || raw_len > MAX_SPRING_BLOCK_PAYLOAD_BYTES as u64 {
        return Err(BlockLogError::Corrupt(format!(
            "invalid Spring block length {raw_len} for block {block_num}"
        )));
    }
    Ok((pos, raw_len))
}

fn read_and_verify_record(
    log_file: &File,
    pos: u64,
    raw_len: u64,
    expected_bn: u32,
) -> Result<Vec<u8>, BlockLogError> {
    let total = (raw_len as usize) + SPRING_INDEX_ENTRY_BYTES;
    let mut buf = vec![0u8; total];
    read_exact_at(log_file, pos, &mut buf)?;

    let stored_pos = u64::from_le_bytes(buf[raw_len as usize..].try_into().expect("8 bytes"));
    if stored_pos != pos {
        return Err(BlockLogError::Corrupt(format!(
            "Spring trailing offset mismatch reading block {expected_bn}: expected {pos}, got {stored_pos}"
        )));
    }
    buf.truncate(raw_len as usize);

    let probed = probe_block_num(&buf).ok_or_else(|| {
        BlockLogError::Corrupt(format!("truncated block {expected_bn} at offset {pos}"))
    })?;
    if probed != expected_bn {
        return Err(BlockLogError::Corrupt(format!(
            "Spring block_num mismatch at offset {pos}: expected {expected_bn}, probed {probed}"
        )));
    }
    Ok(buf)
}

fn read_block_id_at(
    log_file: &File,
    pos: u64,
    raw_len: u64,
    expected_bn: u32,
) -> Result<Checksum256, BlockLogError> {
    let stored_pos = read_u64_le_at(log_file, pos + raw_len)?;
    if stored_pos != pos {
        return Err(BlockLogError::Corrupt(format!(
            "Spring trailing offset mismatch reading header for block {expected_bn}: expected {pos}, got {stored_pos}"
        )));
    }

    let mut slice_len = (raw_len as usize).min(HEADER_PROBE_SLICE_BYTES);
    loop {
        let mut buf = vec![0u8; slice_len];
        read_exact_at(log_file, pos, &mut buf)?;
        let mut reader = FcReader::new(&buf);
        match BlockHeader::fc_decode(&mut reader) {
            Ok(header) => {
                if header.block_num() != expected_bn {
                    return Err(BlockLogError::Corrupt(format!(
                        "Spring header block_num mismatch: expected {expected_bn}, got {}",
                        header.block_num()
                    )));
                }
                return Ok(header.block_id()?);
            }
            Err(CodecError::UnexpectedEof { .. }) if slice_len < raw_len as usize => {
                slice_len = raw_len as usize;
            }
            Err(err) => return Err(BlockLogError::Codec(err)),
        }
    }
}

fn probe_block_num_at_file(log_file: &File, pos: u64) -> Result<Option<u32>, BlockLogError> {
    let mut prev_be = [0u8; 4];
    read_exact_at(
        log_file,
        pos + (SPRING_BLOCK_NUM_PROBE_OFFSET as u64),
        &mut prev_be,
    )?;
    Ok(u32::from_be_bytes(prev_be).checked_add(1))
}

fn read_u64_le_at(file: &File, offset: u64) -> Result<u64, BlockLogError> {
    let mut buf = [0u8; 8];
    read_exact_at(file, offset, &mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn write_index_file_atomic(index_path: &Path, offsets: &[u64]) -> Result<(), BlockLogError> {
    let parent = index_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = index_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("blocks.index");
    let seq = REBUILD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp.{name}.{}.{seq}", std::process::id()));

    let res = (|| -> Result<(), BlockLogError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut raw = Vec::with_capacity(offsets.len() * SPRING_INDEX_ENTRY_BYTES);
        for &off in offsets {
            raw.extend_from_slice(&off.to_le_bytes());
        }
        file.write_all(&raw)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, index_path)?;
        sync_dir(parent)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn reconcile_chain_identity(
    preamble: &SpringPreamble,
    chain_id: &mut Option<Checksum256>,
    genesis_bytes: &mut Option<Vec<u8>>,
) -> Result<(), BlockLogError> {
    if let Some(expected_cid) = *chain_id {
        if expected_cid != Checksum256::ZERO
            && preamble.chain_id != Checksum256::ZERO
            && expected_cid != preamble.chain_id
        {
            return Err(BlockLogError::IdentityMismatch(format!(
                "Spring blocks.log chain_id {} disagrees with expected chain_id {expected_cid}",
                preamble.chain_id
            )));
        }
    } else if preamble.chain_id != Checksum256::ZERO {
        *chain_id = Some(preamble.chain_id);
    }

    if genesis_bytes.is_none()
        && let Some(ref gbytes) = preamble.genesis_bytes
    {
        *genesis_bytes = Some(gbytes.clone());
    }
    Ok(())
}

fn sha256_bytes(bytes: &[u8]) -> Checksum256 {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256::from_bytes(out)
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

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use antelope_primitives::{BlockSlot, Name, SignedBlockHeader, WireSignature};

    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    fn sample_genesis() -> SpringGenesisState {
        SpringGenesisState {
            initial_timestamp_us: 1_528_500_000_000_000,
            initial_key: WirePublicKey::K1([0x02; 33]),
            initial_configuration: SpringChainConfigV0::default(),
        }
    }

    fn make_signed_block(
        block_num: u32,
        prev_id: Checksum256,
        salt: u8,
    ) -> (SignedBlock, Checksum256, Vec<u8>) {
        assert!(block_num >= 1);
        let mut prev = prev_id;
        if block_num > 1 {
            prev.0[0..4].copy_from_slice(&(block_num - 1).to_be_bytes());
        } else {
            prev = Checksum256::ZERO;
        }
        let header = BlockHeader {
            timestamp: BlockSlot(1000 + block_num),
            producer: Name::from_str("eosio").expect("valid name"),
            confirmed: 0,
            previous: prev,
            transaction_mroot: Checksum256([salt; 32]),
            action_mroot: Checksum256([salt.wrapping_add(1); 32]),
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
        assert_eq!(block.block_num(), block_num);
        let id = block.block_id().expect("block_id");
        let raw = block.to_fc_bytes().expect("encode block");
        assert_eq!(probe_block_num(&raw), Some(block_num));
        (block, id, raw)
    }

    fn make_chain(start: u32, count: u32) -> Vec<(u32, Checksum256, Vec<u8>)> {
        let mut prev = Checksum256([0xAA; 32]);
        if start > 1 {
            prev.0[0..4].copy_from_slice(&(start - 1).to_be_bytes());
        } else {
            prev = Checksum256::ZERO;
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let bn = start + i;
            let (_, id, raw) = make_signed_block(bn, prev, (bn & 0xFF) as u8);
            prev = id;
            out.push((bn, id, raw));
        }
        out
    }

    fn write_synthetic_spring_log(
        dir: &Path,
        version: u32,
        first_block_num: u32,
        genesis: &SpringGenesisState,
        chain_id: Checksum256,
        blocks: &[(u32, Checksum256, Vec<u8>)],
        pruned_keep_last: Option<u32>,
    ) -> Vec<u64> {
        let mut raw_ver = version;
        if pruned_keep_last.is_some() {
            raw_ver |= SPRING_PRUNED_VERSION_FLAG;
        }

        let mut log_bytes = Vec::new();
        log_bytes.extend_from_slice(&raw_ver.to_le_bytes());
        match version {
            1 => {
                assert_eq!(first_block_num, 1);
                log_bytes.extend_from_slice(&genesis.to_fc_bytes().unwrap());
            }
            2 => {
                log_bytes.extend_from_slice(&first_block_num.to_le_bytes());
                log_bytes.extend_from_slice(&genesis.to_fc_bytes().unwrap());
                log_bytes.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
            }
            3 if first_block_num == 1 => {
                log_bytes.extend_from_slice(&1u32.to_le_bytes());
                log_bytes.extend_from_slice(&genesis.to_fc_bytes().unwrap());
                log_bytes.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
            }
            3 => {
                log_bytes.extend_from_slice(&first_block_num.to_le_bytes());
                log_bytes.extend_from_slice(chain_id.as_bytes());
                log_bytes.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
            }
            _ => panic!("unexpected test version {version}"),
        }
        let header_end = log_bytes.len();

        let mut offsets = Vec::with_capacity(blocks.len());
        for (_, _, raw) in blocks {
            let pos = log_bytes.len() as u64;
            offsets.push(pos);
            log_bytes.extend_from_slice(raw);
            log_bytes.extend_from_slice(&pos.to_le_bytes());
        }

        let mut idx_bytes = Vec::with_capacity(offsets.len() * 8);
        for &off in &offsets {
            idx_bytes.extend_from_slice(&off.to_le_bytes());
        }

        if let Some(keep) = pruned_keep_last {
            // Simulate OS sparse hole-punching by zeroing everything from `header_end` up to the
            // first retained block offset in `blocks.log` and zeroing pruned entries in `blocks.index`.
            let pruned_count = blocks.len().saturating_sub(keep as usize);
            if keep == 0 {
                for b in &mut log_bytes[header_end..] {
                    *b = 0;
                }
                idx_bytes.fill(0);
            } else if pruned_count > 0 {
                let first_kept_pos = offsets[pruned_count] as usize;
                for b in &mut log_bytes[header_end..first_kept_pos] {
                    *b = 0;
                }
                for b in &mut idx_bytes[..pruned_count * 8] {
                    *b = 0;
                }
            }
            // Append 4-byte `u32 LE num_blocks_in_log` trailer at EOF-4.
            log_bytes.extend_from_slice(&keep.to_le_bytes());
        }

        fs::write(dir.join("blocks.log"), &log_bytes).unwrap();
        fs::write(dir.join("blocks.index"), &idx_bytes).unwrap();
        offsets
    }

    #[test]
    fn spring_block_log_is_send_and_sync() {
        assert_send_sync::<SpringBlockLog>();
    }

    #[test]
    fn synthetic_v1_v2_v3_and_invalid_version_fixtures() {
        let genesis = sample_genesis();
        let genesis_cid = genesis.compute_chain_id().unwrap();
        let blocks_from_1 = make_chain(1, 5);
        let blocks_from_100 = make_chain(100, 5);

        // 1. Spring v1 (implicit first=1, no npos).
        {
            let tmp = tempfile::tempdir().unwrap();
            write_synthetic_spring_log(
                tmp.path(),
                1,
                1,
                &genesis,
                genesis_cid,
                &blocks_from_1,
                None,
            );
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            let pre = log.active_preamble().unwrap();
            assert_eq!(pre.version, 1);
            assert!(!pre.is_pruned);
            assert_eq!(pre.first_block_num, 1);
            assert_eq!(pre.chain_id, genesis_cid);
            assert_eq!(pre.header_end_pos, 4 + 110); // 4B ver + 8B ts + 34B K1 + 68B config_v0
            assert_eq!(log.first_block_num(), Some(1));
            assert_eq!(log.last_block_num(), Some(5));
            for (bn, id, raw) in &blocks_from_1 {
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
        }

        // 2. Spring v2 (explicit first_block_num + genesis + npos).
        {
            let tmp = tempfile::tempdir().unwrap();
            write_synthetic_spring_log(
                tmp.path(),
                2,
                100,
                &genesis,
                genesis_cid,
                &blocks_from_100,
                None,
            );
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            let pre = log.active_preamble().unwrap();
            assert_eq!(pre.version, 2);
            assert_eq!(pre.first_block_num, 100);
            assert_eq!(pre.chain_id, genesis_cid);
            assert_eq!(pre.header_end_pos, 16 + 110);
            for (bn, id, raw) in &blocks_from_100 {
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
            }
        }

        // 3. Spring v3 (first == 1, genesis + npos).
        {
            let tmp = tempfile::tempdir().unwrap();
            write_synthetic_spring_log(
                tmp.path(),
                3,
                1,
                &genesis,
                genesis_cid,
                &blocks_from_1,
                None,
            );
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            let pre = log.active_preamble().unwrap();
            assert_eq!(pre.version, 3);
            assert_eq!(pre.first_block_num, 1);
            assert_eq!(pre.chain_id, genesis_cid);
            assert!(pre.genesis_bytes.is_some());
            assert_eq!(log.block_count(), 5);
        }

        // 4. Spring v3 (first > 1, exact 48-byte chain_id + npos preamble).
        {
            let tmp = tempfile::tempdir().unwrap();
            let custom_cid = Checksum256([0x77; 32]);
            write_synthetic_spring_log(
                tmp.path(),
                3,
                100,
                &genesis,
                custom_cid,
                &blocks_from_100,
                None,
            );
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            let pre = log.active_preamble().unwrap();
            assert_eq!(pre.version, 3);
            assert_eq!(pre.first_block_num, 100);
            assert_eq!(pre.chain_id, custom_cid);
            assert!(pre.genesis_bytes.is_none());
            assert_eq!(pre.header_end_pos, 48);
        }

        // 5. Reject unsupported versions: v0 (incomplete two-phase), v4 (does not exist in Spring),
        //    pruned v4, and native `ANTBLKLG` magic.
        for bad_hdr in [
            0u32.to_le_bytes().to_vec(),
            4u32.to_le_bytes().to_vec(),
            (4u32 | SPRING_PRUNED_VERSION_FLAG).to_le_bytes().to_vec(),
            (SPRING_PRUNED_VERSION_FLAG).to_le_bytes().to_vec(),
            BLOCK_LOG_MAGIC.to_vec(),
            NATIVE_ZSTD_BLOCK_MAGIC.to_vec(),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let mut bytes = bad_hdr;
            bytes.resize(64, 0xFF);
            fs::write(tmp.path().join("blocks.log"), &bytes).unwrap();
            assert!(
                matches!(
                    SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())),
                    Err(BlockLogError::Corrupt(_))
                ),
                "invalid version/magic must fail closed"
            );
        }
    }

    #[test]
    fn pruned_ro_fixtures_handle_sparse_holes_full_index_missing_index_and_reject_rw() {
        let genesis = sample_genesis();
        let cid = genesis.compute_chain_id().unwrap();
        let blocks = make_chain(1, 10);

        let tmp = tempfile::tempdir().unwrap();
        write_synthetic_spring_log(tmp.path(), 3, 1, &genesis, cid, &blocks, Some(4));

        // RW open MUST reject pruned logs.
        assert!(matches!(
            SpringBlockLog::open_rw(SpringBlockLogConfig::new(tmp.path())),
            Err(BlockLogError::Corrupt(_))
        ));

        // RO open with hole-punched canonical Spring `blocks.index` serves ONLY blocks 7..=10.
        {
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            assert!(log.active_preamble().unwrap().is_pruned);
            assert!(log.spring_stats().active_is_pruned);
            assert_eq!(log.first_block_num(), Some(7));
            assert_eq!(log.last_block_num(), Some(10));
            assert_eq!(log.block_count(), 4);

            for (bn, id, _) in &blocks[..6] {
                assert_eq!(log.get_raw_block_by_num(*bn).unwrap(), None);
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), None);
                assert_eq!(log.get_raw_block_by_id(id).unwrap(), None);
            }
            for (bn, id, raw) in &blocks[6..] {
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
        }

        // Delete `blocks.index` on the pruned RO log -> reconstructs in-memory index via exact
        // `num_blocks_in_log` backward jumps without touching the sparse hole or writing to disk!
        fs::remove_file(tmp.path().join("blocks.index")).unwrap();
        {
            let log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
            assert!(!tmp.path().join("blocks.index").exists());
            assert_eq!(log.first_block_num(), Some(7));
            assert_eq!(log.last_block_num(), Some(10));
            for (bn, id, raw) in &blocks[6..] {
                assert_eq!(
                    log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(
                    log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
        }

        // Pruned log with `num_blocks_in_log == 0` opens cleanly as empty.
        let tmp_empty = tempfile::tempdir().unwrap();
        write_synthetic_spring_log(tmp_empty.path(), 3, 1, &genesis, cid, &blocks, Some(0));
        let empty_log =
            SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp_empty.path())).unwrap();
        assert_eq!(empty_log.first_block_num(), None);
        assert_eq!(empty_log.last_block_num(), None);
        assert_eq!(empty_log.block_count(), 0);
        assert_eq!(empty_log.get_raw_block_by_num(10).unwrap(), None);
    }

    #[test]
    fn rw_v3_two_phase_creation_append_reopen_and_o1_block_id_lookup() {
        let genesis = sample_genesis();
        let cid = genesis.compute_chain_id().unwrap();

        // Case A: Snapshot-forward start (`first_block_num = 500 > 1`) writes exact 48B v3 header.
        let tmp_snap = tempfile::tempdir().unwrap();
        let chain = make_chain(500, 6);
        {
            let mut cfg = SpringBlockLogConfig::new(tmp_snap.path()).with_chain_id(cid);
            cfg.stride = 0; // monolithic
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            assert_eq!(log.first_block_num(), None);

            for (bn, id, raw) in &chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }

            // Verify non-contiguous append fails cleanly.
            let (_, bad_id, bad_raw) = make_signed_block(510, chain[5].1, 9);
            assert!(matches!(
                log.append_raw(510, bad_id, &bad_raw),
                Err(BlockLogError::NonContiguous {
                    expected: 506,
                    actual: 510
                })
            ));

            // Verify mismatched block_id fails cleanly.
            let (_, next_id, next_raw) = make_signed_block(506, chain[5].1, 10);
            let mut wrong_id = next_id;
            wrong_id.0[31] ^= 0xFF;
            assert!(matches!(
                log.append_raw(506, wrong_id, &next_raw),
                Err(BlockLogError::BlockIdMismatch { .. })
            ));
        }

        // Verify exact 48-byte Spring v3 preamble on disk.
        let raw_file = fs::read(tmp_snap.path().join("blocks.log")).unwrap();
        assert_eq!(&raw_file[0..4], &3u32.to_le_bytes());
        assert_eq!(&raw_file[4..8], &500u32.to_le_bytes());
        assert_eq!(&raw_file[8..40], cid.as_bytes());
        assert_eq!(&raw_file[40..48], &SPRING_BLOCK_LOG_NPOS.to_le_bytes());
        assert_eq!(
            fs::metadata(tmp_snap.path().join("blocks.index"))
                .unwrap()
                .len(),
            6 * 8
        );

        // Reopen and verify zero-RAM O(1) `block_id` lookup (accepts real ID, rejects forged ID
        // with identical 4-byte BE block_num prefix).
        let reopened = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp_snap.path())).unwrap();
        assert_eq!(reopened.first_block_num(), Some(500));
        assert_eq!(reopened.last_block_num(), Some(505));
        for (bn, id, raw) in &chain {
            assert_eq!(
                reopened.get_raw_block_by_id(id).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            let mut forged = *id;
            forged.0[15] ^= 0x01;
            assert_eq!(reopened.get_raw_block_by_id(&forged).unwrap(), None);
            assert_eq!(reopened.get_block_id_by_num(*bn).unwrap(), Some(*id));
        }
        assert_eq!(
            reopened.get_raw_block_by_id(&Checksum256::ZERO).unwrap(),
            None
        );

        // Case B: Genesis start (`first_block_num == 1`) writes genesis + npos preamble.
        let tmp_gen = tempfile::tempdir().unwrap();
        let gen_chain = make_chain(1, 3);
        let mut cfg = SpringBlockLogConfig::new(tmp_gen.path())
            .with_genesis(&genesis)
            .unwrap();
        cfg.stride = 0;
        let mut log = SpringBlockLog::open_rw(cfg).unwrap();
        for (_, _, raw) in &gen_chain {
            let (bn, id) = log.append_signed_block(raw).unwrap();
            assert_eq!(log.get_block_id_by_num(bn).unwrap(), Some(id));
        }
        let pre = log.active_preamble().unwrap();
        assert_eq!(pre.version, 3);
        assert_eq!(pre.first_block_num, 1);
        assert_eq!(pre.header_end_pos, 16 + 110);
        assert_eq!(pre.chain_id, cid);
    }

    #[test]
    fn sealed_spring_pins_release_cached_pair_on_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(Checksum256([3; 32]));
        cfg.stride = 2;
        cfg.max_retained_files = Some(1);
        let mut store = SpringBlockLog::open_rw(cfg).unwrap();
        let chain = make_chain(101, 4);
        for (n, id, bytes) in &chain[..2] {
            store.append_raw_with_sync(*n, *id, bytes, false).unwrap();
        }
        let first = store.pin_block(101).unwrap().unwrap();
        let PinnedSpan::Disk(index, _) = &first.span else {
            panic!("expected a sealed index");
        };
        let log = Arc::downgrade(&first.log);
        let idx = Arc::downgrade(index);
        let second = store.pin_block(102).unwrap().unwrap();
        assert_eq!((log.strong_count(), idx.strong_count()), (3, 3));
        assert_eq!(second.id(102).unwrap(), chain[1].1);
        for (n, id, bytes) in &chain[2..] {
            store.append_raw_with_sync(*n, *id, bytes, false).unwrap();
        }
        assert!(store.pin_block(101).unwrap().is_none());
        assert_eq!((log.strong_count(), idx.strong_count()), (1, 1));
        assert_eq!(first.read(101, None).unwrap().as_ref(), Some(&chain[0].2));
        assert_eq!((log.strong_count(), idx.strong_count()), (0, 0));
    }

    #[test]
    fn stride_rotation_archival_pruning_and_120_segment_fd_cap() {
        let genesis = sample_genesis();
        let cid = genesis.compute_chain_id().unwrap();

        // 1. Stride rotation + archival when `max_retained_files = Some(2)` starting at block 1.
        let tmp = tempfile::tempdir().unwrap();
        let retained_dir = tmp.path().join("retained");
        let archive_dir = tmp.path().join("archive");
        let chain = make_chain(1, 17);
        {
            let mut cfg = SpringBlockLogConfig::new(tmp.path())
                .with_genesis(&genesis)
                .unwrap();
            cfg.retained_dir = retained_dir.clone();
            cfg.archive_dir = Some(archive_dir.clone());
            cfg.stride = 5;
            cfg.max_retained_files = Some(2);

            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }

            // Segments rotated: 1..=5 (archived!), 6..=10 (retained), 11..=15 (retained), active: 16..=17.
            assert_eq!(log.catalog().len(), 2);
            assert!(archive_dir.join("blocks-1-5.log").exists());
            assert!(archive_dir.join("blocks-1-5.index").exists());
            assert!(!retained_dir.join("blocks-1-5.log").exists());
            assert!(retained_dir.join("blocks-6-10.log").exists());
            assert!(retained_dir.join("blocks-11-15.log").exists());
            assert_eq!(log.first_block_num(), Some(6));
            assert_eq!(log.last_block_num(), Some(17));
            assert_eq!(log.block_count(), 12);

            // Segment 1..=5 started with genesis preamble; segment 6..=10 rotated with 48B v3 header!
            let seg2_bytes = fs::read(retained_dir.join("blocks-6-10.log")).unwrap();
            assert_eq!(&seg2_bytes[0..4], &3u32.to_le_bytes());
            assert_eq!(&seg2_bytes[4..8], &6u32.to_le_bytes());
            assert_eq!(&seg2_bytes[8..40], cid.as_bytes());
            assert_eq!(&seg2_bytes[40..48], &SPRING_BLOCK_LOG_NPOS.to_le_bytes());
        }

        // Reopen across retained + active segments and hammer concurrently from 6 threads.
        let mut ro_cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
        ro_cfg.retained_dir = retained_dir.clone();
        let reopened = Arc::new(SpringBlockLog::open_ro(ro_cfg).unwrap());
        assert_eq!(reopened.first_block_num(), Some(6));
        assert_eq!(reopened.last_block_num(), Some(17));
        let mut handles = Vec::new();
        for t in 0..6u32 {
            let log = Arc::clone(&reopened);
            let chain_clone = chain.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..36u32 {
                    let idx = 5 + ((i + t) as usize % 12);
                    let (bn, id, raw) = &chain_clone[idx];
                    assert_eq!(
                        log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                        Some(raw.as_slice())
                    );
                    assert_eq!(
                        log.get_raw_block_by_id(id).unwrap().as_deref(),
                        Some(raw.as_slice())
                    );
                    assert_eq!(log.get_block_id_by_num(*bn).unwrap(), Some(*id));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // 2. Unlink pruning (`archive_dir = None`) + 110 segments with `stride = 1` exercise the default handle limit.
        let tmp_many = tempfile::tempdir().unwrap();
        let many_chain = make_chain(100, 110);
        let mut cfg_many = SpringBlockLogConfig::new(tmp_many.path()).with_chain_id(cid);
        cfg_many.stride = 1;
        cfg_many.max_retained_files = None;
        cfg_many.fd_cache_cap = DEFAULT_FD_CACHE_CAP;
        let mut many_log = SpringBlockLog::open_rw(cfg_many).unwrap();
        for (bn, id, raw) in &many_chain {
            many_log.append_raw_with_sync(*bn, *id, raw, false).unwrap();
        }
        assert_eq!(many_log.catalog().len(), 110);
        assert_eq!(many_log.first_block_num(), Some(100));
        assert_eq!(many_log.last_block_num(), Some(209));

        for (bn, id, raw) in &many_chain {
            assert_eq!(
                many_log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(
                many_log.get_raw_block_by_id(id).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            assert!(many_log.spring_stats().fd_cache.cached_handles <= DEFAULT_FD_CACHE_CAP);
        }
        assert_eq!(
            many_log.spring_stats().fd_cache.cached_handles,
            DEFAULT_FD_CACHE_CAP
        );
        assert!(many_log.spring_stats().fd_cache.evictions >= 100);
    }

    #[test]
    fn o1_torn_tail_recovery_and_unindexed_block_healing() {
        let cid = Checksum256([0x33; 32]);
        let chain = make_chain(10, 5);
        let tmp = tempfile::tempdir().unwrap();

        let clean_log_len;
        {
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
            cfg.stride = 0;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &chain[..4] {
                log.append_raw(*bn, *id, raw).unwrap();
            }
            clean_log_len = log.stats().log_bytes;
        }

        // Case 1: Append complete 5th block to `blocks.log` ONLY (simulating crash before index
        // write) PLUS 11 torn garbage bytes at EOF AND 13 corrupt bytes on `blocks.index`!
        {
            let mut lf = OpenOptions::new()
                .append(true)
                .open(tmp.path().join("blocks.log"))
                .unwrap();
            let fifth_offset = clean_log_len;
            lf.write_all(&chain[4].2).unwrap();
            lf.write_all(&fifth_offset.to_le_bytes()).unwrap();
            lf.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7])
                .unwrap();

            let mut idxf = OpenOptions::new()
                .append(true)
                .open(tmp.path().join("blocks.index"))
                .unwrap();
            idxf.write_all(&[0xFF; 13]).unwrap();
        }

        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
        cfg.stride = 0;
        let reopened = SpringBlockLog::open_rw(cfg).unwrap();
        assert_eq!(reopened.stats().truncated_tail_bytes, 11);
        assert_eq!(reopened.block_count(), 5);
        assert_eq!(reopened.first_block_num(), Some(10));
        assert_eq!(reopened.last_block_num(), Some(14));
        for (bn, id, raw) in &chain {
            assert_eq!(
                reopened.get_raw_block_by_num(*bn).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(
                reopened.get_raw_block_by_id(id).unwrap().as_deref(),
                Some(raw.as_slice())
            );
        }
    }

    #[test]
    fn deleted_index_rebuild_via_backward_jump_pointers_active_and_orphan_rotated() {
        let cid = Checksum256([0x44; 32]);
        let chain = make_chain(100, 12);
        let tmp = tempfile::tempdir().unwrap();

        {
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
            cfg.stride = 5;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }

        // Snapshot exact original `.index` bytes for both rotated segment (100..=100, 101..=105,
        // 106..=110) and active segment (111..=111).
        let rot_idx_path = tmp.path().join("blocks-101-105.index");
        let act_idx_path = tmp.path().join("blocks.index");
        let orig_rot_idx = fs::read(&rot_idx_path).unwrap();
        let orig_act_idx = fs::read(&act_idx_path).unwrap();

        // Delete both `.index` files completely.
        fs::remove_file(&rot_idx_path).unwrap();
        fs::remove_file(&act_idx_path).unwrap();

        // Reopen RW: both `.index` files MUST be rebuilt byte-for-byte via backward jump pointers.
        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
        cfg.stride = 5;
        let reopened = SpringBlockLog::open_rw(cfg).unwrap();
        assert_eq!(reopened.spring_stats().rebuilt_index_count, 2);
        assert_eq!(fs::read(&rot_idx_path).unwrap(), orig_rot_idx);
        assert_eq!(fs::read(&act_idx_path).unwrap(), orig_act_idx);
        for (bn, id, raw) in &chain {
            assert_eq!(
                reopened.get_raw_block_by_num(*bn).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(
                reopened.get_raw_block_by_id(id).unwrap().as_deref(),
                Some(raw.as_slice())
            );
        }

        // Prove backward jump-pointer rebuild does NOT full-decode old blocks: construct a log
        // where block 200 has valid header bytes at +14 followed by synthetic non-SignedBlock
        // trailing bytes, while tail block 201 is a valid SignedBlock, with NO `.index` file.
        let tmp_probe = tempfile::tempdir().unwrap();
        let (_, _, mut old_blk) = make_signed_block(200, Checksum256([0x10; 32]), 1);
        old_blk.extend_from_slice(&[0xFE, 0xED, 0xFA, 0xCE]); // extra non-canonical trailing bytes
        let (_, id201, raw201) = make_signed_block(201, Checksum256([0x11; 32]), 2);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&200u32.to_le_bytes());
        bytes.extend_from_slice(cid.as_bytes());
        bytes.extend_from_slice(&SPRING_BLOCK_LOG_NPOS.to_le_bytes());
        let pos200 = bytes.len() as u64;
        bytes.extend_from_slice(&old_blk);
        bytes.extend_from_slice(&pos200.to_le_bytes());
        let pos201 = bytes.len() as u64;
        bytes.extend_from_slice(&raw201);
        bytes.extend_from_slice(&pos201.to_le_bytes());
        fs::write(tmp_probe.path().join("blocks.log"), &bytes).unwrap();

        let mut cfg_probe = SpringBlockLogConfig::new(tmp_probe.path()).with_chain_id(cid);
        cfg_probe.stride = 0;
        let rebuilt = SpringBlockLog::open_rw(cfg_probe).unwrap();
        assert_eq!(rebuilt.spring_stats().rebuilt_index_count, 1);
        assert_eq!(rebuilt.block_count(), 2);
        assert_eq!(
            rebuilt.get_raw_block_by_num(200).unwrap().as_deref(),
            Some(old_blk.as_slice())
        );
        assert_eq!(
            rebuilt.get_raw_block_by_id(&id201).unwrap().as_deref(),
            Some(raw201.as_slice())
        );
    }

    #[test]
    fn antelope_lock_blocks_second_rw_writer_while_allowing_ro_readers() {
        let cid = Checksum256([0x55; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let chain = make_chain(10, 2);

        let mut rw_cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
        rw_cfg.stride = 0;
        let mut writer1 = SpringBlockLog::open_rw(rw_cfg.clone()).unwrap();
        writer1
            .append_raw(chain[0].0, chain[0].1, &chain[0].2)
            .unwrap();
        #[cfg(windows)]
        let retired = {
            let path = tmp.path().join(".tmp.retired.100.25");
            fs::write(&path, [1]).unwrap();
            fs::write(tmp.path().join(".tmp.retired.100.25.extra"), [2]).unwrap();
            path
        };

        // Second concurrent RW open on the same directory MUST fail with WouldBlock.
        let err = SpringBlockLog::open_rw(rw_cfg.clone()).expect_err("second RW writer must fail");
        assert!(
            matches!(err, BlockLogError::Io(ref ioe) if ioe.kind() == io::ErrorKind::WouldBlock),
            "expected WouldBlock lock error, got {err:?}"
        );

        // Concurrent RO open MUST succeed while RW holds `.antelope.lock`.
        let ro = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp.path())).unwrap();
        assert_eq!(
            ro.get_raw_block_by_id(&chain[0].1).unwrap().as_deref(),
            Some(chain[0].2.as_slice())
        );
        drop(ro);
        #[cfg(windows)]
        assert!(retired.exists(), "read-only open removed a retirement file");

        // Dropping writer1 releases `.antelope.lock` so a subsequent RW open succeeds.
        drop(writer1);
        let mut writer2 = SpringBlockLog::open_rw(rw_cfg).unwrap();
        #[cfg(windows)]
        {
            assert!(!retired.exists());
            assert_eq!(
                fs::read(tmp.path().join(".tmp.retired.100.25.extra")).unwrap(),
                [2]
            );
        }
        writer2
            .append_raw(chain[1].0, chain[1].1, &chain[1].2)
            .unwrap();
        assert_eq!(writer2.block_count(), 2);
    }

    #[test]
    fn simultaneous_deleted_index_and_torn_log_recovers_via_forward_fallback() {
        let cid = Checksum256([0x66; 32]);
        let chain = make_chain(50, 4);
        let tmp = tempfile::tempdir().unwrap();

        {
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
            cfg.stride = 0;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }

        // Delete `blocks.index` AND append 9 torn garbage bytes to `blocks.log`.
        fs::remove_file(tmp.path().join("blocks.index")).unwrap();
        {
            let mut lf = OpenOptions::new()
                .append(true)
                .open(tmp.path().join("blocks.log"))
                .unwrap();
            lf.write_all(&[0xBA, 0xAD, 0xF0, 0x0D, 1, 2, 3, 4, 5])
                .unwrap();
        }

        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
        cfg.stride = 0;
        let recovered = SpringBlockLog::open_rw(cfg).unwrap();
        assert_eq!(recovered.stats().truncated_tail_bytes, 9);
        assert_eq!(recovered.spring_stats().rebuilt_index_count, 1);
        assert_eq!(recovered.block_count(), 4);
        for (bn, id, raw) in &chain {
            assert_eq!(
                recovered.get_raw_block_by_id(id).unwrap().as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(recovered.get_block_id_by_num(*bn).unwrap(), Some(*id));
        }
    }

    #[test]
    fn max_retained_zero_non_aligned_stride_ro_orphan_and_corrupt_index_guards() {
        let cid = Checksum256([0x88; 32]);

        // 1. Non-aligned snapshot-forward start (`first = 3`, `stride = 5`) + `max_retained = Some(0)`
        //    with `archive_dir = None` (immediate unlink) preserves contiguity across rotations.
        let tmp = tempfile::tempdir().unwrap();
        let chain = make_chain(3, 10); // blocks 3..=12
        {
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(cid);
            cfg.stride = 5;
            cfg.max_retained_files = Some(0);
            cfg.archive_dir = None;

            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
            // Blocks 3..=5 and 6..=10 rotated and immediately unlinked; only active 11..=12 remain.
            assert_eq!(log.catalog().len(), 0);
            assert!(!tmp.path().join("blocks-3-5.log").exists());
            assert!(!tmp.path().join("blocks-6-10.log").exists());
            assert_eq!(log.first_block_num(), Some(11));
            assert_eq!(log.last_block_num(), Some(12));
            assert_eq!(log.block_count(), 2);
            assert_eq!(log.get_raw_block_by_num(5).unwrap(), None);
            assert_eq!(
                log.get_raw_block_by_id(&chain[9].1).unwrap().as_deref(),
                Some(chain[9].2.as_slice())
            );
        }

        // 2. RO open on an orphan rotated `.log` (missing `.index`) MUST read all blocks via
        //    in-memory backward jump pointers WITHOUT writing any `.index` file to disk.
        let tmp_ro = tempfile::tempdir().unwrap();
        let ro_chain = make_chain(1, 5);
        let genesis = sample_genesis();
        {
            let mut cfg = SpringBlockLogConfig::new(tmp_ro.path())
                .with_genesis(&genesis)
                .unwrap();
            cfg.stride = 5;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &ro_chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }
        let orphan_idx = tmp_ro.path().join("blocks-1-5.index");
        fs::remove_file(&orphan_idx).unwrap();
        {
            let ro_log = SpringBlockLog::open_ro(SpringBlockLogConfig::new(tmp_ro.path())).unwrap();
            assert!(!orphan_idx.exists(), "RO open must never create files");
            assert_eq!(ro_log.first_block_num(), Some(1));
            assert_eq!(ro_log.last_block_num(), Some(5));
            for (bn, id, raw) in &ro_chain {
                assert_eq!(
                    ro_log.get_raw_block_by_num(*bn).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(
                    ro_log.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
            }
        }

        // 3. Torn last indexed block (crash truncated last block mid-record while `blocks.index`
        //    already recorded its start offset) unwinds back to previous intact block in O(1).
        let tmp_torn_indexed = tempfile::tempdir().unwrap();
        let torn_chain = make_chain(20, 4);
        {
            let mut cfg = SpringBlockLogConfig::new(tmp_torn_indexed.path()).with_chain_id(cid);
            cfg.stride = 0;
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();
            for (bn, id, raw) in &torn_chain {
                log.append_raw(*bn, *id, raw).unwrap();
            }
        }
        {
            let log_path = tmp_torn_indexed.path().join("blocks.log");
            let orig_len = fs::metadata(&log_path).unwrap().len();
            let lf = OpenOptions::new().write(true).open(&log_path).unwrap();
            lf.set_len(orig_len - 25).unwrap(); // chop 25 bytes off the 4th block
        }
        {
            let mut cfg = SpringBlockLogConfig::new(tmp_torn_indexed.path()).with_chain_id(cid);
            cfg.stride = 0;
            let healed = SpringBlockLog::open_rw(cfg).unwrap();
            assert_eq!(healed.block_count(), 3);
            assert_eq!(healed.first_block_num(), Some(20));
            assert_eq!(healed.last_block_num(), Some(22));
            assert!(healed.stats().truncated_tail_bytes > 0);
            assert_eq!(healed.get_raw_block_by_num(23).unwrap(), None);
            for (bn, id, raw) in &torn_chain[..3] {
                assert_eq!(
                    healed.get_raw_block_by_id(id).unwrap().as_deref(),
                    Some(raw.as_slice())
                );
                assert_eq!(healed.get_block_id_by_num(*bn).unwrap(), Some(*id));
            }
        }

        // 4. Corrupt `.index` span defense: inverted/oversized offsets return `Corrupt` (no panic/OOM).
        assert!(matches!(
            validate_record_span(100, 50, 48, 500, 10),
            Err(BlockLogError::Corrupt(_))
        ));
        assert!(matches!(
            validate_record_span(
                48,
                48 + (MAX_SPRING_BLOCK_PAYLOAD_BYTES as u64) + 16,
                48,
                u64::MAX,
                10
            ),
            Err(BlockLogError::Corrupt(_))
        ));
        assert!(matches!(
            validate_record_span(SPRING_BLOCK_LOG_NPOS, 500, 48, 500, 10),
            Err(BlockLogError::Corrupt(_))
        ));
    }
}

#[cfg(test)]
mod prr057_tests {
    use std::io::Read;
    use std::str::FromStr;

    use antelope_primitives::{BlockSlot, Extension, Name, SignedBlockHeader, WireSignature};

    use super::*;
    use crate::tail_recovery::{TORN_TAIL_BACKUP_INFIX, TORN_TAIL_WINDOW_BYTES};

    const LEN: usize = 512 * 1024;

    /// Spring block carrying an incompressible `LEN`-byte block extension.
    fn big_block(block_num: u32, prev: Checksum256) -> (Checksum256, Vec<u8>) {
        let mut x = 0x2545_F491_4F6C_DD1Du64 ^ u64::from(block_num);
        let data: Vec<u8> = (0..LEN)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x as u8) | 1
            })
            .collect();
        let block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot(1000 + block_num),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256([7; 32]),
                    action_mroot: Checksum256([8; 32]),
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1f; 65]),
            },
            transactions: Vec::new(),
            block_extensions: vec![Extension { kind: 7, data }],
        };
        assert_eq!(block.block_num(), block_num);
        (block.block_id().unwrap(), block.to_fc_bytes().unwrap())
    }

    fn cfg(dir: &Path) -> SpringBlockLogConfig {
        let mut cfg = SpringBlockLogConfig::new(dir).with_chain_id(Checksum256([0x57; 32]));
        cfg.stride = 0;
        cfg
    }

    fn read_offsets(index_path: &Path) -> Vec<u64> {
        let mut bytes = Vec::new();
        File::open(index_path)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect()
    }

    fn overwrite(path: &Path, offset: u64, bytes: &[u8]) {
        let mut f = OpenOptions::new().write(true).open(path).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    }

    fn tail_backups(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(TORN_TAIL_BACKUP_INFIX)
            })
            .count()
    }

    #[test]
    fn prr057_spring_recovery_never_truncates_deep_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let log_path = dir.join("blocks.log");
        let index_path = dir.join("blocks.index");
        {
            let mut log = SpringBlockLog::open_rw(cfg(dir)).unwrap();
            let mut prev = Checksum256([0xAA; 32]);
            prev.0[0..4].copy_from_slice(&9u32.to_be_bytes());
            for bn in 10..22u32 {
                let (id, raw) = big_block(bn, prev);
                log.append_raw_with_sync(bn, id, &raw, false).unwrap();
                prev = id;
            }
            log.sync_all().unwrap();
        }
        let offsets = read_offsets(&index_path);
        assert_eq!(offsets.len(), 12);
        let log_len = fs::metadata(&log_path).unwrap().len();
        assert!(log_len - offsets[3] > TORN_TAIL_WINDOW_BYTES);

        // (1) Index lags two blocks behind and block 13 no longer decodes in Rust (unknown
        // signature variant), but every block's trailing offset is intact. Tier 2 must not
        // truncate the log at block 13; Tier 3 rebuilds the index from the back pointers.
        let sig_tag_at = offsets[3] + 116;
        overwrite(&log_path, sig_tag_at, &[0x7F]);
        {
            let f = File::open(&log_path).unwrap();
            assert_eq!(
                decode_complete_record_at(&f, offsets[3], log_len, 13).unwrap(),
                None,
                "test setup: block 13 must be undecodable"
            );
        }
        {
            let f = OpenOptions::new().write(true).open(&index_path).unwrap();
            f.set_len(2 * SPRING_INDEX_ENTRY_BYTES as u64).unwrap();
        }
        let corrupted = fs::read(&log_path).unwrap();
        {
            let log = SpringBlockLog::open_rw(cfg(dir)).expect("index rebuilt by Tier 3");
            assert_eq!(log.block_count(), 12);
            assert_eq!(log.last_block_num(), Some(21));
            assert_eq!(log.stats().truncated_tail_bytes, 0);
        }
        assert_eq!(fs::read(&log_path).unwrap(), corrupted, "log untouched");
        assert_eq!(read_offsets(&index_path), offsets);
        assert_eq!(tail_backups(dir), 0);

        // (2) Index missing and block 12's trailing back pointer corrupt: backward rebuild
        // fails, the forward scan stops at block 12, and open must fail closed.
        fs::remove_file(&index_path).unwrap();
        overwrite(&log_path, offsets[3] - 8, &[0xFF; 8]);
        let corrupted = fs::read(&log_path).unwrap();
        let err = SpringBlockLog::open_rw(cfg(dir)).expect_err("deep corruption fails closed");
        let msg = err.to_string();
        assert!(matches!(err, BlockLogError::Corrupt(_)), "{msg}");
        assert!(msg.contains("blocks repair"), "{msg}");
        assert!(msg.contains(&format!("offset {}", offsets[2])), "{msg}");
        assert_eq!(fs::read(&log_path).unwrap(), corrupted, "log untouched");
        assert_eq!(tail_backups(dir), 0);

        // (3) Explicit repair mode truncates at the first unreadable record.
        let mut repair_cfg = cfg(dir);
        repair_cfg.tail_recovery = TailRecoveryMode::Repair;
        let log = SpringBlockLog::open_rw(repair_cfg).expect("repair open");
        assert_eq!(log.last_block_num(), Some(11));
        assert_eq!(log.stats().truncated_tail_bytes, log_len - offsets[2]);
    }

    #[test]
    fn prr057_spring_torn_tail_without_index_is_backed_up() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let log_path = dir.join("blocks.log");
        let clean_len;
        {
            let mut log = SpringBlockLog::open_rw(cfg(dir)).unwrap();
            let mut prev = Checksum256([0xAA; 32]);
            prev.0[0..4].copy_from_slice(&9u32.to_be_bytes());
            for bn in 10..13u32 {
                let (id, raw) = big_block(bn, prev);
                log.append_raw(bn, id, &raw).unwrap();
                prev = id;
            }
            clean_len = log.stats().log_bytes;
        }
        // Crash mid-append of block 13 with blocks.index lost: Tier 4 forward recovery.
        let (_, raw13) = {
            let offsets = read_offsets(&dir.join("blocks.index"));
            let prev = SpringBlockLog::open_ro(cfg(dir))
                .unwrap()
                .get_block_id_by_num(12)
                .unwrap()
                .unwrap();
            assert_eq!(offsets.len(), 3);
            big_block(13, prev)
        };
        let torn = &raw13[..1000];
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(torn).unwrap();
        }
        fs::remove_file(dir.join("blocks.index")).unwrap();

        let log = SpringBlockLog::open_rw(cfg(dir)).expect("torn tail recovered");
        assert_eq!(log.last_block_num(), Some(12));
        assert_eq!(log.stats().truncated_tail_bytes, torn.len() as u64);
        drop(log);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), clean_len);
        let backup = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(TORN_TAIL_BACKUP_INFIX)
            })
            .expect("backup written")
            .path();
        assert_eq!(fs::read(backup).unwrap(), torn);
    }

    #[test]
    fn read_raw_blocks_batch_matches_single_reads_across_segments_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let chain_id = Checksum256([0x33; 32]);
        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(chain_id);
        cfg.stride = 10;
        {
            let mut log = SpringBlockLog::open_rw(cfg.clone()).unwrap();
            let mut prev = Checksum256([0x01; 32]);
            prev.0[0..4].copy_from_slice(&1u32.to_be_bytes());
            for bn in 2u32..=25 {
                let (bid, raw) = big_block(bn, prev);
                log.append_raw(bn, bid, &raw).unwrap();
                prev = bid;
            }
            log.sync_all().unwrap();
        }
        let ro = SpringBlockLog::open_ro(cfg).unwrap();
        // Covers missing #1, rotated [2..=10], rotated [11..=20], active [21..=25], missing [26..=28].
        let batch = ro.read_raw_blocks_batch(1, 28).unwrap();
        assert_eq!(batch.len(), 28);
        for (idx, item) in batch.into_iter().enumerate() {
            let bn = (idx as u32) + 1;
            assert_eq!(
                item,
                ro.get_raw_block_by_num(bn).unwrap(),
                "mismatch at block {bn}"
            );
        }
    }

    #[test]
    fn spring_block_log_advises_only_sealed_segments_past_recency_window() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        // 1. N = 2 sealed recency window (default 64 MiB active tail keeps small active warm).
        {
            let tmp = tempfile::tempdir().unwrap();
            let chain_id = Checksum256([0x44; 32]);
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(chain_id);
            assert!(!cfg.page_cache.evict_sealed_page_cache);
            cfg.stride = 4;
            cfg.page_cache = SealedPageCachePolicy::enabled();
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();

            let mut prev = Checksum256([0x01; 32]);
            prev.0[0..4].copy_from_slice(&1u32.to_be_bytes());
            reset_advice_log_for_test();

            // Blocks 2..=8 rotate segments [2..=4] and [5..=8]: both stay within N = 2 window.
            for bn in 2u32..=8 {
                let (bid, raw) = big_block(bn, prev);
                log.append_raw(bn, bid, &raw).unwrap();
                prev = bid;
            }
            assert!(take_advice_log_for_test().is_empty());

            // Blocks 9..=12 rotate segment [9..=12]: segment [2..=4] data file ages out and is advised.
            for bn in 9u32..=12 {
                let (bid, raw) = big_block(bn, prev);
                log.append_raw(bn, bid, &raw).unwrap();
                prev = bid;
            }
            let advised = take_advice_log_for_test();
            assert_eq!(advised.len(), 1, "only .log advised (tiny .index skipped)");
            assert_eq!(
                advised[0].file_id,
                file_identity_of_path(&tmp.path().join("blocks-2-4.log"))
            );

            // Small active appends within 64 MiB tail window produce zero advice.
            for bn in 13u32..=14 {
                let (bid, raw) = big_block(bn, prev);
                log.append_raw(bn, bid, &raw).unwrap();
                prev = bid;
            }
            assert!(take_advice_log_for_test().is_empty());
        }

        // 2. Active synced-prefix incremental advice with small tail window + post-sync ordering.
        {
            let tmp = tempfile::tempdir().unwrap();
            let chain_id = Checksum256([0x45; 32]);
            let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(chain_id);
            cfg.stride = 100;
            cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(2, 8 * 1024);
            let mut log = SpringBlockLog::open_rw(cfg).unwrap();

            let mut prev = Checksum256([0x01; 32]);
            prev.0[0..4].copy_from_slice(&1u32.to_be_bytes());
            reset_advice_log_for_test();

            // Unsynced appends (`sync = false`) must never issue advice before `sync_all()`.
            for bn in 2u32..=8 {
                let (bid, raw) = big_block(bn, prev);
                log.append_raw_with_sync(bn, bid, &raw, false).unwrap();
                prev = bid;
            }
            assert!(take_advice_log_for_test().is_empty());

            let active_log_path = tmp.path().join("blocks.log");
            let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);

            // Durable `sync_all()` advances THIS file's sync count and advises page-aligned
            // synced prefix past page 0 preamble while preserving trailing 8 KiB warm.
            log.sync_all().unwrap();
            let advised = take_advice_log_for_test();
            assert_eq!(advised.len(), 1);
            assert_eq!(advised[0].file_id, file_identity_of_path(&active_log_path));
            assert!(advised[0].offset >= PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(advised[0].offset % PAGE_CACHE_ALIGN_BYTES, 0);
            assert_eq!(advised[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
            assert!(advised[0].len > 0);
            let active_bytes = log.active.as_ref().unwrap().log_bytes;
            assert!(advised[0].offset + advised[0].len <= active_bytes.saturating_sub(8 * 1024));
            assert_eq!(advised[0].file_sync_count, syncs_before + 1);
        }
    }

    #[test]
    fn spring_block_log_live_append_advises_synced_active_prefix_per_file_sync() {
        use crate::page_cache::{
            PAGE_CACHE_ALIGN_BYTES, durable_sync_count_for_path_for_test, file_identity_of_path,
            reset_advice_log_for_test, take_advice_log_for_test,
        };

        const TAIL: u64 = 256 * 1024;
        let tmp = tempfile::tempdir().unwrap();
        let chain_id = Checksum256([0x46; 32]);
        let mut cfg = SpringBlockLogConfig::new(tmp.path()).with_chain_id(chain_id);
        cfg.stride = 100;
        cfg.page_cache = SealedPageCachePolicy::enabled_with_tail_for_test(2, TAIL);
        let mut log = SpringBlockLog::open_rw(cfg).unwrap();

        let active_log_path = tmp.path().join("blocks.log");
        let mut prev = Checksum256([0x01; 32]);
        prev.0[0..4].copy_from_slice(&1u32.to_be_bytes());
        let mut expected_offset = PAGE_CACHE_ALIGN_BYTES;
        let mut advice_events = 0usize;

        reset_advice_log_for_test();
        for bn in 2u32..=6 {
            let syncs_before = durable_sync_count_for_path_for_test(&active_log_path);
            let (bid, raw) = big_block(bn, prev);
            log.append_raw(bn, bid, &raw).unwrap();
            prev = bid;

            let active_id = file_identity_of_path(&active_log_path);
            let active_bytes = log.active.as_ref().unwrap().log_bytes;
            let syncs_after = durable_sync_count_for_path_for_test(&active_log_path);
            assert_eq!(syncs_after, syncs_before + 1);

            let advised = take_advice_log_for_test();
            assert_eq!(advised.len(), 1);
            assert_eq!(advised[0].file_id, active_id);
            assert_eq!(advised[0].offset, expected_offset);
            assert!(advised[0].len >= PAGE_CACHE_ALIGN_BYTES);
            assert_eq!(advised[0].len % PAGE_CACHE_ALIGN_BYTES, 0);
            assert!(
                advised[0].offset + advised[0].len <= active_bytes.saturating_sub(TAIL),
                "advised end {} must stay <= synced_len {} - tail {}",
                advised[0].offset + advised[0].len,
                active_bytes,
                TAIL
            );
            assert_eq!(advised[0].file_sync_count, syncs_before + 1);
            expected_offset += advised[0].len;
            advice_events += 1;
        }
        assert_eq!(advice_events, 5);
    }
}
