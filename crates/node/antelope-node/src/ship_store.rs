//! Crash-safe, zero-`unsafe`, indexed on-disk archive ([`ShipDiskStore`]) for Spring
//! `state_history_plugin` (SHiP) v1 block history records.
//!
//! # On-Disk Formats (100% Safe Rust, Zero `unsafe`)
//! - **`ship_history.log`** (append-only data log):
//!   - 16-byte header: `[8B magic "ANTSHIPL"][u32 LE version = 1][u32 LE first_block_num]`
//!   - Contiguous records:
//!     - 128-byte fixed header:
//!       - `[0..4]`: `u32 LE block_num` (`>= 1`)
//!       - `[4..8]`: `u32 LE flags` (`HAS_PREV_BLOCK_ID | HAS_RAW_BLOCK | HAS_TRACES | HAS_DELTAS | HAS_FINALITY_DATA | COMPRESSED_ZLIB`)
//!       - `[8..40]`: `32B block_id`
//!       - `[40..72]`: `32B prev_block_id` (zeroed when `HAS_PREV_BLOCK_ID` is unset)
//!       - `[72..76]`: `u32 LE lib_block_num` (`0` if unset)
//!       - `[76..108]`: `32B lib_block_id` (zeroed if unset)
//!       - `[108..112]`: `u32 LE raw_block_len` (uncompressed length)
//!       - `[112..116]`: `u32 LE traces_len` (uncompressed length)
//!       - `[116..120]`: `u32 LE deltas_len` (uncompressed length)
//!       - `[120..124]`: `u32 LE finality_data_len` (uncompressed length)
//!       - `[124..128]`: `u32 LE compressed_payload_len` (`0` when `COMPRESSED_ZLIB` is unset;
//!         exact on-disk zlib payload byte length when `COMPRESSED_ZLIB` is set)
//!     - Concatenated payload bytes: either raw `[raw_block][traces][deltas][finality_data]`
//!       (legacy v1 / incompressible records) or RFC 1950 zlib-compressed bytes of that
//!       concatenation when `COMPRESSED_ZLIB` is set (`compressed.len() < raw.len()`).
//!     - 4-byte trailer: `[u32 LE ieee_crc32]` covering the 128-byte record header + all on-disk
//!       payload bytes.
//! - **`ship_history.index`** (fixed-size binary index):
//!   - Fixed 80-byte entries indexed at `(block_num - first_block_num) * 80`:
//!     `[u64 LE log_offset][u32 LE record_len][u32 LE flags][32B block_id][32B prev_block_id]`
//!   - Enables `O(1)` lookup by `block_num` and `O(1)` block-ID/range queries without retaining
//!     historical payloads in RAM.
//!
//! # Crash Recovery, Fork Rewinds & Physical Compaction
//! - On [`ShipDiskStore::open`] / [`ShipDiskStore::open_with_config`], any stale
//!   `*.compact.tmp` files left by an interrupted compaction are cleaned up safely, every record
//!   in `ship_history.log` is validated end-to-end against its IEEE 802.3 CRC-32 in `O(1)` per
//!   record without decompressing payloads, any incomplete or corrupted tail left by an abrupt
//!   power cut is truncated cleanly, and `ship_history.index` is rebuilt automatically if missing
//!   or out of sync.
//! - [`ShipDiskStore::truncate_from`] cleanly truncates reversible tail blocks on fork rewinds
//!   (truncating `ship_history.log` first, then `ship_history.index`, both durably synced) and
//!   restores `head`, `last_irreversible`, and per-stream block ranges from the surviving tip.
//! - When `retain_blocks` is set and expired physical records accumulate past the compaction
//!   slack threshold (`max(retain_blocks / 4, 2048)` by default), [`ShipDiskStore`] atomically
//!   compacts `ship_history.log` and `ship_history.index` via `*.compact.tmp` staging, durable
//!   `sync_all()`, and crash-safe replacement (log first, then index) without re-compressing
//!   existing record payloads.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::sync::Mutex;

use antelope_finality::crc32_ieee;
use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::bufread::ZlibDecoder;
use flate2::write::ZlibEncoder;
use thiserror::Error;

use crate::ship_server::{BlockPosition, ShipBlockRecord};

/// 8-byte file header magic for `ship_history.log`.
pub const SHIP_LOG_MAGIC: [u8; 8] = *b"ANTSHIPL";

/// Current on-disk format version for `ship_history.log` and `ship_history.index`.
pub const SHIP_LOG_VERSION: u32 = 1;

/// Filename of the append-only SHiP history data log.
pub const SHIP_LOG_FILENAME: &str = "ship_history.log";

/// Filename of the fixed-size binary SHiP history index.
pub const SHIP_INDEX_FILENAME: &str = "ship_history.index";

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
}

/// Configuration options for [`ShipDiskStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShipDiskStoreConfig {
    /// Optional sliding retention window in blocks (`None` or `Some(0)` retains all blocks).
    pub retain_blocks: Option<u32>,
    /// Whether every append durably calls `sync_data()` on both `ship_history.log` and
    /// `ship_history.index` (default: `true`).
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

/// Summary metrics reported by [`ShipDiskStore::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShipStoreStats {
    /// First physical block number stored in `ship_history.log` (`0` when empty).
    pub first_block_num: u32,
    /// Inclusive first block number visible within the active retention window (`0` when empty).
    pub begin_block_num: u32,
    /// Exclusive one-past-last block number visible within the active retention window (`0` when empty).
    pub end_block_num: u32,
    /// Highest block number stored (`0` when empty).
    pub last_block_num: u32,
    /// Total number of physical blocks stored in `ship_history.log`.
    pub total_block_count: u64,
    /// Number of blocks currently visible inside `[begin_block_num, end_block_num)`.
    pub retained_block_count: u64,
    /// Configured sliding retention window (`None` = unlimited).
    pub retain_blocks: Option<u32>,
    /// Current `ship_history.log` size in bytes.
    pub log_bytes: u64,
    /// Current `ship_history.index` size in bytes.
    pub index_bytes: u64,
    /// Bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
    /// `true` if `ship_history.index` was missing or out of sync on open and was rebuilt.
    pub index_rebuilt: bool,
}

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

/// Crash-safe, zero-`unsafe`, indexed on-disk archive for SHiP v1 block records
/// (`ship_history.log` + `ship_history.index`).
///
/// Retains zero historical payloads in RAM: all lookups by `block_num` perform direct `O(1)`
/// positioned reads into `ship_history.index` and `ship_history.log` with per-record IEEE
/// CRC-32 verification.
#[derive(Debug)]
pub struct ShipDiskStore {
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

impl ShipDiskStore {
    /// Opens an existing SHiP history directory (`ship_history.log` + `ship_history.index`)
    /// or creates a new one with default configuration (unlimited retention, sync on append).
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

    /// Opens or creates a [`ShipDiskStore`] with explicit [`ShipDiskStoreConfig`].
    ///
    /// Automatically cleans up any stale `*.compact.tmp` files left by an interrupted compaction,
    /// verifies trailing IEEE CRC-32 checksums on startup without decompressing payloads,
    /// truncates any torn tail left by an abrupt crash, and rebuilds `ship_history.index` if
    /// missing or out of sync.
    pub fn open_with_config(
        dir: impl AsRef<Path>,
        config: ShipDiskStoreConfig,
    ) -> Result<Self, ShipStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        cleanup_compact_tmp_files(&dir)?;

        let retain_blocks = config.retain_blocks.filter(|&n| n > 0);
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
                config.sync_on_append,
                0,
                index_rebuilt,
            ));
        }

        if orig_log_len < SHIP_LOG_HEADER_BYTES {
            // Torn header on brand-new log: reset cleanly.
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
                config.sync_on_append,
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
        let mut first_block_num = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        // Sequentially verify every record in `ship_history.log` without retaining or
        // decompressing payloads in RAM.
        let mut valid_entries: Vec<ShipIndexEntry> = Vec::new();
        let mut scratch: Vec<u8> = Vec::new();
        let mut cursor = SHIP_LOG_HEADER_BYTES;
        let mut head = BlockPosition::default();
        let mut last_irreversible = BlockPosition::default();
        let mut header_needs_sync = false;

        while cursor < orig_log_len {
            let remaining = orig_log_len - cursor;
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
                .is_none_or(|end| end > orig_log_len)
            {
                break;
            }

            if valid_entries.is_empty() {
                if first_block_num == 0 {
                    first_block_num = rec_hdr.block_num;
                    header_needs_sync = true;
                } else if rec_hdr.block_num != first_block_num {
                    break;
                }
            } else {
                let Ok(offset_u32) = u32::try_from(valid_entries.len()) else {
                    break;
                };
                let Some(expected) = first_block_num.checked_add(offset_u32) else {
                    break;
                };
                if rec_hdr.block_num != expected {
                    break;
                }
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
            if crc32_ieee(&scratch[..body_end]) != stored_crc {
                break;
            }

            valid_entries.push(ShipIndexEntry {
                log_offset: cursor,
                record_len: rec_total_u32,
                flags: rec_hdr.flags,
                block_id: rec_hdr.block_id,
                prev_block_id: rec_hdr.prev_block_id,
            });
            head = BlockPosition {
                block_num: rec_hdr.block_num,
                block_id: rec_hdr.block_id,
            };
            last_irreversible = rec_hdr.last_irreversible;
            cursor += rec_total;
        }
        drop(scratch);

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
            sync_on_append: config.sync_on_append,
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

    fn empty(
        dir: PathBuf,
        log_file: File,
        index_file: File,
        retain_blocks: Option<u32>,
        sync_on_append: bool,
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

    /// Configures an explicit compaction slack threshold (extra expired blocks above
    /// `retain_blocks` before physical compaction runs automatically), returning `self`
    /// for ergonomic builder-style configuration and testing.
    #[must_use]
    pub fn with_compaction_slack(mut self, slack_blocks: u64) -> Self {
        self.compaction_slack_override = Some(slack_blocks.max(1));
        self
    }

    /// Updates or resets the compaction slack override (`None` restores the default adaptive
    /// slack `max(retain_blocks / 4, 2048)`).
    pub fn set_compaction_slack(&mut self, slack_blocks: Option<u64>) {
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
        self.append_with_lib(record, last_irreversible)?;
        Ok(rewound)
    }

    /// Appends a contiguous [`ShipBlockRecord`] preserving the current `last_irreversible`
    /// position and using the configured `sync_on_append` durability policy.
    pub fn append(&mut self, record: &ShipBlockRecord) -> Result<(), ShipStoreError> {
        self.append_with_sync(record, self.last_irreversible, self.sync_on_append)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with an explicit `last_irreversible` position
    /// using the configured `sync_on_append` durability policy.
    pub fn append_with_lib(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
    ) -> Result<(), ShipStoreError> {
        self.append_with_sync(record, last_irreversible, self.sync_on_append)
    }

    /// Appends a contiguous [`ShipBlockRecord`] with explicit `last_irreversible` and `sync` control.
    ///
    /// Every record is compressed with RFC 1950 zlib (`Compression::fast()`) whenever doing so
    /// reduces payload bytes, and protected by an IEEE 802.3 CRC-32 trailer. Even with
    /// `sync = false`, crash consistency is guaranteed by torn-tail truncation + index rebuild on
    /// [`ShipDiskStore::open`]. When `retain_blocks` is set and expired blocks cross the
    /// compaction slack threshold, physical compaction runs automatically.
    pub fn append_with_sync(
        &mut self,
        record: &ShipBlockRecord,
        last_irreversible: BlockPosition,
        sync: bool,
    ) -> Result<(), ShipStoreError> {
        Self::validate_record(record)?;
        let _ = self.log_file_ref()?;
        let _ = self.index_file_ref()?;
        let block_num = record.block_num;

        let raw_block = record.raw_block.as_deref();
        let traces = record.traces.as_deref();
        let deltas = record.deltas.as_deref();
        let finality_data = record.finality_data.as_deref();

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

    /// Reads and IEEE CRC-32-verifies the full [`ShipBlockRecord`] for `block_num` in `O(1)` time.
    ///
    /// Returns `Ok(None)` if `block_num` is absent or outside the active `retain_blocks` window.
    pub fn get_block(&self, block_num: u32) -> Result<Option<ShipBlockRecord>, ShipStoreError> {
        let Some(entry) = self.read_retained_index_entry(block_num)? else {
            return Ok(None);
        };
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
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let traces = if (hdr.flags & FLAG_HAS_TRACES) != 0 {
            let end = pos + hdr.traces_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let deltas = if (hdr.flags & FLAG_HAS_DELTAS) != 0 {
            let end = pos + hdr.deltas_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
        } else {
            None
        };
        let finality_data = if (hdr.flags & FLAG_HAS_FINALITY_DATA) != 0 {
            let end = pos + hdr.finality_data_len as usize;
            let v = payload[pos..end].to_vec();
            pos = end;
            Some(v)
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
}
