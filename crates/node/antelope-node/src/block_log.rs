//! Crash-safe indexed append-only [`BlockLog`] (`blocks.log` + `blocks.index`) and
//! atomic-`fsync` [`ForkDbStore`] for reversible branch persistence across node restarts.
//!
//! # On-Disk Formats (100% Safe Rust, Zero `unsafe`)
//! - **`blocks.log`:**
//!   - 16-byte header: `[8B magic "ANTBLKLG"][u32 LE version = 1][u32 LE first_block_num]`
//!   - Contiguous records: `[u32 LE block_num][32B block_id][u32 LE len][raw_signed_block][u32 LE crc32]`
//! - **`blocks.index`:**
//!   - Fixed 44-byte entries indexed at `(block_num - first_block_num) * 44`:
//!     `[u64 LE log_offset][u32 LE payload_len][32B block_id]` for `O(1)` lookup by block number.
//! - **`fork_db.dat` (`ForkDbStore`):**
//!   - Atomic write-temp -> `sync_all` -> `rename` (+ Unix parent-dir `fsync`), protected by
//!     magic, version, and trailing IEEE 802.3 CRC-32.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_finality::crc32_ieee;
use antelope_primitives::{Checksum256, CodecError, FcDecode, SignedBlock};
use thiserror::Error;

/// 8-byte file header magic for `blocks.log`.
pub const BLOCK_LOG_MAGIC: [u8; 8] = *b"ANTBLKLG";

/// Current on-disk format version for `blocks.log` and `blocks.index`.
pub const BLOCK_LOG_VERSION: u32 = 1;

const BLOCK_LOG_HEADER_BYTES: u64 = 16;
const RECORD_HEADER_BYTES: usize = 4 + 32 + 4;
const RECORD_TRAILER_BYTES: usize = 4;
const INDEX_ENTRY_BYTES: usize = 8 + 4 + 32;
const MAX_RECORD_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

const FORK_DB_MAGIC: [u8; 8] = *b"ANTFRKDB";
const FORK_DB_VERSION: u32 = 1;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors raised by [`BlockLog`] or [`ForkDbStore`].
#[derive(Debug, Error)]
pub enum BlockLogError {
    /// Filesystem I/O failure.
    #[error("block log I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// `fc::raw` signed-block decode failure.
    #[error("block log codec error: {0}")]
    Codec(#[from] CodecError),
    /// Header, checksum, or record corruption.
    #[error("corrupt block log data: {0}")]
    Corrupt(String),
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
    /// Current `blocks.log` size in bytes.
    pub log_bytes: u64,
    /// Current `blocks.index` size in bytes.
    pub index_bytes: u64,
    /// Bytes truncated during crash recovery on open (`0` if clean).
    pub truncated_tail_bytes: u64,
}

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

/// Crash-safe indexed append-only signed-block log supporting snapshot-forward `first_block_num`,
/// `O(1)` lookup by `block_num` and `block_id`, durable `fsync` appends, and torn-tail recovery.
#[derive(Debug)]
pub struct BlockLog {
    dir: PathBuf,
    log_file: File,
    index_file: File,
    #[cfg(not(unix))]
    read_lock: Mutex<()>,
    first_block_num: u32,
    block_count: u64,
    log_bytes: u64,
    truncated_tail_bytes: u64,
    id_to_num: HashMap<Checksum256, u32>,
}

impl BlockLog {
    /// Opens an existing block log directory (`blocks.log` + `blocks.index`) or creates a new one.
    ///
    /// Automatically validates trailing records and truncates any torn/incomplete log or index tail
    /// left by a prior crash, rebuilding `blocks.index` if out of sync with `blocks.log`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let log_path = dir.join("blocks.log");
        let index_path = dir.join("blocks.index");

        let mut log_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&log_path)?;
        let mut index_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&index_path)?;

        let orig_log_len = log_file.metadata()?.len();
        let mut truncated_tail_bytes = 0u64;

        if orig_log_len == 0 {
            write_log_header(&mut log_file, 0)?;
            index_file.set_len(0)?;
            index_file.sync_all()?;
            return Ok(Self {
                dir,
                log_file,
                index_file,
                #[cfg(not(unix))]
                read_lock: Mutex::new(()),
                first_block_num: 0,
                block_count: 0,
                log_bytes: BLOCK_LOG_HEADER_BYTES,
                truncated_tail_bytes: 0,
                id_to_num: HashMap::new(),
            });
        }

        if orig_log_len < BLOCK_LOG_HEADER_BYTES {
            // Torn header on brand-new log: reset cleanly.
            truncated_tail_bytes = orig_log_len;
            log_file.set_len(0)?;
            write_log_header(&mut log_file, 0)?;
            index_file.set_len(0)?;
            index_file.sync_all()?;
            return Ok(Self {
                dir,
                log_file,
                index_file,
                #[cfg(not(unix))]
                read_lock: Mutex::new(()),
                first_block_num: 0,
                block_count: 0,
                log_bytes: BLOCK_LOG_HEADER_BYTES,
                truncated_tail_bytes,
                id_to_num: HashMap::new(),
            });
        }

        let mut hdr = [0u8; 16];
        log_file.seek(SeekFrom::Start(0))?;
        log_file.read_exact(&mut hdr)?;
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
        let mut first_block_num = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));

        // Scan and verify every record in `blocks.log` to build exact verified index entries and
        // detect any torn or corrupted tail left by an abrupt crash.
        let mut valid_entries: Vec<IndexEntry> = Vec::new();
        let mut id_to_num: HashMap<Checksum256, u32> = HashMap::new();
        let mut cursor = BLOCK_LOG_HEADER_BYTES;

        while cursor < orig_log_len {
            let remaining = orig_log_len - cursor;
            if remaining < (RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES) as u64 {
                break;
            }
            log_file.seek(SeekFrom::Start(cursor))?;
            let mut rec_hdr = [0u8; RECORD_HEADER_BYTES];
            if log_file.read_exact(&mut rec_hdr).is_err() {
                break;
            }
            let block_num = u32::from_le_bytes(rec_hdr[0..4].try_into().expect("4 bytes"));
            let id_bytes: [u8; 32] = rec_hdr[4..36].try_into().expect("32 bytes");
            let block_id = Checksum256::from_bytes(id_bytes);
            let payload_len = u32::from_le_bytes(rec_hdr[36..40].try_into().expect("4 bytes"));

            if (payload_len as usize) > MAX_RECORD_PAYLOAD_BYTES {
                break;
            }
            let rec_total = (RECORD_HEADER_BYTES as u64)
                + u64::from(payload_len)
                + (RECORD_TRAILER_BYTES as u64);
            if cursor.saturating_add(rec_total) > orig_log_len {
                break;
            }

            if valid_entries.is_empty() {
                if first_block_num == 0 {
                    first_block_num = block_num;
                } else if block_num != first_block_num {
                    break;
                }
            } else {
                let expected = first_block_num.saturating_add(valid_entries.len() as u32);
                if block_num != expected {
                    break;
                }
            }

            let mut body_and_crc = vec![0u8; (payload_len as usize) + RECORD_TRAILER_BYTES];
            if log_file.read_exact(&mut body_and_crc).is_err() {
                break;
            }
            let (payload, crc_slice) = body_and_crc.split_at(payload_len as usize);
            let stored_crc = u32::from_le_bytes(crc_slice.try_into().expect("4 bytes"));

            let mut crc_input = Vec::with_capacity(RECORD_HEADER_BYTES + payload.len());
            crc_input.extend_from_slice(&rec_hdr);
            crc_input.extend_from_slice(payload);
            if crc32_ieee(&crc_input) != stored_crc {
                break;
            }

            valid_entries.push(IndexEntry {
                log_offset: cursor,
                payload_len,
                block_id,
            });
            id_to_num.insert(block_id, block_num);
            cursor += rec_total;
        }

        if cursor < orig_log_len {
            truncated_tail_bytes = orig_log_len - cursor;
            log_file.set_len(cursor)?;
            log_file.sync_all()?;
        }

        if valid_entries.is_empty() && first_block_num != 0 {
            first_block_num = 0;
            write_log_header(&mut log_file, 0)?;
        }

        // Reconcile `blocks.index` with the exact verified records (healing torn or missing index).
        let expected_index_bytes = (valid_entries.len() as u64) * (INDEX_ENTRY_BYTES as u64);
        let orig_index_len = index_file.metadata()?.len();
        let mut index_matches = orig_index_len == expected_index_bytes;
        if index_matches && !valid_entries.is_empty() {
            index_file.seek(SeekFrom::Start(0))?;
            let mut raw_idx = vec![0u8; expected_index_bytes as usize];
            if index_file.read_exact(&mut raw_idx).is_ok() {
                for (i, expected) in valid_entries.iter().enumerate() {
                    let start = i * INDEX_ENTRY_BYTES;
                    let chunk: &[u8; INDEX_ENTRY_BYTES] = raw_idx[start..start + INDEX_ENTRY_BYTES]
                        .try_into()
                        .expect("44 bytes");
                    let got = IndexEntry::decode(chunk);
                    if got.log_offset != expected.log_offset
                        || got.payload_len != expected.payload_len
                        || got.block_id != expected.block_id
                    {
                        index_matches = false;
                        break;
                    }
                }
            } else {
                index_matches = false;
            }
        }
        if !index_matches {
            index_file.set_len(0)?;
            index_file.seek(SeekFrom::Start(0))?;
            let mut rebuilt = Vec::with_capacity(expected_index_bytes as usize);
            for entry in &valid_entries {
                rebuilt.extend_from_slice(&entry.encode());
            }
            index_file.write_all(&rebuilt)?;
            index_file.sync_all()?;
        }

        Ok(Self {
            dir,
            log_file,
            index_file,
            #[cfg(not(unix))]
            read_lock: Mutex::new(()),
            first_block_num,
            block_count: valid_entries.len() as u64,
            log_bytes: cursor,
            truncated_tail_bytes,
            id_to_num,
        })
    }

    /// Returns the directory containing `blocks.log` and `blocks.index`.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the first block number stored in this log, or `None` if empty.
    #[must_use]
    pub const fn first_block_num(&self) -> Option<u32> {
        if self.block_count == 0 {
            None
        } else {
            Some(self.first_block_num)
        }
    }

    /// Returns the highest block number stored in this log, or `None` if empty.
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

    /// Returns the number of blocks currently stored in this log.
    #[must_use]
    pub const fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Returns current file sizes, block range, and any tail truncation count observed on open.
    #[must_use]
    pub const fn stats(&self) -> BlockLogStats {
        BlockLogStats {
            first_block_num: if self.block_count == 0 {
                0
            } else {
                self.first_block_num
            },
            last_block_num: match self.last_block_num() {
                Some(n) => n,
                None => 0,
            },
            block_count: self.block_count,
            log_bytes: self.log_bytes,
            index_bytes: self.block_count * (INDEX_ENTRY_BYTES as u64),
            truncated_tail_bytes: self.truncated_tail_bytes,
        }
    }

    /// Appends a raw `fc::raw`-encoded signed block with explicit `(block_num, block_id)`,
    /// durably `fsync`ing both `blocks.log` and `blocks.index`.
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
    ///
    /// Because every record carries an IEEE CRC-32 and `BlockLog::open` auto-truncates torn tails
    /// and rebuilds `blocks.index`, deferred syncing remains 100% crash-consistent.
    pub fn append_raw_with_sync(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<(), BlockLogError> {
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
        if self.block_count == 0 {
            self.first_block_num = block_num;
            write_log_header(&mut self.log_file, block_num)?;
        } else {
            let expected = self.first_block_num.saturating_add(self.block_count as u32);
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

        self.log_bytes = offset + (record.len() as u64);
        self.block_count += 1;
        self.id_to_num.insert(block_id, block_num);
        Ok(())
    }

    /// Durably flushes both `blocks.log` and `blocks.index` to disk.
    pub fn sync_all(&self) -> Result<(), BlockLogError> {
        self.log_file.sync_data()?;
        self.index_file.sync_data()?;
        Ok(())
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

    fn read_exact_at_offset(
        &self,
        file: &File,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), BlockLogError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            file.read_exact_at(buf, offset)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _guard = self.read_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut reader = file;
            reader.seek(SeekFrom::Start(offset))?;
            reader.read_exact(buf)?;
            Ok(())
        }
    }

    fn read_index_entry(&self, block_num: u32) -> Result<Option<IndexEntry>, BlockLogError> {
        if self.block_count == 0 || block_num < self.first_block_num {
            return Ok(None);
        }
        let rel = u64::from(block_num - self.first_block_num);
        if rel >= self.block_count {
            return Ok(None);
        }
        let mut buf = [0u8; INDEX_ENTRY_BYTES];
        self.read_exact_at_offset(&self.index_file, rel * (INDEX_ENTRY_BYTES as u64), &mut buf)?;
        Ok(Some(IndexEntry::decode(&buf)))
    }

    /// Returns the stored block ID for `block_num` in `O(1)` time from `blocks.index`.
    pub fn get_block_id_by_num(
        &self,
        block_num: u32,
    ) -> Result<Option<Checksum256>, BlockLogError> {
        Ok(self.read_index_entry(block_num)?.map(|e| e.block_id))
    }

    /// Reads and CRC-verifies raw `fc::raw`-encoded `SignedBlock` bytes by `block_num` in `O(1)` time.
    pub fn get_raw_block_by_num(&self, block_num: u32) -> Result<Option<Vec<u8>>, BlockLogError> {
        let Some(entry) = self.read_index_entry(block_num)? else {
            return Ok(None);
        };
        let total_len = RECORD_HEADER_BYTES + (entry.payload_len as usize) + RECORD_TRAILER_BYTES;
        let mut buf = vec![0u8; total_len];
        self.read_exact_at_offset(&self.log_file, entry.log_offset, &mut buf)?;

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

        Ok(Some(buf[RECORD_HEADER_BYTES..body_end].to_vec()))
    }

    /// Reads raw `fc::raw`-encoded `SignedBlock` bytes by `block_id` in `O(1)` time.
    pub fn get_raw_block_by_id(
        &self,
        block_id: &Checksum256,
    ) -> Result<Option<Vec<u8>>, BlockLogError> {
        let Some(&bn) = self.id_to_num.get(block_id) else {
            return Ok(None);
        };
        self.get_raw_block_by_num(bn)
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

/// Atomic crash-safe on-disk persistence store for reversible fork-database blocks across restarts.
#[derive(Debug)]
pub struct ForkDbStore {
    path: PathBuf,
    entries: BTreeMap<Checksum256, ForkDbEntry>,
}

impl ForkDbStore {
    /// Opens an existing `fork_db.dat` file (verifying magic, version, and IEEE CRC-32)
    /// or initializes an empty store bound to `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BlockLogError> {
        let path = path.as_ref().to_path_buf();
        match fs::read(&path) {
            Ok(bytes) => {
                let entries = decode_fork_db_file(&bytes)?;
                Ok(Self { path, entries })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path,
                entries: BTreeMap::new(),
            }),
            Err(e) => Err(BlockLogError::Io(e)),
        }
    }

    /// Crash-resilient opener for `fork_db.dat` during full-node startup.
    ///
    /// First removes any orphan `fork_db.dat.tmp.*` files left behind by an abrupt power cut
    /// mid-persist. If `fork_db.dat` itself was torn or zero-filled by a power loss (failing
    /// magic/version/CRC-32 validation), quarantines the corrupt file to `<name>.corrupt` and
    /// returns an empty [`ForkDbStore`] alongside `Some(reason)` so the node seamlessly resumes
    /// from finalized MDBX/Redb + `BlockLog` + P2P instead of blocking boot.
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
                    },
                    Some(reason),
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Returns the filesystem path managed by this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Inserts or replaces a reversible fork-db block entry in memory.
    pub fn insert(&mut self, entry: ForkDbEntry) -> Result<(), BlockLogError> {
        if entry.raw_signed_block.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(BlockLogError::Corrupt(
                "fork_db entry payload exceeds size limit".into(),
            ));
        }
        self.entries.insert(entry.block_id, entry);
        Ok(())
    }

    /// Looks up a reversible block entry by `block_id`.
    #[must_use]
    pub fn get_by_id(&self, block_id: &Checksum256) -> Option<&ForkDbEntry> {
        self.entries.get(block_id)
    }

    /// Returns all reversible fork entries at height `block_num` (supporting competing forks).
    #[must_use]
    pub fn get_by_num(&self, block_num: u32) -> Vec<&ForkDbEntry> {
        self.entries
            .values()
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
        self.entries.values()
    }

    /// Atomically persists all entries to disk via write-temp -> `sync_all` -> `rename`
    /// (+ Unix parent-directory `fsync`).
    pub fn persist(&self) -> Result<(), BlockLogError> {
        let encoded = encode_fork_db_file(&self.entries)?;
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
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            #[cfg(unix)]
            {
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

fn encode_fork_db_file(
    entries: &BTreeMap<Checksum256, ForkDbEntry>,
) -> Result<Vec<u8>, BlockLogError> {
    let mut ordered: Vec<&ForkDbEntry> = entries.values().collect();
    ordered.sort_by(|a, b| {
        a.block_num
            .cmp(&b.block_num)
            .then_with(|| a.block_id.cmp(&b.block_id))
    });

    let count = u32::try_from(ordered.len())
        .map_err(|_| BlockLogError::Corrupt("fork_db entry count overflow".into()))?;
    let mut out = Vec::with_capacity(16 + ordered.len() * 80);
    out.extend_from_slice(&FORK_DB_MAGIC);
    out.extend_from_slice(&FORK_DB_VERSION.to_le_bytes());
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

fn decode_fork_db_file(bytes: &[u8]) -> Result<BTreeMap<Checksum256, ForkDbEntry>, BlockLogError> {
    if bytes.len() < 20 {
        return Err(BlockLogError::Corrupt("truncated fork_db file".into()));
    }
    let split = bytes.len() - 4;
    let expected_crc = u32::from_le_bytes(bytes[split..].try_into().expect("4 bytes"));
    if crc32_ieee(&bytes[..split]) != expected_crc {
        return Err(BlockLogError::Corrupt("fork_db CRC-32 mismatch".into()));
    }
    let body = &bytes[..split];
    if body[0..8] != FORK_DB_MAGIC {
        return Err(BlockLogError::Corrupt("invalid fork_db magic".into()));
    }
    let version = u32::from_le_bytes(body[8..12].try_into().expect("4 bytes"));
    if version != FORK_DB_VERSION {
        return Err(BlockLogError::Corrupt(format!(
            "unsupported fork_db version {version}"
        )));
    }
    let count = u32::from_le_bytes(body[12..16].try_into().expect("4 bytes")) as usize;

    let mut pos = 16usize;
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        if pos + 72 > body.len() {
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
        pos += 72;
        if raw_len > MAX_RECORD_PAYLOAD_BYTES || pos + raw_len > body.len() {
            return Err(BlockLogError::Corrupt(
                "truncated fork_db entry payload".into(),
            ));
        }
        let raw_signed_block = body[pos..pos + raw_len].to_vec();
        pos += raw_len;
        entries.insert(
            block_id,
            ForkDbEntry {
                block_num,
                block_id,
                previous_id,
                raw_signed_block,
            },
        );
    }

    if pos != body.len() {
        return Err(BlockLogError::Corrupt(
            "unexpected trailing bytes in fork_db file".into(),
        ));
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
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
}
