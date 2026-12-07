//! Finalized persistent and in-memory storage backends implementing [`FinalizedBackend`]:
//! - [`MemBackend`]: fast in-RAM `BTreeMap` backend (unit/golden tests & ephemeral nodes).
//! - [`RedbBackend`]: pure-Rust `redb 5.0` copy-on-write B+tree with MVCC across all 34
//!   physical Antelope [`StorageSlot`]s.

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use antelope_primitives::Checksum256;
use redb::{
    Builder as RedbBuilder, Database as RedbDatabase, Durability as RedbDurability,
    ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use serde::{Deserialize, Serialize};

use crate::keys::{encode_table_key, encode_u64_key};
use crate::state::{FinalizedCheckpoint, META_CHECKPOINT_KEY};
use crate::store::{KeyValuePair, StateError};
use crate::tables::{NUM_STORAGE_SLOTS, StorageSlot};

/// Commit durability policy for embedded persistent backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityMode {
    /// Per-commit `fsync` durability (`redb::Durability::Immediate`, `libmdbx::SyncMode::Durable`).
    #[default]
    Durable,
    /// Flush data pages on commit without waiting for meta-page `fsync`
    /// (`libmdbx::SyncMode::NoMetaSync`, `redb::Durability::None`), avoiding `SafeNoSync`
    /// page-reclaim stalls while guaranteeing full durability via [`FinalizedBackend::sync`]
    /// or explicit `Some(DurabilityMode::Durable)` LIB commits.
    NoMetaSync,
    /// Deferred-sync / bulk-load mode (`redb::Durability::None`, `libmdbx::SyncMode::NoMetaSync`),
    /// checkpointed via [`FinalizedBackend::sync`].
    Deferred,
}

/// Single physical write operation applied atomically to a [`FinalizedBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageWriteOp {
    /// Insert or overwrite `(slot, key) -> value`.
    Put {
        /// Target physical slot.
        slot: StorageSlot,
        /// Canonical ordered key bytes.
        key: Vec<u8>,
        /// Encoded value bytes.
        value: Vec<u8>,
    },
    /// Delete `(slot, key)` if present.
    Delete {
        /// Target physical slot.
        slot: StorageSlot,
        /// Canonical ordered key bytes.
        key: Vec<u8>,
    },
}

impl StorageWriteOp {
    /// Approximate heap footprint in bytes for reversible overlay RAM accounting.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Put { key, value, .. } => 32 + key.len() + value.len(),
            Self::Delete { key, .. } => 24 + key.len(),
        }
    }
}

/// Streaming visitor callback invoked for each `(key, value)` entry in a [`StorageSlot`].
pub type SlotVisitor<'a> = &'a mut dyn FnMut(&[u8], &[u8]) -> Result<(), StateError>;

/// Finalized point-in-time checkpoint watermark observed atomically inside an MVCC read transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MvccWatermark {
    /// Finalized (LIB) block number persisted in `StorageSlot::SnapshotMeta` (`0` if absent).
    pub lib_block_num: u32,
    /// Finalized (LIB) block ID corresponding to `lib_block_num` (`Checksum256::ZERO` if absent).
    pub lib_block_id: Checksum256,
}

impl MvccWatermark {
    /// Returns `true` when no finalized checkpoint has been persisted yet (`block_num == 0` and zero ID).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lib_block_num == 0 && self.lib_block_id.is_zero()
    }
}

impl From<FinalizedCheckpoint> for MvccWatermark {
    fn from(ckpt: FinalizedCheckpoint) -> Self {
        Self {
            lib_block_num: ckpt.block_num,
            lib_block_id: Checksum256::from_bytes(ckpt.block_id),
        }
    }
}

/// Consistent point-in-time paginated prefix scan page paired with the exact finalized
/// [`MvccWatermark`] observed inside the same MVCC read transaction.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MvccScanPage {
    /// Finalized checkpoint watermark observed atomically with `rows`.
    pub watermark: MvccWatermark,
    /// Ordered `(key, value)` pairs strictly matching the requested prefix (`rows.len() <= limit`).
    pub rows: Vec<KeyValuePair>,
    /// Inclusive key of the last returned row when `has_more == true`, ready to pass as
    /// `after_key` on the next paginated request (`None` when `has_more == false`).
    pub next_cursor: Option<Vec<u8>>,
    /// `true` iff at least one additional row matching `prefix` exists strictly after `rows`.
    pub has_more: bool,
}

/// Decodes raw `META_CHECKPOINT_KEY` bytes from `StorageSlot::SnapshotMeta` into an [`MvccWatermark`].
pub(crate) fn decode_watermark(raw: Option<&[u8]>) -> Result<MvccWatermark, StateError> {
    let Some(bytes) = raw else {
        return Ok(MvccWatermark::default());
    };
    FinalizedCheckpoint::decode(bytes)
        .map(MvccWatermark::from)
        .ok_or_else(|| StateError::Snapshot("corrupt finalized checkpoint metadata".to_owned()))
}

/// Maximum initial `Vec` preallocation for a single [`MvccScanPage`] so callers passing a very
/// large `limit` (e.g. `usize::MAX`) never trigger an OOM reservation before scanning.
pub(crate) const SCAN_PAGE_INITIAL_CAP_MAX: usize = 1024;

/// Ordered key-value storage backend holding finalized (irreversible) Antelope state
/// across all [`NUM_STORAGE_SLOTS`] physical tables.
pub trait FinalizedBackend: Send + Sync {
    /// Exact point lookup in `slot`.
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;

    /// First `(key, value)` with `key >= target` in `slot`.
    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError>;

    /// First `(key, value)` with `key > target` in `slot`.
    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError>;

    /// Largest `(key, value)` with `key < target` in `slot`.
    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError>;

    /// Largest `(key, value)` with `key <= target` in `slot`.
    fn prev_le(&self, slot: StorageSlot, target: &[u8])
    -> Result<Option<KeyValuePair>, StateError>;

    /// Row count currently persisted in `slot`.
    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError>;

    /// Streams every `(key, value)` pair in `slot` in ascending key order without
    /// buffering the entire table in memory.
    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError>;

    /// Atomically reads the finalized [`MvccWatermark`] and scans up to `limit` ascending
    /// `(key, value)` pairs strictly matching `prefix` inside a single MVCC read snapshot
    /// (starting strictly `> after_key` when provided, or `>= prefix` otherwise).
    ///
    /// When `limit == 0`, returns the observed [`MvccWatermark`] with empty `rows`,
    /// `next_cursor = None`, and `has_more = false`.
    ///
    /// Production backends ([`MemBackend`], [`RedbBackend`], [`crate::MdbxBackend`]) override
    /// this with a single atomic read lock / MVCC read transaction and release the snapshot
    /// immediately before returning.
    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        let ckpt_raw = self.get(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)?;
        let watermark = decode_watermark(ckpt_raw.as_deref())?;
        if limit == 0 {
            return Ok(MvccScanPage {
                watermark,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            });
        }

        let mut current = match after_key {
            Some(ak) if ak >= prefix => self.upper_bound(slot, ak)?,
            _ => self.lower_bound(slot, prefix)?,
        };
        let mut rows = Vec::with_capacity(limit.min(SCAN_PAGE_INITIAL_CAP_MAX));
        let mut has_more = false;
        while let Some((k, v)) = current {
            if !k.starts_with(prefix) {
                break;
            }
            if rows.len() == limit {
                has_more = true;
                break;
            }
            let next = self.upper_bound(slot, &k)?;
            rows.push((k, v));
            current = next;
        }
        let next_cursor = if has_more {
            rows.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        Ok(MvccScanPage {
            watermark,
            rows,
            next_cursor,
            has_more,
        })
    }

    /// Atomically applies `ops` in a single write transaction.
    ///
    /// When `durability_override` is `Some(mode)`, uses that durability mode for this
    /// transaction (used e.g. for fast bulk snapshot loading followed by a single [`Self::sync`]).
    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError>;

    /// Removes all rows across all 34 physical slots atomically (used before fresh snapshot load).
    fn clear_all(&self) -> Result<(), StateError>;

    /// Flushes any deferred dirty pages to stable storage.
    fn sync(&self) -> Result<(), StateError>;

    /// Current total on-disk bytes occupied by the backend (`0` for [`MemBackend`]).
    fn disk_bytes(&self) -> u64;
}

// ============================================================================
// 1. MemBackend (In-RAM BTreeMap finalized backend)
// ============================================================================

/// Thread-safe in-RAM `BTreeMap` finalized backend across all 34 physical slots.
#[derive(Debug)]
pub struct MemBackend {
    slots: RwLock<[BTreeMap<Vec<u8>, Vec<u8>>; NUM_STORAGE_SLOTS]>,
}

impl Default for MemBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemBackend {
    /// Creates an empty in-memory finalized backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: RwLock::new(std::array::from_fn(|_| BTreeMap::new())),
        }
    }
}

impl FinalizedBackend for MemBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize].get(key).cloned())
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize]
            .range::<[u8], _>((Bound::Included(target), Bound::Unbounded))
            .next()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize]
            .range::<[u8], _>((Bound::Excluded(target), Bound::Unbounded))
            .next()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize]
            .range::<[u8], _>((Bound::Unbounded, Bound::Excluded(target)))
            .next_back()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize]
            .range::<[u8], _>((Bound::Unbounded, Bound::Included(target)))
            .next_back()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        Ok(guard[slot as usize].len() as u64)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        for (k, v) in &guard[slot as usize] {
            f(k.as_slice(), v.as_slice())?;
        }
        Ok(())
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        let watermark = decode_watermark(
            guard[StorageSlot::SnapshotMeta as usize]
                .get(META_CHECKPOINT_KEY)
                .map(Vec::as_slice),
        )?;
        if limit == 0 {
            return Ok(MvccScanPage {
                watermark,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            });
        }

        let start_bound = match after_key {
            Some(ak) if ak >= prefix => Bound::Excluded(ak),
            _ => Bound::Included(prefix),
        };
        let mut rows = Vec::with_capacity(limit.min(SCAN_PAGE_INITIAL_CAP_MAX));
        let mut has_more = false;
        for (k, v) in guard[slot as usize].range::<[u8], _>((start_bound, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            if rows.len() == limit {
                has_more = true;
                break;
            }
            rows.push((k.clone(), v.clone()));
        }
        let next_cursor = if has_more {
            rows.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        Ok(MvccScanPage {
            watermark,
            rows,
            next_cursor,
            has_more,
        })
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        _durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .slots
            .write()
            .map_err(|e| StateError::Backend(format!("MemBackend write lock poisoned: {e}")))?;
        for op in ops {
            match op {
                StorageWriteOp::Put { slot, key, value } => {
                    guard[*slot as usize].insert(key.clone(), value.clone());
                }
                StorageWriteOp::Delete { slot, key } => {
                    guard[*slot as usize].remove(key);
                }
            }
        }
        Ok(())
    }

    fn clear_all(&self) -> Result<(), StateError> {
        let mut guard = self
            .slots
            .write()
            .map_err(|e| StateError::Backend(format!("MemBackend write lock poisoned: {e}")))?;
        for map in guard.iter_mut() {
            map.clear();
        }
        Ok(())
    }

    fn sync(&self) -> Result<(), StateError> {
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        0
    }
}

// ============================================================================
// 2. RedbBackend (Pure-Rust redb 5.0 CoW B+tree with MVCC)
// ============================================================================

const DEFAULT_REDB_CACHE_BYTES: usize = 256 * 1024 * 1024;

const fn redb_table_def(
    slot: StorageSlot,
) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
    TableDefinition::new(slot.table_name())
}

fn map_redb_err(ctx: &'static str, err: impl std::fmt::Display) -> StateError {
    StateError::Backend(format!("redb {ctx}: {err}"))
}

/// Pure-Rust `redb 5.0` embedded copy-on-write B+tree backend with MVCC across all 34
/// physical Antelope [`StorageSlot`]s.
pub struct RedbBackend {
    db: RedbDatabase,
    db_path: PathBuf,
    durability: DurabilityMode,
}

impl RedbBackend {
    /// Opens an existing `redb 5.0` state database at `path` or creates a fresh one,
    /// initializing all 34 physical tables with a 256 MiB page cache.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        durability: DurabilityMode,
    ) -> Result<Self, StateError> {
        Self::open_or_create_with_cache(path, DEFAULT_REDB_CACHE_BYTES, durability)
    }

    /// Opens or creates a `redb 5.0` state database at `path` with an explicit page cache size.
    pub fn open_or_create_with_cache(
        path: impl AsRef<Path>,
        cache_bytes: usize,
        durability: DurabilityMode,
    ) -> Result<Self, StateError> {
        let db_path = path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                StateError::Backend(format!("create db dir '{}': {e}", parent.display()))
            })?;
        }

        let db = if db_path.exists() {
            RedbBuilder::new()
                .set_cache_size(cache_bytes)
                .open(&db_path)
                .map_err(|e| map_redb_err("open", e))?
        } else {
            RedbBuilder::new()
                .set_cache_size(cache_bytes)
                .create(&db_path)
                .map_err(|e| map_redb_err("create", e))?
        };

        // Ensure all 34 physical tables exist so read transactions never fail with TableDoesNotExist.
        let write_txn = db
            .begin_write()
            .map_err(|e| map_redb_err("init begin_write", e))?;
        {
            for slot in StorageSlot::ALL {
                let _ = write_txn
                    .open_table(redb_table_def(slot))
                    .map_err(|e| map_redb_err("init open_table", e))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| map_redb_err("init commit", e))?;

        Ok(Self {
            db,
            db_path,
            durability,
        })
    }

    /// Returns the filesystem path to the underlying `.redb` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.db_path
    }
}

impl FinalizedBackend for RedbBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        let val = tbl
            .get(key)
            .map_err(|e| map_redb_err("get", e))?
            .map(|guard| guard.value().to_vec());
        Ok(val)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        let mut iter = tbl
            .range(target..)
            .map_err(|e| map_redb_err("lower_bound range", e))?;
        match iter.next() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(map_redb_err("lower_bound next", e)),
            None => Ok(None),
        }
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        let mut iter = tbl
            .range((Bound::Excluded(target), Bound::Unbounded))
            .map_err(|e| map_redb_err("upper_bound range", e))?;
        match iter.next() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(map_redb_err("upper_bound next", e)),
            None => Ok(None),
        }
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        let mut iter = tbl
            .range(..target)
            .map_err(|e| map_redb_err("prev_before range", e))?;
        match iter.next_back() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(map_redb_err("prev_before next_back", e)),
            None => Ok(None),
        }
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        let mut iter = tbl
            .range(..=target)
            .map_err(|e| map_redb_err("prev_le range", e))?;
        match iter.next_back() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(map_redb_err("prev_le next_back", e)),
            None => Ok(None),
        }
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        tbl.len().map_err(|e| map_redb_err("len", e))
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("open_table", e))?;
        for entry in tbl.iter().map_err(|e| map_redb_err("iter", e))? {
            let (k, v) = entry.map_err(|e| map_redb_err("iter item", e))?;
            f(k.value(), v.value())?;
        }
        Ok(())
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("scan_prefix begin_read", e))?;
        let meta_tbl = txn
            .open_table(redb_table_def(StorageSlot::SnapshotMeta))
            .map_err(|e| map_redb_err("scan_prefix open meta_table", e))?;
        let ckpt_guard = meta_tbl
            .get(META_CHECKPOINT_KEY)
            .map_err(|e| map_redb_err("scan_prefix watermark get", e))?;
        let watermark = decode_watermark(ckpt_guard.as_ref().map(|g| g.value()))?;
        drop(ckpt_guard);
        drop(meta_tbl);

        if limit == 0 {
            return Ok(MvccScanPage {
                watermark,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            });
        }

        let tbl = txn
            .open_table(redb_table_def(slot))
            .map_err(|e| map_redb_err("scan_prefix open_table", e))?;
        let start_bound = match after_key {
            Some(ak) if ak >= prefix => Bound::Excluded(ak),
            _ => Bound::Included(prefix),
        };
        let mut rows = Vec::with_capacity(limit.min(SCAN_PAGE_INITIAL_CAP_MAX));
        let mut has_more = false;
        for entry in tbl
            .range((start_bound, Bound::Unbounded))
            .map_err(|e| map_redb_err("scan_prefix range", e))?
        {
            let (k, v) = entry.map_err(|e| map_redb_err("scan_prefix next", e))?;
            if !k.value().starts_with(prefix) {
                break;
            }
            if rows.len() == limit {
                has_more = true;
                break;
            }
            rows.push((k.value().to_vec(), v.value().to_vec()));
        }
        let next_cursor = if has_more {
            rows.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        Ok(MvccScanPage {
            watermark,
            rows,
            next_cursor,
            has_more,
        })
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| map_redb_err("begin_write", e))?;
        let dur = match durability_override.unwrap_or(self.durability) {
            DurabilityMode::Durable => RedbDurability::Immediate,
            DurabilityMode::NoMetaSync | DurabilityMode::Deferred => RedbDurability::None,
        };
        write_txn
            .set_durability(dur)
            .map_err(|e| map_redb_err("set_durability", e))?;

        {
            let mut open_tables: [Option<redb::Table<'_, &'static [u8], &'static [u8]>>;
                NUM_STORAGE_SLOTS] = std::array::from_fn(|_| None);

            for op in ops {
                let slot = match op {
                    StorageWriteOp::Put { slot, .. } | StorageWriteOp::Delete { slot, .. } => *slot,
                };
                let slot_idx = slot as usize;
                if open_tables[slot_idx].is_none() {
                    let tbl = write_txn
                        .open_table(redb_table_def(slot))
                        .map_err(|e| map_redb_err("open_table write", e))?;
                    open_tables[slot_idx] = Some(tbl);
                }
                let tbl = open_tables[slot_idx]
                    .as_mut()
                    .expect("table opened immediately above");
                match op {
                    StorageWriteOp::Put { key, value, .. } => {
                        tbl.insert(key.as_slice(), value.as_slice())
                            .map_err(|e| map_redb_err("insert", e))?;
                    }
                    StorageWriteOp::Delete { key, .. } => {
                        tbl.remove(key.as_slice())
                            .map_err(|e| map_redb_err("remove", e))?;
                    }
                }
            }
        }

        write_txn.commit().map_err(|e| map_redb_err("commit", e))?;
        Ok(())
    }

    fn clear_all(&self) -> Result<(), StateError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| map_redb_err("clear begin_write", e))?;
        for slot in StorageSlot::ALL {
            let def = redb_table_def(slot);
            let _ = write_txn
                .delete_table(def)
                .map_err(|e| map_redb_err("clear delete_table", e))?;
            let _ = write_txn
                .open_table(def)
                .map_err(|e| map_redb_err("clear reopen_table", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| map_redb_err("clear commit", e))?;
        Ok(())
    }

    fn sync(&self) -> Result<(), StateError> {
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| map_redb_err("sync begin_write", e))?;
        write_txn
            .set_durability(RedbDurability::Immediate)
            .map_err(|e| map_redb_err("sync set_durability", e))?;
        write_txn
            .commit()
            .map_err(|e| map_redb_err("sync commit", e))?;
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
    }
}

/// Scans finalized contract primary key-value rows (`StorageSlot::KeyValue`) atomically at the
/// backend's current MVCC [`MvccWatermark`], building the exact canonical big-endian prefix
/// matching [`crate::keys::encode_table_key`] / [`crate::keys::encode_primary_row_key`]:
/// - `(code, None, None)` -> 8-byte prefix `[code]` (all scopes & tables of `code`),
/// - `(code, Some(scope), None)` -> 16-byte prefix `[code, scope]` (all tables of `(code, scope)`),
/// - `(code, Some(scope), Some(table))` -> 24-byte prefix `[code, scope, table]`.
///
/// Returns [`StateError::InvalidOperation`] if `table` is `Some` while `scope` is `None`,
/// because `KeyValue` keys are ordered lexicographically by `(code, scope, table, primary_key)`
/// and `(code, *, table)` is not a contiguous byte prefix.
pub fn scan_contract_kv_at_watermark<B: FinalizedBackend + ?Sized>(
    backend: &B,
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<MvccScanPage, StateError> {
    let mut prefix = [0u8; 24];
    let prefix_len = match (scope, table) {
        (None, None) => {
            prefix[0..8].copy_from_slice(&encode_u64_key(code));
            8
        }
        (Some(s), None) => {
            prefix[0..8].copy_from_slice(&encode_u64_key(code));
            prefix[8..16].copy_from_slice(&encode_u64_key(s));
            16
        }
        (Some(s), Some(t)) => {
            prefix.copy_from_slice(&encode_table_key(code, s, t));
            24
        }
        (None, Some(_)) => {
            return Err(StateError::InvalidOperation(
                "scan_contract_kv_at_watermark requires `scope` when `table` is specified \
                 because KeyValue keys are ordered by (code, scope, table, primary_key)"
                    .to_owned(),
            ));
        }
    };
    backend.scan_prefix_at_watermark(
        StorageSlot::KeyValue,
        &prefix[..prefix_len],
        after_key,
        limit,
    )
}
