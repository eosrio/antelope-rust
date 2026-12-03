//! Finalized persistent and in-memory storage backends implementing [`FinalizedBackend`]:
//! - [`MemBackend`]: fast in-RAM `BTreeMap` backend (unit/golden tests & ephemeral nodes).
//! - [`RedbBackend`]: pure-Rust `redb 5.0` copy-on-write B+tree with MVCC across all 34
//!   physical Antelope [`StorageSlot`]s.

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use redb::{
    Builder as RedbBuilder, Database as RedbDatabase, Durability as RedbDurability,
    ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use serde::{Deserialize, Serialize};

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
