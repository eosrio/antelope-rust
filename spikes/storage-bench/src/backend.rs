//! Unified Antelope multi-table storage backend trait with three real implementations:
//! - [`MemBackend`]: in-RAM `BTreeMap` baseline (Chainbase-in-RAM ceiling)
//! - [`RedbBackend`]: pure-Rust `redb 5.0` copy-on-write B+tree with MVCC
//! - [`MdbxBackend`]: `libmdbx 0.9` (`mdbx-sys 14.4`) mmap B+tree with MVCC

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use libmdbx::{
    Database as MdbxDatabase, DatabaseOptions, Mode, NoWriteMap, RO, ReadWriteOptions, SyncMode,
    TableFlags, Transaction as MdbxTransaction, WriteFlags,
};
use redb::{
    Builder as RedbBuilder, Database as RedbDatabase, Durability as RedbDurability,
    ReadTransaction as RedbReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory cleaned up automatically on drop.
#[derive(Debug)]
pub struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    /// Allocates a unique temporary directory under `std::env::temp_dir()`.
    pub fn new(prefix: &str) -> Result<Self> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("antelope-storage-bench-{prefix}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)
            .with_context(|| format!("failed to create temp db dir {}", path.display()))?;
        Ok(Self { path })
    }

    /// Directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Commit durability mode evaluated in Bench 3 & Bench 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityMode {
    /// Strict per-block `fsync` durability (`redb::Durability::Immediate`, `libmdbx::SyncMode::Durable`).
    Durable,
    /// Deferred-sync / WAL-backed mode (`redb::Durability::None`, `libmdbx::SyncMode::SafeNoSync`).
    Deferred,
}

impl DurabilityMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Deferred => "deferred",
        }
    }
}

/// Logical Antelope tables maintained atomically across every backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TableId {
    Primary = 0,
    IdxI64 = 1,
    IdxDouble = 2,
    Idx256 = 3,
}

impl TableId {
    pub const ALL: [Self; 4] = [Self::Primary, Self::IdxI64, Self::IdxDouble, Self::Idx256];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::IdxI64 => "idx_i64",
            Self::IdxDouble => "idx_double",
            Self::Idx256 => "idx_256",
        }
    }

    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Primary),
            1 => Some(Self::IdxI64),
            2 => Some(Self::IdxDouble),
            3 => Some(Self::Idx256),
            _ => None,
        }
    }
}

/// Single atomic write operation against one of the 4 tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOp {
    Put {
        table: TableId,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Del {
        table: TableId,
        key: Vec<u8>,
    },
}

impl WriteOp {
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Put { key, value, .. } => 32 + key.len() + value.len(),
            Self::Del { key, .. } => 24 + key.len(),
        }
    }
}

/// Point-in-time MVCC read snapshot across all 4 tables.
pub trait ReadView {
    /// Exact point lookup (`db_find`).
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// First key `>= key` (`db_lowerbound`).
    fn lower_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>>;

    /// First key `> key` (`db_upperbound`).
    fn upper_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>>;

    /// Up to `limit` entries starting at first key `>= start_key` in ascending order (`db_next`).
    fn scan_forward(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// Up to `limit` entries starting at largest key `<= start_key` in descending order (`db_previous`).
    fn scan_reverse(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// Row count in `table`.
    fn table_len(&self, table: TableId) -> Result<u64>;

    /// Deterministic SHA-256 digest over all 4 tables in canonical sorted order.
    fn state_hash(&self) -> Result<[u8; 32]>;
}

/// Embedded storage backend abstraction implemented identically by `mem`, `redb`, and `mdbx`.
pub trait StorageBackend: Send + Sync + 'static {
    /// Applies an entire block's coalesced mutations in one atomic ACID write transaction.
    fn apply_batch(&self, ops: &[WriteOp]) -> Result<()>;

    /// Forces any deferred dirty pages to stable storage (checkpoint barrier).
    fn sync(&self) -> Result<()>;

    /// Current total on-disk bytes occupied by database files (`0` for `mem`).
    fn disk_bytes(&self) -> u64;

    /// Opens an MVCC read-only snapshot (thread-safe across concurrent reader threads).
    fn begin_reader(&self) -> Result<Box<dyn ReadView + '_>>;
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

// ============================================================================
// 1. MemBackend (In-RAM BTreeMap ceiling baseline)
// ============================================================================

#[derive(Debug, Default)]
struct MemTables {
    tables: [BTreeMap<Vec<u8>, Vec<u8>>; 4],
}

/// Thread-safe in-RAM `BTreeMap` baseline backend (upper-bound speed reference).
#[derive(Debug)]
pub struct MemBackend {
    inner: RwLock<MemTables>,
}

impl MemBackend {
    #[must_use]
    pub fn new(_durability: DurabilityMode) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(MemTables::default()),
        })
    }
}

struct MemReadView<'a> {
    guard: std::sync::RwLockReadGuard<'a, MemTables>,
}

impl ReadView for MemReadView<'_> {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.guard.tables[table as usize].get(key).cloned())
    }

    fn lower_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let map = &self.guard.tables[table as usize];
        Ok(map
            .range::<[u8], _>((Bound::Included(key), Bound::Unbounded))
            .next()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn upper_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let map = &self.guard.tables[table as usize];
        Ok(map
            .range::<[u8], _>((Bound::Excluded(key), Bound::Unbounded))
            .next()
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    fn scan_forward(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let map = &self.guard.tables[table as usize];
        Ok(map
            .range::<[u8], _>((Bound::Included(start_key), Bound::Unbounded))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn scan_reverse(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let map = &self.guard.tables[table as usize];
        Ok(map
            .range::<[u8], _>((Bound::Unbounded, Bound::Included(start_key)))
            .rev()
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn table_len(&self, table: TableId) -> Result<u64> {
        Ok(self.guard.tables[table as usize].len() as u64)
    }

    fn state_hash(&self) -> Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        for tid in TableId::ALL {
            hasher.update([tid as u8]);
            let map = &self.guard.tables[tid as usize];
            hasher.update((map.len() as u64).to_le_bytes());
            for (k, v) in map {
                hasher.update((k.len() as u32).to_le_bytes());
                hasher.update(k);
                hasher.update((v.len() as u32).to_le_bytes());
                hasher.update(v);
            }
        }
        Ok(hasher.finalize().into())
    }
}

impl StorageBackend for MemBackend {
    fn apply_batch(&self, ops: &[WriteOp]) -> Result<()> {
        let mut guard = self.inner.write().expect("MemBackend lock poisoned");
        for op in ops {
            match op {
                WriteOp::Put { table, key, value } => {
                    guard.tables[*table as usize].insert(key.clone(), value.clone());
                }
                WriteOp::Del { table, key } => {
                    guard.tables[*table as usize].remove(key);
                }
            }
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        0
    }

    fn begin_reader(&self) -> Result<Box<dyn ReadView + '_>> {
        let guard = self.inner.read().expect("MemBackend lock poisoned");
        Ok(Box::new(MemReadView { guard }))
    }
}

// ============================================================================
// 2. RedbBackend (Pure-Rust redb 5.0 CoW B+tree with MVCC)
// ============================================================================

const REDB_PRIMARY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("primary");
const REDB_IDX_I64: TableDefinition<&[u8], &[u8]> = TableDefinition::new("idx_i64");
const REDB_IDX_DOUBLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("idx_double");
const REDB_IDX_256: TableDefinition<&[u8], &[u8]> = TableDefinition::new("idx_256");

const fn redb_table_def(table: TableId) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
    match table {
        TableId::Primary => REDB_PRIMARY,
        TableId::IdxI64 => REDB_IDX_I64,
        TableId::IdxDouble => REDB_IDX_DOUBLE,
        TableId::Idx256 => REDB_IDX_256,
    }
}

/// Pure-Rust `redb 5.0` embedded storage backend.
pub struct RedbBackend {
    db: RedbDatabase,
    dir: TempDbDir,
    durability: DurabilityMode,
}

impl RedbBackend {
    /// Creates a new `redb 5.0` database inside an auto-cleaned temporary directory
    /// with a 256 MiB page cache and all 4 Antelope tables pre-created.
    pub fn open(label: &str, durability: DurabilityMode) -> Result<Arc<Self>> {
        let dir = TempDbDir::new(label)?;
        let db_file = dir.path().join("state.redb");
        let db = RedbBuilder::new()
            .set_cache_size(256 * 1024 * 1024)
            .create(&db_file)
            .with_context(|| format!("failed to create redb at {}", db_file.display()))?;

        // Initialize all 4 tables in an initial transaction so readers can always open them.
        let write_txn = db.begin_write().context("redb init begin_write")?;
        {
            let _ = write_txn.open_table(REDB_PRIMARY)?;
            let _ = write_txn.open_table(REDB_IDX_I64)?;
            let _ = write_txn.open_table(REDB_IDX_DOUBLE)?;
            let _ = write_txn.open_table(REDB_IDX_256)?;
        }
        write_txn.commit().context("redb init commit")?;

        Ok(Arc::new(Self {
            db,
            dir,
            durability,
        }))
    }
}

struct RedbReadView {
    txn: RedbReadTransaction,
}

impl ReadView for RedbReadView {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        Ok(tbl.get(key)?.map(|v| v.value().to_vec()))
    }

    fn lower_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        let mut iter = tbl.range(key..)?;
        match iter.next() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    fn upper_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        let mut iter = tbl.range((Bound::Excluded(key), Bound::Unbounded))?;
        match iter.next() {
            Some(Ok((k, v))) => Ok(Some((k.value().to_vec(), v.value().to_vec()))),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    fn scan_forward(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        let mut out = Vec::with_capacity(limit.min(256));
        for item in tbl.range(start_key..)?.take(limit) {
            let (k, v) = item?;
            out.push((k.value().to_vec(), v.value().to_vec()));
        }
        Ok(out)
    }

    fn scan_reverse(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        let mut out = Vec::with_capacity(limit.min(256));
        for item in tbl.range(..=start_key)?.rev().take(limit) {
            let (k, v) = item?;
            out.push((k.value().to_vec(), v.value().to_vec()));
        }
        Ok(out)
    }

    fn table_len(&self, table: TableId) -> Result<u64> {
        let tbl = self.txn.open_table(redb_table_def(table))?;
        Ok(tbl.len()?)
    }

    fn state_hash(&self) -> Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        for tid in TableId::ALL {
            hasher.update([tid as u8]);
            let tbl = self.txn.open_table(redb_table_def(tid))?;
            let len = tbl.len()?;
            hasher.update(len.to_le_bytes());
            for item in tbl.iter()? {
                let (k, v) = item?;
                let kb = k.value();
                let vb = v.value();
                hasher.update((kb.len() as u32).to_le_bytes());
                hasher.update(kb);
                hasher.update((vb.len() as u32).to_le_bytes());
                hasher.update(vb);
            }
        }
        Ok(hasher.finalize().into())
    }
}

impl StorageBackend for RedbBackend {
    fn apply_batch(&self, ops: &[WriteOp]) -> Result<()> {
        let mut write_txn = self.db.begin_write().context("redb begin_write")?;
        let dur = match self.durability {
            DurabilityMode::Durable => RedbDurability::Immediate,
            DurabilityMode::Deferred => RedbDurability::None,
        };
        write_txn
            .set_durability(dur)
            .context("redb set_durability")?;

        {
            let mut t_primary = write_txn.open_table(REDB_PRIMARY)?;
            let mut t_i64 = write_txn.open_table(REDB_IDX_I64)?;
            let mut t_double = write_txn.open_table(REDB_IDX_DOUBLE)?;
            let mut t_256 = write_txn.open_table(REDB_IDX_256)?;

            for op in ops {
                let tbl = match op {
                    WriteOp::Put { table, .. } | WriteOp::Del { table, .. } => match table {
                        TableId::Primary => &mut t_primary,
                        TableId::IdxI64 => &mut t_i64,
                        TableId::IdxDouble => &mut t_double,
                        TableId::Idx256 => &mut t_256,
                    },
                };
                match op {
                    WriteOp::Put { key, value, .. } => {
                        tbl.insert(key.as_slice(), value.as_slice())?;
                    }
                    WriteOp::Del { key, .. } => {
                        tbl.remove(key.as_slice())?;
                    }
                }
            }
        }

        write_txn.commit().context("redb commit")?;
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        let mut write_txn = self.db.begin_write().context("redb sync begin_write")?;
        write_txn
            .set_durability(RedbDurability::Immediate)
            .context("redb sync set_durability")?;
        write_txn.commit().context("redb sync commit")?;
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        dir_disk_bytes(self.dir.path())
    }

    fn begin_reader(&self) -> Result<Box<dyn ReadView + '_>> {
        let txn = self.db.begin_read().context("redb begin_read")?;
        Ok(Box::new(RedbReadView { txn }))
    }
}

// ============================================================================
// 3. MdbxBackend (libmdbx 0.9 / mdbx-sys 14.4 mmap B+tree with MVCC)
// ============================================================================

/// `libmdbx 0.9` embedded mmap B+tree storage backend (`NoWriteMap` mode).
pub struct MdbxBackend {
    db: MdbxDatabase<NoWriteMap>,
    dir: TempDbDir,
}

impl MdbxBackend {
    /// Opens a fresh `libmdbx` environment inside an auto-cleaned temporary directory.
    pub fn open(label: &str, durability: DurabilityMode) -> Result<Arc<Self>> {
        let dir = TempDbDir::new(label)?;
        let sync_mode = match durability {
            DurabilityMode::Durable => SyncMode::Durable,
            DurabilityMode::Deferred => SyncMode::SafeNoSync,
        };
        let opts = DatabaseOptions {
            max_tables: Some(8),
            max_readers: Some(64),
            mode: Mode::ReadWrite(ReadWriteOptions {
                sync_mode,
                min_size: Some(4 * 1024 * 1024),
                max_size: Some(4 * 1024 * 1024 * 1024),
                growth_step: Some(16 * 1024 * 1024),
                shrink_threshold: None,
            }),
            ..DatabaseOptions::default()
        };
        let db = MdbxDatabase::<NoWriteMap>::open_with_options(dir.path(), opts)
            .with_context(|| format!("failed to open libmdbx at {}", dir.path().display()))?;

        // Create all 4 named tables up front.
        let rw = db.begin_rw_txn().context("mdbx init begin_rw_txn")?;
        for tid in TableId::ALL {
            let _ = rw
                .create_table(Some(tid.name()), TableFlags::empty())
                .with_context(|| format!("mdbx create_table {}", tid.name()))?;
        }
        rw.commit().context("mdbx init commit")?;

        Ok(Arc::new(Self { db, dir }))
    }
}

struct MdbxReadView<'db> {
    txn: MdbxTransaction<'db, RO, NoWriteMap>,
}

type MdbxPair<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

impl ReadView for MdbxReadView<'_> {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let val: Option<Cow<'_, [u8]>> = self.txn.get(&tbl, key)?;
        Ok(val.map(Cow::into_owned))
    }

    fn lower_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let mut cursor = self.txn.cursor(&tbl)?;
        let entry: Option<MdbxPair<'_>> = cursor.set_range(key)?;
        Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    fn upper_bound(&self, table: TableId, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let mut cursor = self.txn.cursor(&tbl)?;
        let first: Option<MdbxPair<'_>> = cursor.set_range(key)?;
        match first {
            Some((k, v)) if k.as_ref() > key => Ok(Some((k.into_owned(), v.into_owned()))),
            Some(_) => {
                let next: Option<MdbxPair<'_>> = cursor.next()?;
                Ok(next.map(|(k, v)| (k.into_owned(), v.into_owned())))
            }
            None => Ok(None),
        }
    }

    fn scan_forward(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let mut cursor = self.txn.cursor(&tbl)?;
        let mut out = Vec::with_capacity(limit.min(256));
        if limit == 0 {
            return Ok(out);
        }
        if let Some((k, v)) = cursor.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(start_key)? {
            out.push((k.into_owned(), v.into_owned()));
            while out.len() < limit {
                let Some((nk, nv)) = cursor.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? else {
                    break;
                };
                out.push((nk.into_owned(), nv.into_owned()));
            }
        }
        Ok(out)
    }

    fn scan_reverse(
        &self,
        table: TableId,
        start_key: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let mut cursor = self.txn.cursor(&tbl)?;
        let mut out = Vec::with_capacity(limit.min(256));
        if limit == 0 {
            return Ok(out);
        }
        // `set_upperbound` in libmdbx-rs 0.9 maps to MDBX_TO_KEY_LESSER_OR_EQUAL (largest key <= start_key).
        if let Some((k, v)) = cursor.set_upperbound::<Cow<'_, [u8]>, Cow<'_, [u8]>>(start_key)? {
            out.push((k.into_owned(), v.into_owned()));
            while out.len() < limit {
                let Some((pk, pv)) = cursor.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? else {
                    break;
                };
                out.push((pk.into_owned(), pv.into_owned()));
            }
        }
        Ok(out)
    }

    fn table_len(&self, table: TableId) -> Result<u64> {
        let tbl = self.txn.open_table(Some(table.name()))?;
        let stat = self.txn.table_stat(&tbl)?;
        Ok(stat.entries() as u64)
    }

    fn state_hash(&self) -> Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        for tid in TableId::ALL {
            hasher.update([tid as u8]);
            let tbl = self.txn.open_table(Some(tid.name()))?;
            let stat = self.txn.table_stat(&tbl)?;
            hasher.update((stat.entries() as u64).to_le_bytes());
            let mut cursor = self.txn.cursor(&tbl)?;
            if let Some((k, v)) = cursor.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                hasher.update((k.len() as u32).to_le_bytes());
                hasher.update(k.as_ref());
                hasher.update((v.len() as u32).to_le_bytes());
                hasher.update(v.as_ref());
                while let Some((nk, nv)) = cursor.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                    hasher.update((nk.len() as u32).to_le_bytes());
                    hasher.update(nk.as_ref());
                    hasher.update((nv.len() as u32).to_le_bytes());
                    hasher.update(nv.as_ref());
                }
            }
        }
        Ok(hasher.finalize().into())
    }
}

impl StorageBackend for MdbxBackend {
    fn apply_batch(&self, ops: &[WriteOp]) -> Result<()> {
        let rw = self.db.begin_rw_txn().context("mdbx begin_rw_txn")?;
        let t_primary = rw.open_table(Some(TableId::Primary.name()))?;
        let t_i64 = rw.open_table(Some(TableId::IdxI64.name()))?;
        let t_double = rw.open_table(Some(TableId::IdxDouble.name()))?;
        let t_256 = rw.open_table(Some(TableId::Idx256.name()))?;

        for op in ops {
            let tbl = match op {
                WriteOp::Put { table, .. } | WriteOp::Del { table, .. } => match table {
                    TableId::Primary => &t_primary,
                    TableId::IdxI64 => &t_i64,
                    TableId::IdxDouble => &t_double,
                    TableId::Idx256 => &t_256,
                },
            };
            match op {
                WriteOp::Put { key, value, .. } => {
                    rw.put(tbl, key, value, WriteFlags::UPSERT)?;
                }
                WriteOp::Del { key, .. } => {
                    let _ = rw.del(tbl, key, None)?;
                }
            }
        }

        rw.commit().context("mdbx commit")?;
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        let _ = self.db.sync(true).context("mdbx sync")?;
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        dir_disk_bytes(self.dir.path())
    }

    fn begin_reader(&self) -> Result<Box<dyn ReadView + '_>> {
        let txn = self.db.begin_ro_txn().context("mdbx begin_ro_txn")?;
        Ok(Box::new(MdbxReadView { txn }))
    }
}
