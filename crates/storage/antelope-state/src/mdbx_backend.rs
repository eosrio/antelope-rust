//! Production `libmdbx 0.9` embedded mmap B+tree finalized backend ([`MdbxBackend`])
//! implementing [`FinalizedBackend`] across all 34 physical Antelope [`StorageSlot`]s.
//!
//! Incorporates all Phase 0 Spike 4 empirical production tuning rules:
//! - Permanent DBI handle caching across all 34 [`StorageSlot`]s via
//!   `Transaction::prime_for_permaopen` + `commit_and_rebind_open_dbs` (zero per-request
//!   `open_table` name-lookup or handle-mutex overhead).
//! - Sharded per-thread parked `RO` transaction pool using `mdbx_txn_reset` / `mdbx_txn_renew`
//!   (eliminates Spike 4's 20× `mdbx.lck` reader-slot allocation contention while immediately
//!   releasing MVCC read-snapshot pins between reads so freelist pages reclaim freely).
//! - Strict `SyncMode::Durable` or `SyncMode::NoMetaSync` (never `SafeNoSync`, avoiding Spike 4's
//!   bimodal 92–217 ms steady-reclaim commit spikes).
//! - Explicit crash-durable `db.sync(true)` barrier when `apply_batch` receives
//!   `Some(DurabilityMode::Durable)` on a `NoMetaSync`/`Deferred` database, guaranteeing
//!   crash-durable LIB finalization across drop/reopen.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use libmdbx::{DatabaseOptions, Mode, ReadWriteOptions, SyncMode, WriteFlags};

use crate::backend::{
    DurabilityMode, FinalizedBackend, MvccScanPage, MvccWatermark, SCAN_PAGE_INITIAL_CAP_MAX,
    SlotScanVisitor, SlotVisitor, StorageWriteOp, decode_watermark_pair,
};
use crate::state::{META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY};
use crate::store::{KeyValuePair, StateError};
use crate::tables::{NUM_STORAGE_SLOTS, StorageSlot};

/// Number of cache-isolated shards in the parked `RO` transaction pool.
const RO_POOL_SHARDS: usize = 32;

/// Default minimum initial MDBX map size (`1 MiB` — light for tests, auto-grows cleanly).
const DEFAULT_MIN_SIZE_BYTES: usize = 1024 * 1024;

/// Default growth increment (`512 MiB`): a mainnet-sized state grows by hundreds of
/// steps instead of thousands of remaps.
const DEFAULT_GROWTH_STEP_BYTES: usize = 512 * 1024 * 1024;

/// Default maximum MDBX memory-map ceiling (`1 TiB` on 64-bit platforms, `1 GiB` on 32-bit).
/// The map is virtual address space only; Vaulta mainnet state alone exceeds 64 GiB.
#[cfg(target_pointer_width = "64")]
const DEFAULT_MAX_SIZE_BYTES: usize = 1024 * 1024 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const DEFAULT_MAX_SIZE_BYTES: usize = 1024 * 1024 * 1024;

/// Default maximum simultaneous MVCC readers (`126` standard MDBX reader-table slots).
const DEFAULT_MAX_READERS: u32 = 126;

/// Default maximum named tables (`64 >= NUM_STORAGE_SLOTS (34)`).
const DEFAULT_MAX_TABLES: u64 = 64;

/// Configuration options for opening an [`MdbxBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdbxOptions {
    /// Initial minimum database size in bytes (default: `1 MiB`).
    pub min_size_bytes: usize,
    /// Upper virtual memory-map ceiling in bytes (default: `1 TiB` on 64-bit).
    pub max_size_bytes: usize,
    /// Incremental file growth step in bytes (default: `512 MiB`).
    pub growth_step_bytes: usize,
    /// Maximum concurrent MVCC readers (default: `126`).
    pub max_readers: u32,
    /// Maximum named tables (clamped to `>= NUM_STORAGE_SLOTS`; default: `64`).
    pub max_tables: u64,
}

impl Default for MdbxOptions {
    fn default() -> Self {
        Self {
            min_size_bytes: DEFAULT_MIN_SIZE_BYTES,
            max_size_bytes: DEFAULT_MAX_SIZE_BYTES,
            growth_step_bytes: DEFAULT_GROWTH_STEP_BYTES,
            max_readers: DEFAULT_MAX_READERS,
            max_tables: DEFAULT_MAX_TABLES,
        }
    }
}

/// Telemetry counters for the sharded per-thread parked `RO` transaction pool (`reset`/`renew`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MdbxRoPoolStats {
    /// Total fresh `RO` transactions created via `begin_ro_txn`.
    pub txns_created: u64,
    /// Total parked `RO` transactions reused via `mdbx_txn_renew` (zero `lck` slot scan).
    pub txns_renewed: u64,
    /// Total `RO` transactions cleanly parked via `mdbx_txn_reset` (releasing MVCC pins).
    pub txns_reset: u64,
}

type MdbxPair<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

fn map_mdbx_err(ctx: &'static str, err: impl std::fmt::Display) -> StateError {
    StateError::Backend(format!("mdbx {ctx}: {err}"))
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

/// Isolated minimal FFI bridge encapsulating the ONLY `#[allow(unsafe_code)]` boundary in
/// `antelope-state` (for the two `libmdbx 0.9` capabilities omitted from its safe API):
/// 1. Permanent `prime_for_permaopen` DBI caching (`NUM_STORAGE_SLOTS` handles) tied to a
///    sole-owner heap-pinned `Arc<MdbxDatabase<NoWriteMap>>`.
/// 2. Sharded parked `RO` transaction pooling via `mdbx_txn_reset` / `mdbx_txn_renew`.
///
/// Safety invariants enforced structurally inside this module:
/// - `libmdbx 0.9.0` unconditionally opens every environment with `MDBX_NOSTICKYTHREADS`
///   (`database.rs:251`, setting `ro_slot_tid == 0` / `txn->owner == 0` in `mdbx.c:41431, 41480`),
///   so parked `RO` transactions are cleanly `Send` across threads without `MDBX_THREAD_MISMATCH`.
/// - `MdbxEnvOwner` owns the sole `Arc<MdbxDatabase<NoWriteMap>>` (never cloned), keeping its
///   heap address immovable across moves without `Box`'s `noalias` retagging.
/// - Both explicit `Drop::drop` AND struct field declaration order guarantee EVERY pooled `RO`
///   transaction is aborted (`mdbx_txn_abort_ex`) strictly BEFORE `db` closes `MDBX_env`.
/// - [`RoTxnGuard`] guarantees `mdbx_txn_reset` runs unconditionally on drop (normal return,
///   error, or panic unwind), releasing MVCC read-snapshot pins so writers reclaim freed pages.
#[allow(unsafe_code)]
mod ffi_bridge {
    use std::cell::RefCell;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT_ENV_ID: AtomicU64 = AtomicU64::new(1);

    use libmdbx::{
        Database as MdbxDatabase, DatabaseOptions, Error as MdbxError, RO, Table, TableFlags,
        Transaction as MdbxTransaction,
    };

    /// Always use `NoWriteMap` (read-only mmap + explicit write syscalls) across all platforms so
    /// wild pointers can never corrupt mapped DB pages and commits avoid whole-file `msync`/
    /// `FlushViewOfFile` stalls while retaining atomic CoW steady-commit crash safety.
    pub(super) type MdbxWriteKind = libmdbx::NoWriteMap;

    use super::{MdbxRoPoolStats, RO_POOL_SHARDS, map_mdbx_err};
    use crate::store::StateError;
    use crate::tables::{NUM_STORAGE_SLOTS, StorageSlot};

    static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        static THREAD_SHARD: usize =
            NEXT_THREAD_SHARD.fetch_add(1, Ordering::Relaxed) % RO_POOL_SHARDS;
    }

    #[inline]
    fn current_thread_shard() -> usize {
        THREAD_SHARD.with(|&idx| idx)
    }

    /// Sole owner of the `libmdbx` environment, its 34 perma-opened table handles, and its
    /// sharded pool of reset `RO` transactions.
    pub(super) struct MdbxEnvOwner {
        /// Sharded parked (`mdbx_txn_reset`) `RO` transactions — declared BEFORE `db` AND
        /// explicitly drained in `Drop::drop` so every `MDBX_txn` aborts before `MDBX_env` closes.
        ro_pool: [Mutex<Option<MdbxTransaction<'static, RO, MdbxWriteKind>>>; RO_POOL_SHARDS],
        /// Permanently opened `MDBX_dbi` table handles across all 34 [`StorageSlot`]s.
        tables: [Table<'static>; NUM_STORAGE_SLOTS],
        /// Sole-owner heap-pinned `libmdbx` environment (never cloned; dropped LAST).
        db: Arc<MdbxDatabase<MdbxWriteKind>>,
        /// Monotonic unique ID distinguishing multiple `MdbxBackend` instances on one thread.
        env_id: u64,
        txns_created: AtomicU64,
        txns_renewed: AtomicU64,
        txns_reset: AtomicU64,
    }

    struct PinnedRoEntry {
        env_id: u64,
        env: Arc<MdbxEnvOwner>,
        shard: usize,
        txn: Option<MdbxTransaction<'static, RO, MdbxWriteKind>>,
    }

    impl Drop for PinnedRoEntry {
        fn drop(&mut self) {
            let Some(mut txn) = self.txn.take() else {
                return;
            };
            if reset_ro_txn(&mut txn).is_ok() {
                self.env.txns_reset.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut slot) = self.env.ro_pool[self.shard].lock()
                    && slot.is_none()
                {
                    *slot = Some(txn);
                }
            }
        }
    }

    thread_local! {
        static PINNED_RO: RefCell<Option<PinnedRoEntry>> = const { RefCell::new(None) };
    }

    /// RAII guard pinning one active `RO` transaction for an entire `BlockSession` on the
    /// current thread; unconditionally resets and returns the `RO` txn to `ro_pool` on drop.
    pub(super) struct PinnedRoScopeGuard {
        env_id: u64,
        prev: Option<PinnedRoEntry>,
    }

    impl Drop for PinnedRoScopeGuard {
        fn drop(&mut self) {
            let popped = PINNED_RO.with(|cell| {
                let mut borrow = cell.borrow_mut();
                if borrow.as_ref().is_some_and(|e| e.env_id == self.env_id) {
                    let old = borrow.take();
                    if let Some(prev) = self.prev.take() {
                        *borrow = Some(prev);
                    }
                    old
                } else {
                    None
                }
            });
            drop(popped);
            drop(self.prev.take());
        }
    }

    impl Drop for MdbxEnvOwner {
        fn drop(&mut self) {
            // Explicitly abort/drop every parked RO transaction strictly BEFORE `self.db`
            // closes `MDBX_env` (double-enforcing the field-order drop invariant).
            for shard in &self.ro_pool {
                if let Ok(mut guard) = shard.lock() {
                    let _ = guard.take();
                }
            }
        }
    }

    /// RAII lease of an active `RO` transaction; unconditionally calls `mdbx_txn_reset` on drop
    /// (normal return, `?` error, or panic unwind) so MVCC freelist pages never remain pinned.
    pub(super) struct RoTxnGuard<'a> {
        owner: &'a MdbxEnvOwner,
        shard: usize,
        txn: Option<MdbxTransaction<'static, RO, MdbxWriteKind>>,
    }

    impl RoTxnGuard<'_> {
        #[inline]
        pub(super) fn txn(&self) -> &MdbxTransaction<'static, RO, MdbxWriteKind> {
            self.txn.as_ref().expect("RoTxnGuard holds active RO txn")
        }
    }

    impl Drop for RoTxnGuard<'_> {
        fn drop(&mut self) {
            let Some(mut txn) = self.txn.take() else {
                return;
            };
            if reset_ro_txn(&mut txn).is_ok() {
                self.owner.txns_reset.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut slot) = self.owner.ro_pool[self.shard].lock()
                    && slot.is_none()
                {
                    *slot = Some(txn);
                }
                // If shard already holds a parked txn (e.g. re-entrant read), `txn` drops & aborts cleanly.
            }
        }
    }

    fn reset_ro_txn(txn: &mut MdbxTransaction<'static, RO, MdbxWriteKind>) -> libmdbx::Result<()> {
        // SAFETY: `&mut Transaction` guarantees exclusive access with zero active cursors or
        // borrowed slices. `txn.txn().0` is a valid, uncommitted `RO` `MDBX_txn*` created with
        // `MDBX_NOSTICKYTHREADS`. `mdbx_txn_reset` is safe on active or already-reset RO txns,
        // and `Transaction::drop` (`mdbx_txn_abort_ex`) safely frees reset RO txns (`mdbx.c:41925`).
        let rc = unsafe { mdbx_sys::mdbx_txn_reset(txn.txn().0) };
        if rc == mdbx_sys::MDBX_SUCCESS {
            Ok(())
        } else {
            Err(MdbxError::from_err_code(rc))
        }
    }

    fn renew_ro_txn(txn: &mut MdbxTransaction<'static, RO, MdbxWriteKind>) -> libmdbx::Result<()> {
        // SAFETY: `&mut Transaction` guarantees exclusive access to a valid, reset `RO`
        // `MDBX_txn*` created on a live `Database` with `MDBX_NOSTICKYTHREADS`. If
        // `mdbx_txn_renew` returns an error (e.g. `MDBX_MAP_RESIZED`), the caller immediately
        // drops the transaction without issuing any reads on it.
        let rc = unsafe { mdbx_sys::mdbx_txn_renew(txn.txn().0) };
        if rc == mdbx_sys::MDBX_SUCCESS {
            Ok(())
        } else {
            Err(MdbxError::from_err_code(rc))
        }
    }

    impl MdbxEnvOwner {
        pub(super) fn open(dir_path: &Path, db_opts: DatabaseOptions) -> Result<Self, StateError> {
            let db = Arc::new(
                MdbxDatabase::<MdbxWriteKind>::open_with_options(dir_path, db_opts)
                    .map_err(|e| map_mdbx_err("open", e))?,
            );

            // Pre-create and permanently cache all 34 physical StorageSlot table handles via
            // `prime_for_permaopen` + `commit_and_rebind_open_dbs` (Spike 4 tuning rule).
            let rw = db
                .begin_rw_txn()
                .map_err(|e| map_mdbx_err("init begin_rw_txn", e))?;
            for slot in StorageSlot::ALL {
                let tbl = rw
                    .create_table(Some(slot.table_name()), TableFlags::empty())
                    .map_err(|e| map_mdbx_err("init create_table", e))?;
                rw.prime_for_permaopen(tbl);
            }
            let (_empty, perma_tables) = rw
                .commit_and_rebind_open_dbs()
                .map_err(|e| map_mdbx_err("init commit_and_rebind_open_dbs", e))?;

            if perma_tables.len() != NUM_STORAGE_SLOTS {
                return Err(StateError::Backend(format!(
                    "mdbx expected {NUM_STORAGE_SLOTS} perma-opened tables, got {}",
                    perma_tables.len()
                )));
            }

            // SAFETY: `libmdbx::Table<'txn>` holds only an `MDBX_dbi` (`u32`) and a covariant
            // `PhantomData<&'txn ()>` with no destructor and no pointer into `Database`. Converting
            // `'db` -> `'static` strictly inside `MdbxEnvOwner` is sound because callers only ever
            // borrow `&self.tables[idx]` for lifetimes bounded by `&self` (strictly shorter than
            // `self.db`), handles are never closed via `drop_table`/`close_table`, and `tables`
            // drops strictly before `self.db`.
            let rebound: Vec<Table<'static>> = perma_tables
                .into_iter()
                .map(|tbl| unsafe { std::mem::transmute::<Table<'_>, Table<'static>>(tbl) })
                .collect();
            let tables: [Table<'static>; NUM_STORAGE_SLOTS] = rebound
                .try_into()
                .expect("prime_for_permaopen created exactly NUM_STORAGE_SLOTS handles");

            Ok(Self {
                ro_pool: std::array::from_fn(|_| Mutex::new(None)),
                tables,
                db,
                env_id: NEXT_ENV_ID.fetch_add(1, Ordering::Relaxed),
                txns_created: AtomicU64::new(0),
                txns_renewed: AtomicU64::new(0),
                txns_reset: AtomicU64::new(0),
            })
        }

        pub(super) fn pin_ro_scope(self: &Arc<Self>) -> Result<PinnedRoScopeGuard, StateError> {
            let mut guard = self.acquire_ro_txn()?;
            let shard = guard.shard;
            let txn = guard.txn.take().expect("RoTxnGuard holds active RO txn");
            drop(guard);
            let entry = PinnedRoEntry {
                env_id: self.env_id,
                env: Arc::clone(self),
                shard,
                txn: Some(txn),
            };
            let prev = PINNED_RO.with(|cell| cell.borrow_mut().replace(entry));
            Ok(PinnedRoScopeGuard {
                env_id: self.env_id,
                prev,
            })
        }

        pub(super) fn unpin_current_thread(&self) {
            let popped = PINNED_RO.with(|cell| {
                let mut borrow = cell.borrow_mut();
                if borrow.as_ref().is_some_and(|e| e.env_id == self.env_id) {
                    borrow.take()
                } else {
                    None
                }
            });
            drop(popped);
        }

        #[inline]
        pub(super) fn with_ro_txn<R>(
            &self,
            f: impl FnOnce(&MdbxTransaction<'static, RO, MdbxWriteKind>) -> Result<R, StateError>,
        ) -> Result<R, StateError> {
            let mut f_opt = Some(f);
            let pinned_res = PINNED_RO.with(|cell| {
                let borrow = cell.borrow();
                if let Some(entry) = borrow.as_ref()
                    && entry.env_id == self.env_id
                    && let Some(txn) = entry.txn.as_ref()
                {
                    return Some((f_opt.take().expect("f available"))(txn));
                }
                None
            });
            if let Some(res) = pinned_res {
                return res;
            }
            let ro = self.acquire_ro_txn()?;
            (f_opt.expect("f available"))(ro.txn())
        }

        #[inline]
        pub(super) fn db(&self) -> &MdbxDatabase<MdbxWriteKind> {
            &self.db
        }

        /// Performs a real non-blocking MDBX flush (`mdbx_env_sync_ex(env, force, true)`),
        /// syncing pending data/meta pages to a steady state without blocking on `lck_txn_lock`.
        pub(super) fn sync_nonblock(&self, force: bool) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid, open `MDBX_env*` owned by `self.db`.
            // `mdbx_env_sync_ex(env, force, true)` returns `MDBX_SUCCESS` (synced),
            // `MDBX_RESULT_TRUE` (already steady), or `MDBX_BUSY` (writer lock currently held).
            let rc = unsafe { mdbx_sys::mdbx_env_sync_ex(self.db.ptr().0, force, true) };
            if rc == mdbx_sys::MDBX_SUCCESS
                || rc == mdbx_sys::MDBX_RESULT_TRUE
                || rc == mdbx_sys::MDBX_BUSY
            {
                Ok(())
            } else {
                Err(map_mdbx_err("sync_async", MdbxError::from_err_code(rc)))
            }
        }

        #[cfg(test)]
        pub(super) fn env_flags(&self) -> Result<u32, StateError> {
            let mut flags: std::ffi::c_uint = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `flags` is valid writable memory.
            let rc = unsafe { mdbx_sys::mdbx_env_get_flags(self.db.ptr().0, &mut flags) };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(flags)
            } else {
                Err(map_mdbx_err("env_get_flags", MdbxError::from_err_code(rc)))
            }
        }

        #[inline]
        pub(super) fn table_for(&self, slot: StorageSlot) -> &Table<'_> {
            &self.tables[slot as usize]
        }

        pub(super) fn ro_pool_stats(&self) -> MdbxRoPoolStats {
            MdbxRoPoolStats {
                txns_created: self.txns_created.load(Ordering::Relaxed),
                txns_renewed: self.txns_renewed.load(Ordering::Relaxed),
                txns_reset: self.txns_reset.load(Ordering::Relaxed),
            }
        }

        pub(super) fn acquire_ro_txn(&self) -> Result<RoTxnGuard<'_>, StateError> {
            let shard = current_thread_shard();
            let parked = self.ro_pool[shard]
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());

            if let Some(mut txn) = parked {
                if renew_ro_txn(&mut txn).is_ok() {
                    self.txns_renewed.fetch_add(1, Ordering::Relaxed);
                    return Ok(RoTxnGuard {
                        owner: self,
                        shard,
                        txn: Some(txn),
                    });
                }
                // Stale handle (e.g. map resized after growth) — drop & open a fresh RO txn below.
                drop(txn);
            }

            // SAFETY: `self.db` is a private sole-owner heap-pinned `Arc<MdbxDatabase<NoWriteMap>>`
            // (so moving `MdbxEnvOwner` never retags or moves the heap allocation), and both
            // `Drop::drop` and struct field order guarantee every `Transaction<'static, RO, ...>`
            // is aborted strictly before `self.db` closes `MDBX_env`. `RoTxnGuard<'_>` bounds all
            // external borrows to `&self`.
            let db_ref: &'static MdbxDatabase<MdbxWriteKind> = unsafe { &*Arc::as_ptr(&self.db) };
            let txn = db_ref
                .begin_ro_txn()
                .map_err(|e| map_mdbx_err("begin_ro_txn", e))?;
            self.txns_created.fetch_add(1, Ordering::Relaxed);
            Ok(RoTxnGuard {
                owner: self,
                shard,
                txn: Some(txn),
            })
        }
    }
}

use ffi_bridge::MdbxEnvOwner;

/// Production `libmdbx 0.9` embedded writable-mmap B+tree finalized backend with MVCC across all
/// 34 physical Antelope [`StorageSlot`]s.
pub struct MdbxBackend {
    env: Arc<MdbxEnvOwner>,
    dir_path: PathBuf,
    durability: DurabilityMode,
}

// Compile-time guarantee that `MdbxBackend` remains cleanly `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MdbxBackend>();
};

impl std::fmt::Debug for MdbxBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdbxBackend")
            .field("dir_path", &self.dir_path)
            .field("durability", &self.durability)
            .field("ro_pool_stats", &self.ro_pool_stats())
            .finish()
    }
}

impl MdbxBackend {
    /// Opens an existing `libmdbx 0.9` state database directory at `path` or creates a fresh one,
    /// pre-creating and perma-opening all 34 physical Antelope [`StorageSlot`] tables.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        durability: DurabilityMode,
    ) -> Result<Self, StateError> {
        Self::open_or_create_with_options(path, durability, MdbxOptions::default())
    }

    /// Opens or creates a `libmdbx 0.9` state database directory at `path` with explicit
    /// geometry and reader limits.
    pub fn open_or_create_with_options(
        path: impl AsRef<Path>,
        durability: DurabilityMode,
        options: MdbxOptions,
    ) -> Result<Self, StateError> {
        let dir_path = path.as_ref().to_path_buf();
        fs::create_dir_all(&dir_path).map_err(|e| {
            StateError::Backend(format!("create mdbx db dir '{}': {e}", dir_path.display()))
        })?;

        // Map `DurabilityMode` strictly to crash-safe MDBX sync modes (never `UtterlyNoSync`,
        // which overwrites pages of the last steady commit and can corrupt the DB on host crash):
        // - `Durable`: full per-commit sync of data and meta pages (`MDBX_SYNC_DURABLE`).
        // - `NoMetaSync`: per-commit data flush without waiting for meta-page sync
        //   (`MDBX_NOMETASYNC`); power loss rolls back at most the last unsynced meta update.
        // - `Deferred`: bulk-load / deferred sync (`MDBX_SAFE_NOSYNC`), preserving pages of the
        //   last steady commit until an explicit `sync()` or `sync_async()` barrier advances it.
        let sync_mode = match durability {
            DurabilityMode::Durable => SyncMode::Durable,
            DurabilityMode::NoMetaSync => SyncMode::NoMetaSync,
            DurabilityMode::Deferred => SyncMode::SafeNoSync,
        };

        let min_size = isize::try_from(options.min_size_bytes)
            .map_err(|_| StateError::Backend("mdbx min_size_bytes overflows isize".to_owned()))?;
        let max_size = isize::try_from(options.max_size_bytes)
            .map_err(|_| StateError::Backend("mdbx max_size_bytes overflows isize".to_owned()))?;
        let growth_step = isize::try_from(options.growth_step_bytes).map_err(|_| {
            StateError::Backend("mdbx growth_step_bytes overflows isize".to_owned())
        })?;
        if min_size <= 0 || max_size < min_size || growth_step <= 0 {
            return Err(StateError::Backend(format!(
                "invalid mdbx geometry: min_size={min_size}, max_size={max_size}, growth_step={growth_step}"
            )));
        }

        let max_tables = options.max_tables.max(NUM_STORAGE_SLOTS as u64);
        let max_readers = options.max_readers.max(RO_POOL_SHARDS as u32);

        let db_opts = DatabaseOptions {
            max_tables: Some(max_tables),
            max_readers: Some(max_readers),
            mode: Mode::ReadWrite(ReadWriteOptions {
                sync_mode,
                min_size: Some(min_size),
                max_size: Some(max_size),
                growth_step: Some(growth_step),
                shrink_threshold: None,
            }),
            no_rdahead: true,
            no_meminit: true,
            liforeclaim: false,
            ..DatabaseOptions::default()
        };

        let env = Arc::new(MdbxEnvOwner::open(&dir_path, db_opts)?);

        Ok(Self {
            env,
            dir_path,
            durability,
        })
    }

    /// Returns the filesystem directory containing `mdbx.dat` and `mdbx.lck`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir_path
    }

    /// Returns the configured default [`DurabilityMode`] for this database environment.
    #[must_use]
    pub const fn durability(&self) -> DurabilityMode {
        self.durability
    }

    /// Returns current sharded `RO` transaction pool (`reset`/`renew`) telemetry counters.
    #[must_use]
    pub fn ro_pool_stats(&self) -> MdbxRoPoolStats {
        self.env.ro_pool_stats()
    }
}

impl FinalizedBackend for MdbxBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.env.with_ro_txn(|txn| {
            let val: Option<Cow<'_, [u8]>> = txn
                .get(self.env.table_for(slot), key)
                .map_err(|e| map_mdbx_err("get", e))?;
            Ok(val.map(Cow::into_owned))
        })
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            let val: Option<Cow<'_, [u8]>> = txn
                .get(self.env.table_for(slot), key)
                .map_err(|e| map_mdbx_err("get_with_bytes", e))?;
            if let Some(bytes) = val {
                f(bytes.as_ref());
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn supports_snapshot_reads(&self) -> bool {
        true
    }

    fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        Ok(Some(Box::new(self.env.pin_ro_scope()?)))
    }

    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("lower_bound_with_bytes cursor", e))?;
            let entry: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("lower_bound_with_bytes first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("lower_bound_with_bytes set_range", e))?
            };
            if let Some((k, v)) = entry {
                f(k.as_ref(), v.as_ref());
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("upper_bound_with_bytes cursor", e))?;
            let first: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("upper_bound_with_bytes first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("upper_bound_with_bytes set_range", e))?
            };
            let entry = match first {
                Some((k, v)) if k.as_ref() > target => Some((k, v)),
                Some(_) => cursor
                    .next()
                    .map_err(|e| map_mdbx_err("upper_bound_with_bytes next", e))?,
                None => None,
            };
            if let Some((k, v)) = entry {
                f(k.as_ref(), v.as_ref());
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        if target.is_empty() {
            return Ok(false);
        }
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_before_with_bytes cursor", e))?;
            let entry: Option<MdbxPair<'_>> = match cursor
                .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(target)
                .map_err(|e| map_mdbx_err("prev_before_with_bytes set_range", e))?
            {
                Some(_) => cursor
                    .prev()
                    .map_err(|e| map_mdbx_err("prev_before_with_bytes prev", e))?,
                None => cursor
                    .last()
                    .map_err(|e| map_mdbx_err("prev_before_with_bytes last", e))?,
            };
            if let Some((k, v)) = entry {
                f(k.as_ref(), v.as_ref());
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_le_with_bytes cursor", e))?;
            let entry: Option<MdbxPair<'_>> = if target.is_empty() {
                match cursor
                    .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                    .map_err(|e| map_mdbx_err("prev_le_with_bytes first", e))?
                {
                    Some((k, v)) if k.is_empty() => Some((k, v)),
                    _ => None,
                }
            } else {
                cursor
                    .set_upperbound(target)
                    .map_err(|e| map_mdbx_err("prev_le_with_bytes set_upperbound", e))?
            };
            if let Some((k, v)) = entry {
                f(k.as_ref(), v.as_ref());
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("lower_bound_while cursor", e))?;
            let mut entry: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("lower_bound_while first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("lower_bound_while set_range", e))?
            };
            while let Some((k, v)) = entry {
                if f(k.as_ref(), v.as_ref()).is_break() {
                    break;
                }
                entry = cursor
                    .next()
                    .map_err(|e| map_mdbx_err("lower_bound_while next", e))?;
            }
            Ok(())
        })
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("upper_bound_while cursor", e))?;
            let first: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("upper_bound_while first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("upper_bound_while set_range", e))?
            };
            let mut entry = match first {
                Some((k, v)) if k.as_ref() > target => Some((k, v)),
                Some(_) => cursor
                    .next()
                    .map_err(|e| map_mdbx_err("upper_bound_while next", e))?,
                None => None,
            };
            while let Some((k, v)) = entry {
                if f(k.as_ref(), v.as_ref()).is_break() {
                    break;
                }
                entry = cursor
                    .next()
                    .map_err(|e| map_mdbx_err("upper_bound_while next", e))?;
            }
            Ok(())
        })
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        if target.is_empty() {
            return Ok(());
        }
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_before_while cursor", e))?;
            let mut entry: Option<MdbxPair<'_>> = match cursor
                .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(target)
                .map_err(|e| map_mdbx_err("prev_before_while set_range", e))?
            {
                Some(_) => cursor
                    .prev()
                    .map_err(|e| map_mdbx_err("prev_before_while prev", e))?,
                None => cursor
                    .last()
                    .map_err(|e| map_mdbx_err("prev_before_while last", e))?,
            };
            while let Some((k, v)) = entry {
                if f(k.as_ref(), v.as_ref()).is_break() {
                    break;
                }
                entry = cursor
                    .prev()
                    .map_err(|e| map_mdbx_err("prev_before_while prev", e))?;
            }
            Ok(())
        })
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_le_while cursor", e))?;
            let mut entry: Option<MdbxPair<'_>> = if target.is_empty() {
                match cursor
                    .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                    .map_err(|e| map_mdbx_err("prev_le_while first", e))?
                {
                    Some((k, v)) if k.is_empty() => Some((k, v)),
                    _ => None,
                }
            } else {
                cursor
                    .set_upperbound(target)
                    .map_err(|e| map_mdbx_err("prev_le_while set_upperbound", e))?
            };
            while let Some((k, v)) = entry {
                if f(k.as_ref(), v.as_ref()).is_break() {
                    break;
                }
                entry = cursor
                    .prev()
                    .map_err(|e| map_mdbx_err("prev_le_while prev", e))?;
            }
            Ok(())
        })
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("lower_bound cursor", e))?;
            let entry: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("lower_bound first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("lower_bound set_range", e))?
            };
            Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
        })
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("upper_bound cursor", e))?;
            let first: Option<MdbxPair<'_>> = if target.is_empty() {
                cursor
                    .first()
                    .map_err(|e| map_mdbx_err("upper_bound first", e))?
            } else {
                cursor
                    .set_range(target)
                    .map_err(|e| map_mdbx_err("upper_bound set_range", e))?
            };
            match first {
                Some((k, v)) if k.as_ref() > target => Ok(Some((k.into_owned(), v.into_owned()))),
                Some(_) => {
                    let next: Option<MdbxPair<'_>> = cursor
                        .next()
                        .map_err(|e| map_mdbx_err("upper_bound next", e))?;
                    Ok(next.map(|(k, v)| (k.into_owned(), v.into_owned())))
                }
                None => Ok(None),
            }
        })
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        if target.is_empty() {
            return Ok(None);
        }
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_before cursor", e))?;
            let entry: Option<MdbxPair<'_>> = match cursor
                .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(target)
                .map_err(|e| map_mdbx_err("prev_before set_range", e))?
            {
                Some(_) => cursor
                    .prev()
                    .map_err(|e| map_mdbx_err("prev_before prev", e))?,
                None => cursor
                    .last()
                    .map_err(|e| map_mdbx_err("prev_before last", e))?,
            };
            Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
        })
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("prev_le cursor", e))?;
            let entry: Option<MdbxPair<'_>> = if target.is_empty() {
                match cursor
                    .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                    .map_err(|e| map_mdbx_err("prev_le first", e))?
                {
                    Some((k, v)) if k.is_empty() => Some((k, v)),
                    _ => None,
                }
            } else {
                // `libmdbx::Cursor::set_upperbound` maps to `MDBX_TO_KEY_LESSER_OR_EQUAL`
                // (largest key <= target) in a single B-tree probe.
                cursor
                    .set_upperbound(target)
                    .map_err(|e| map_mdbx_err("prev_le set_upperbound", e))?
            };
            Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
        })
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.env.with_ro_txn(|txn| {
            let stat = txn
                .table_stat(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("table_stat", e))?;
            Ok(stat.entries() as u64)
        })
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("for_each cursor", e))?;
            if let Some((k, v)) = cursor
                .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                .map_err(|e| map_mdbx_err("for_each first", e))?
            {
                f(k.as_ref(), v.as_ref())?;
                while let Some((nk, nv)) = cursor
                    .next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                    .map_err(|e| map_mdbx_err("for_each next", e))?
                {
                    f(nk.as_ref(), nv.as_ref())?;
                }
            }
            Ok(())
        })
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.env.with_ro_txn(|txn| {
            let meta_tbl = self.env.table_for(StorageSlot::SnapshotMeta);
            let v2_raw: Option<Cow<'_, [u8]>> = txn
                .get(meta_tbl, META_CHECKPOINT_V2_KEY)
                .map_err(|e| map_mdbx_err("read_watermark v2 get", e))?;
            let v1_raw: Option<Cow<'_, [u8]>> = txn
                .get(meta_tbl, META_CHECKPOINT_KEY)
                .map_err(|e| map_mdbx_err("read_watermark v1 get", e))?;
            decode_watermark_pair(v2_raw.as_deref(), v1_raw.as_deref())
        })
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        self.scan_prefix_at_watermark_bounded(slot, prefix, after_key, limit, 0)
    }

    fn scan_prefix_at_watermark_bounded(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<MvccScanPage, StateError> {
        // Reuse any active thread-pinned `PINNED_RO` transaction inside `begin_read_scope`
        // (`PRR-045`), or acquire one pooled MVCC `RO` transaction (`RoTxnGuard`) that resets
        // immediately on return so freelist pages never remain pinned.
        self.env.with_ro_txn(|txn| {
            let meta_tbl = self.env.table_for(StorageSlot::SnapshotMeta);
            let v2_raw: Option<Cow<'_, [u8]>> = txn
                .get(meta_tbl, META_CHECKPOINT_V2_KEY)
                .map_err(|e| map_mdbx_err("scan_prefix watermark v2 get", e))?;
            let v1_raw: Option<Cow<'_, [u8]>> = txn
                .get(meta_tbl, META_CHECKPOINT_KEY)
                .map_err(|e| map_mdbx_err("scan_prefix watermark v1 get", e))?;
            let watermark = decode_watermark_pair(v2_raw.as_deref(), v1_raw.as_deref())?;

            if limit == 0 {
                return Ok(MvccScanPage {
                    watermark,
                    rows: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                });
            }

            let mut cursor = txn
                .cursor(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("scan_prefix cursor", e))?;

            let mut current: Option<MdbxPair<'_>> = match after_key {
                Some(ak) if ak >= prefix => {
                    let first: Option<MdbxPair<'_>> = if ak.is_empty() {
                        cursor
                            .first()
                            .map_err(|e| map_mdbx_err("scan_prefix first", e))?
                    } else {
                        cursor
                            .set_range(ak)
                            .map_err(|e| map_mdbx_err("scan_prefix set_range", e))?
                    };
                    match first {
                        Some((k, v)) if k.as_ref() > ak => Some((k, v)),
                        Some(_) => cursor
                            .next()
                            .map_err(|e| map_mdbx_err("scan_prefix skip after_key", e))?,
                        None => None,
                    }
                }
                _ => {
                    if prefix.is_empty() {
                        cursor
                            .first()
                            .map_err(|e| map_mdbx_err("scan_prefix first", e))?
                    } else {
                        cursor
                            .set_range(prefix)
                            .map_err(|e| map_mdbx_err("scan_prefix set_range", e))?
                    }
                }
            };

            let mut rows = Vec::with_capacity(limit.min(SCAN_PAGE_INITIAL_CAP_MAX));
            let mut used_bytes = 0usize;
            let mut has_more = false;
            while let Some((k, v)) = current {
                if !k.as_ref().starts_with(prefix) {
                    break;
                }
                let row_bytes = k.len().saturating_add(v.len());
                if rows.len() == limit
                    || (max_bytes > 0
                        && !rows.is_empty()
                        && used_bytes.saturating_add(row_bytes) > max_bytes)
                {
                    has_more = true;
                    break;
                }
                used_bytes = used_bytes.saturating_add(row_bytes);
                rows.push((k.into_owned(), v.into_owned()));
                current = cursor
                    .next()
                    .map_err(|e| map_mdbx_err("scan_prefix next", e))?;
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
        // Release any stale thread-local pinned RO snapshot for this env before opening RW txn.
        self.env.unpin_current_thread();
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("begin_rw_txn", e))?;
        for op in ops {
            match op {
                StorageWriteOp::Put { slot, key, value } => {
                    rw.put(self.env.table_for(*slot), key, value, WriteFlags::UPSERT)
                        .map_err(|e| map_mdbx_err("put", e))?;
                }
                StorageWriteOp::Delete { slot, key } => {
                    let _ = rw
                        .del(self.env.table_for(*slot), key, None)
                        .map_err(|e| map_mdbx_err("del", e))?;
                }
            }
        }
        rw.commit().map_err(|e| map_mdbx_err("commit", e))?;

        // Enforce explicit crash-durable LIB persistence whenever `Some(DurabilityMode::Durable)`
        // is requested on an environment opened in `NoMetaSync` / `Deferred` mode!
        if self.durability != DurabilityMode::Durable
            && durability_override == Some(DurabilityMode::Durable)
        {
            let _ = self
                .env
                .db()
                .sync(true)
                .map_err(|e| map_mdbx_err("durable barrier sync", e))?;
        }
        Ok(())
    }

    fn apply_batch_refs(
        &self,
        ops: &[&StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if ops.is_empty() {
            return Ok(());
        }
        self.env.unpin_current_thread();
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("begin_rw_txn", e))?;
        let mut active_cursor: Option<(StorageSlot, libmdbx::Cursor<'_, libmdbx::RW>)> = None;
        for op in ops {
            let slot = match *op {
                StorageWriteOp::Put { slot, .. } | StorageWriteOp::Delete { slot, .. } => *slot,
            };
            if active_cursor.as_ref().is_none_or(|(s, _)| *s != slot) {
                drop(active_cursor.take());
                let cursor = rw
                    .cursor(self.env.table_for(slot))
                    .map_err(|e| map_mdbx_err("rw cursor", e))?;
                active_cursor = Some((slot, cursor));
            }
            let (_, cursor) = active_cursor.as_mut().expect("cursor initialized");
            match *op {
                StorageWriteOp::Put { key, value, .. } => {
                    cursor
                        .put(key, value, WriteFlags::UPSERT)
                        .map_err(|e| map_mdbx_err("cursor put", e))?;
                }
                StorageWriteOp::Delete { key, .. } => {
                    if cursor
                        .set::<Cow<'_, [u8]>>(key)
                        .map_err(|e| map_mdbx_err("cursor set for del", e))?
                        .is_some()
                    {
                        cursor
                            .del(WriteFlags::empty())
                            .map_err(|e| map_mdbx_err("cursor del", e))?;
                    }
                }
            }
        }
        drop(active_cursor);
        rw.commit().map_err(|e| map_mdbx_err("commit", e))?;

        if self.durability != DurabilityMode::Durable
            && durability_override == Some(DurabilityMode::Durable)
        {
            let _ = self
                .env
                .db()
                .sync(true)
                .map_err(|e| map_mdbx_err("durable barrier sync", e))?;
        }
        Ok(())
    }

    fn clear_all(&self) -> Result<(), StateError> {
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("clear begin_rw_txn", e))?;
        for slot in StorageSlot::ALL {
            // `clear_table` empties all entries while keeping the perma-opened `MDBX_dbi` valid!
            rw.clear_table(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("clear_table", e))?;
        }
        rw.commit().map_err(|e| map_mdbx_err("clear commit", e))?;
        Ok(())
    }

    fn sync(&self) -> Result<(), StateError> {
        let _ = self
            .env
            .db()
            .sync(true)
            .map_err(|e| map_mdbx_err("sync", e))?;
        Ok(())
    }

    fn sync_async(&self) -> Result<(), StateError> {
        match self.durability {
            DurabilityMode::Durable => self.sync(),
            // Non-blocking steady flush via `mdbx_env_sync_ex(env, false, true)`: clears
            // `MDBX_NOMETASYNC` and flushes any unsynced meta/data pages to a steady commit
            // without blocking if a concurrent write transaction holds `lck_txn_lock`.
            DurabilityMode::NoMetaSync => self.env.sync_nonblock(false),
            // In `SafeNoSync` (`Deferred`) mode, `force = true` promotes the latest commit to a
            // steady checkpoint on disk while remaining non-blocking on `lck_txn_lock`.
            DurabilityMode::Deferred => self.env.sync_nonblock(true),
        }
    }

    fn disk_bytes(&self) -> u64 {
        dir_disk_bytes(&self.dir_path)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::backend::MemBackend;

    #[test]
    fn mdbx_ordered_bounds_empty_key_and_ro_pool_reuse_match_mem_backend() {
        let tmp = TempDir::new().unwrap();
        let mdbx = MdbxBackend::open_or_create(tmp.path(), DurabilityMode::NoMetaSync).unwrap();
        let mem = MemBackend::new();

        let keys: [&[u8]; 5] = [b"", b"a", b"c", b"e", b"z"];
        let mut ops = Vec::new();
        for (idx, k) in keys.iter().enumerate() {
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k.to_vec(),
                value: format!("val_{idx}").into_bytes(),
            });
        }
        mdbx.apply_batch(&ops, None).unwrap();
        mem.apply_batch(&ops, None).unwrap();

        let probes: [&[u8]; 8] = [b"", b"0", b"a", b"b", b"c", b"d", b"z", b"zz"];
        for probe in probes {
            assert_eq!(
                mdbx.get(StorageSlot::KeyValue, probe).unwrap(),
                mem.get(StorageSlot::KeyValue, probe).unwrap(),
                "get mismatch on {probe:?}"
            );
            assert_eq!(
                mdbx.lower_bound(StorageSlot::KeyValue, probe).unwrap(),
                mem.lower_bound(StorageSlot::KeyValue, probe).unwrap(),
                "lower_bound mismatch on {probe:?}"
            );
            assert_eq!(
                mdbx.upper_bound(StorageSlot::KeyValue, probe).unwrap(),
                mem.upper_bound(StorageSlot::KeyValue, probe).unwrap(),
                "upper_bound mismatch on {probe:?}"
            );
            assert_eq!(
                mdbx.prev_before(StorageSlot::KeyValue, probe).unwrap(),
                mem.prev_before(StorageSlot::KeyValue, probe).unwrap(),
                "prev_before mismatch on {probe:?}"
            );
            assert_eq!(
                mdbx.prev_le(StorageSlot::KeyValue, probe).unwrap(),
                mem.prev_le(StorageSlot::KeyValue, probe).unwrap(),
                "prev_le mismatch on {probe:?}"
            );
        }

        assert_eq!(mdbx.slot_len(StorageSlot::KeyValue).unwrap(), 5);
        assert!(mdbx.disk_bytes() > 0);

        // Verify per-thread parked RO txn pool actually reused transactions via reset/renew!
        let stats = mdbx.ro_pool_stats();
        assert_eq!(stats.txns_created, 1);
        assert!(
            stats.txns_renewed >= 35,
            "expected heavy RO reuse: {stats:?}"
        );
        assert!(stats.txns_reset >= 35, "expected heavy RO reset: {stats:?}");

        // Verify `clear_all` empties all tables cleanly without invalidating perma-opened DBIs!
        mdbx.clear_all().unwrap();
        assert_eq!(mdbx.slot_len(StorageSlot::KeyValue).unwrap(), 0);
        assert_eq!(mdbx.get(StorageSlot::KeyValue, b"a").unwrap(), None);

        // Post-clear writes & reads continue working seamlessly.
        mdbx.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: b"after".to_vec(),
                value: b"ok".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )
        .unwrap();
        assert_eq!(
            mdbx.get(StorageSlot::KeyValue, b"after").unwrap(),
            Some(b"ok".to_vec())
        );
    }

    #[test]
    fn mdbx_concurrent_readers_and_writer_reuse_pooled_ro_txns_and_survive_reopen() {
        let tmp = TempDir::new().unwrap();
        let mdbx =
            Arc::new(MdbxBackend::open_or_create(tmp.path(), DurabilityMode::NoMetaSync).unwrap());

        mdbx.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::Account,
                key: b"seed".to_vec(),
                value: b"v0".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )
        .unwrap();

        let mut handles = Vec::new();
        for tid in 0..8usize {
            let db = Arc::clone(&mdbx);
            handles.push(thread::spawn(move || {
                for iter in 0..200u32 {
                    let v = db.get(StorageSlot::Account, b"seed").unwrap();
                    assert_eq!(v.as_deref(), Some(b"v0".as_slice()));
                    let _ = db.lower_bound(StorageSlot::Account, &[tid as u8, iter as u8]);
                }
            }));
        }
        for step in 1..=20u32 {
            mdbx.apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::Account,
                    key: format!("blk_{step:03}").into_bytes(),
                    value: step.to_le_bytes().to_vec(),
                }],
                Some(DurabilityMode::Durable),
            )
            .unwrap();
        }
        for h in handles {
            h.join().unwrap();
        }

        let stats = mdbx.ro_pool_stats();
        assert!(
            stats.txns_renewed > 2_000,
            "8 concurrent readers should heavily reuse reset/renew RO txns: {stats:?}"
        );
        assert!(
            stats.txns_created <= 16,
            "8 concurrent readers should allocate minimal RO txns: {stats:?}"
        );

        // Drop completely and reopen to verify crash-durable persistence & clean Windows unlock.
        drop(mdbx);
        let reopened = MdbxBackend::open_or_create(tmp.path(), DurabilityMode::Durable).unwrap();
        assert_eq!(
            reopened.get(StorageSlot::Account, b"blk_020").unwrap(),
            Some(20u32.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn chain_state_open_mdbx_no_meta_sync_persists_finalized_lib_across_reopen() {
        use antelope_primitives::Checksum256;

        use crate::state::ChainState;
        use crate::store::{ReversibleLimits, StateStore};

        let tmp = TempDir::new().unwrap();
        {
            let mut state = ChainState::open_mdbx(
                tmp.path(),
                DurabilityMode::NoMetaSync,
                ReversibleLimits::default(),
            )
            .unwrap();
            {
                let mut blk1 = state.open_block_session().unwrap();
                blk1.kv_store(10, 10, 100, 1, 1, b"mdbx_lib_durable")
                    .unwrap();
                blk1.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
            }
            {
                let mut blk2 = state.open_block_session().unwrap();
                blk2.kv_store(10, 10, 100, 1, 2, b"mdbx_unfinalized")
                    .unwrap();
                blk2.commit_block(2, Checksum256::from([2u8; 32])).unwrap();
            }
            // Finalize Block 1 ONLY (forces Durable sync barrier before pruning reversible).
            state.commit_irreversible(1).unwrap();
            assert_eq!(state.committed_lib_block_num(), 1);
            assert_eq!(state.reversible_block_count(), 1);
        }

        let reopened = ChainState::open_mdbx(
            tmp.path(),
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            reopened.kv_get(10, 10, 100, 1).unwrap().unwrap().value,
            b"mdbx_lib_durable"
        );
        assert!(reopened.kv_get(10, 10, 100, 2).unwrap().is_none());
    }

    fn find_local_snapshot(chain_substr: &str) -> Option<PathBuf> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("data")
            .join("snapshots");
        let entries = fs::read_dir(&dir).ok()?;
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.contains(chain_substr)
                && name.ends_with(".bin.zst")
            {
                return Some(p);
            }
        }
        None
    }

    #[test]
    fn live_ultra_testnet_load_export_zero_diffs_mdbx_matches_mem_and_redb() {
        use std::time::Instant;

        use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};

        use crate::snapshot_io::SnapshotInput;
        use crate::state::ChainState;
        use crate::store::ReversibleLimits;

        let Some(snap_path) = find_local_snapshot("ultra-testnet") else {
            eprintln!("skipping live ultra-testnet mdbx test (local gitignored snapshot absent)");
            return;
        };
        let tmp = TempDir::new().unwrap();

        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        let load_mem = mem
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
            .unwrap();
        let mem_out = tmp.path().join("ultra_mem.bin");
        let exp_mem = mem.export_to_v8_snapshot_file(&mem_out).unwrap();

        let redb_path = tmp.path().join("ultra.redb");
        let mut redb = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Deferred,
            ReversibleLimits::default(),
        )
        .unwrap();
        let _ = redb
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
            .unwrap();
        let redb_out = tmp.path().join("ultra_redb.bin");
        let exp_redb = redb.export_to_v8_snapshot_file(&redb_out).unwrap();

        let mdbx_dir = tmp.path().join("ultra_mdbx");
        let t0 = Instant::now();
        let mut mdbx = ChainState::open_mdbx(
            &mdbx_dir,
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .unwrap();
        let load_mdbx = mdbx
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
            .unwrap();
        let load_s = t0.elapsed().as_secs_f64();
        assert_eq!(load_mdbx.version, 8);
        assert_eq!(load_mdbx.standard_sections_loaded, 25);
        assert_eq!(load_mdbx.total_rows_loaded, load_mem.total_rows_loaded);

        let mdbx_out = tmp.path().join("ultra_mdbx.bin");
        let t1 = Instant::now();
        let exp_mdbx = mdbx.export_to_v8_snapshot_file(&mdbx_out).unwrap();
        let exp_s = t1.elapsed().as_secs_f64();
        assert_eq!(
            exp_mdbx.uncompressed_sha256, exp_mem.uncompressed_sha256,
            "ultra-testnet MdbxBackend exported snapshot SHA-256 must match MemBackend bit-for-bit"
        );
        assert_eq!(
            exp_mdbx.uncompressed_sha256, exp_redb.uncompressed_sha256,
            "ultra-testnet MdbxBackend exported snapshot SHA-256 must match RedbBackend bit-for-bit"
        );

        let diff = compare_snapshots(
            SnapshotSource::Path(&snap_path),
            SnapshotSource::Path(&mdbx_out),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            diff.is_equivalent(),
            "ultra-testnet MdbxBackend export differed: {diff:#?}"
        );
        eprintln!(
            "[ultra-testnet MdbxBackend] rows={} load={:.3}s export={:.3}s db_mib={:.2} sha256={} diffs=0 pool={:?}",
            load_mdbx.total_rows_loaded,
            load_s,
            exp_s,
            mdbx.backend().disk_bytes() as f64 / (1024.0 * 1024.0),
            exp_mdbx.uncompressed_sha256,
            mdbx.backend().ro_pool_stats(),
        );
    }

    #[test]
    fn live_proton_testnet_load_export_zero_diffs_mdbx() {
        use std::time::Instant;

        use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};

        use crate::snapshot_io::SnapshotInput;
        use crate::state::ChainState;
        use crate::store::ReversibleLimits;

        if cfg!(debug_assertions) && std::env::var_os("ANTELOPE_HEAVY_LIVE_TESTS").is_none() {
            eprintln!(
                "skipping heavy 2.3M-row proton-testnet mdbx debug test (runs automatically under `cargo test --release` or ANTELOPE_HEAVY_LIVE_TESTS=1)"
            );
            return;
        }
        let Some(snap_path) = find_local_snapshot("proton-testnet") else {
            eprintln!("skipping live proton-testnet mdbx test (local gitignored snapshot absent)");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let mdbx_dir = tmp.path().join("proton_mdbx");

        let t0 = Instant::now();
        let mut mdbx = ChainState::open_mdbx(
            &mdbx_dir,
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .unwrap();
        let load = mdbx
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
            .unwrap();
        let load_s = t0.elapsed().as_secs_f64();
        assert_eq!(load.version, 8);
        assert_eq!(load.standard_sections_loaded, 25);

        let mdbx_out = tmp.path().join("proton_mdbx.bin");
        let t1 = Instant::now();
        let exp = mdbx.export_to_v8_snapshot_file(&mdbx_out).unwrap();
        let exp_s = t1.elapsed().as_secs_f64();

        let diff = compare_snapshots(
            SnapshotSource::Path(&snap_path),
            SnapshotSource::Path(&mdbx_out),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            diff.is_equivalent(),
            "proton-testnet MdbxBackend export differed: {diff:#?}"
        );
        eprintln!(
            "[proton-testnet MdbxBackend] rows={} load={:.3}s export={:.3}s db_mib={:.2} sha256={} diffs=0 pool={:?}",
            load.total_rows_loaded,
            load_s,
            exp_s,
            mdbx.backend().disk_bytes() as f64 / (1024.0 * 1024.0),
            exp.uncompressed_sha256,
            mdbx.backend().ro_pool_stats(),
        );
    }

    #[test]
    // `mdbx_sys` flag constants are `i32` on Windows and `u32` on Linux.
    #[allow(clippy::unnecessary_cast)]
    fn prr077_mdbx_durability_modes_avoid_utterly_nosync_and_sync_async_flushes() {
        // 1. `DurabilityMode::NoMetaSync` -> `MDBX_NOMETASYNC`, never `UTTERLY_NOSYNC`,
        //    `SAFE_NOSYNC`, `LIFORECLAIM`, or `WRITEMAP`; `sync_async()` actually flushes to disk.
        let tmp_nometasync = TempDir::new().unwrap();
        {
            let mdbx =
                MdbxBackend::open_or_create(tmp_nometasync.path(), DurabilityMode::NoMetaSync)
                    .unwrap();
            let flags = mdbx.env.env_flags().unwrap();
            assert_ne!(
                flags & (mdbx_sys::MDBX_NOMETASYNC as u32),
                0,
                "NoMetaSync must set MDBX_NOMETASYNC (got flags={flags:#x})"
            );
            assert_eq!(
                flags & (mdbx_sys::MDBX_SAFE_NOSYNC as u32),
                0,
                "NoMetaSync must not set MDBX_SAFE_NOSYNC (got flags={flags:#x})"
            );
            assert_eq!(
                flags & (mdbx_sys::MDBX_UTTERLY_NOSYNC as u32),
                0,
                "NoMetaSync must NEVER set MDBX_UTTERLY_NOSYNC (got flags={flags:#x})"
            );
            assert_eq!(
                flags & (mdbx_sys::MDBX_LIFORECLAIM as u32),
                0,
                "Production profile must not set MDBX_LIFORECLAIM (got flags={flags:#x})"
            );
            assert_eq!(
                flags & (mdbx_sys::MDBX_WRITEMAP as u32),
                0,
                "Production profile must not set MDBX_WRITEMAP (got flags={flags:#x})"
            );

            mdbx.apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: b"prr077_k1".to_vec(),
                    value: b"prr077_v1".to_vec(),
                }],
                None,
            )
            .unwrap();
            // `sync_async()` must actually flush pending meta/data pages to a steady state
            // rather than returning a no-op `Ok(())`.
            mdbx.sync_async().unwrap();
            let already_steady = mdbx.env.db().sync(false).unwrap();
            assert!(
                already_steady,
                "after sync_async(), MDBX must already be steady (sync(false) == true)"
            );
        }
        let reopened_nometasync =
            MdbxBackend::open_or_create(tmp_nometasync.path(), DurabilityMode::Durable).unwrap();
        assert_eq!(
            reopened_nometasync
                .get(StorageSlot::KeyValue, b"prr077_k1")
                .unwrap(),
            Some(b"prr077_v1".to_vec())
        );

        // 2. `DurabilityMode::Deferred` -> `MDBX_SAFE_NOSYNC` (never `UTTERLY_NOSYNC`), and
        //    `sync_async()` promotes the commit to a steady checkpoint on disk.
        let tmp_deferred = TempDir::new().unwrap();
        {
            let mdbx =
                MdbxBackend::open_or_create(tmp_deferred.path(), DurabilityMode::Deferred).unwrap();
            let flags = mdbx.env.env_flags().unwrap();
            assert_ne!(
                flags & (mdbx_sys::MDBX_SAFE_NOSYNC as u32),
                0,
                "Deferred must set MDBX_SAFE_NOSYNC (got flags={flags:#x})"
            );
            assert_ne!(
                flags & (mdbx_sys::MDBX_UTTERLY_NOSYNC as u32),
                mdbx_sys::MDBX_UTTERLY_NOSYNC as u32,
                "Deferred must NEVER set full MDBX_UTTERLY_NOSYNC (got flags={flags:#x})"
            );
            assert_eq!(flags & (mdbx_sys::MDBX_LIFORECLAIM as u32), 0);
            assert_eq!(flags & (mdbx_sys::MDBX_WRITEMAP as u32), 0);

            mdbx.apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: b"prr077_def".to_vec(),
                    value: b"prr077_def_v".to_vec(),
                }],
                None,
            )
            .unwrap();
            mdbx.sync_async().unwrap();
            let already_steady = mdbx.env.db().sync(false).unwrap();
            assert!(
                already_steady,
                "after Deferred sync_async(), MDBX must already be steady"
            );
        }
        let reopened_deferred =
            MdbxBackend::open_or_create(tmp_deferred.path(), DurabilityMode::Durable).unwrap();
        assert_eq!(
            reopened_deferred
                .get(StorageSlot::KeyValue, b"prr077_def")
                .unwrap(),
            Some(b"prr077_def_v".to_vec())
        );

        // 3. `DurabilityMode::Durable` -> strict synchronous durable mode.
        let tmp_durable = TempDir::new().unwrap();
        let mdbx_dur =
            MdbxBackend::open_or_create(tmp_durable.path(), DurabilityMode::Durable).unwrap();
        let flags = mdbx_dur.env.env_flags().unwrap();
        assert_eq!(
            flags
                & ((mdbx_sys::MDBX_NOMETASYNC
                    | mdbx_sys::MDBX_SAFE_NOSYNC
                    | mdbx_sys::MDBX_LIFORECLAIM
                    | mdbx_sys::MDBX_WRITEMAP) as u32),
            0,
            "Durable must run with zero relaxed sync/writemap/liforeclaim flags (got {flags:#x})"
        );
    }
}
