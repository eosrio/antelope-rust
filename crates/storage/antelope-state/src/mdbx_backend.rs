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
//! - Strict `SyncMode::Durable` or `SyncMode::NoMetaSync` for normal live operation (`SafeNoSync`
//!   / `DurabilityMode::Deferred` is reserved for explicit `durability = "none"` and bulk import,
//!   avoiding Spike 4's bimodal 92–217 ms steady-reclaim commit spikes in durable modes).
//! - Explicit crash-durable `db.sync(true)` barrier when `apply_batch` receives
//!   `Some(DurabilityMode::Durable)` on a `NoMetaSync`/`Deferred` database, guaranteeing
//!   crash-durable LIB finalization across drop/reopen.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use antelope_primitives::PersistedIdentity;
use libmdbx::{DatabaseOptions, Mode, PageSize, ReadWriteOptions, SyncMode, WriteFlags};

use crate::backend::{
    BulkLoadWriter, DurabilityMode, FinalizedBackend, IDENTITY_META_KEY, IDENTITY_META_TABLE_NAME,
    MvccScanPage, MvccWatermark, RESERVED_WIRE_SLOT_TABLE_NAMES, SCAN_PAGE_INITIAL_CAP_MAX,
    SlotScanVisitor, SlotVisitor, StorageWriteOp, decode_watermark_pair,
};
use crate::slot_map::{
    MIN_CORE_MDBX_MAX_TABLES, ProfileStorageOptions, SLOT_MAP_META_KEY, SlotMap,
};
use crate::snapshot_io::{SnapshotInput, SnapshotLoadOptions, SnapshotLoadSummary};
use crate::state::{ChainState, META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY};
use crate::store::{KeyValuePair, ReversibleLimits, StateError};
use crate::tables::StorageSlot;

/// Number of cache-isolated shards in the parked `RO` transaction pool.
const RO_POOL_SHARDS: usize = 32;

/// Default minimum initial MDBX map size (`1 MiB` — light for tests, auto-grows cleanly).
const DEFAULT_MIN_SIZE_BYTES: usize = 1024 * 1024;

/// Default growth increment (`16 MiB` balanced incremental growth step).
const DEFAULT_GROWTH_STEP_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum MDBX memory-map ceiling (`1 TiB` on 64-bit platforms, `1 GiB` on 32-bit).
/// Virtual address space reservation (`mmap` / `SEC_RESERVE`) consumes zero RAM or disk until
/// pages are actually written, allowing Vaulta-scale (~150+ GiB) state databases to grow cleanly.
#[cfg(target_pointer_width = "64")]
const DEFAULT_MAX_SIZE_BYTES: usize = 1024 * 1024 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const DEFAULT_MAX_SIZE_BYTES: usize = 1024 * 1024 * 1024;

/// Default maximum simultaneous MVCC readers (`126` standard MDBX reader-table slots).
const DEFAULT_MAX_READERS: u32 = 126;

/// Minimum named tables required by MDBX for core storage: all 34 physical [`StorageSlot`]s +
/// 1 dedicated [`IDENTITY_META_TABLE_NAME`] DBI + 2 permanently retired slot probe DBIs (`37`).
pub const MIN_MDBX_MAX_TABLES: u64 = MIN_CORE_MDBX_MAX_TABLES;

/// Default maximum named tables headroom (`64` — preserves existing Spring headroom while
/// profiles needing `> 64` tables dynamically grow to `core (37) + declared module tables`).
pub const DEFAULT_MDBX_MAX_TABLES: u64 = 64;

const DEFAULT_MAX_TABLES: u64 = DEFAULT_MDBX_MAX_TABLES;

/// Snapshot of an open MDBX environment's on-disk geometry parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdbxGeometry {
    /// Configured minimum database size in bytes (`mi_geo.lower`).
    pub lower: u64,
    /// Current mapped database size in bytes (`mi_geo.current`).
    pub current: u64,
    /// Configured maximum database size in bytes (`mi_geo.upper`).
    pub upper: u64,
    /// Configured growth increment in bytes (`mi_geo.grow`).
    pub grow: u64,
    /// Active on-disk page size in bytes.
    pub page_size: u32,
}

/// Configuration options for opening an [`MdbxBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdbxOptions {
    /// Initial minimum database size in bytes (default: `1 MiB`).
    pub min_size_bytes: usize,
    /// Upper virtual memory-map ceiling in bytes (default: `1 TiB` on 64-bit, `1 GiB` on 32-bit).
    pub max_size_bytes: usize,
    /// Incremental file growth step in bytes (default: `16 MiB`).
    pub growth_step_bytes: usize,
    /// Maximum concurrent MVCC readers (default: `126`).
    pub max_readers: u32,
    /// Maximum named tables (clamped to `>= MIN_MDBX_MAX_TABLES` (`37`); defaults to
    /// [`DEFAULT_MDBX_MAX_TABLES`] (`64`) and grows dynamically to `max(64, core + declared module
    /// tables)` via [`Self::with_profile_storage`]).
    pub max_tables: u64,
    /// Optional page size in bytes when creating a brand-new MDBX environment (`None` = OS
    /// default page size, preserving exact existing Spring-family database layout). Ignored
    /// when opening an existing `mdbx.dat`, which always keeps its on-disk page size.
    pub page_size: Option<usize>,
    /// Optional minimum MDBX `max_key_size()` required on open (`None` = no extra check).
    /// When set, opening an environment whose page size cannot store keys of at least this
    /// length fails loudly at open time.
    pub min_max_key_size_bytes: Option<usize>,
    /// Optional `MDBX_opt_txn_dp_limit` dirty-page-list threshold override applied after open
    /// (`None` = libmdbx default).
    pub txn_dp_limit: Option<u64>,
}

impl MdbxOptions {
    /// Sizes `max_tables` dynamically to `max(DEFAULT_MDBX_MAX_TABLES, core + declared module
    /// tables)` for `slot_map` (`64` headroom on built-in Spring and small profiles; `37 + N` for
    /// profiles needing more than `64` tables) and applies profile-declared
    /// [`ProfileStorageOptions`].
    ///
    /// Changing `max_tables` never alters an existing MDBX environment's on-disk geometry on open,
    /// and creation-only options such as `mdbx_page_size` are ignored whenever `mdbx.dat` already
    /// exists on disk.
    pub fn with_profile_storage(
        mut self,
        slot_map: &SlotMap,
        storage: ProfileStorageOptions,
    ) -> Result<Self, StateError> {
        storage.validate().map_err(|e| {
            StateError::InvalidOperation(format!("invalid profile storage options: {e}"))
        })?;
        self.max_tables = self
            .max_tables
            .max(DEFAULT_MAX_TABLES)
            .max(slot_map.required_mdbx_max_tables());
        if storage.mdbx_page_size.is_some() {
            self.page_size = storage.mdbx_page_size;
        }
        if storage.mdbx_min_max_key_size_bytes.is_some() {
            self.min_max_key_size_bytes = storage.mdbx_min_max_key_size_bytes;
        }
        if storage.mdbx_txn_dp_limit.is_some() {
            self.txn_dp_limit = storage.mdbx_txn_dp_limit;
        }
        Ok(self)
    }
}

impl Default for MdbxOptions {
    fn default() -> Self {
        Self {
            min_size_bytes: DEFAULT_MIN_SIZE_BYTES,
            max_size_bytes: DEFAULT_MAX_SIZE_BYTES,
            growth_step_bytes: DEFAULT_GROWTH_STEP_BYTES,
            max_readers: DEFAULT_MAX_READERS,
            max_tables: DEFAULT_MAX_TABLES,
            page_size: None,
            min_max_key_size_bytes: None,
            txn_dp_limit: None,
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

/// Releases free top-of-heap and per-thread glibc `malloc` arena pages back to the OS on
/// Linux/glibc (`malloc_trim(0)`). No-op on non-glibc platforms.
///
/// Thread-safe, but intended for off-critical-path maintenance (e.g., after bulk snapshot import or
/// from an off-writer background maintenance task after traffic bursts drain) — never inside
/// consensus block apply or block production.
pub fn release_allocator_arenas() {
    ffi_bridge::release_allocator_arenas();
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
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT_ENV_ID: AtomicU64 = AtomicU64::new(1);

    /// Target dirty-page-list threshold during bulk snapshot load (`131_072` pages ≈ 512 MiB at 4 KiB).
    const BULK_TXN_DP_LIMIT: u64 = 131_072;

    /// Progressive temporary MDBX growth step tiers during bulk snapshot load, avoiding large
    /// file bloat on small DBs/testnets while eliminating hundreds of `mremap`/`ftruncate` cycles
    /// on Vaulta-scale (~90–150+ GiB) imports.
    const BULK_GROW_STAGE1_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
    const BULK_GROW_STAGE1_STEP_BYTES: u64 = 128 * 1024 * 1024;
    const BULK_GROW_STAGE2_THRESHOLD_BYTES: u64 = 512 * 1024 * 1024;
    const BULK_GROW_STAGE2_STEP_BYTES: u64 = 512 * 1024 * 1024;
    const BULK_GROW_STAGE3_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    #[cfg(target_pointer_width = "64")]
    const BULK_GROW_STAGE3_STEP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    #[cfg(not(target_pointer_width = "64"))]
    const BULK_GROW_STAGE3_STEP_BYTES: u64 = 512 * 1024 * 1024;

    /// Chunked RW transaction commit threshold for `NoWriteMap` bulk snapshot load (`128 MiB`).
    /// Keeps libmdbx's dirty-page-list compact and cache-hot while touching only ~5 rightmost
    /// branch pages per commit under `MDBX_APPEND`.
    const BULK_COMMIT_THRESHOLD_BYTES: usize = 128 * 1024 * 1024;

    /// Chunked RW transaction commit threshold for exclusive bulk import (`4 GiB` on 64-bit Unix
    /// `WriteMap` where dirty pages live directly in the mmap with zero heap `dpl`/`txn_dp_limit`
    /// overhead — ~22 commits total for 90 GiB Vaulta instead of 444; `256 MiB` elsewhere).
    #[cfg(all(unix, target_pointer_width = "64"))]
    const WRITEMAP_BULK_COMMIT_THRESHOLD_BYTES: usize = 4 * 1024 * 1024 * 1024;
    #[cfg(not(all(unix, target_pointer_width = "64")))]
    const WRITEMAP_BULK_COMMIT_THRESHOLD_BYTES: usize = 256 * 1024 * 1024;

    use libmdbx::{
        Database as MdbxDatabase, DatabaseOptions, Error as MdbxError, RO, RW, Table, TableFlags,
        Transaction as MdbxTransaction,
    };

    use crate::backend::{AscendingKeyGuard, BulkLoadWriter};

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

    /// Sole owner of the `libmdbx` environment, its 34 perma-opened table handles (in RW mode),
    /// and its sharded pool of reset `RO` transactions.
    pub(super) struct MdbxEnvOwner {
        /// Sharded parked (`mdbx_txn_reset`) `RO` transactions — declared BEFORE `db` AND
        /// explicitly drained in `Drop::drop` so every `MDBX_txn` aborts before `MDBX_env` closes.
        ro_pool: [Mutex<Option<MdbxTransaction<'static, RO, MdbxWriteKind>>>; RO_POOL_SHARDS],
        /// Permanently opened `MDBX_dbi` table handles across all 34 [`StorageSlot`]s (`Some` in
        /// read-write mode; `None` in strictly read-only mode where existing tables are opened
        /// lazily on `RO` transactions without mutating the database).
        tables: Option<[Table<'static>; NUM_STORAGE_SLOTS]>,
        /// Sole-owner heap-pinned `libmdbx` environment (never cloned; dropped LAST).
        db: Arc<MdbxDatabase<MdbxWriteKind>>,
        /// Monotonic unique ID distinguishing multiple `MdbxBackend` instances on one thread.
        env_id: u64,
        /// `true` iff opened in `Mode::ReadOnly` (`MDBX_RDONLY`).
        read_only: bool,
        txns_created: AtomicU64,
        txns_renewed: AtomicU64,
        txns_reset: AtomicU64,
        /// Set to `true` if `BulkEnvGuard::drop` ever fails to restore original MDBX flags,
        /// `txn_dp_limit`, `sync_bytes`, `sync_period`, or `growth_step`. Once poisoned, all
        /// subsequent writes/syncs fail closed rather than silently running in `MDBX_SAFE_NOSYNC`.
        bulk_restore_poisoned: AtomicBool,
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
                tables: Some(tables),
                db,
                env_id: NEXT_ENV_ID.fetch_add(1, Ordering::Relaxed),
                read_only: false,
                txns_created: AtomicU64::new(0),
                txns_renewed: AtomicU64::new(0),
                txns_reset: AtomicU64::new(0),
                bulk_restore_poisoned: AtomicBool::new(false),
            })
        }

        pub(super) fn open_read_only(
            dir_path: &Path,
            db_opts: DatabaseOptions,
        ) -> Result<Self, StateError> {
            let db = Arc::new(
                MdbxDatabase::<MdbxWriteKind>::open_with_options(dir_path, db_opts)
                    .map_err(|e| map_mdbx_err("open_read_only", e))?,
            );
            Ok(Self {
                ro_pool: std::array::from_fn(|_| Mutex::new(None)),
                tables: None,
                db,
                env_id: NEXT_ENV_ID.fetch_add(1, Ordering::Relaxed),
                read_only: true,
                txns_created: AtomicU64::new(0),
                txns_renewed: AtomicU64::new(0),
                txns_reset: AtomicU64::new(0),
                bulk_restore_poisoned: AtomicBool::new(false),
            })
        }

        #[inline]
        pub(super) const fn is_read_only(&self) -> bool {
            self.read_only
        }

        #[inline]
        pub(super) fn ensure_writable(&self, op: &'static str) -> Result<(), StateError> {
            if self.read_only {
                return Err(StateError::Backend(format!(
                    "mdbx backend is opened read-only; refusing {op}"
                )));
            }
            Ok(())
        }

        #[inline]
        pub(super) fn mark_bulk_restore_poisoned(&self) {
            self.bulk_restore_poisoned.store(true, Ordering::Release);
        }

        #[inline]
        pub(super) fn ensure_not_bulk_poisoned(&self) -> Result<(), StateError> {
            if self.bulk_restore_poisoned.load(Ordering::Acquire) {
                return Err(StateError::Backend(
                    "mdbx environment poisoned: BulkEnvGuard failed to restore original sync flags or geometry; reopen the database before writing".to_owned(),
                ));
            }
            Ok(())
        }

        /// Returns the MDBX environment's maximum supported key size in bytes for default
        /// non-dupsort tables (`mdbx_env_get_maxkeysize_ex(env, MDBX_DB_DEFAULTS)`).
        pub(super) fn max_key_size(&self) -> Result<usize, StateError> {
            // SAFETY: `self.db` owns a live, opened `MDBX_env*` valid for `&self`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_maxkeysize_ex(self.db.ptr().0, mdbx_sys::MDBX_DB_DEFAULTS)
            };
            if rc < 0 {
                return Err(map_mdbx_err("max_key_size", MdbxError::from_err_code(rc)));
            }
            usize::try_from(rc).map_err(|_| {
                StateError::Backend(format!("mdbx max_key_size overflowed usize: {rc}"))
            })
        }

        /// Returns the MDBX environment's active on-disk page size in bytes.
        pub(super) fn page_size(&self) -> Result<u32, StateError> {
            self.db
                .stat()
                .map(|stat| stat.page_size())
                .map_err(|e| map_mdbx_err("stat page_size", e))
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

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_txn_dp_limit(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is valid writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_txn_dp_limit as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "env_get_option(txn_dp_limit)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn set_txn_dp_limit(&self, limit: u64) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_txn_dp_limit as _,
                    limit,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "env_set_option(txn_dp_limit)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_sync_bytes(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is valid writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_bytes as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "env_get_option(sync_bytes)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn set_sync_bytes(&self, bytes: u64) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_bytes as _,
                    bytes,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "env_set_option(sync_bytes)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_sync_period(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is valid writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_period as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "env_get_option(sync_period)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn set_sync_period(&self, period: u64) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_period as _,
                    period,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "env_set_option(sync_period)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        /// Returns `(lower, current, upper, grow)` geometry bytes from `mdbx_env_info_ex`.
        pub(super) fn env_geo_bytes(&self) -> Result<(u64, u64, u64, u64), StateError> {
            // SAFETY: `MDBX_envinfo` is a plain C POD struct valid to zero-initialize; `self.db.ptr().0`
            // is a valid open `MDBX_env*`.
            let mut info: mdbx_sys::MDBX_envinfo = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                mdbx_sys::mdbx_env_info_ex(
                    self.db.ptr().0,
                    std::ptr::null(),
                    &mut info,
                    std::mem::size_of::<mdbx_sys::MDBX_envinfo>(),
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok((
                    info.mi_geo.lower,
                    info.mi_geo.current,
                    info.mi_geo.upper,
                    info.mi_geo.grow,
                ))
            } else {
                Err(map_mdbx_err("env_info_ex", MdbxError::from_err_code(rc)))
            }
        }

        /// Returns the active runtime `MDBX_opt_max_db` named-table ceiling for this handle.
        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_max_tables(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_max_db as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "env_get_option(max_db)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        /// Updates only the environment's incremental `growth_step` in bytes (leaving lower,
        /// current, upper, shrink_threshold, and page_size untouched). Must be called when no RW
        /// transaction is active on this thread.
        pub(super) fn set_growth_step_bytes(&self, growth_step: isize) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`. Passing `-1` for all other
            // geometry parameters instructs libmdbx (`mdbx.c:8262-8273`) to preserve existing DB
            // values and update only `growth_step`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_geometry(self.db.ptr().0, -1, -1, -1, growth_step, -1, -1)
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "env_set_geometry(growth_step)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        pub(super) fn begin_bulk_load(&self) -> Result<MdbxBulkLoadWriter<'_>, StateError> {
            self.ensure_writable("begin_bulk_load")?;
            self.ensure_not_bulk_poisoned()?;
            self.unpin_current_thread();
            let env_guard = BulkEnvGuard::enter(self)?;
            Ok(MdbxBulkLoadWriter {
                cursors: [None; NUM_STORAGE_SLOTS],
                last_slot: usize::MAX,
                last_cursor: std::ptr::null_mut(),
                order_guard: AscendingKeyGuard::new(),
                txn: None,
                pending_bytes: 0,
                total_appended_bytes: 0,
                env_guard,
                owner: self,
            })
        }

        #[inline]
        pub(super) fn table_for(&self, slot: StorageSlot) -> &Table<'_> {
            &self
                .tables
                .as_ref()
                .expect("table_for called on writable MdbxEnvOwner")[slot as usize]
        }

        #[inline]
        pub(super) fn with_ro_slot_table<R>(
            &self,
            txn: &MdbxTransaction<'static, RO, MdbxWriteKind>,
            slot: StorageSlot,
            ctx: &'static str,
            f: impl FnOnce(&Table<'_>) -> Result<R, StateError>,
        ) -> Result<Option<R>, StateError> {
            if let Some(ref tables) = self.tables {
                return Ok(Some(f(&tables[slot as usize])?));
            }
            match txn.open_table(Some(slot.table_name())) {
                Ok(tbl) => Ok(Some(f(&tbl)?)),
                Err(MdbxError::NotFound) => Ok(None),
                Err(err) => Err(map_mdbx_err(ctx, err)),
            }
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

    /// Crash-safe RAII guard for MDBX bulk snapshot loading:
    /// - Temporarily enables `MDBX_SAFE_NOSYNC` (NEVER `MDBX_UTTERLY_NOSYNC`, preserving the last
    ///   durable steady commit — including `META_SNAPSHOT_LOADING_KEY = "in_progress"` — across
    ///   power loss).
    /// - Temporarily raises `MDBX_opt_txn_dp_limit` and `growth_step` to minimize dirty-page-list
    ///   spills and `mremap`/`mprotect` overhead while growing to Vaulta scale (~150+ GiB).
    /// - Unconditionally restores original flags, `txn_dp_limit`, and `growth_step` on [`Drop`]
    ///   (normal exit, error, or panic unwind).
    struct BulkEnvGuard<'a> {
        owner: &'a MdbxEnvOwner,
        orig_flags: u32,
        safe_nosync_enabled: bool,
        orig_dp_limit: u64,
        dp_limit_changed: bool,
        orig_sync_bytes: u64,
        sync_bytes_changed: bool,
        orig_sync_period: u64,
        sync_period_changed: bool,
        orig_grow: u64,
        active_grow: u64,
        upper: u64,
        grow_changed: bool,
    }

    impl<'a> BulkEnvGuard<'a> {
        #[allow(clippy::unnecessary_cast)]
        fn enter(owner: &'a MdbxEnvOwner) -> Result<Self, StateError> {
            let orig_flags = owner.env_flags()?;
            let orig_dp_limit = owner.get_txn_dp_limit()?;
            let orig_sync_bytes = owner.get_sync_bytes()?;
            let orig_sync_period = owner.get_sync_period()?;
            let (_lower, _current, upper, orig_grow) = owner.env_geo_bytes()?;

            let mut guard = Self {
                owner,
                orig_flags,
                safe_nosync_enabled: false,
                orig_dp_limit,
                dp_limit_changed: false,
                orig_sync_bytes,
                sync_bytes_changed: false,
                orig_sync_period,
                sync_period_changed: false,
                orig_grow,
                active_grow: orig_grow,
                upper,
                grow_changed: false,
            };

            if (orig_flags & (mdbx_sys::MDBX_SAFE_NOSYNC as u32)) == 0 {
                // SAFETY: `owner.db.ptr().0` is a valid open `MDBX_env*`; `MDBX_SAFE_NOSYNC` is
                // explicitly changeable at runtime (`mdbx.h:1455`) and preserves the last steady
                // commit intact (unlike `MDBX_UTTERLY_NOSYNC`, which is never enabled).
                let rc = unsafe {
                    mdbx_sys::mdbx_env_set_flags(
                        owner.db.ptr().0,
                        mdbx_sys::MDBX_SAFE_NOSYNC as _,
                        true,
                    )
                };
                if rc != mdbx_sys::MDBX_SUCCESS {
                    return Err(map_mdbx_err(
                        "bulk set MDBX_SAFE_NOSYNC",
                        MdbxError::from_err_code(rc),
                    ));
                }
                guard.safe_nosync_enabled = true;
            }

            if orig_dp_limit < BULK_TXN_DP_LIMIT {
                owner.set_txn_dp_limit(BULK_TXN_DP_LIMIT)?;
                guard.dp_limit_changed = true;
            }

            // Disable libmdbx's periodic auto-sync (`MDBX_opt_sync_bytes` defaults to 64 MiB even
            // under `MDBX_SAFE_NOSYNC`, causing `dxb_sync_locked` + `fdatasync` stalls on every
            // bulk chunk commit!). `PRR-058` already durably synced `META_SNAPSHOT_LOADING_KEY`
            // prior to entering bulk mode, and an explicit durable commit + `sync(true)` barrier
            // runs immediately after `finish()`.
            if orig_sync_bytes != 0 {
                owner.set_sync_bytes(0)?;
                guard.sync_bytes_changed = true;
            }
            if orig_sync_period != 0 {
                owner.set_sync_period(0)?;
                guard.sync_period_changed = true;
            }

            Ok(guard)
        }

        /// Progressively bumps `growth_step` between chunk commits (when no RW txn is active):
        /// 64 MiB -> 128 MiB step, 512 MiB -> 512 MiB step, 4 GiB -> 2 GiB step (64-bit).
        fn maybe_ramp_growth_step(&mut self, total_appended_bytes: u64) {
            let desired = if total_appended_bytes >= BULK_GROW_STAGE3_THRESHOLD_BYTES {
                BULK_GROW_STAGE3_STEP_BYTES
            } else if total_appended_bytes >= BULK_GROW_STAGE2_THRESHOLD_BYTES {
                BULK_GROW_STAGE2_STEP_BYTES
            } else if total_appended_bytes >= BULK_GROW_STAGE1_THRESHOLD_BYTES {
                BULK_GROW_STAGE1_STEP_BYTES
            } else {
                return;
            };
            if desired <= self.active_grow {
                return;
            }
            let Ok((_, current, _, _)) = self.owner.env_geo_bytes() else {
                return;
            };
            let headroom = self.upper.saturating_sub(current);
            let target_grow = desired.min(headroom);
            if target_grow > self.active_grow
                && let Ok(grow_isize) = isize::try_from(target_grow)
                && self.owner.set_growth_step_bytes(grow_isize).is_ok()
            {
                self.active_grow = target_grow;
                self.grow_changed = true;
            }
        }
    }

    impl Drop for BulkEnvGuard<'_> {
        #[allow(clippy::unnecessary_cast)]
        fn drop(&mut self) {
            if self.grow_changed {
                match isize::try_from(self.orig_grow) {
                    Ok(orig_isize) => {
                        if let Err(err) = self.owner.set_growth_step_bytes(orig_isize) {
                            tracing::error!(
                                target: "storage",
                                error = %err,
                                orig_grow = self.orig_grow,
                                "mdbx BulkEnvGuard failed to restore growth_step; poisoning environment"
                            );
                            self.owner.mark_bulk_restore_poisoned();
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            target: "storage",
                            error = %err,
                            orig_grow = self.orig_grow,
                            "mdbx BulkEnvGuard orig_grow overflow; poisoning environment"
                        );
                        self.owner.mark_bulk_restore_poisoned();
                    }
                }
            }
            if self.dp_limit_changed
                && let Err(err) = self.owner.set_txn_dp_limit(self.orig_dp_limit)
            {
                tracing::error!(
                    target: "storage",
                    error = %err,
                    orig_dp_limit = self.orig_dp_limit,
                    "mdbx BulkEnvGuard failed to restore txn_dp_limit; poisoning environment"
                );
                self.owner.mark_bulk_restore_poisoned();
            }
            if self.sync_bytes_changed
                && let Err(err) = self.owner.set_sync_bytes(self.orig_sync_bytes)
            {
                tracing::error!(
                    target: "storage",
                    error = %err,
                    orig_sync_bytes = self.orig_sync_bytes,
                    "mdbx BulkEnvGuard failed to restore MDBX_opt_sync_bytes; poisoning environment"
                );
                self.owner.mark_bulk_restore_poisoned();
            }
            if self.sync_period_changed
                && let Err(err) = self.owner.set_sync_period(self.orig_sync_period)
            {
                tracing::error!(
                    target: "storage",
                    error = %err,
                    orig_sync_period = self.orig_sync_period,
                    "mdbx BulkEnvGuard failed to restore MDBX_opt_sync_period; poisoning environment"
                );
                self.owner.mark_bulk_restore_poisoned();
            }
            if self.safe_nosync_enabled {
                // SAFETY: `self.owner.db.ptr().0` is a valid open `MDBX_env*` with no active RW
                // transaction (field drop order guarantees `MdbxBulkLoadWriter::txn` dropped first).
                // Note: libmdbx's `combine_durability_flags` also sets `MDBX_NOMETASYNC` when
                // enabling `MDBX_SAFE_NOSYNC`, so we explicitly restore `MDBX_NOMETASYNC` to its
                // exact original bit state as well!
                let (rc_safe, rc_nometa) = unsafe {
                    let rc1 = mdbx_sys::mdbx_env_set_flags(
                        self.owner.db.ptr().0,
                        mdbx_sys::MDBX_SAFE_NOSYNC as _,
                        false,
                    );
                    let had_nometasync =
                        (self.orig_flags & (mdbx_sys::MDBX_NOMETASYNC as u32)) != 0;
                    let rc2 = mdbx_sys::mdbx_env_set_flags(
                        self.owner.db.ptr().0,
                        mdbx_sys::MDBX_NOMETASYNC as _,
                        had_nometasync,
                    );
                    (rc1, rc2)
                };
                if rc_safe != mdbx_sys::MDBX_SUCCESS || rc_nometa != mdbx_sys::MDBX_SUCCESS {
                    tracing::error!(
                        target: "storage",
                        rc_safe,
                        rc_nometa,
                        orig_flags = self.orig_flags,
                        "mdbx BulkEnvGuard failed to restore durability flags; poisoning environment"
                    );
                    self.owner.mark_bulk_restore_poisoned();
                }
            }
        }
    }

    /// Native `MDBX_APPEND` chunked bulk-load writer.
    ///
    /// Field declaration order is load-bearing for Drop safety:
    /// 1. `cursors` are explicitly closed before `txn` commits or drops.
    /// 2. `txn` drops/aborts strictly BEFORE `env_guard` restores MDBX geometry and sync flags.
    pub(super) struct MdbxBulkLoadWriter<'a> {
        cursors: [Option<NonNull<mdbx_sys::MDBX_cursor>>; NUM_STORAGE_SLOTS],
        last_slot: usize,
        last_cursor: *mut mdbx_sys::MDBX_cursor,
        order_guard: AscendingKeyGuard,
        txn: Option<MdbxTransaction<'a, RW, MdbxWriteKind>>,
        pending_bytes: usize,
        total_appended_bytes: u64,
        env_guard: BulkEnvGuard<'a>,
        owner: &'a MdbxEnvOwner,
    }

    impl<'a> MdbxBulkLoadWriter<'a> {
        fn close_cursors(&mut self) {
            self.last_slot = usize::MAX;
            self.last_cursor = std::ptr::null_mut();
            for slot_cursor in &mut self.cursors {
                if let Some(ptr) = slot_cursor.take() {
                    // SAFETY: `ptr` was created by `mdbx_cursor_open` against `self.txn` and has
                    // not yet been closed. Closed strictly before `self.txn` commits or aborts.
                    unsafe {
                        mdbx_sys::mdbx_cursor_close(ptr.as_ptr());
                    }
                }
            }
        }

        fn ensure_txn_and_cursor(
            &mut self,
            slot: StorageSlot,
        ) -> Result<*mut mdbx_sys::MDBX_cursor, StateError> {
            if self.txn.is_none() {
                let rw = self
                    .owner
                    .db()
                    .begin_rw_txn()
                    .map_err(|e| map_mdbx_err("bulk begin_rw_txn", e))?;
                self.txn = Some(rw);
            }
            let idx = slot as usize;
            if let Some(ptr) = self.cursors[idx] {
                return Ok(ptr.as_ptr());
            }
            let txn_ptr = self.txn.as_ref().expect("bulk rw txn initialized").txn().0;
            let dbi = self.owner.table_for(slot).dbi();
            let mut cursor_ptr: *mut mdbx_sys::MDBX_cursor = std::ptr::null_mut();
            // SAFETY: `txn_ptr` is an active RW `MDBX_txn*` owned by `self.txn`, `dbi` is a valid
            // permanently-opened `MDBX_dbi` belonging to `self.owner`, and `cursor_ptr` is stored
            // in `self.cursors[idx]` and closed before `self.txn` commits or drops.
            let rc = unsafe { mdbx_sys::mdbx_cursor_open(txn_ptr, dbi, &mut cursor_ptr) };
            if rc != mdbx_sys::MDBX_SUCCESS {
                return Err(map_mdbx_err(
                    "bulk cursor_open",
                    MdbxError::from_err_code(rc),
                ));
            }
            let non_null = NonNull::new(cursor_ptr).ok_or_else(|| {
                StateError::Backend("mdbx bulk cursor_open returned null cursor".to_owned())
            })?;
            self.cursors[idx] = Some(non_null);
            Ok(non_null.as_ptr())
        }

        fn commit_chunk(&mut self, allow_grow_ramp: bool) -> Result<(), StateError> {
            self.close_cursors();
            if let Some(txn) = self.txn.take() {
                txn.commit().map_err(|e| map_mdbx_err("bulk commit", e))?;
            }
            self.pending_bytes = 0;
            if allow_grow_ramp {
                self.env_guard
                    .maybe_ramp_growth_step(self.total_appended_bytes);
            }
            Ok(())
        }

        #[inline]
        #[allow(clippy::unnecessary_cast)]
        fn put_with_flag(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
            flag: mdbx_sys::MDBX_put_flags_t,
            ctx: &'static str,
        ) -> Result<(), StateError> {
            let idx = slot as usize;
            let cursor = if idx == self.last_slot {
                self.last_cursor
            } else {
                let c = self.ensure_txn_and_cursor(slot)?;
                self.last_slot = idx;
                self.last_cursor = c;
                c
            };
            let k_val = mdbx_sys::MDBX_val {
                iov_len: key.len(),
                iov_base: key.as_ptr() as *mut std::ffi::c_void,
            };
            let mut v_val = mdbx_sys::MDBX_val {
                iov_len: value.len(),
                iov_base: value.as_ptr() as *mut std::ffi::c_void,
            };
            // SAFETY: `cursor` is an open RW cursor belonging to `self.txn`; `k_val` and `v_val`
            // point to valid live slices for the duration of the call; `MDBX_APPEND` and
            // `MDBX_UPSERT` only read from `k_val`/`v_val` and copy into MDBX pages.
            let rc = unsafe { mdbx_sys::mdbx_cursor_put(cursor, &k_val, &mut v_val, flag) };
            if rc != mdbx_sys::MDBX_SUCCESS {
                return Err(map_mdbx_err(ctx, MdbxError::from_err_code(rc)));
            }
            let entry_bytes = key.len().saturating_add(value.len()).saturating_add(32);
            self.pending_bytes = self.pending_bytes.saturating_add(entry_bytes);
            self.total_appended_bytes =
                self.total_appended_bytes.saturating_add(entry_bytes as u64);
            if self.pending_bytes >= BULK_COMMIT_THRESHOLD_BYTES {
                self.commit_chunk(true)?;
            }
            Ok(())
        }
    }

    impl Drop for MdbxBulkLoadWriter<'_> {
        fn drop(&mut self) {
            self.close_cursors();
            // Explicitly drop/abort any uncommitted RW txn strictly before `self.env_guard` drops.
            drop(self.txn.take());
            let _ = &self.env_guard;
        }
    }

    impl BulkLoadWriter for MdbxBulkLoadWriter<'_> {
        #[allow(clippy::unnecessary_cast)]
        fn append_sorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.order_guard.check_and_record(slot, key)?;
            self.put_with_flag(slot, key, value, mdbx_sys::MDBX_APPEND as _, "bulk append")
        }

        #[allow(clippy::unnecessary_cast)]
        fn put_unsorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.put_with_flag(slot, key, value, mdbx_sys::MDBX_UPSERT as _, "bulk upsert")
        }

        fn finish(mut self: Box<Self>) -> Result<(), StateError> {
            self.commit_chunk(false)?;
            // Dropping `self` restores `growth_step`, `txn_dp_limit`, and original sync flags.
            drop(self);
            release_allocator_arenas();
            Ok(())
        }
    }

    /// Releases retained per-thread glibc `malloc` arenas back to the OS on Linux/glibc after
    /// multi-threaded bulk snapshot sorting (reclaims multi-GiB of dead sort arenas on large
    /// imports). No-op on non-glibc platforms.
    pub(super) fn release_allocator_arenas() {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            unsafe extern "C" {
                fn malloc_trim(pad: usize) -> std::ffi::c_int;
            }
            // SAFETY: `malloc_trim(0)` is a thread-safe glibc allocator hint that releases
            // free top-of-heap/arena memory back to the OS with no invalid memory accesses.
            unsafe {
                let _ = malloc_trim(0);
            }
        }
    }

    // ------------------------------------------------------------------------
    // Exclusive `MDBX_WRITEMAP` + `MDBX_SAFE_NOSYNC` + `MDBX_APPEND` bulk-load
    // environment used ONLY during exclusive fresh/reset snapshot import (zero
    // concurrent readers). Eliminates `malloc` shadow pages, `txn_dpl_search`,
    // and `pwrite` double-copy, writing B+tree leaves directly into the mmap!
    // Once finished and durably synced (`db.sync(true)`), the env drops cleanly
    // and normal runtime reopens the identical on-disk `mdbx.dat` in `NoWriteMap`.
    // ------------------------------------------------------------------------

    /// On Unix (Linux/macOS), exclusive bulk import uses `MDBX_WRITEMAP` (zero `malloc` shadow
    /// pages, zero `txn_dpl_search`, zero `pwrite` double-copy). On Windows, `NoWriteMap` +
    /// `SafeNoSync` + `MDBX_APPEND` empirically runs ~2× faster than `WriteMap` (`FlushViewOfFile`
    /// overhead on NTFS), so we select the empirically optimal write kind per platform.
    #[cfg(unix)]
    pub(super) type BulkWriteKind = libmdbx::WriteMap;
    #[cfg(not(unix))]
    pub(super) type BulkWriteKind = libmdbx::NoWriteMap;

    pub(super) struct WriteMapBulkEnv {
        tables: [Table<'static>; NUM_STORAGE_SLOTS],
        db: Arc<MdbxDatabase<BulkWriteKind>>,
        bulk_restore_poisoned: AtomicBool,
    }

    impl WriteMapBulkEnv {
        pub(super) fn open(dir_path: &Path, db_opts: DatabaseOptions) -> Result<Self, StateError> {
            let db = Arc::new(
                MdbxDatabase::<BulkWriteKind>::open_with_options(dir_path, db_opts)
                    .map_err(|e| map_mdbx_err("writemap open", e))?,
            );
            #[cfg(not(unix))]
            {
                // On Windows `BulkWriteKind = NoWriteMap`, raise `txn_dp_limit` so 256 MiB bulk
                // chunks avoid mid-transaction dirty-page spills.
                #[allow(clippy::unnecessary_cast)]
                let rc = unsafe {
                    mdbx_sys::mdbx_env_set_option(
                        db.ptr().0,
                        mdbx_sys::MDBX_opt_txn_dp_limit as _,
                        BULK_TXN_DP_LIMIT,
                    )
                };
                if rc != mdbx_sys::MDBX_SUCCESS {
                    return Err(map_mdbx_err(
                        "bulk env_set_option(txn_dp_limit)",
                        MdbxError::from_err_code(rc),
                    ));
                }
            }
            let rw = db
                .begin_rw_txn()
                .map_err(|e| map_mdbx_err("writemap init begin_rw_txn", e))?;
            for slot in StorageSlot::ALL {
                let tbl = rw
                    .create_table(Some(slot.table_name()), TableFlags::empty())
                    .map_err(|e| map_mdbx_err("writemap init create_table", e))?;
                rw.prime_for_permaopen(tbl);
            }
            let (_empty, perma_tables) = rw
                .commit_and_rebind_open_dbs()
                .map_err(|e| map_mdbx_err("writemap init commit_and_rebind_open_dbs", e))?;
            if perma_tables.len() != NUM_STORAGE_SLOTS {
                return Err(StateError::Backend(format!(
                    "mdbx writemap expected {NUM_STORAGE_SLOTS} perma-opened tables, got {}",
                    perma_tables.len()
                )));
            }
            // SAFETY: identical to `MdbxEnvOwner::open` — `Table<'txn>` is a plain `u32` DBI with
            // `PhantomData` and no destructor; borrows are strictly bounded by `&self` and
            // `self.tables` drops before `self.db`.
            let rebound: Vec<Table<'static>> = perma_tables
                .into_iter()
                .map(|tbl| unsafe { std::mem::transmute::<Table<'_>, Table<'static>>(tbl) })
                .collect();
            let tables: [Table<'static>; NUM_STORAGE_SLOTS] = rebound
                .try_into()
                .expect("prime_for_permaopen created exactly NUM_STORAGE_SLOTS handles");
            Ok(Self {
                tables,
                db,
                bulk_restore_poisoned: AtomicBool::new(false),
            })
        }

        #[inline]
        pub(super) fn mark_bulk_restore_poisoned(&self) {
            self.bulk_restore_poisoned.store(true, Ordering::Release);
        }

        #[inline]
        pub(super) fn ensure_not_bulk_poisoned(&self) -> Result<(), StateError> {
            if self.bulk_restore_poisoned.load(Ordering::Acquire) {
                return Err(StateError::Backend(
                    "mdbx writemap bulk environment poisoned: failed to restore original geometry or sync options".to_owned(),
                ));
            }
            Ok(())
        }

        pub(super) fn max_key_size(&self) -> Result<usize, StateError> {
            // SAFETY: `self.db` owns a live open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_maxkeysize_ex(self.db.ptr().0, mdbx_sys::MDBX_DB_DEFAULTS)
            };
            if rc < 0 {
                return Err(map_mdbx_err(
                    "writemap max_key_size",
                    MdbxError::from_err_code(rc),
                ));
            }
            usize::try_from(rc).map_err(|_| {
                StateError::Backend(format!("mdbx writemap max_key_size overflow: {rc}"))
            })
        }

        pub(super) fn page_size(&self) -> Result<u32, StateError> {
            self.db
                .stat()
                .map(|stat| stat.page_size())
                .map_err(|e| map_mdbx_err("writemap stat page_size", e))
        }

        #[inline]
        pub(super) fn db(&self) -> &MdbxDatabase<BulkWriteKind> {
            &self.db
        }

        #[inline]
        pub(super) fn table_for(&self, slot: StorageSlot) -> &Table<'_> {
            &self.tables[slot as usize]
        }

        fn env_geo_bytes(&self) -> Result<(u64, u64, u64, u64), StateError> {
            // SAFETY: `MDBX_envinfo` is POD and `self.db.ptr().0` is a valid open `MDBX_env*`.
            let mut info: mdbx_sys::MDBX_envinfo = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                mdbx_sys::mdbx_env_info_ex(
                    self.db.ptr().0,
                    std::ptr::null(),
                    &mut info,
                    std::mem::size_of::<mdbx_sys::MDBX_envinfo>(),
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok((
                    info.mi_geo.lower,
                    info.mi_geo.current,
                    info.mi_geo.upper,
                    info.mi_geo.grow,
                ))
            } else {
                Err(map_mdbx_err(
                    "writemap env_info_ex",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        fn set_growth_step_bytes(&self, growth_step: isize) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`; `-1` preserves all other params.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_geometry(self.db.ptr().0, -1, -1, -1, growth_step, -1, -1)
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "writemap env_set_geometry(growth_step)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_sync_bytes(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is valid writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_bytes as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "writemap env_get_option(sync_bytes)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        fn set_sync_bytes(&self, bytes: u64) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_bytes as _,
                    bytes,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "writemap env_set_option(sync_bytes)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        pub(super) fn get_sync_period(&self) -> Result<u64, StateError> {
            let mut val: u64 = 0;
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*` and `val` is valid writable memory.
            let rc = unsafe {
                mdbx_sys::mdbx_env_get_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_period as _,
                    &mut val,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(val)
            } else {
                Err(map_mdbx_err(
                    "writemap env_get_option(sync_period)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        #[allow(clippy::unnecessary_cast)]
        fn set_sync_period(&self, period: u64) -> Result<(), StateError> {
            // SAFETY: `self.db.ptr().0` is a valid open `MDBX_env*`.
            let rc = unsafe {
                mdbx_sys::mdbx_env_set_option(
                    self.db.ptr().0,
                    mdbx_sys::MDBX_opt_sync_period as _,
                    period,
                )
            };
            if rc == mdbx_sys::MDBX_SUCCESS {
                Ok(())
            } else {
                Err(map_mdbx_err(
                    "writemap env_set_option(sync_period)",
                    MdbxError::from_err_code(rc),
                ))
            }
        }

        pub(super) fn begin_bulk_load(&self) -> Result<WriteMapBulkWriter<'_>, StateError> {
            self.ensure_not_bulk_poisoned()?;
            let (_lower, _cur, upper, orig_grow) = self.env_geo_bytes()?;
            let orig_sync_bytes = self.get_sync_bytes()?;
            let orig_sync_period = self.get_sync_period()?;
            let mut writer = WriteMapBulkWriter {
                cursors: [None; NUM_STORAGE_SLOTS],
                last_slot: usize::MAX,
                last_cursor: std::ptr::null_mut(),
                order_guard: AscendingKeyGuard::new(),
                txn: None,
                pending_bytes: 0,
                total_appended_bytes: 0,
                orig_grow,
                active_grow: orig_grow,
                upper,
                grow_changed: false,
                orig_sync_bytes,
                sync_bytes_changed: false,
                orig_sync_period,
                sync_period_changed: false,
                owner: self,
            };
            // Disable libmdbx's periodic auto-sync (`MDBX_opt_sync_bytes` defaults to 64 MiB even
            // under `SyncMode::SafeNoSync`, triggering `dxb_sync_locked` + `fdatasync` +
            // `shrink-MADV_DONTNEED` stalls on every bulk commit!). `PRR-058` already durably
            // committed & synced `META_SNAPSHOT_LOADING_KEY` prior to `begin_bulk_load()`.
            if orig_sync_bytes != 0 {
                self.set_sync_bytes(0)?;
                writer.sync_bytes_changed = true;
            }
            if orig_sync_period != 0 {
                self.set_sync_period(0)?;
                writer.sync_period_changed = true;
            }
            Ok(writer)
        }
    }

    pub(super) struct WriteMapBulkWriter<'a> {
        cursors: [Option<NonNull<mdbx_sys::MDBX_cursor>>; NUM_STORAGE_SLOTS],
        last_slot: usize,
        last_cursor: *mut mdbx_sys::MDBX_cursor,
        order_guard: AscendingKeyGuard,
        txn: Option<MdbxTransaction<'a, RW, BulkWriteKind>>,
        pending_bytes: usize,
        total_appended_bytes: u64,
        orig_grow: u64,
        active_grow: u64,
        upper: u64,
        grow_changed: bool,
        orig_sync_bytes: u64,
        sync_bytes_changed: bool,
        orig_sync_period: u64,
        sync_period_changed: bool,
        owner: &'a WriteMapBulkEnv,
    }

    impl<'a> WriteMapBulkWriter<'a> {
        fn close_cursors(&mut self) {
            self.last_slot = usize::MAX;
            self.last_cursor = std::ptr::null_mut();
            for slot_cursor in &mut self.cursors {
                if let Some(ptr) = slot_cursor.take() {
                    // SAFETY: `ptr` was opened against `self.txn` and closed before commit/abort.
                    unsafe {
                        mdbx_sys::mdbx_cursor_close(ptr.as_ptr());
                    }
                }
            }
        }

        fn ensure_txn_and_cursor(
            &mut self,
            slot: StorageSlot,
        ) -> Result<*mut mdbx_sys::MDBX_cursor, StateError> {
            if self.txn.is_none() {
                let rw = self
                    .owner
                    .db()
                    .begin_rw_txn()
                    .map_err(|e| map_mdbx_err("writemap bulk begin_rw_txn", e))?;
                self.txn = Some(rw);
            }
            let idx = slot as usize;
            if let Some(ptr) = self.cursors[idx] {
                return Ok(ptr.as_ptr());
            }
            let txn_ptr = self
                .txn
                .as_ref()
                .expect("writemap bulk rw txn initialized")
                .txn()
                .0;
            let dbi = self.owner.table_for(slot).dbi();
            let mut cursor_ptr: *mut mdbx_sys::MDBX_cursor = std::ptr::null_mut();
            // SAFETY: `txn_ptr` is active RW txn on `self.owner.db`; `dbi` is perma-opened.
            let rc = unsafe { mdbx_sys::mdbx_cursor_open(txn_ptr, dbi, &mut cursor_ptr) };
            if rc != mdbx_sys::MDBX_SUCCESS {
                return Err(map_mdbx_err(
                    "writemap bulk cursor_open",
                    MdbxError::from_err_code(rc),
                ));
            }
            let non_null = NonNull::new(cursor_ptr).ok_or_else(|| {
                StateError::Backend("mdbx writemap cursor_open returned null".to_owned())
            })?;
            self.cursors[idx] = Some(non_null);
            Ok(non_null.as_ptr())
        }

        fn maybe_ramp_growth_step(&mut self) {
            let desired = if self.total_appended_bytes >= BULK_GROW_STAGE3_THRESHOLD_BYTES {
                BULK_GROW_STAGE3_STEP_BYTES
            } else if self.total_appended_bytes >= BULK_GROW_STAGE2_THRESHOLD_BYTES {
                BULK_GROW_STAGE2_STEP_BYTES
            } else if self.total_appended_bytes >= BULK_GROW_STAGE1_THRESHOLD_BYTES {
                BULK_GROW_STAGE1_STEP_BYTES
            } else {
                return;
            };
            if desired <= self.active_grow {
                return;
            }
            let Ok((_, current, _, _)) = self.owner.env_geo_bytes() else {
                return;
            };
            let headroom = self.upper.saturating_sub(current);
            let target_grow = desired.min(headroom);
            if target_grow > self.active_grow
                && let Ok(grow_isize) = isize::try_from(target_grow)
                && self.owner.set_growth_step_bytes(grow_isize).is_ok()
            {
                self.active_grow = target_grow;
                self.grow_changed = true;
            }
        }

        fn commit_chunk(&mut self, allow_grow_ramp: bool) -> Result<(), StateError> {
            self.close_cursors();
            if let Some(txn) = self.txn.take() {
                txn.commit()
                    .map_err(|e| map_mdbx_err("writemap bulk commit", e))?;
            }
            self.pending_bytes = 0;
            if allow_grow_ramp {
                self.maybe_ramp_growth_step();
            }
            Ok(())
        }

        #[inline]
        #[allow(clippy::unnecessary_cast)]
        fn put_with_flag(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
            flag: mdbx_sys::MDBX_put_flags_t,
            ctx: &'static str,
        ) -> Result<(), StateError> {
            let idx = slot as usize;
            let cursor = if idx == self.last_slot {
                self.last_cursor
            } else {
                let c = self.ensure_txn_and_cursor(slot)?;
                self.last_slot = idx;
                self.last_cursor = c;
                c
            };
            let k_val = mdbx_sys::MDBX_val {
                iov_len: key.len(),
                iov_base: key.as_ptr() as *mut std::ffi::c_void,
            };
            let mut v_val = mdbx_sys::MDBX_val {
                iov_len: value.len(),
                iov_base: value.as_ptr() as *mut std::ffi::c_void,
            };
            // SAFETY: `cursor` belongs to active `self.txn`; `k_val` and `v_val` borrow live slices.
            let rc = unsafe { mdbx_sys::mdbx_cursor_put(cursor, &k_val, &mut v_val, flag) };
            if rc != mdbx_sys::MDBX_SUCCESS {
                return Err(map_mdbx_err(ctx, MdbxError::from_err_code(rc)));
            }
            let entry_bytes = key.len().saturating_add(value.len()).saturating_add(32);
            self.pending_bytes = self.pending_bytes.saturating_add(entry_bytes);
            self.total_appended_bytes =
                self.total_appended_bytes.saturating_add(entry_bytes as u64);
            // Under 64-bit Unix WriteMap, dirty pages live directly in the mmap (zero malloc/dpl
            // overhead), so committing every 4 GiB (~22 commits total for Vaulta) eliminates
            // hundreds of intermediate commit cycles before the final durable `db.sync(true)`.
            if self.pending_bytes >= WRITEMAP_BULK_COMMIT_THRESHOLD_BYTES {
                self.commit_chunk(true)?;
            }
            Ok(())
        }
    }

    impl Drop for WriteMapBulkWriter<'_> {
        fn drop(&mut self) {
            self.close_cursors();
            drop(self.txn.take());
            if self.grow_changed {
                match isize::try_from(self.orig_grow) {
                    Ok(orig_isize) => {
                        if let Err(err) = self.owner.set_growth_step_bytes(orig_isize) {
                            tracing::error!(
                                target: "storage",
                                error = %err,
                                orig_grow = self.orig_grow,
                                "mdbx WriteMapBulkWriter failed to restore growth_step; poisoning environment"
                            );
                            self.owner.mark_bulk_restore_poisoned();
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            target: "storage",
                            error = %err,
                            orig_grow = self.orig_grow,
                            "mdbx WriteMapBulkWriter orig_grow overflow; poisoning environment"
                        );
                        self.owner.mark_bulk_restore_poisoned();
                    }
                }
            }
            if self.sync_bytes_changed
                && let Err(err) = self.owner.set_sync_bytes(self.orig_sync_bytes)
            {
                tracing::error!(
                    target: "storage",
                    error = %err,
                    orig_sync_bytes = self.orig_sync_bytes,
                    "mdbx WriteMapBulkWriter failed to restore MDBX_opt_sync_bytes; poisoning environment"
                );
                self.owner.mark_bulk_restore_poisoned();
            }
            if self.sync_period_changed
                && let Err(err) = self.owner.set_sync_period(self.orig_sync_period)
            {
                tracing::error!(
                    target: "storage",
                    error = %err,
                    orig_sync_period = self.orig_sync_period,
                    "mdbx WriteMapBulkWriter failed to restore MDBX_opt_sync_period; poisoning environment"
                );
                self.owner.mark_bulk_restore_poisoned();
            }
        }
    }

    impl BulkLoadWriter for WriteMapBulkWriter<'_> {
        #[allow(clippy::unnecessary_cast)]
        fn append_sorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.order_guard.check_and_record(slot, key)?;
            self.put_with_flag(
                slot,
                key,
                value,
                mdbx_sys::MDBX_APPEND as _,
                "writemap bulk append",
            )
        }

        #[allow(clippy::unnecessary_cast)]
        fn put_unsorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.put_with_flag(
                slot,
                key,
                value,
                mdbx_sys::MDBX_UPSERT as _,
                "writemap bulk upsert",
            )
        }

        fn finish(mut self: Box<Self>) -> Result<(), StateError> {
            self.commit_chunk(false)?;
            drop(self);
            Ok(())
        }
    }
}

use ffi_bridge::{MdbxEnvOwner, WriteMapBulkEnv};

/// Exclusive temporary `WriteMap` + `SafeNoSync` backend used strictly inside
/// [`MdbxBackend::bulk_import_v8_snapshot_into_dir`] when no concurrent readers exist.
struct MdbxWriteMapBulkBackend {
    env: WriteMapBulkEnv,
    dir_path: PathBuf,
}

impl FinalizedBackend for MdbxWriteMapBulkBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let val: Option<Cow<'_, [u8]>> = ro
            .get(self.env.table_for(slot), key)
            .map_err(|e| map_mdbx_err("writemap get", e))?;
        Ok(val.map(Cow::into_owned))
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let mut cursor = ro
            .cursor(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap cursor", e))?;
        let entry: Option<MdbxPair<'_>> = if target.is_empty() {
            cursor
                .first()
                .map_err(|e| map_mdbx_err("writemap first", e))?
        } else {
            cursor
                .set_range(target)
                .map_err(|e| map_mdbx_err("writemap set_range", e))?
        };
        Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let mut cursor = ro
            .cursor(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap cursor", e))?;
        let first: Option<MdbxPair<'_>> = if target.is_empty() {
            cursor
                .first()
                .map_err(|e| map_mdbx_err("writemap first", e))?
        } else {
            cursor
                .set_range(target)
                .map_err(|e| map_mdbx_err("writemap set_range", e))?
        };
        match first {
            Some((k, v)) if k.as_ref() > target => Ok(Some((k.into_owned(), v.into_owned()))),
            Some(_) => {
                let next: Option<MdbxPair<'_>> = cursor
                    .next()
                    .map_err(|e| map_mdbx_err("writemap next", e))?;
                Ok(next.map(|(k, v)| (k.into_owned(), v.into_owned())))
            }
            None => Ok(None),
        }
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        if target.is_empty() {
            return Ok(None);
        }
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let mut cursor = ro
            .cursor(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap cursor", e))?;
        let entry: Option<MdbxPair<'_>> = match cursor
            .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(target)
            .map_err(|e| map_mdbx_err("writemap set_range", e))?
        {
            Some(_) => cursor
                .prev()
                .map_err(|e| map_mdbx_err("writemap prev", e))?,
            None => cursor
                .last()
                .map_err(|e| map_mdbx_err("writemap last", e))?,
        };
        Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let mut cursor = ro
            .cursor(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap cursor", e))?;
        let entry: Option<MdbxPair<'_>> = if target.is_empty() {
            match cursor
                .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                .map_err(|e| map_mdbx_err("writemap first", e))?
            {
                Some((k, v)) if k.is_empty() => Some((k, v)),
                _ => None,
            }
        } else {
            cursor
                .set_upperbound(target)
                .map_err(|e| map_mdbx_err("writemap set_upperbound", e))?
        };
        Ok(entry.map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let stat = ro
            .table_stat(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap table_stat", e))?;
        Ok(stat.entries() as u64)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap begin_ro_txn", e))?;
        let mut cursor = ro
            .cursor(self.env.table_for(slot))
            .map_err(|e| map_mdbx_err("writemap cursor", e))?;
        if let Some((k, v)) = cursor
            .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
            .map_err(|e| map_mdbx_err("writemap first", e))?
        {
            f(k.as_ref(), v.as_ref())?;
            while let Some((nk, nv)) = cursor
                .next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()
                .map_err(|e| map_mdbx_err("writemap next", e))?
            {
                f(nk.as_ref(), nv.as_ref())?;
            }
        }
        Ok(())
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.env.ensure_not_bulk_poisoned()?;
        if ops.is_empty() {
            return Ok(());
        }
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("writemap begin_rw_txn", e))?;
        for op in ops {
            match op {
                StorageWriteOp::Put { slot, key, value } => {
                    rw.put(self.env.table_for(*slot), key, value, WriteFlags::UPSERT)
                        .map_err(|e| map_mdbx_err("writemap put", e))?;
                }
                StorageWriteOp::Delete { slot, key } => {
                    let _ = rw
                        .del(self.env.table_for(*slot), key, None)
                        .map_err(|e| map_mdbx_err("writemap del", e))?;
                }
            }
        }
        rw.commit()
            .map_err(|e| map_mdbx_err("writemap commit", e))?;
        if durability_override == Some(DurabilityMode::Durable) {
            let _ = self
                .env
                .db()
                .sync(true)
                .map_err(|e| map_mdbx_err("writemap durable barrier sync", e))?;
        }
        Ok(())
    }

    fn begin_bulk_load(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
        Ok(Box::new(self.env.begin_bulk_load()?))
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.env.ensure_not_bulk_poisoned()?;
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("writemap clear begin_rw_txn", e))?;
        for slot in StorageSlot::ALL {
            rw.clear_table(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("writemap clear_table", e))?;
        }
        rw.commit()
            .map_err(|e| map_mdbx_err("writemap clear commit", e))?;
        Ok(())
    }

    fn sync(&self) -> Result<(), StateError> {
        self.env.ensure_not_bulk_poisoned()?;
        let _ = self
            .env
            .db()
            .sync(true)
            .map_err(|e| map_mdbx_err("writemap sync", e))?;
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        dir_disk_bytes(&self.dir_path)
    }

    fn read_persisted_identity(&self) -> Result<Option<PersistedIdentity>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap read_persisted_identity begin_ro_txn", e))?;
        match ro.open_table(Some(IDENTITY_META_TABLE_NAME)) {
            Ok(tbl) => {
                let val: Option<Cow<'_, [u8]>> = ro
                    .get(&tbl, IDENTITY_META_KEY)
                    .map_err(|e| map_mdbx_err("writemap read_persisted_identity get", e))?;
                match val {
                    None => Ok(None),
                    Some(raw) => PersistedIdentity::decode_exact(raw.as_ref())
                        .map(Some)
                        .map_err(|e| {
                            StateError::InvalidOperation(format!(
                                "corrupt persisted state identity in '{}': {e}",
                                self.dir_path.display()
                            ))
                        }),
                }
            }
            Err(libmdbx::Error::NotFound) => Ok(None),
            Err(e) => Err(map_mdbx_err(
                "writemap read_persisted_identity open_table",
                e,
            )),
        }
    }

    fn write_persisted_identity(&self, identity: &PersistedIdentity) -> Result<(), StateError> {
        self.env.ensure_not_bulk_poisoned()?;
        let encoded = identity.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state identity: {e}"))
        })?;
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("writemap write_persisted_identity begin_rw_txn", e))?;
        let tbl = rw
            .create_table(Some(IDENTITY_META_TABLE_NAME), libmdbx::TableFlags::empty())
            .map_err(|e| map_mdbx_err("writemap write_persisted_identity create_table", e))?;
        rw.put(&tbl, IDENTITY_META_KEY, &encoded, WriteFlags::UPSERT)
            .map_err(|e| map_mdbx_err("writemap write_persisted_identity put", e))?;
        rw.commit()
            .map_err(|e| map_mdbx_err("writemap write_persisted_identity commit", e))?;
        let _ = self
            .env
            .db()
            .sync(true)
            .map_err(|e| map_mdbx_err("writemap write_persisted_identity sync", e))?;
        Ok(())
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap is_empty_finalized begin_ro_txn", e))?;
        for slot in StorageSlot::ALL {
            let stat = ro
                .table_stat(self.env.table_for(slot))
                .map_err(|e| map_mdbx_err("writemap is_empty_finalized table_stat", e))?;
            if stat.entries() > 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap reserved wire slot begin_ro_txn", e))?;
        for table_name in RESERVED_WIRE_SLOT_TABLE_NAMES {
            match ro.open_table(Some(table_name)) {
                Ok(tbl) => {
                    let stat = ro
                        .table_stat(&tbl)
                        .map_err(|e| map_mdbx_err("writemap reserved wire slot table_stat", e))?;
                    if stat.entries() > 0 {
                        return Ok(true);
                    }
                }
                Err(libmdbx::Error::NotFound) => continue,
                Err(e) => return Err(map_mdbx_err("writemap reserved wire slot open_table", e)),
            }
        }
        Ok(false)
    }

    fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
        let ro = self
            .env
            .db()
            .begin_ro_txn()
            .map_err(|e| map_mdbx_err("writemap read_persisted_slot_map begin_ro_txn", e))?;
        match ro.open_table(Some(IDENTITY_META_TABLE_NAME)) {
            Ok(tbl) => {
                let val: Option<Cow<'_, [u8]>> = ro
                    .get(&tbl, SLOT_MAP_META_KEY)
                    .map_err(|e| map_mdbx_err("writemap read_persisted_slot_map get", e))?;
                match val {
                    None => Ok(None),
                    Some(raw) => SlotMap::decode_exact(raw.as_ref()).map(Some).map_err(|e| {
                        StateError::InvalidOperation(format!(
                            "corrupt persisted state slot map in '{}': {e}",
                            self.dir_path.display()
                        ))
                    }),
                }
            }
            Err(libmdbx::Error::NotFound) => Ok(None),
            Err(e) => Err(map_mdbx_err(
                "writemap read_persisted_slot_map open_table",
                e,
            )),
        }
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        identity: &PersistedIdentity,
        slot_map: &SlotMap,
    ) -> Result<(), StateError> {
        self.env.ensure_not_bulk_poisoned()?;
        let encoded_id = identity.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state identity: {e}"))
        })?;
        let encoded_map = slot_map.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state slot map: {e}"))
        })?;
        let rw = self.env.db().begin_rw_txn().map_err(|e| {
            map_mdbx_err(
                "writemap write_persisted_identity_and_slot_map begin_rw_txn",
                e,
            )
        })?;
        let tbl = rw
            .create_table(Some(IDENTITY_META_TABLE_NAME), libmdbx::TableFlags::empty())
            .map_err(|e| {
                map_mdbx_err(
                    "writemap write_persisted_identity_and_slot_map create_table",
                    e,
                )
            })?;
        rw.put(&tbl, IDENTITY_META_KEY, &encoded_id, WriteFlags::UPSERT)
            .map_err(|e| {
                map_mdbx_err("writemap write_persisted_identity_and_slot_map put id", e)
            })?;
        rw.put(&tbl, SLOT_MAP_META_KEY, &encoded_map, WriteFlags::UPSERT)
            .map_err(|e| {
                map_mdbx_err("writemap write_persisted_identity_and_slot_map put map", e)
            })?;
        rw.commit().map_err(|e| {
            map_mdbx_err("writemap write_persisted_identity_and_slot_map commit", e)
        })?;
        let _ =
            self.env.db().sync(true).map_err(|e| {
                map_mdbx_err("writemap write_persisted_identity_and_slot_map sync", e)
            })?;
        Ok(())
    }
}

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

        let max_tables = options.max_tables.max(MIN_MDBX_MAX_TABLES);
        let max_readers = options.max_readers.max(RO_POOL_SHARDS as u32);
        let page_size = if dir_path.join("mdbx.dat").exists() {
            None
        } else {
            options.page_size.map(PageSize::Set)
        };

        let db_opts = DatabaseOptions {
            max_tables: Some(max_tables),
            max_readers: Some(max_readers),
            page_size,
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

        if let Some(dp_limit) = options.txn_dp_limit {
            env.set_txn_dp_limit(dp_limit)?;
        }

        if let Some(required_max_key_size) = options.min_max_key_size_bytes {
            let actual_max_key_size = env.max_key_size()?;
            if actual_max_key_size < required_max_key_size {
                let actual_page_size = env.page_size().unwrap_or(0);
                return Err(StateError::Backend(format!(
                    "mdbx environment '{}' has max_key_size={actual_max_key_size} B (page_size={actual_page_size} B), which is below required minimum {required_max_key_size} B; recreate the database with a larger page size",
                    dir_path.display()
                )));
            }
        }

        Ok(Self {
            env,
            dir_path,
            durability,
        })
    }

    /// Opens an existing `libmdbx 0.9` state database directory strictly read-only (`MDBX_RDONLY`)
    /// without creating directories, running write transactions, or stamping identity metadata.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StateError> {
        Self::open_read_only_with_options(path, MdbxOptions::default())
    }

    /// Opens an existing `libmdbx 0.9` state database directory strictly read-only with explicit
    /// table/reader limits.
    pub fn open_read_only_with_options(
        path: impl AsRef<Path>,
        options: MdbxOptions,
    ) -> Result<Self, StateError> {
        let dir_path = path.as_ref().to_path_buf();
        if !dir_path.join("mdbx.dat").is_file() {
            return Err(StateError::Backend(format!(
                "mdbx read-only open failed: '{}' does not contain mdbx.dat",
                dir_path.display()
            )));
        }

        let max_tables = options.max_tables.max(MIN_MDBX_MAX_TABLES);
        let max_readers = options.max_readers.max(RO_POOL_SHARDS as u32);
        let db_opts = DatabaseOptions {
            max_tables: Some(max_tables),
            max_readers: Some(max_readers),
            page_size: None,
            mode: Mode::ReadOnly,
            no_rdahead: true,
            no_meminit: true,
            liforeclaim: false,
            ..DatabaseOptions::default()
        };

        let env = Arc::new(MdbxEnvOwner::open_read_only(&dir_path, db_opts)?);
        if let Some(required_max_key_size) = options.min_max_key_size_bytes {
            let actual_max_key_size = env.max_key_size()?;
            if actual_max_key_size < required_max_key_size {
                let actual_page_size = env.page_size().unwrap_or(0);
                return Err(StateError::Backend(format!(
                    "mdbx environment '{}' has max_key_size={actual_max_key_size} B (page_size={actual_page_size} B), which is below required minimum {required_max_key_size} B; recreate the database with a larger page size",
                    dir_path.display()
                )));
            }
        }

        Ok(Self {
            env,
            dir_path,
            durability: DurabilityMode::Durable,
        })
    }

    /// Returns `true` iff this handle was opened strictly read-only (`MDBX_RDONLY`).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.env.is_read_only()
    }

    /// Exclusively imports a Spring v8 or Leap v6 snapshot directly into `path` using
    /// `MDBX_WRITEMAP` + `MDBX_SAFE_NOSYNC` + `MDBX_APPEND` (zero `malloc` shadow pages, zero
    /// `txn_dpl_search`, zero `pwrite` double-copy), then durably syncs (`db.sync(true)`) and
    /// closes the `WriteMap` environment so callers immediately reopen the finished `mdbx.dat`
    /// in normal safe `NoWriteMap` mode.
    ///
    /// **Precondition:** No other handle in this process may have `path` open while this method
    /// runs. Preserves full `PRR-058` crash safety: `META_SNAPSHOT_LOADING_KEY = "in_progress"` is
    /// durably synced before bulk writes begin, `MDBX_UTTERLY_NOSYNC` is never enabled, and the
    /// loading sentinel is atomically cleared alongside `META_CHECKPOINT_KEY` + `sync(true)`.
    /// Opens `path` exclusively for one-shot bulk snapshot import, loads `input`, fsyncs, and
    /// closes the environment cleanly using the built-in Spring [`crate::SnapshotSectionRegistry`].
    pub fn bulk_import_v8_snapshot_into_dir<'a>(
        path: impl AsRef<Path>,
        options: MdbxOptions,
        input: impl Into<SnapshotInput<'a>>,
        load_options: SnapshotLoadOptions,
    ) -> Result<SnapshotLoadSummary, StateError> {
        Self::bulk_import_v8_snapshot_into_dir_with_registry(
            path,
            options,
            input,
            load_options,
            crate::SnapshotSectionRegistry::spring(),
        )
    }

    /// Opens `path` exclusively for one-shot bulk snapshot import using the active profile's
    /// startup-fixed [`crate::SnapshotSectionRegistry`], loads `input`, fsyncs, and closes the
    /// environment cleanly.
    ///
    /// **Precondition:** No other handle in this process may have `path` open while this method
    /// runs. Preserves full `PRR-058` crash safety: `META_SNAPSHOT_LOADING_KEY = "in_progress"` is
    /// durably synced before bulk writes begin, `MDBX_UTTERLY_NOSYNC` is never enabled, and the
    /// loading sentinel is atomically cleared alongside `META_CHECKPOINT_KEY` + `sync(true)`.
    pub fn bulk_import_v8_snapshot_into_dir_with_registry<'a>(
        path: impl AsRef<Path>,
        options: MdbxOptions,
        input: impl Into<SnapshotInput<'a>>,
        load_options: SnapshotLoadOptions,
        snapshot_registry: Arc<crate::SnapshotSectionRegistry>,
    ) -> Result<SnapshotLoadSummary, StateError> {
        let dir_path = path.as_ref().to_path_buf();
        fs::create_dir_all(&dir_path).map_err(|e| {
            StateError::Backend(format!("create mdbx db dir '{}': {e}", dir_path.display()))
        })?;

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

        let max_tables = options.max_tables.max(MIN_MDBX_MAX_TABLES);
        let max_readers = options.max_readers.max(RO_POOL_SHARDS as u32);
        let page_size = if dir_path.join("mdbx.dat").exists() {
            None
        } else {
            options.page_size.map(PageSize::Set)
        };

        let db_opts = DatabaseOptions {
            max_tables: Some(max_tables),
            max_readers: Some(max_readers),
            page_size,
            mode: Mode::ReadWrite(ReadWriteOptions {
                sync_mode: SyncMode::SafeNoSync,
                min_size: Some(min_size),
                max_size: Some(max_size),
                growth_step: Some(growth_step),
                shrink_threshold: Some(0),
            }),
            no_rdahead: true,
            no_meminit: true,
            liforeclaim: false,
            ..DatabaseOptions::default()
        };

        let env = WriteMapBulkEnv::open(&dir_path, db_opts)?;
        if let Some(required_max_key_size) = options.min_max_key_size_bytes {
            let actual_max_key_size = env.max_key_size()?;
            if actual_max_key_size < required_max_key_size {
                let actual_page_size = env.page_size().unwrap_or(0);
                return Err(StateError::Backend(format!(
                    "mdbx environment '{}' has max_key_size={actual_max_key_size} B (page_size={actual_page_size} B), which is below required minimum {required_max_key_size} B",
                    dir_path.display()
                )));
            }
        }

        let backend = MdbxWriteMapBulkBackend { env, dir_path };
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        state.set_slot_map(snapshot_registry.slot_map().clone());
        state.activate_snapshot_registry(snapshot_registry)?;
        let result = state.load_from_v8_snapshot_with_options(input, load_options);
        // Drop `state` (and its `WriteMapBulkEnv`) before returning so the caller can immediately
        // reopen `mdbx.dat` in normal `NoWriteMap` + `NoMetaSync` mode, then trim retained glibc
        // per-thread sort arenas on Linux.
        drop(state);
        ffi_bridge::release_allocator_arenas();
        result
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

    /// Returns the active MDBX environment page size in bytes.
    pub fn page_size(&self) -> Result<u32, StateError> {
        self.env.page_size()
    }

    /// Returns the active MDBX environment on-disk geometry `(lower, current, upper, grow, page_size)`.
    pub fn geometry(&self) -> Result<MdbxGeometry, StateError> {
        let (lower, current, upper, grow) = self.env.env_geo_bytes()?;
        let page_size = self.env.page_size()?;
        Ok(MdbxGeometry {
            lower,
            current,
            upper,
            grow,
            page_size,
        })
    }

    /// Returns the runtime named-table ceiling (`MDBX_opt_max_db`) configured on this handle.
    pub fn max_tables_limit(&self) -> Result<u64, StateError> {
        self.env.get_max_tables()
    }

    /// Returns the MDBX environment's maximum key size in bytes for default tables.
    pub fn max_key_size(&self) -> Result<usize, StateError> {
        self.env.max_key_size()
    }

    /// Returns current sharded `RO` transaction pool (`reset`/`renew`) telemetry counters.
    #[must_use]
    pub fn ro_pool_stats(&self) -> MdbxRoPoolStats {
        self.env.ro_pool_stats()
    }

    #[cfg(test)]
    pub(crate) fn env_flags_raw(&self) -> Result<u32, StateError> {
        self.env.env_flags()
    }

    #[cfg(test)]
    pub(crate) fn txn_dp_limit_raw(&self) -> Result<u64, StateError> {
        self.env.get_txn_dp_limit()
    }

    #[cfg(test)]
    pub(crate) fn sync_bytes_raw(&self) -> Result<u64, StateError> {
        self.env.get_sync_bytes()
    }

    #[cfg(test)]
    pub(crate) fn sync_period_raw(&self) -> Result<u64, StateError> {
        self.env.get_sync_period()
    }

    #[cfg(test)]
    pub(crate) fn poison_bulk_restore_for_test(&self) {
        self.env.mark_bulk_restore_poisoned();
    }

    #[cfg(test)]
    pub(crate) fn env_geo_bytes_raw(&self) -> Result<(u64, u64, u64, u64), StateError> {
        self.env.env_geo_bytes()
    }
}

impl FinalizedBackend for MdbxBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "get open_table", |tbl| {
                    let val: Option<Cow<'_, [u8]>> =
                        txn.get(tbl, key).map_err(|e| map_mdbx_err("get", e))?;
                    Ok(val.map(Cow::into_owned))
                })?
                .flatten())
        })
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "get_with_bytes open_table", |tbl| {
                    let val: Option<Cow<'_, [u8]>> = txn
                        .get(tbl, key)
                        .map_err(|e| map_mdbx_err("get_with_bytes", e))?;
                    if let Some(bytes) = val {
                        f(bytes.as_ref());
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?
                .unwrap_or(false))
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
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "lower_bound_with_bytes open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .unwrap_or(false))
        })
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "upper_bound_with_bytes open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .unwrap_or(false))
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
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "prev_before_with_bytes open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .unwrap_or(false))
        })
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "prev_le_with_bytes open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .unwrap_or(false))
        })
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let _ =
                self.env
                    .with_ro_slot_table(txn, slot, "lower_bound_while open_table", |tbl| {
                        let mut cursor = txn
                            .cursor(tbl)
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
                    })?;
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
            let _ =
                self.env
                    .with_ro_slot_table(txn, slot, "upper_bound_while open_table", |tbl| {
                        let mut cursor = txn
                            .cursor(tbl)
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
                    })?;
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
            let _ =
                self.env
                    .with_ro_slot_table(txn, slot, "prev_before_while open_table", |tbl| {
                        let mut cursor = txn
                            .cursor(tbl)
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
                    })?;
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
            let _ = self
                .env
                .with_ro_slot_table(txn, slot, "prev_le_while open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?;
            Ok(())
        })
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "lower_bound open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .flatten())
        })
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "upper_bound open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                        Some((k, v)) if k.as_ref() > target => {
                            Ok(Some((k.into_owned(), v.into_owned())))
                        }
                        Some(_) => {
                            let next: Option<MdbxPair<'_>> = cursor
                                .next()
                                .map_err(|e| map_mdbx_err("upper_bound next", e))?;
                            Ok(next.map(|(k, v)| (k.into_owned(), v.into_owned())))
                        }
                        None => Ok(None),
                    }
                })?
                .flatten())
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
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "prev_before open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .flatten())
        })
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "prev_le open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?
                .flatten())
        })
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(txn, slot, "slot_len open_table", |tbl| {
                    let stat = txn
                        .table_stat(tbl)
                        .map_err(|e| map_mdbx_err("table_stat", e))?;
                    Ok(stat.entries() as u64)
                })?
                .unwrap_or(0))
        })
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.env.with_ro_txn(|txn| {
            let _ = self
                .env
                .with_ro_slot_table(txn, slot, "for_each open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?;
            Ok(())
        })
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.env.with_ro_txn(|txn| {
            Ok(self
                .env
                .with_ro_slot_table(
                    txn,
                    StorageSlot::SnapshotMeta,
                    "read_watermark open_table",
                    |meta_tbl| {
                        let v2_raw: Option<Cow<'_, [u8]>> = txn
                            .get(meta_tbl, META_CHECKPOINT_V2_KEY)
                            .map_err(|e| map_mdbx_err("read_watermark v2 get", e))?;
                        let v1_raw: Option<Cow<'_, [u8]>> = txn
                            .get(meta_tbl, META_CHECKPOINT_KEY)
                            .map_err(|e| map_mdbx_err("read_watermark v1 get", e))?;
                        decode_watermark_pair(v2_raw.as_deref(), v1_raw.as_deref())
                    },
                )?
                .unwrap_or_default())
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
            let watermark = self
                .env
                .with_ro_slot_table(
                    txn,
                    StorageSlot::SnapshotMeta,
                    "scan_prefix open meta_table",
                    |meta_tbl| {
                        let v2_raw: Option<Cow<'_, [u8]>> = txn
                            .get(meta_tbl, META_CHECKPOINT_V2_KEY)
                            .map_err(|e| map_mdbx_err("scan_prefix watermark v2 get", e))?;
                        let v1_raw: Option<Cow<'_, [u8]>> = txn
                            .get(meta_tbl, META_CHECKPOINT_KEY)
                            .map_err(|e| map_mdbx_err("scan_prefix watermark v1 get", e))?;
                        decode_watermark_pair(v2_raw.as_deref(), v1_raw.as_deref())
                    },
                )?
                .unwrap_or_default();

            if limit == 0 {
                return Ok(MvccScanPage {
                    watermark,
                    rows: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                });
            }

            let page = self
                .env
                .with_ro_slot_table(txn, slot, "scan_prefix open_table", |tbl| {
                    let mut cursor = txn
                        .cursor(tbl)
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
                })?;

            Ok(page.unwrap_or(MvccScanPage {
                watermark,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            }))
        })
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.env.ensure_writable("apply_batch")?;
        self.env.ensure_not_bulk_poisoned()?;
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
        self.env.ensure_writable("apply_batch_refs")?;
        self.env.ensure_not_bulk_poisoned()?;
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

    fn begin_bulk_load(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
        Ok(Box::new(self.env.begin_bulk_load()?))
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.env.ensure_writable("clear_all")?;
        self.env.ensure_not_bulk_poisoned()?;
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
        self.env.ensure_writable("sync")?;
        self.env.ensure_not_bulk_poisoned()?;
        let _ = self
            .env
            .db()
            .sync(true)
            .map_err(|e| map_mdbx_err("sync", e))?;
        Ok(())
    }

    fn sync_async(&self) -> Result<(), StateError> {
        self.env.ensure_writable("sync_async")?;
        self.env.ensure_not_bulk_poisoned()?;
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

    fn read_persisted_identity(&self) -> Result<Option<PersistedIdentity>, StateError> {
        self.env
            .with_ro_txn(|txn| match txn.open_table(Some(IDENTITY_META_TABLE_NAME)) {
                Ok(tbl) => {
                    let val: Option<Cow<'_, [u8]>> = txn
                        .get(&tbl, IDENTITY_META_KEY)
                        .map_err(|e| map_mdbx_err("read_persisted_identity get", e))?;
                    match val {
                        None => Ok(None),
                        Some(raw) => PersistedIdentity::decode_exact(raw.as_ref())
                            .map(Some)
                            .map_err(|e| {
                                StateError::InvalidOperation(format!(
                                    "corrupt persisted state identity in '{}': {e}",
                                    self.dir_path.display()
                                ))
                            }),
                    }
                }
                Err(libmdbx::Error::NotFound) => Ok(None),
                Err(e) => Err(map_mdbx_err("read_persisted_identity open_table", e)),
            })
    }

    fn write_persisted_identity(&self, identity: &PersistedIdentity) -> Result<(), StateError> {
        self.env.ensure_writable("write_persisted_identity")?;
        self.env.ensure_not_bulk_poisoned()?;
        let encoded = identity.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state identity: {e}"))
        })?;
        self.env.unpin_current_thread();
        let rw = self
            .env
            .db()
            .begin_rw_txn()
            .map_err(|e| map_mdbx_err("write_persisted_identity begin_rw_txn", e))?;
        let tbl = rw
            .create_table(Some(IDENTITY_META_TABLE_NAME), libmdbx::TableFlags::empty())
            .map_err(|e| map_mdbx_err("write_persisted_identity create_table", e))?;
        rw.put(&tbl, IDENTITY_META_KEY, &encoded, WriteFlags::UPSERT)
            .map_err(|e| map_mdbx_err("write_persisted_identity put", e))?;
        rw.commit()
            .map_err(|e| map_mdbx_err("write_persisted_identity commit", e))?;
        if self.durability != DurabilityMode::Durable {
            let _ = self
                .env
                .db()
                .sync(true)
                .map_err(|e| map_mdbx_err("write_persisted_identity sync", e))?;
        }
        Ok(())
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            for slot in StorageSlot::ALL {
                let entries = self.env.with_ro_slot_table(
                    txn,
                    slot,
                    "is_empty_finalized open_table",
                    |tbl| {
                        let stat = txn
                            .table_stat(tbl)
                            .map_err(|e| map_mdbx_err("is_empty_finalized table_stat", e))?;
                        Ok(stat.entries() as u64)
                    },
                )?;
                if entries.unwrap_or(0) > 0 {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        self.env.with_ro_txn(|txn| {
            for table_name in RESERVED_WIRE_SLOT_TABLE_NAMES {
                match txn.open_table(Some(table_name)) {
                    Ok(tbl) => {
                        let stat = txn
                            .table_stat(&tbl)
                            .map_err(|e| map_mdbx_err("reserved wire slot table_stat", e))?;
                        if stat.entries() > 0 {
                            return Ok(true);
                        }
                    }
                    Err(libmdbx::Error::NotFound) => continue,
                    Err(e) => return Err(map_mdbx_err("reserved wire slot open_table", e)),
                }
            }
            Ok(false)
        })
    }

    fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
        self.env
            .with_ro_txn(|txn| match txn.open_table(Some(IDENTITY_META_TABLE_NAME)) {
                Ok(tbl) => {
                    let val: Option<Cow<'_, [u8]>> = txn
                        .get(&tbl, SLOT_MAP_META_KEY)
                        .map_err(|e| map_mdbx_err("read_persisted_slot_map get", e))?;
                    match val {
                        None => Ok(None),
                        Some(raw) => SlotMap::decode_exact(raw.as_ref()).map(Some).map_err(|e| {
                            StateError::InvalidOperation(format!(
                                "corrupt persisted state slot map in '{}': {e}",
                                self.dir_path.display()
                            ))
                        }),
                    }
                }
                Err(libmdbx::Error::NotFound) => Ok(None),
                Err(e) => Err(map_mdbx_err("read_persisted_slot_map open_table", e)),
            })
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        identity: &PersistedIdentity,
        slot_map: &SlotMap,
    ) -> Result<(), StateError> {
        self.env
            .ensure_writable("write_persisted_identity_and_slot_map")?;
        self.env.ensure_not_bulk_poisoned()?;
        let encoded_id = identity.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state identity: {e}"))
        })?;
        let encoded_map = slot_map.encode().map_err(|e| {
            StateError::InvalidOperation(format!("invalid persisted state slot map: {e}"))
        })?;
        self.env.unpin_current_thread();
        let rw =
            self.env.db().begin_rw_txn().map_err(|e| {
                map_mdbx_err("write_persisted_identity_and_slot_map begin_rw_txn", e)
            })?;
        let tbl = rw
            .create_table(Some(IDENTITY_META_TABLE_NAME), libmdbx::TableFlags::empty())
            .map_err(|e| map_mdbx_err("write_persisted_identity_and_slot_map create_table", e))?;
        rw.put(&tbl, IDENTITY_META_KEY, &encoded_id, WriteFlags::UPSERT)
            .map_err(|e| map_mdbx_err("write_persisted_identity_and_slot_map put id", e))?;
        rw.put(&tbl, SLOT_MAP_META_KEY, &encoded_map, WriteFlags::UPSERT)
            .map_err(|e| map_mdbx_err("write_persisted_identity_and_slot_map put map", e))?;
        rw.commit()
            .map_err(|e| map_mdbx_err("write_persisted_identity_and_slot_map commit", e))?;
        if self.durability != DurabilityMode::Durable {
            let _ = self
                .env
                .db()
                .sync(true)
                .map_err(|e| map_mdbx_err("write_persisted_identity_and_slot_map sync", e))?;
        }
        Ok(())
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

    /// Databases created by earlier releases also hold two empty tables for storage slots 34
    /// and 35, which are now reserved. Their presence must not stop a node opening its state.
    #[test]
    fn chain_state_opens_a_database_that_still_holds_the_reserved_slot_tables() {
        use antelope_primitives::Checksum256;

        use crate::state::ChainState;
        use crate::store::{ReversibleLimits, StateStore};

        let tmp = TempDir::new().unwrap();
        {
            let mut state = ChainState::open_mdbx(
                tmp.path(),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            let mut blk = state.open_block_session().unwrap();
            blk.kv_store(10, 10, 100, 1, 1, b"before").unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
            state.commit_irreversible(1).unwrap();
        }
        {
            let db = libmdbx::Database::<libmdbx::NoWriteMap>::open_with_options(
                tmp.path(),
                DatabaseOptions {
                    max_tables: Some(64),
                    ..DatabaseOptions::default()
                },
            )
            .unwrap();
            let rw = db.begin_rw_txn().unwrap();
            for name in ["wire_kv", "wire_kv_index"] {
                rw.create_table(Some(name), libmdbx::TableFlags::empty())
                    .unwrap();
            }
            rw.commit().unwrap();
        }
        let mut reopened = ChainState::open_mdbx(
            tmp.path(),
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            reopened.kv_get(10, 10, 100, 1).unwrap().unwrap().value,
            b"before"
        );
        let mut blk = reopened.open_block_session().unwrap();
        blk.kv_store(10, 10, 100, 1, 2, b"after").unwrap();
        blk.commit_block(2, Checksum256::from([2u8; 32])).unwrap();
        reopened.commit_irreversible(2).unwrap();
        assert_eq!(
            reopened.kv_get(10, 10, 100, 2).unwrap().unwrap().value,
            b"after"
        );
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

    #[test]
    fn mdbx_default_1tb_geometry_custom_page_size_and_append_order_enforcement() {
        let default_opts = MdbxOptions::default();
        #[cfg(target_pointer_width = "64")]
        assert_eq!(default_opts.max_size_bytes, 1024 * 1024 * 1024 * 1024);
        #[cfg(not(target_pointer_width = "64"))]
        assert_eq!(default_opts.max_size_bytes, 1024 * 1024 * 1024);
        assert_eq!(default_opts.growth_step_bytes, 16 * 1024 * 1024);
        assert_eq!(default_opts.txn_dp_limit, None);

        // 1. Default 1 TiB geometry opens cleanly with zero RAM/disk overhead.
        let tmp_default = TempDir::new().unwrap();
        let db = MdbxBackend::open_or_create_with_options(
            tmp_default.path(),
            DurabilityMode::NoMetaSync,
            MdbxOptions {
                txn_dp_limit: Some(65_536),
                ..MdbxOptions::default()
            },
        )
        .unwrap();
        let (_lower, _cur, upper, _grow) = db.env_geo_bytes_raw().unwrap();
        #[cfg(target_pointer_width = "64")]
        assert_eq!(upper, 1024 * 1024 * 1024 * 1024);
        assert_eq!(db.txn_dp_limit_raw().unwrap(), 65_536);

        // 2. A custom creation page size and a minimum key-size floor are honoured on open.
        const PAGE_16K: usize = 16 * 1024;
        const KEY_FLOOR: usize = 3_084;
        let tmp_big = TempDir::new().unwrap();
        let big_opts = MdbxOptions {
            page_size: Some(PAGE_16K),
            min_max_key_size_bytes: Some(KEY_FLOOR),
            ..MdbxOptions::default()
        };
        let big_db = MdbxBackend::open_or_create_with_options(
            tmp_big.path(),
            DurabilityMode::NoMetaSync,
            big_opts,
        )
        .unwrap();
        assert_eq!(big_db.page_size().unwrap() as usize, PAGE_16K);
        assert!(big_db.max_key_size().unwrap() >= KEY_FLOOR);

        // 3. `MDBX_APPEND` genuinely enforces strictly ascending keys, zeroes
        //    `MDBX_opt_sync_bytes` / `MDBX_opt_sync_period` during bulk load, and restores
        //    exact flags, geometry, `txn_dp_limit`, and sync thresholds on Drop!
        let orig_flags = db.env_flags_raw().unwrap();
        let orig_grow = db.env_geo_bytes_raw().unwrap().3;
        let orig_sync_bytes = db.sync_bytes_raw().unwrap();
        let orig_sync_period = db.sync_period_raw().unwrap();
        {
            let mut bulk = db.begin_bulk_load().unwrap();
            assert_eq!(
                db.sync_bytes_raw().unwrap(),
                0,
                "MDBX_opt_sync_bytes must be zeroed during bulk load"
            );
            assert_eq!(
                db.sync_period_raw().unwrap(),
                0,
                "MDBX_opt_sync_period must be zeroed during bulk load"
            );
            bulk.append_sorted(StorageSlot::KeyValue, b"k_002", b"v2")
                .unwrap();
            let err = bulk
                .append_sorted(StorageSlot::KeyValue, b"k_001", b"v1")
                .expect_err("out-of-order key must fail under MDBX_APPEND");
            assert!(
                err.to_string().contains("non-strictly-ascending")
                    || err.to_string().contains("bulk append"),
                "unexpected error: {err}"
            );
            let dup_err = bulk
                .append_sorted(StorageSlot::KeyValue, b"k_002", b"v2_dup")
                .expect_err("equal key must fail under strict append_sorted");
            assert!(
                dup_err.to_string().contains("non-strictly-ascending"),
                "unexpected dup error: {dup_err}"
            );
            // Drop without finish() -> aborts txn and restores env flags/geometry/sync options.
        }
        assert_eq!(db.env_flags_raw().unwrap(), orig_flags);
        assert_eq!(db.txn_dp_limit_raw().unwrap(), 65_536);
        assert_eq!(db.env_geo_bytes_raw().unwrap().3, orig_grow);
        assert_eq!(db.sync_bytes_raw().unwrap(), orig_sync_bytes);
        assert_eq!(db.sync_period_raw().unwrap(), orig_sync_period);
        assert_eq!(db.slot_len(StorageSlot::KeyValue).unwrap(), 0);

        // 4. `WriteMapBulkEnv::begin_bulk_load` ALSO zeroes `MDBX_opt_sync_bytes` and
        //    `MDBX_opt_sync_period` during bulk load and restores them on Drop!
        let tmp_wm = TempDir::new().unwrap();
        let wm_opts = DatabaseOptions {
            max_tables: Some(DEFAULT_MAX_TABLES),
            max_readers: Some(DEFAULT_MAX_READERS),
            page_size: None,
            mode: Mode::ReadWrite(ReadWriteOptions {
                sync_mode: SyncMode::SafeNoSync,
                min_size: Some(DEFAULT_MIN_SIZE_BYTES as isize),
                max_size: Some(DEFAULT_MAX_SIZE_BYTES as isize),
                growth_step: Some(DEFAULT_GROWTH_STEP_BYTES as isize),
                shrink_threshold: Some(0),
            }),
            no_rdahead: true,
            no_meminit: true,
            liforeclaim: false,
            ..DatabaseOptions::default()
        };
        let wm_env = WriteMapBulkEnv::open(tmp_wm.path(), wm_opts).unwrap();
        let wm_orig_sync_bytes = wm_env.get_sync_bytes().unwrap();
        let wm_orig_sync_period = wm_env.get_sync_period().unwrap();
        {
            let mut wm_bulk = wm_env.begin_bulk_load().unwrap();
            assert_eq!(
                wm_env.get_sync_bytes().unwrap(),
                0,
                "WriteMapBulkEnv must zero MDBX_opt_sync_bytes during bulk load"
            );
            assert_eq!(
                wm_env.get_sync_period().unwrap(),
                0,
                "WriteMapBulkEnv must zero MDBX_opt_sync_period during bulk load"
            );
            wm_bulk
                .append_sorted(StorageSlot::KeyValue, b"a", b"1")
                .unwrap();
            // Drop without finish -> aborts txn & restores sync thresholds.
        }
        assert_eq!(wm_env.get_sync_bytes().unwrap(), wm_orig_sync_bytes);
        assert_eq!(wm_env.get_sync_period().unwrap(), wm_orig_sync_period);

        // 5. `DurabilityMode::Deferred` (`durability = "none"` / `MDBX_SAFE_NOSYNC` already set):
        //    `BulkEnvGuard::Drop` must preserve `MDBX_SAFE_NOSYNC` intact and restore
        //    `sync_bytes`, `sync_period`, `txn_dp_limit`, and `growth_step` cleanly!
        let tmp_def = TempDir::new().unwrap();
        let def_db = MdbxBackend::open_or_create(tmp_def.path(), DurabilityMode::Deferred).unwrap();
        let def_orig_flags = def_db.env_flags_raw().unwrap();
        let def_orig_grow = def_db.env_geo_bytes_raw().unwrap().3;
        let def_orig_dp = def_db.txn_dp_limit_raw().unwrap();
        let def_orig_sync_bytes = def_db.sync_bytes_raw().unwrap();
        let def_orig_sync_period = def_db.sync_period_raw().unwrap();
        {
            let mut bulk = def_db.begin_bulk_load().unwrap();
            assert_eq!(def_db.sync_bytes_raw().unwrap(), 0);
            assert_eq!(def_db.sync_period_raw().unwrap(), 0);
            bulk.append_sorted(StorageSlot::KeyValue, b"k1", b"v1")
                .unwrap();
            bulk.finish().unwrap();
        }
        assert_eq!(def_db.env_flags_raw().unwrap(), def_orig_flags);
        assert_eq!(def_db.env_geo_bytes_raw().unwrap().3, def_orig_grow);
        assert_eq!(def_db.txn_dp_limit_raw().unwrap(), def_orig_dp);
        assert_eq!(def_db.sync_bytes_raw().unwrap(), def_orig_sync_bytes);
        assert_eq!(def_db.sync_period_raw().unwrap(), def_orig_sync_period);
        assert_eq!(def_db.slot_len(StorageSlot::KeyValue).unwrap(), 1);

        // 6. Strict-ascending enforcement on MemBackend (DefaultBulkLoadWriter) and WriteMapBulkEnv
        //    for equal keys, AND bulk_restore_poisoned blocks subsequent commits/syncs!
        let mem = MemBackend::new();
        {
            let mut mb = mem.begin_bulk_load().unwrap();
            mb.append_sorted(StorageSlot::KeyValue, b"k1", b"v1")
                .unwrap();
            let err = mb
                .append_sorted(StorageSlot::KeyValue, b"k1", b"v1_dup")
                .expect_err("DefaultBulkLoadWriter must reject duplicate key in append_sorted");
            assert!(err.to_string().contains("non-strictly-ascending"));
            // `put_unsorted` still allows arbitrary overwrites on SnapshotMeta.
            mb.put_unsorted(StorageSlot::SnapshotMeta, b"m", b"1")
                .unwrap();
            mb.put_unsorted(StorageSlot::SnapshotMeta, b"m", b"2")
                .unwrap();
            mb.finish().unwrap();
        }
        {
            let mut wm_bulk = wm_env.begin_bulk_load().unwrap();
            wm_bulk
                .append_sorted(StorageSlot::KeyValue, b"a", b"1")
                .unwrap();
            let err = wm_bulk
                .append_sorted(StorageSlot::KeyValue, b"a", b"2")
                .expect_err("WriteMapBulkWriter must reject duplicate key in append_sorted");
            assert!(err.to_string().contains("non-strictly-ascending"));
        }

        // Poisoned `bulk_restore_poisoned` must fail closed on subsequent writes & syncs!
        def_db.poison_bulk_restore_for_test();
        let op = StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"k2".to_vec(),
            value: b"v2".to_vec(),
        };
        assert!(
            def_db
                .apply_batch(std::slice::from_ref(&op), Some(DurabilityMode::Durable))
                .expect_err("poisoned env must reject apply_batch")
                .to_string()
                .contains("poisoned")
        );
        assert!(
            def_db
                .apply_batch_refs(&[&op], Some(DurabilityMode::Durable))
                .expect_err("poisoned env must reject apply_batch_refs")
                .to_string()
                .contains("poisoned")
        );
        assert!(
            def_db
                .sync()
                .expect_err("poisoned env must reject sync")
                .to_string()
                .contains("poisoned")
        );
        assert!(
            def_db
                .sync_async()
                .expect_err("poisoned env must reject sync_async")
                .to_string()
                .contains("poisoned")
        );
        assert!(
            def_db
                .clear_all()
                .expect_err("poisoned env must reject clear_all")
                .to_string()
                .contains("poisoned")
        );
        assert!(
            def_db
                .begin_bulk_load()
                .err()
                .expect("poisoned env must reject begin_bulk_load")
                .to_string()
                .contains("poisoned")
        );
    }

    #[test]
    fn bench_mdbx_sorted_append_vs_unsorted_apply_batch() {
        use std::time::Instant;

        use crate::bulk_sort::SlotSorter;

        // 25,000 rows in debug builds (fast CI), 250,000 rows in `--release` builds for real
        // throughput & file-compaction comparison.
        let num_rows: usize = if cfg!(debug_assertions) {
            25_000
        } else {
            250_000
        };

        let mut rows: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(num_rows);
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        for i in 0..num_rows {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let mut k = [0u8; 32];
            k[0..8].copy_from_slice(&((rng >> 32) % 256).to_be_bytes());
            k[8..16].copy_from_slice(&rng.to_be_bytes());
            k[16..24].copy_from_slice(&(i as u64).to_be_bytes());
            k[24..32].copy_from_slice(&rng.rotate_left(17).to_be_bytes());
            let mut v = vec![(rng & 0xff) as u8; 128];
            v[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            rows.push((k, v));
        }

        let tmp = TempDir::new().unwrap();

        // Baseline: unsorted 32k-op `apply_batch(..., Deferred)` (previous loader strategy).
        let unsorted_dir = tmp.path().join("unsorted");
        let unsorted_db =
            MdbxBackend::open_or_create(&unsorted_dir, DurabilityMode::NoMetaSync).unwrap();
        let t_unsorted = Instant::now();
        let mut batch = Vec::with_capacity(32_768);
        for (k, v) in &rows {
            batch.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k.to_vec(),
                value: v.clone(),
            });
            if batch.len() >= 32_768 {
                unsorted_db
                    .apply_batch(&batch, Some(DurabilityMode::Deferred))
                    .unwrap();
                batch.clear();
            }
        }
        if !batch.is_empty() {
            unsorted_db
                .apply_batch(&batch, Some(DurabilityMode::Deferred))
                .unwrap();
        }
        unsorted_db.sync().unwrap();
        let unsorted_s = t_unsorted.elapsed().as_secs_f64();
        let unsorted_bytes = unsorted_db.disk_bytes();

        // New path: flat-arena parallel sort + chunked `MDBX_APPEND` bulk loader.
        let sorted_dir = tmp.path().join("sorted_append");
        let sort_tmp = tmp.path().join("sort_tmp");
        let sorted_db =
            MdbxBackend::open_or_create(&sorted_dir, DurabilityMode::NoMetaSync).unwrap();
        let t_sorted = Instant::now();
        let mut bulk = sorted_db.begin_bulk_load().unwrap();
        let mut sorter = SlotSorter::new(256 * 1024 * 1024, Some(sort_tmp));
        for (k, v) in &rows {
            sorter.push(k, v).unwrap();
        }
        sorter
            .drain_into(|k, v| bulk.append_sorted(StorageSlot::KeyValue, k, v))
            .unwrap();
        bulk.finish().unwrap();
        sorted_db.sync().unwrap();
        let sorted_s = t_sorted.elapsed().as_secs_f64();
        let sorted_bytes = sorted_db.disk_bytes();

        // Exclusive WriteMap + SafeNoSync + MDBX_APPEND bulk path.
        let wm_dir = tmp.path().join("writemap_append");
        let wm_sort_tmp = tmp.path().join("wm_sort_tmp");
        let t_wm = Instant::now();
        {
            fs::create_dir_all(&wm_dir).unwrap();
            let wm_opts = DatabaseOptions {
                max_tables: Some(DEFAULT_MAX_TABLES),
                max_readers: Some(DEFAULT_MAX_READERS),
                page_size: None,
                mode: Mode::ReadWrite(ReadWriteOptions {
                    sync_mode: SyncMode::SafeNoSync,
                    min_size: Some(DEFAULT_MIN_SIZE_BYTES as isize),
                    max_size: Some(DEFAULT_MAX_SIZE_BYTES as isize),
                    growth_step: Some(DEFAULT_GROWTH_STEP_BYTES as isize),
                    shrink_threshold: None,
                }),
                no_rdahead: true,
                no_meminit: true,
                liforeclaim: false,
                ..DatabaseOptions::default()
            };
            let wm_env = WriteMapBulkEnv::open(&wm_dir, wm_opts).unwrap();
            let wm_backend = MdbxWriteMapBulkBackend {
                env: wm_env,
                dir_path: wm_dir.clone(),
            };
            let mut bulk = wm_backend.begin_bulk_load().unwrap();
            let mut sorter = SlotSorter::new(256 * 1024 * 1024, Some(wm_sort_tmp));
            for (k, v) in &rows {
                sorter.push(k, v).unwrap();
            }
            sorter
                .drain_into(|k, v| bulk.append_sorted(StorageSlot::KeyValue, k, v))
                .unwrap();
            bulk.finish().unwrap();
            wm_backend.sync().unwrap();
        }
        let wm_s = t_wm.elapsed().as_secs_f64();
        let wm_reopened = MdbxBackend::open_or_create(&wm_dir, DurabilityMode::NoMetaSync).unwrap();
        let wm_bytes = wm_reopened.disk_bytes();

        assert_eq!(
            sorted_db.slot_len(StorageSlot::KeyValue).unwrap(),
            num_rows as u64
        );
        assert_eq!(
            wm_reopened.slot_len(StorageSlot::KeyValue).unwrap(),
            num_rows as u64
        );
        assert_eq!(
            unsorted_db.slot_len(StorageSlot::KeyValue).unwrap(),
            num_rows as u64
        );
        // Spot-check exact KV parity across all 3 paths.
        for idx in [0, num_rows / 3, num_rows / 2, num_rows - 1] {
            let (k, v) = &rows[idx];
            assert_eq!(
                sorted_db.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                Some(v.as_slice())
            );
            assert_eq!(
                wm_reopened
                    .get(StorageSlot::KeyValue, k)
                    .unwrap()
                    .as_deref(),
                Some(v.as_slice())
            );
            assert_eq!(
                unsorted_db
                    .get(StorageSlot::KeyValue, k)
                    .unwrap()
                    .as_deref(),
                Some(v.as_slice())
            );
        }

        eprintln!(
            "[MDBX bulk bench: {num_rows} random 160B KV rows] unsorted={:.3}s ({:.0} rows/s, {:.2} MiB) | NoWriteMap+APPEND={:.3}s ({:.0} rows/s, {:.2} MiB, {:.2}x) | WriteMap+APPEND={:.3}s ({:.0} rows/s, {:.2} MiB, {:.2}x)",
            unsorted_s,
            num_rows as f64 / unsorted_s.max(1e-6),
            unsorted_bytes as f64 / (1024.0 * 1024.0),
            sorted_s,
            num_rows as f64 / sorted_s.max(1e-6),
            sorted_bytes as f64 / (1024.0 * 1024.0),
            unsorted_s / sorted_s.max(1e-6),
            wm_s,
            num_rows as f64 / wm_s.max(1e-6),
            wm_bytes as f64 / (1024.0 * 1024.0),
            unsorted_s / wm_s.max(1e-6),
        );
    }
}
