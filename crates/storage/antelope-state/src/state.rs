//! Core 25-table Antelope state store ([`ChainState`]), 3-level nested RAII undo sessions
//! ([`StateUndoSession`], [`BlockSession`]), exact ordered overlay+backend queries, and full
//! typed accessors for all 25 Spring chainbase tables + non-chainbase `block_state`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::ops::{Bound, Deref, DerefMut};
use std::path::Path;

use antelope_primitives::Checksum256;
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, BlockStateDataV8, BlockSummaryRow,
    CodeRow, DynamicGlobalPropertyRow, GeneratedTransactionRow, GlobalPropertyRow,
    PermissionLinkRow, PermissionRow, PermissionUsageRow, ProtocolStateRow,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    TableIdRow, TransactionRow,
};
use hyperion_snapshot::{BinReader, BinWriter};

use crate::backend::{DurabilityMode, FinalizedBackend, MemBackend, RedbBackend, StorageWriteOp};
use crate::keys::{
    Float64Key, Float128Key, Key256, SINGLETON_KEY, decode_primary_row_key,
    encode_block_summary_key, encode_code_key, encode_gen_tx_sender_key,
    encode_idx_double_secondary_key, encode_idx_long_double_secondary_key,
    encode_idx64_secondary_key, encode_idx128_secondary_key, encode_idx256_secondary_key,
    encode_permission_key, encode_permission_link_key, encode_primary_row_key, encode_table_key,
    encode_tx_expiration_key, encode_u64_key,
};
use crate::mdbx_backend::{MdbxBackend, MdbxOptions};
use crate::ram::{
    RamDeltaList, SecondaryIndexKind, kv_remove_deltas, kv_store_deltas, kv_update_deltas,
    secondary_remove_deltas, secondary_store_deltas, secondary_update_deltas,
};
use crate::reversible::{
    BlockReverseOp, OverlayEntry, ReversibleBlock, ReversibleOverlay, SpilloverStats,
};
use crate::store::{
    BlockWriteSet, DeltaSink, KeyValuePair, ReversibleLimits, StateCommitmentHook, StateError,
    StateStore, TableMutation, UndoLevel, UndoSession,
};
use crate::tables::{ChainbaseTable, NUM_STORAGE_SLOTS, StorageSlot};

/// Key inside [`StorageSlot::SnapshotMeta`] storing the atomic finalized state checkpoint
/// (`u32 LE block_num || [u8; 32] block_id`).
///
/// Uses a distinct prefix (`ckpt:`) outside `trail:` / `unk:` so Spring v8 snapshot exports
/// ignore it completely while persistent MDBX/Redb restarts can verify atomic consistency
/// between `StorageSlot::BlockState` and all 25 chainbase tables.
pub const META_CHECKPOINT_KEY: &[u8] = b"ckpt:v1";

/// Atomic finalized state checkpoint committed in the same backend transaction as
/// `StorageSlot::BlockState` and all 25 chainbase tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedCheckpoint {
    /// Canonical block height of the finalized state stored in the backend.
    pub block_num: u32,
    /// Canonical 32-byte block ID corresponding to `block_num`.
    pub block_id: [u8; 32],
}

impl FinalizedCheckpoint {
    /// Encodes the checkpoint into a fixed 36-byte little-endian representation.
    #[must_use]
    pub fn encode(self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0..4].copy_from_slice(&self.block_num.to_le_bytes());
        out[4..36].copy_from_slice(&self.block_id);
        out
    }

    /// Decodes a fixed 36-byte little-endian checkpoint record.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 36 {
            return None;
        }
        let block_num = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let block_id: [u8; 32] = bytes[4..36].try_into().ok()?;
        Some(Self {
            block_num,
            block_id,
        })
    }
}

/// Decoded contract primary key-value row (`key_value_object`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractKvRecord {
    /// Contract code account.
    pub code: u64,
    /// Table scope.
    pub scope: u64,
    /// Table name.
    pub table: u64,
    /// Primary `u64` key.
    pub primary_key: u64,
    /// RAM payer account.
    pub payer: u64,
    /// Raw contract row value bytes.
    pub value: Vec<u8>,
}

/// Decoded contract secondary index row parameterized by secondary key type `K`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondaryIndexRecord<K> {
    /// Contract code account.
    pub code: u64,
    /// Table scope.
    pub scope: u64,
    /// Table name.
    pub table: u64,
    /// Primary `u64` key.
    pub primary_key: u64,
    /// RAM payer account.
    pub payer: u64,
    /// Secondary key value (exact raw IEEE-754 bits preserved for `Float64Key`/`Float128Key`).
    pub secondary_key: K,
}

/// Initial pre-allocated capacity for the reusable flat undo journal across transactions/blocks.
const INITIAL_UNDO_JOURNAL_CAP: usize = 256;

/// Initial pre-allocated capacity for the reusable per-block dirty-key buffer.
const INITIAL_DIRTY_ENTRIES_CAP: usize = 256;

/// Single uncommitted chainbase table diff carrying exact chronological first-modification
/// and removal sequence numbers matching Spring `chainbase::undo_index` `on_modify` /
/// `on_remove` `push_front` LIFO ordering (`undo_index.hpp:768, 852`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedTableDiff {
    /// Target chainbase table.
    pub table: ChainbaseTable,
    /// Canonical primary/domain key bytes.
    pub key: Vec<u8>,
    /// Pre-block serialized row bytes (`None` if created in this block).
    pub pre_value: Option<Vec<u8>>,
    /// Post-block serialized row bytes (`None` if deleted in this block).
    pub post_value: Option<Vec<u8>>,
    /// Monotonic block-local sequence number of the first modification to this key
    /// (descending `first_modify_seq` reproduces Spring `_old_values` LIFO order).
    pub first_modify_seq: Option<u64>,
    /// Monotonic block-local sequence number of the removal of this key
    /// (descending `remove_seq` reproduces Spring `_removed_values` LIFO order).
    pub remove_seq: Option<u64>,
}

/// Single flat undo journal record capturing the prior overlay entry before one mutation.
#[derive(Debug, Clone)]
struct UndoEntry {
    slot: StorageSlot,
    key: Vec<u8>,
    prev_overlay: Option<OverlayEntry>,
    prev_first_modify_seq: Option<u64>,
    prev_remove_seq: Option<u64>,
}

/// Watermark marking one nested undo session frame inside `undo_journal` and `dirty_entries`.
#[derive(Debug, Clone, Copy)]
struct UndoFrameMark {
    level: UndoLevel,
    journal_start: usize,
    dirty_start: usize,
}

/// Per-block unique dirty key entry recording the pre-block `live_overlay` entry and
/// chronological first-modification / removal sequence numbers.
#[derive(Debug, Clone)]
struct DirtyEntry {
    slot: StorageSlot,
    key: Vec<u8>,
    prev_at_start: Option<OverlayEntry>,
    first_modify_seq: Option<u64>,
    remove_seq: Option<u64>,
}

/// Complete 25-table Antelope state store combining:
/// - A finalized persistent or in-memory [`FinalizedBackend`] (`MemBackend` or `RedbBackend`),
/// - A live ordered in-RAM overlay for unfinalized blocks and active block execution,
/// - Allocation-free reusable flat 3-level nested undo journal (`Block` -> `ScheduledTx` -> `Transaction`), and
/// - A bounded-RAM [`ReversibleOverlay`] with checksummed disk WAL spillover.
pub struct ChainState<B: FinalizedBackend> {
    pub(crate) backend: B,
    pub(crate) live_overlay: [BTreeMap<Vec<u8>, OverlayEntry>; NUM_STORAGE_SLOTS],
    live_overlay_bytes: usize,
    peak_live_overlay_bytes: usize,
    undo_frames: Vec<UndoFrameMark>,
    undo_journal: Vec<UndoEntry>,
    dirty_entries: Vec<DirtyEntry>,
    dirty_index: [HashMap<Vec<u8>, usize>; NUM_STORAGE_SLOTS],
    dirty_slot_mask: u64,
    dirty_op_seq: u64,
    pub(crate) reversible: ReversibleOverlay,
    pub(crate) committed_lib: u32,
    lib_sync_interval: u32,
    lib_commits_since_sync: u32,
    capture_last_write_set: bool,
    last_write_set: Option<BlockWriteSet>,
}

#[inline]
fn overlay_kv_bytes(key: &[u8], entry: &OverlayEntry) -> usize {
    32usize
        .saturating_add(key.len())
        .saturating_add(entry.approx_bytes())
}

fn overlay_insert_tracked(
    live_overlay: &mut [BTreeMap<Vec<u8>, OverlayEntry>; NUM_STORAGE_SLOTS],
    live_overlay_bytes: &mut usize,
    peak_live_overlay_bytes: &mut usize,
    slot: StorageSlot,
    key: Vec<u8>,
    entry: OverlayEntry,
) -> Option<OverlayEntry> {
    let added = overlay_kv_bytes(&key, &entry);
    let map = &mut live_overlay[slot as usize];
    let prev = if let Some(existing) = map.get_mut(&key) {
        let removed = overlay_kv_bytes(&key, existing);
        *live_overlay_bytes = live_overlay_bytes
            .saturating_sub(removed)
            .saturating_add(added);
        Some(std::mem::replace(existing, entry))
    } else {
        *live_overlay_bytes = live_overlay_bytes.saturating_add(added);
        map.insert(key, entry);
        None
    };
    if *live_overlay_bytes > *peak_live_overlay_bytes {
        *peak_live_overlay_bytes = *live_overlay_bytes;
    }
    prev
}

fn overlay_remove_tracked(
    live_overlay: &mut [BTreeMap<Vec<u8>, OverlayEntry>; NUM_STORAGE_SLOTS],
    live_overlay_bytes: &mut usize,
    slot: StorageSlot,
    key: &[u8],
) -> Option<OverlayEntry> {
    let prev = live_overlay[slot as usize].remove(key);
    if let Some(ref old) = prev {
        *live_overlay_bytes = live_overlay_bytes.saturating_sub(overlay_kv_bytes(key, old));
    }
    prev
}

impl ChainState<MemBackend> {
    /// Creates an empty in-memory 25-table [`ChainState`].
    #[must_use]
    pub fn new_in_memory(limits: ReversibleLimits) -> Self {
        Self::with_backend(MemBackend::new(), limits)
    }
}

impl ChainState<RedbBackend> {
    /// Opens or creates a persistent `redb 5.0`-backed [`ChainState`] at `db_path`.
    pub fn open_redb(
        db_path: impl AsRef<Path>,
        durability: DurabilityMode,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = RedbBackend::open_or_create(db_path, durability)?;
        Ok(Self::with_backend(backend, limits))
    }

    /// Opens or creates a persistent `redb 5.0`-backed [`ChainState`] with explicit page cache size.
    pub fn open_redb_with_cache(
        db_path: impl AsRef<Path>,
        cache_bytes: usize,
        durability: DurabilityMode,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = RedbBackend::open_or_create_with_cache(db_path, cache_bytes, durability)?;
        Ok(Self::with_backend(backend, limits))
    }
}

impl ChainState<MdbxBackend> {
    /// Opens or creates a persistent `libmdbx 0.9`-backed [`ChainState`] directory at `db_dir`.
    pub fn open_mdbx(
        db_dir: impl AsRef<Path>,
        durability: DurabilityMode,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = MdbxBackend::open_or_create(db_dir, durability)?;
        Ok(Self::with_backend(backend, limits))
    }

    /// Opens or creates a persistent `libmdbx 0.9`-backed [`ChainState`] directory with explicit
    /// geometry and reader-slot limits.
    pub fn open_mdbx_with_options(
        db_dir: impl AsRef<Path>,
        durability: DurabilityMode,
        options: MdbxOptions,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = MdbxBackend::open_or_create_with_options(db_dir, durability, options)?;
        Ok(Self::with_backend(backend, limits))
    }
}

impl<B: FinalizedBackend> ChainState<B> {
    /// Wraps any [`FinalizedBackend`] with reversible overlay and flat reusable nested undo support.
    #[must_use]
    pub fn with_backend(backend: B, limits: ReversibleLimits) -> Self {
        Self {
            backend,
            live_overlay: std::array::from_fn(|_| BTreeMap::new()),
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            undo_frames: Vec::with_capacity(8),
            undo_journal: Vec::with_capacity(INITIAL_UNDO_JOURNAL_CAP),
            dirty_entries: Vec::with_capacity(INITIAL_DIRTY_ENTRIES_CAP),
            dirty_index: std::array::from_fn(|_| HashMap::new()),
            dirty_slot_mask: 0,
            dirty_op_seq: 0,
            reversible: ReversibleOverlay::new(limits),
            committed_lib: 0,
            lib_sync_interval: 1,
            lib_commits_since_sync: 0,
            capture_last_write_set: false,
            last_write_set: None,
        }
    }

    /// Configures the batched LIB commit and durable `fsync` cadence (in finalized blocks)
    /// when the backend is opened in `NoMetaSync` / `Deferred` mode.
    ///
    /// Default is `1` (commit and sync on every LIB advance). Setting e.g. `25` batches up to
    /// 25 finalized blocks into one deduplicated Copy-on-Write backend write transaction and
    /// coalesces expensive disk `FlushFileBuffers` / `fdatasync` calls to once every 25
    /// finalized blocks (plus explicit `sync_backend()` on graceful shutdown and snapshot export).
    pub fn set_lib_sync_interval(&mut self, interval: u32) {
        self.lib_sync_interval = interval.max(1);
    }

    /// Returns the configured periodic durable `fsync` interval for `commit_irreversible`.
    #[must_use]
    pub const fn lib_sync_interval(&self) -> u32 {
        self.lib_sync_interval
    }

    /// Forces an immediate durable filesystem sync on the underlying finalized backend.
    pub fn sync_backend(&self) -> Result<(), StateError> {
        self.backend.sync()
    }

    /// Returns a shared reference to the finalized backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns the highest block number persisted to the finalized backend.
    #[must_use]
    pub const fn committed_lib_block_num(&self) -> u32 {
        self.committed_lib
    }

    /// Sets the committed LIB watermark (used when bootstrapping from genesis or snapshots).
    pub fn set_committed_lib_block_num(&mut self, block_num: u32) {
        self.committed_lib = block_num;
    }

    /// Returns the number of committed-but-unfinalized reversible blocks tracked.
    #[must_use]
    pub fn reversible_block_count(&self) -> usize {
        self.reversible.total_blocks()
    }

    /// Returns the highest reversible block number tracked, if any.
    #[must_use]
    pub fn reversible_head_block_num(&self) -> Option<u32> {
        self.reversible.head_block_num()
    }

    /// Current resident RAM bytes held by unfinalized entries in `live_overlay`.
    #[must_use]
    pub const fn live_overlay_bytes(&self) -> usize {
        self.live_overlay_bytes
    }

    /// Peak resident RAM bytes observed in `live_overlay`.
    #[must_use]
    pub const fn peak_live_overlay_bytes(&self) -> usize {
        self.peak_live_overlay_bytes
    }

    /// Total resident RAM bytes held by unfinalized state (`reversible_ram_bytes + live_overlay_bytes`).
    #[must_use]
    pub fn total_unfinalized_ram_bytes(&self) -> usize {
        self.reversible
            .stats()
            .current_ram_bytes
            .saturating_add(self.live_overlay_bytes)
    }

    /// Returns the active WAL spillover file path once opened, if any.
    #[must_use]
    pub fn wal_path(&self) -> Option<&Path> {
        self.reversible.wal_path()
    }

    /// Returns current reversible overlay RAM (including `live_overlay_bytes`) and WAL spillover statistics.
    #[must_use]
    pub fn spillover_stats(&self) -> SpilloverStats {
        let mut stats = self.reversible.stats();
        stats.live_overlay_bytes = self.live_overlay_bytes;
        stats.peak_live_overlay_bytes = self.peak_live_overlay_bytes;
        stats
    }

    /// Current nesting depth of open undo sessions (`0` = outside any undo session).
    #[must_use]
    pub fn undo_depth(&self) -> usize {
        self.undo_frames.len()
    }

    /// Current number of active entries recorded in the flat undo journal.
    #[must_use]
    pub fn undo_journal_len(&self) -> usize {
        self.undo_journal.len()
    }

    /// Allocated capacity of the reusable flat undo journal buffer.
    #[must_use]
    pub fn undo_journal_capacity(&self) -> usize {
        self.undo_journal.capacity()
    }

    /// Enables or disables retaining the most recently committed [`BlockWriteSet`] so
    /// callers (such as Layer 4 SHiP delta reporters) can inspect per-block mutations
    /// without zero-cost fast-path overhead when disabled (`false` by default).
    pub fn set_capture_last_write_set(&mut self, enabled: bool) {
        self.capture_last_write_set = enabled;
        if !enabled {
            self.last_write_set = None;
        }
    }

    /// Takes the most recently committed [`BlockWriteSet`] captured when
    /// [`Self::set_capture_last_write_set`] is enabled.
    pub fn take_last_write_set(&mut self) -> Option<BlockWriteSet> {
        self.last_write_set.take()
    }

    /// Returns deterministic `(table, key, pre_block_value, post_block_value)` diffs for
    /// all currently dirty chainbase table keys in the active uncommitted block (before
    /// [`Self::commit_reversible_block_with_sink`]), skipping no-op mutations (`pre == post`).
    ///
    /// Zero overhead when not called; provides exact pre-block values for Spring SHiP
    /// `include_delta` filters and `present = false` deleted row serialization.
    #[allow(clippy::type_complexity)]
    pub fn uncommitted_table_diffs(
        &self,
    ) -> Result<Vec<(ChainbaseTable, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)>, StateError> {
        let mut diffs = Vec::with_capacity(self.dirty_entries.len());
        for entry in &self.dirty_entries {
            let Some(table) = entry.slot.as_chainbase_table() else {
                continue;
            };
            let pre_val = match &entry.prev_at_start {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, &entry.key)?,
            };
            let post_val = match self.live_overlay[entry.slot as usize].get(&entry.key) {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, &entry.key)?,
            };
            if pre_val == post_val {
                continue;
            }
            diffs.push((table, entry.key.clone(), pre_val, post_val));
        }
        diffs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(diffs)
    }

    /// Returns uncommitted chainbase table diffs enriched with exact block-local
    /// `first_modify_seq` and `remove_seq` sequence numbers so Layer 4 SHiP emission can
    /// reproduce Spring `chainbase::undo_index` LIFO ordering (`undo_index.hpp:768, 852`),
    /// skipping no-op mutations (`pre == post`).
    pub fn uncommitted_table_diffs_ordered(&self) -> Result<Vec<OrderedTableDiff>, StateError> {
        let mut diffs = Vec::with_capacity(self.dirty_entries.len());
        for entry in &self.dirty_entries {
            let Some(table) = entry.slot.as_chainbase_table() else {
                continue;
            };
            let pre_value = match &entry.prev_at_start {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, &entry.key)?,
            };
            let post_value = match self.live_overlay[entry.slot as usize].get(&entry.key) {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, &entry.key)?,
            };
            if pre_value == post_value {
                continue;
            }
            diffs.push(OrderedTableDiff {
                table,
                key: entry.key.clone(),
                pre_value,
                post_value,
                first_modify_seq: entry.first_modify_seq,
                remove_seq: entry.remove_seq,
            });
        }
        diffs.sort_unstable_by(|a, b| a.table.cmp(&b.table).then_with(|| a.key.cmp(&b.key)));
        Ok(diffs)
    }

    /// Returns the [`UndoLevel`] of the innermost active undo session, if any.
    #[must_use]
    pub fn active_undo_level(&self) -> Option<UndoLevel> {
        self.undo_frames.last().map(|f| f.level)
    }

    /// Opens a block execution handle that starts an outer [`UndoLevel::Block`] session
    /// and rolls back automatically on drop unless [`BlockSession::commit_block`] is called.
    pub fn open_block_session(&mut self) -> Result<BlockSession<'_, B>, StateError> {
        if !self.undo_frames.is_empty() {
            return Err(StateError::InvalidOperation(format!(
                "cannot open BlockSession while {} undo session(s) are already open",
                self.undo_frames.len()
            )));
        }
        self.start_session(UndoLevel::Block);
        Ok(BlockSession {
            state: self,
            finished: false,
        })
    }

    /// Pushes a new nested undo session watermark (`Block`, `ScheduledTx`, or `Transaction`)
    /// onto the flat reusable undo journal with zero heap allocation in the common case.
    pub fn start_session(&mut self, level: UndoLevel) -> usize {
        self.undo_frames.push(UndoFrameMark {
            level,
            journal_start: self.undo_journal.len(),
            dirty_start: self.dirty_entries.len(),
        });
        self.undo_frames.len()
    }

    /// Squashes the top undo session into its parent session (or uncommitted block staging at depth 1)
    /// in `O(1)` time without moving records or freeing journal capacity.
    pub fn squash_session(&mut self) -> Result<(), StateError> {
        let Some(_mark) = self.undo_frames.pop() else {
            return Err(StateError::NoActiveUndoSession);
        };
        if self.undo_frames.is_empty() {
            // Outermost block session squashed into uncommitted block staging; clear journal
            // while retaining its backing heap capacity for the next block.
            self.undo_journal.clear();
        }
        Ok(())
    }

    /// Rolls back all mutations recorded in the top undo session in exact reverse order,
    /// retaining backing journal and dirty-buffer capacity for subsequent sessions.
    pub fn undo_session(&mut self) -> Result<(), StateError> {
        let Some(mark) = self.undo_frames.pop() else {
            return Err(StateError::NoActiveUndoSession);
        };
        for rec in self.undo_journal.drain(mark.journal_start..).rev() {
            if let Some(&dirty_idx) = self.dirty_index[rec.slot as usize].get(&rec.key)
                && dirty_idx < mark.dirty_start
            {
                let d = &mut self.dirty_entries[dirty_idx];
                d.first_modify_seq = rec.prev_first_modify_seq;
                d.remove_seq = rec.prev_remove_seq;
            }
            match rec.prev_overlay {
                Some(prev) => {
                    overlay_insert_tracked(
                        &mut self.live_overlay,
                        &mut self.live_overlay_bytes,
                        &mut self.peak_live_overlay_bytes,
                        rec.slot,
                        rec.key,
                        prev,
                    );
                }
                None => {
                    overlay_remove_tracked(
                        &mut self.live_overlay,
                        &mut self.live_overlay_bytes,
                        rec.slot,
                        &rec.key,
                    );
                }
            }
        }
        for dirty in self.dirty_entries.drain(mark.dirty_start..) {
            let slot_idx = dirty.slot as usize;
            let idx_map = &mut self.dirty_index[slot_idx];
            idx_map.remove(&dirty.key);
            if idx_map.is_empty() {
                self.dirty_slot_mask &= !(1u64 << slot_idx);
            }
        }
        if self.undo_frames.is_empty() {
            self.prune_clean_dirty_entries();
        }
        Ok(())
    }

    fn prune_clean_dirty_entries(&mut self) {
        if self.dirty_entries.is_empty() {
            return;
        }
        let mut write_idx = 0usize;
        for read_idx in 0..self.dirty_entries.len() {
            let is_dirty = {
                let entry = &self.dirty_entries[read_idx];
                self.live_overlay[entry.slot as usize].get(&entry.key)
                    != entry.prev_at_start.as_ref()
            };
            if is_dirty {
                if write_idx != read_idx {
                    self.dirty_entries.swap(write_idx, read_idx);
                    let moved = &self.dirty_entries[write_idx];
                    self.dirty_index[moved.slot as usize].insert(moved.key.clone(), write_idx);
                }
                write_idx += 1;
            } else {
                let removed = &self.dirty_entries[read_idx];
                let slot_idx = removed.slot as usize;
                let idx_map = &mut self.dirty_index[slot_idx];
                idx_map.remove(&removed.key);
                if idx_map.is_empty() {
                    self.dirty_slot_mask &= !(1u64 << slot_idx);
                }
            }
        }
        self.dirty_entries.truncate(write_idx);
    }

    fn clear_dirty_tracking(&mut self) {
        let mut mask = self.dirty_slot_mask;
        while mask != 0 {
            let slot_idx = mask.trailing_zeros() as usize;
            self.dirty_index[slot_idx].clear();
            mask &= mask - 1;
        }
        self.dirty_slot_mask = 0;
        self.dirty_entries.clear();
        self.dirty_op_seq = 0;
    }

    /// Promotes all uncommitted squashed mutations from the current block into
    /// [`ReversibleOverlay`], returning the deterministic [`BlockWriteSet`].
    pub fn commit_reversible_block(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
    ) -> Result<BlockWriteSet, StateError> {
        self.commit_reversible_block_with_sink(block_num, block_id, None)
    }

    /// Promotes all uncommitted squashed mutations into [`ReversibleOverlay`] and
    /// optionally emits the resulting [`BlockWriteSet`] to a [`DeltaSink`].
    ///
    /// Strictly atomic: if pushing to [`ReversibleOverlay`] fails (e.g.
    /// [`StateError::ReversibleLimitExceeded`] or WAL I/O error), all uncommitted
    /// mutations from this block are rolled back cleanly from `live_overlay`.
    pub fn commit_reversible_block_with_sink(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        sink: Option<&mut dyn DeltaSink>,
    ) -> Result<BlockWriteSet, StateError> {
        self.commit_block_inner(block_num, block_id, sink, false)
    }

    fn commit_block_inner(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        sink: Option<&mut dyn DeltaSink>,
        from_open_block_session: bool,
    ) -> Result<BlockWriteSet, StateError> {
        if from_open_block_session {
            if self.undo_frames.len() != 1 {
                return Err(StateError::InvalidOperation(format!(
                    "commit_block requires undo depth 1, found {}",
                    self.undo_frames.len()
                )));
            }
        } else if !self.undo_frames.is_empty() {
            return Err(StateError::InvalidOperation(format!(
                "cannot commit reversible block {block_num} with {} open undo session(s)",
                self.undo_frames.len()
            )));
        }

        // Order unique dirty entries deterministically by `(slot, key)` without mutating
        // `dirty_entries`, `dirty_index`, `undo_frames`, or `live_overlay` before push succeeds.
        let dirty_len = self.dirty_entries.len();
        let mut order: Vec<usize> = (0..dirty_len).collect();
        order.sort_unstable_by(|&a, &b| {
            let ea = &self.dirty_entries[a];
            let eb = &self.dirty_entries[b];
            ea.slot.cmp(&eb.slot).then_with(|| ea.key.cmp(&eb.key))
        });

        let mut forward_ops = Vec::with_capacity(dirty_len);
        let mut reverse_ops = Vec::with_capacity(dirty_len);
        let mut mutations = Vec::with_capacity(dirty_len);
        let mut committed_indices = Vec::with_capacity(dirty_len);

        for idx in order {
            let entry = &self.dirty_entries[idx];
            let slot = entry.slot;
            let cur_opt = self.live_overlay[slot as usize].get(&entry.key);
            if cur_opt == entry.prev_at_start.as_ref() {
                continue;
            }
            let Some(cur_entry) = cur_opt else {
                continue;
            };
            committed_indices.push(idx);

            match &cur_entry.value {
                Some(val) => {
                    forward_ops.push(StorageWriteOp::Put {
                        slot,
                        key: entry.key.clone(),
                        value: val.clone(),
                    });
                    if let Some(table) = slot.as_chainbase_table() {
                        mutations.push(TableMutation::Upsert {
                            table,
                            key: entry.key.clone(),
                            value: val.clone(),
                        });
                    }
                }
                None => {
                    forward_ops.push(StorageWriteOp::Delete {
                        slot,
                        key: entry.key.clone(),
                    });
                    if let Some(table) = slot.as_chainbase_table() {
                        mutations.push(TableMutation::Delete {
                            table,
                            key: entry.key.clone(),
                        });
                    }
                }
            }

            reverse_ops.push(BlockReverseOp {
                slot,
                key: entry.key.clone(),
                prev_entry: entry.prev_at_start.clone(),
            });
        }

        let rev_block = ReversibleBlock::new(block_num, block_id, forward_ops, reverse_ops);
        if let Err(err) = self
            .reversible
            .push_block_with_overlay_bytes(rev_block, self.live_overlay_bytes)
        {
            if !from_open_block_session {
                // Revert all uncommitted mutations back to pre-block `live_overlay` state.
                for DirtyEntry {
                    slot,
                    key,
                    prev_at_start,
                    ..
                } in self.dirty_entries.drain(..)
                {
                    match prev_at_start {
                        Some(prev) => {
                            overlay_insert_tracked(
                                &mut self.live_overlay,
                                &mut self.live_overlay_bytes,
                                &mut self.peak_live_overlay_bytes,
                                slot,
                                key,
                                prev,
                            );
                        }
                        None => {
                            overlay_remove_tracked(
                                &mut self.live_overlay,
                                &mut self.live_overlay_bytes,
                                slot,
                                &key,
                            );
                        }
                    }
                }
                self.clear_dirty_tracking();
                self.undo_journal.clear();
            }
            // When called from `BlockSession`, `undo_frames` (depth 1) remains intact so
            // `BlockSession::drop` atomically rolls back every mutation in reverse order!
            return Err(err);
        }

        // Point of no return for reversible state: stamp `modified_at_block` & finalize session.
        for idx in committed_indices {
            let entry = &self.dirty_entries[idx];
            if let Some(cur_entry) = self.live_overlay[entry.slot as usize].get_mut(&entry.key) {
                cur_entry.modified_at_block = Some(block_num);
            }
        }
        if from_open_block_session {
            let _ = self.undo_frames.pop();
        }
        self.clear_dirty_tracking();
        self.undo_journal.clear();

        let write_set = BlockWriteSet {
            block_num,
            block_id,
            mutations,
        };
        if let Some(delta_sink) = sink
            && let Err(err) = delta_sink.on_block_deltas(&write_set)
        {
            let _ = self.pop_reversible_block();
            return Err(err);
        }
        if self.capture_last_write_set {
            self.last_write_set = Some(write_set.clone());
        }
        Ok(write_set)
    }

    /// Pops and reverts the head reversible block (for Savanna / DPoS fork switches),
    /// returning `(popped_block_num, popped_block_id)` or `None` if no reversible blocks exist.
    pub fn pop_reversible_block(&mut self) -> Result<Option<(u32, Checksum256)>, StateError> {
        if !self.undo_frames.is_empty() || !self.dirty_entries.is_empty() {
            return Err(StateError::InvalidOperation(
                "cannot pop reversible block while uncommitted mutations or undo sessions are active"
                    .to_owned(),
            ));
        }
        let Some(blk) = self.reversible.pop_head_block()? else {
            return Ok(None);
        };
        for rec in blk.reverse_ops.into_iter().rev() {
            match rec.prev_entry {
                None => {
                    overlay_remove_tracked(
                        &mut self.live_overlay,
                        &mut self.live_overlay_bytes,
                        rec.slot,
                        &rec.key,
                    );
                }
                Some(prev) => {
                    // If `prev` belonged to an already-finalized block (<= committed_lib),
                    // `backend` already holds that exact state, so remove from live overlay.
                    if prev
                        .modified_at_block
                        .is_some_and(|bn| bn <= self.committed_lib)
                    {
                        overlay_remove_tracked(
                            &mut self.live_overlay,
                            &mut self.live_overlay_bytes,
                            rec.slot,
                            &rec.key,
                        );
                    } else {
                        overlay_insert_tracked(
                            &mut self.live_overlay,
                            &mut self.live_overlay_bytes,
                            &mut self.peak_live_overlay_bytes,
                            rec.slot,
                            rec.key,
                            prev,
                        );
                    }
                }
            }
        }
        Ok(Some((blk.block_num, blk.block_id)))
    }

    /// Persists finalized blocks through `lib_block_num` into the finalized backend, optionally
    /// deferring any periodic synchronous disk `fsync` barrier when `allow_periodic_sync == false`
    /// (for example during an active local block-production round so a periodic flush never stalls
    /// a 200 ms production deadline; the deferred sync fires on the next non-deferred LIB commit).
    pub fn commit_irreversible_with_sync(
        &mut self,
        lib_block_num: u32,
        allow_periodic_sync: bool,
    ) -> Result<(), StateError> {
        self.commit_irreversible_inner(lib_block_num, None, allow_periodic_sync)?;
        Ok(())
    }

    /// Finalizes all reversible blocks with `block_num <= lib_block_num` into the persistent
    /// backend, compacts the live overlay, and invokes `hook` for each finalized block.
    ///
    /// Strictly atomic, crash-durable, and retryable:
    /// 1. Peeks hot + WAL reversible blocks without draining.
    /// 2. Invokes `StateCommitmentHook` **strictly BEFORE** mutating the durable backend,
    ///    so a hook failure leaves the backend completely untouched (allowing either clean
    ///    retry or `pop_reversible_block()` with zero leaked backend writes).
    /// 3. Deduplicates repeated `(slot, key)` mutations across batched finalized blocks and
    ///    commits to `backend.apply_batch` with explicit `Some(DurabilityMode::Durable)` once
    ///    every `lib_sync_interval` finalized blocks (default `1` = every LIB commit).
    /// 4. Prunes reversible/WAL metadata (resetting WAL before popping metadata), then
    ///    compacts `live_overlay` and advances `committed_lib`.
    pub fn commit_irreversible_with_hook(
        &mut self,
        lib_block_num: u32,
        hook: Option<&mut dyn StateCommitmentHook>,
    ) -> Result<Vec<Option<Checksum256>>, StateError> {
        self.commit_irreversible_inner(lib_block_num, hook, true)
    }

    fn commit_irreversible_inner(
        &mut self,
        lib_block_num: u32,
        hook: Option<&mut dyn StateCommitmentHook>,
        allow_periodic_sync: bool,
    ) -> Result<Vec<Option<Checksum256>>, StateError> {
        let (blocks, spilled_count, hot_count) =
            self.reversible.peek_finalized_up_to(lib_block_num)?;
        if blocks.is_empty() {
            if lib_block_num > self.committed_lib {
                self.committed_lib = lib_block_num;
            }
            return Ok(Vec::new());
        }

        // Step 1: Run optional commitment hook across all newly finalized blocks STRICTLY BEFORE
        // touching the durable backend, so a hook failure never pollutes persistent storage.
        let mut commitments = Vec::with_capacity(blocks.len());
        if let Some(h) = hook {
            for blk in &blocks {
                let mutations =
                    blk.forward_ops
                        .iter()
                        .filter_map(|op| match op {
                            StorageWriteOp::Put { slot, key, value } => slot
                                .as_chainbase_table()
                                .map(|table| TableMutation::Upsert {
                                    table,
                                    key: key.clone(),
                                    value: value.clone(),
                                }),
                            StorageWriteOp::Delete { slot, key } => {
                                slot.as_chainbase_table()
                                    .map(|table| TableMutation::Delete {
                                        table,
                                        key: key.clone(),
                                    })
                            }
                        })
                        .collect();
                let ws = BlockWriteSet {
                    block_num: blk.block_num,
                    block_id: blk.block_id,
                    mutations,
                };
                commitments.push(h.on_irreversible_write_set(&ws)?);
            }
        }

        // Step 2: Atomic finalized backend commit. Deduplicate repeated `(slot, key)` mutations
        // across multi-block batches (keeping the final write per key in ascending block order)
        // so singletons (`BlockState`, `DynamicGlobalProperty`, `ResourceLimitsState`, `ckpt:v1`)
        // are written once per batch. Force an explicit `DurabilityMode::Durable` barrier every
        // `lib_sync_interval` finalized blocks (default 1 = every LIB commit) unless the caller
        // deferred periodic sync during an active local block production round.
        let combined_ops: Vec<StorageWriteOp> = if blocks.len() == 1 {
            blocks[0].forward_ops.clone()
        } else {
            let mut latest: BTreeMap<(StorageSlot, &[u8]), &StorageWriteOp> = BTreeMap::new();
            for blk in &blocks {
                for op in &blk.forward_ops {
                    let (slot, key) = match op {
                        StorageWriteOp::Put { slot, key, .. }
                        | StorageWriteOp::Delete { slot, key } => (*slot, key.as_slice()),
                    };
                    latest.insert((slot, key), op);
                }
            }
            latest.into_values().cloned().collect()
        };
        let finalized_blocks = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
        let next_since_sync = self.lib_commits_since_sync.saturating_add(finalized_blocks);
        let force_durable = if self.lib_sync_interval <= 1 {
            true
        } else {
            allow_periodic_sync && next_since_sync >= self.lib_sync_interval
        };
        let durability_override = force_durable.then_some(DurabilityMode::Durable);
        if combined_ops.is_empty() {
            if force_durable && self.lib_commits_since_sync > 0 {
                self.backend.sync()?;
            }
        } else {
            self.backend
                .apply_batch(&combined_ops, durability_override)?;
        }
        if force_durable {
            self.lib_commits_since_sync = 0;
        } else {
            self.lib_commits_since_sync = next_since_sync;
        }

        // Step 3: Prune reversible/WAL metadata (resets WAL before popping metadata), then
        // compact `live_overlay` and advance `committed_lib`.
        self.reversible
            .commit_finalized_counts(spilled_count, hot_count)?;
        for blk in &blocks {
            for op in &blk.forward_ops {
                let (slot, key) = match op {
                    StorageWriteOp::Put { slot, key, .. }
                    | StorageWriteOp::Delete { slot, key } => (*slot, key),
                };
                if self.live_overlay[slot as usize]
                    .get(key)
                    .is_some_and(|entry| entry.modified_at_block == Some(blk.block_num))
                {
                    overlay_remove_tracked(
                        &mut self.live_overlay,
                        &mut self.live_overlay_bytes,
                        slot,
                        key,
                    );
                }
            }
            if blk.block_num > self.committed_lib {
                self.committed_lib = blk.block_num;
            }
        }
        if lib_block_num > self.committed_lib {
            self.committed_lib = lib_block_num;
        }
        Ok(commitments)
    }

    // ========================================================================
    // Low-level slot primitives (overlay + backend exact ordered merge)
    // ========================================================================

    /// Reads `(slot, key)` checking `live_overlay` first, then finalized `backend`.
    pub fn get_slot(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(entry) = self.live_overlay[slot as usize].get(key) {
            return Ok(entry.value.clone());
        }
        self.backend.get(slot, key)
    }

    /// Inserts or updates `(slot, key) -> value` in `live_overlay`, recording undo metadata.
    pub fn put_slot(
        &mut self,
        slot: StorageSlot,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        let new_entry = OverlayEntry {
            value: Some(value),
            modified_at_block: None,
        };
        let prev = overlay_insert_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_bytes,
            &mut self.peak_live_overlay_bytes,
            slot,
            key.clone(),
            new_entry,
        );
        self.record_mutation(slot, key, prev, false);
        Ok(())
    }

    /// Deletes `(slot, key)` if present across `(live_overlay ∪ backend)`, returning `true`
    /// if an entry existed before deletion.
    pub fn delete_slot(&mut self, slot: StorageSlot, key: &[u8]) -> Result<bool, StateError> {
        let existed = self.get_slot(slot, key)?.is_some();
        if !existed {
            return Ok(false);
        }
        let tombstone = OverlayEntry {
            value: None,
            modified_at_block: None,
        };
        let key_vec = key.to_vec();
        let prev = overlay_insert_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_bytes,
            &mut self.peak_live_overlay_bytes,
            slot,
            key_vec.clone(),
            tombstone,
        );
        self.record_mutation(slot, key_vec, prev, true);
        Ok(true)
    }

    fn record_mutation(
        &mut self,
        slot: StorageSlot,
        key: Vec<u8>,
        prev: Option<OverlayEntry>,
        is_delete: bool,
    ) {
        self.dirty_op_seq = self.dirty_op_seq.wrapping_add(1);
        let seq = self.dirty_op_seq;
        let slot_idx = slot as usize;

        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key.as_slice()) {
            let entry = &mut self.dirty_entries[entry_idx];
            let prev_first_modify_seq = entry.first_modify_seq;
            let prev_remove_seq = entry.remove_seq;
            if is_delete {
                entry.remove_seq = Some(seq);
            } else {
                if entry.first_modify_seq.is_none() {
                    entry.first_modify_seq = Some(seq);
                }
                entry.remove_seq = None;
            }
            if !self.undo_frames.is_empty() {
                self.undo_journal.push(UndoEntry {
                    slot,
                    key,
                    prev_overlay: prev,
                    prev_first_modify_seq,
                    prev_remove_seq,
                });
            }
            return;
        }

        let entry_idx = self.dirty_entries.len();
        self.dirty_index[slot_idx].insert(key.clone(), entry_idx);
        self.dirty_slot_mask |= 1u64 << slot_idx;
        let (first_modify_seq, remove_seq) = if is_delete {
            (None, Some(seq))
        } else {
            (Some(seq), None)
        };
        if self.undo_frames.is_empty() {
            self.dirty_entries.push(DirtyEntry {
                slot,
                key,
                prev_at_start: prev,
                first_modify_seq,
                remove_seq,
            });
        } else {
            self.dirty_entries.push(DirtyEntry {
                slot,
                key: key.clone(),
                prev_at_start: prev.clone(),
                first_modify_seq,
                remove_seq,
            });
            self.undo_journal.push(UndoEntry {
                slot,
                key,
                prev_overlay: prev,
                prev_first_modify_seq: None,
                prev_remove_seq: None,
            });
        }
    }

    /// First live `(key, value)` with `key >= target` across `(live_overlay ∪ backend)`.
    pub fn lower_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        let ov_live = ov_map
            .range::<[u8], _>((Bound::Included(target), Bound::Unbounded))
            .find_map(|(k, e)| e.value.as_ref().map(|v| (k.clone(), v.clone())));

        let mut be_entry = self.backend.lower_bound(slot, target)?;
        loop {
            match (&ov_live, be_entry) {
                (Some((ok, ov)), Some((bk, bv))) => {
                    if ok.as_slice() <= bk.as_slice() {
                        return Ok(Some((ok.clone(), ov.clone())));
                    }
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.upper_bound(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (Some(ov), None) => return Ok(Some(ov.clone())),
                (None, Some((bk, bv))) => {
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.upper_bound(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (None, None) => return Ok(None),
            }
        }
    }

    /// First live `(key, value)` with `key > target` across `(live_overlay ∪ backend)`.
    pub fn upper_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        let ov_live = ov_map
            .range::<[u8], _>((Bound::Excluded(target), Bound::Unbounded))
            .find_map(|(k, e)| e.value.as_ref().map(|v| (k.clone(), v.clone())));

        let mut be_entry = self.backend.upper_bound(slot, target)?;
        loop {
            match (&ov_live, be_entry) {
                (Some((ok, ov)), Some((bk, bv))) => {
                    if ok.as_slice() <= bk.as_slice() {
                        return Ok(Some((ok.clone(), ov.clone())));
                    }
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.upper_bound(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (Some(ov), None) => return Ok(Some(ov.clone())),
                (None, Some((bk, bv))) => {
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.upper_bound(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (None, None) => return Ok(None),
            }
        }
    }

    /// Largest live `(key, value)` with `key < target` across `(live_overlay ∪ backend)`.
    pub fn prev_before_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        let ov_live = ov_map
            .range::<[u8], _>((Bound::Unbounded, Bound::Excluded(target)))
            .rev()
            .find_map(|(k, e)| e.value.as_ref().map(|v| (k.clone(), v.clone())));

        let mut be_entry = self.backend.prev_before(slot, target)?;
        loop {
            match (&ov_live, be_entry) {
                (Some((ok, ov)), Some((bk, bv))) => {
                    if ok.as_slice() >= bk.as_slice() {
                        return Ok(Some((ok.clone(), ov.clone())));
                    }
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.prev_before(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (Some(ov), None) => return Ok(Some(ov.clone())),
                (None, Some((bk, bv))) => {
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.prev_before(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (None, None) => return Ok(None),
            }
        }
    }

    /// Largest live `(key, value)` with `key <= target` across `(live_overlay ∪ backend)`.
    pub fn prev_le_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        let ov_live = ov_map
            .range::<[u8], _>((Bound::Unbounded, Bound::Included(target)))
            .rev()
            .find_map(|(k, e)| e.value.as_ref().map(|v| (k.clone(), v.clone())));

        let mut be_entry = self.backend.prev_le(slot, target)?;
        loop {
            match (&ov_live, be_entry) {
                (Some((ok, ov)), Some((bk, bv))) => {
                    if ok.as_slice() >= bk.as_slice() {
                        return Ok(Some((ok.clone(), ov.clone())));
                    }
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.prev_before(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (Some(ov), None) => return Ok(Some(ov.clone())),
                (None, Some((bk, bv))) => {
                    if ov_map.get(&bk).is_some_and(|e| e.value.is_none()) {
                        be_entry = self.backend.prev_before(slot, &bk)?;
                        continue;
                    }
                    return Ok(Some((bk, bv)));
                }
                (None, None) => return Ok(None),
            }
        }
    }

    /// Streams every live `(key, value)` pair in `slot` in ascending key order across
    /// `(live_overlay ∪ backend)` with `O(1)` extra RAM.
    pub fn for_each_merged_in_slot(
        &self,
        slot: StorageSlot,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        let mut ov_iter = self.live_overlay[slot as usize].iter().peekable();
        self.backend.for_each_in_slot(slot, &mut |bk, bv| {
            while let Some((ok, _)) = ov_iter.peek() {
                match ok.as_slice().cmp(bk) {
                    Ordering::Less => {
                        let (ok, oentry) = ov_iter.next().expect("peeked");
                        if let Some(ov_val) = oentry.value.as_deref() {
                            f(ok.as_slice(), ov_val)?;
                        }
                    }
                    Ordering::Equal => {
                        let (ok, oentry) = ov_iter.next().expect("peeked");
                        if let Some(ov_val) = oentry.value.as_deref() {
                            f(ok.as_slice(), ov_val)?;
                        }
                        return Ok(());
                    }
                    Ordering::Greater => break,
                }
            }
            f(bk, bv)
        })?;
        for (ok, oentry) in ov_iter {
            if let Some(ov_val) = oentry.value.as_deref() {
                f(ok.as_slice(), ov_val)?;
            }
        }
        Ok(())
    }

    /// Resets both finalized backend and in-memory reversible state completely.
    pub fn clear_all_state(&mut self) -> Result<(), StateError> {
        self.backend.clear_all()?;
        for map in &mut self.live_overlay {
            map.clear();
        }
        self.live_overlay_bytes = 0;
        self.peak_live_overlay_bytes = 0;
        self.undo_frames.clear();
        self.undo_journal.clear();
        self.clear_dirty_tracking();
        self.reversible.clear()?;
        self.committed_lib = 0;
        self.lib_commits_since_sync = 0;
        self.last_write_set = None;
        Ok(())
    }

    // ========================================================================
    // Typed 25-Table API (controller, auth, resource, & block_state tables)
    // ========================================================================

    /// Reads `account_object` by account `name`.
    pub fn get_account(&self, name: u64) -> Result<Option<AccountRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::Account, &encode_u64_key(name))?,
            AccountRow::decode,
        )
    }

    /// Upserts an `account_object`.
    pub fn put_account(&mut self, row: &AccountRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::Account,
            encode_u64_key(row.name).to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads `account_metadata_object` by account `name`.
    pub fn get_account_metadata(
        &self,
        name: u64,
    ) -> Result<Option<AccountMetadataRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::AccountMetadata, &encode_u64_key(name))?,
            AccountMetadataRow::decode,
        )
    }

    /// Upserts an `account_metadata_object`.
    pub fn put_account_metadata(&mut self, row: &AccountMetadataRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::AccountMetadata,
            encode_u64_key(row.name).to_vec(),
            w.into_bytes(),
        )
    }

    /// Increments `account_metadata_object::recv_sequence` and returns the new sequence number.
    pub fn next_recv_sequence(&mut self, account: u64) -> Result<u64, StateError> {
        let mut meta = self
            .get_account_metadata(account)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::AccountMetadata,
            })?;
        meta.recv_sequence = meta.recv_sequence.wrapping_add(1);
        self.put_account_metadata(&meta)?;
        Ok(meta.recv_sequence)
    }

    /// Increments `account_metadata_object::auth_sequence` and returns the new sequence number.
    pub fn next_auth_sequence(&mut self, account: u64) -> Result<u64, StateError> {
        let mut meta = self
            .get_account_metadata(account)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::AccountMetadata,
            })?;
        meta.auth_sequence = meta.auth_sequence.wrapping_add(1);
        self.put_account_metadata(&meta)?;
        Ok(meta.auth_sequence)
    }

    /// Reads `account_ram_correction_object` by account `name`.
    pub fn get_account_ram_correction(
        &self,
        name: u64,
    ) -> Result<Option<AccountRamCorrectionRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::AccountRamCorrection, &encode_u64_key(name))?,
            AccountRamCorrectionRow::decode,
        )
    }

    /// Upserts an `account_ram_correction_object`.
    pub fn put_account_ram_correction(
        &mut self,
        row: &AccountRamCorrectionRow,
    ) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::AccountRamCorrection,
            encode_u64_key(row.name).to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads the singleton `global_property_object`.
    pub fn get_global_property(&self) -> Result<Option<GlobalPropertyRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::GlobalProperty, &SINGLETON_KEY)?,
            GlobalPropertyRow::decode,
        )
    }

    /// Writes the singleton `global_property_object`.
    pub fn put_global_property(&mut self, row: &GlobalPropertyRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::GlobalProperty,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads the singleton `protocol_state_object`.
    pub fn get_protocol_state(&self) -> Result<Option<ProtocolStateRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::ProtocolState, &SINGLETON_KEY)?,
            ProtocolStateRow::decode,
        )
    }

    /// Writes the singleton `protocol_state_object`.
    pub fn put_protocol_state(&mut self, row: &ProtocolStateRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::ProtocolState,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    /// Checks whether a protocol feature digest is currently activated in `protocol_state_object`.
    pub fn is_protocol_feature_activated(&self, digest: &[u8; 32]) -> Result<bool, StateError> {
        Ok(self.get_protocol_state()?.is_some_and(|ps| {
            ps.activated_protocol_features
                .iter()
                .any(|f| &f.feature_digest == digest)
        }))
    }

    /// Reads the singleton `dynamic_global_property_object`.
    pub fn get_dynamic_global_property(
        &self,
    ) -> Result<Option<DynamicGlobalPropertyRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::DynamicGlobalProperty, &SINGLETON_KEY)?,
            DynamicGlobalPropertyRow::decode,
        )
    }

    /// Writes the singleton `dynamic_global_property_object`.
    pub fn put_dynamic_global_property(
        &mut self,
        row: &DynamicGlobalPropertyRow,
    ) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::DynamicGlobalProperty,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    /// Increments `dynamic_global_property_object::global_action_sequence` and returns the new value.
    pub fn next_global_action_sequence(&mut self) -> Result<u64, StateError> {
        let mut dgp = self.get_dynamic_global_property()?.unwrap_or_default();
        dgp.global_action_sequence = dgp.global_action_sequence.wrapping_add(1);
        self.put_dynamic_global_property(&dgp)?;
        Ok(dgp.global_action_sequence)
    }

    /// Reads `block_summary_object` for `slot = block_num & 0xffff`.
    pub fn get_block_summary(&self, slot: u16) -> Result<Option<BlockSummaryRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::BlockSummary, &encode_block_summary_key(slot))?,
            BlockSummaryRow::decode,
        )
    }

    /// Writes `block_summary_object` for `slot = block_num & 0xffff`.
    pub fn put_block_summary(
        &mut self,
        slot: u16,
        row: &BlockSummaryRow,
    ) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::BlockSummary,
            encode_block_summary_key(slot).to_vec(),
            w.into_bytes(),
        )
    }

    /// Records `block_id` into TaPoS ring slot `(block_num & 0xffff)`.
    pub fn record_block_summary(
        &mut self,
        block_num: u32,
        block_id: [u8; 32],
    ) -> Result<(), StateError> {
        self.put_block_summary((block_num & 0xffff) as u16, &BlockSummaryRow { block_id })
    }

    /// Reads `transaction_object` (dedup table) by `trx_id`.
    pub fn get_transaction(&self, trx_id: &[u8; 32]) -> Result<Option<TransactionRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::Transaction, trx_id)?,
            TransactionRow::decode,
        )
    }

    /// Inserts a `transaction_object` and maintains `TransactionByExpiration`.
    pub fn put_transaction(&mut self, row: &TransactionRow) -> Result<(), StateError> {
        if let Some(old) = self.get_transaction(&row.trx_id)? {
            self.delete_slot(
                StorageSlot::TransactionByExpiration,
                &encode_tx_expiration_key(old.expiration, &old.trx_id),
            )?;
        }
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::Transaction,
            row.trx_id.to_vec(),
            w.into_bytes(),
        )?;
        self.put_slot(
            StorageSlot::TransactionByExpiration,
            encode_tx_expiration_key(row.expiration, &row.trx_id).to_vec(),
            Vec::new(),
        )
    }

    /// Removes a `transaction_object` by `trx_id` and cleans its expiration index.
    pub fn delete_transaction(&mut self, trx_id: &[u8; 32]) -> Result<bool, StateError> {
        let Some(old) = self.get_transaction(trx_id)? else {
            return Ok(false);
        };
        self.delete_slot(
            StorageSlot::TransactionByExpiration,
            &encode_tx_expiration_key(old.expiration, &old.trx_id),
        )?;
        self.delete_slot(StorageSlot::Transaction, trx_id)
    }

    /// Removes all expired `transaction_object` entries satisfying Spring's exact rule
    /// `now_us > (expiration as i64) * 1_000_000` (`controller.cpp:4738`), returning the
    /// number of pruned rows.
    pub fn clear_expired_transactions(&mut self, now_us: i64) -> Result<u32, StateError> {
        let mut removed = 0u32;
        let mut cursor = [0u8; 36];
        while let Some((key, _)) =
            self.lower_bound_slot(StorageSlot::TransactionByExpiration, &cursor)?
        {
            if key.len() != 36 {
                return Err(StateError::InvalidOperation(
                    "corrupt TransactionByExpiration key length".to_owned(),
                ));
            }
            let exp_sec = u32::from_be_bytes(key[0..4].try_into().expect("4 bytes"));
            let exp_us = i64::from(exp_sec) * 1_000_000;
            if now_us <= exp_us {
                break;
            }
            let trx_id: [u8; 32] = key[4..36].try_into().expect("32 bytes");
            self.delete_slot(StorageSlot::TransactionByExpiration, &key)?;
            self.delete_slot(StorageSlot::Transaction, &trx_id)?;
            removed += 1;
            cursor.copy_from_slice(&key);
        }
        Ok(removed)
    }

    /// Reads `generated_transaction_object` by `trx_id`.
    pub fn get_generated_transaction(
        &self,
        trx_id: &[u8; 32],
    ) -> Result<Option<GeneratedTransactionRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::GeneratedTransaction, trx_id)?,
            GeneratedTransactionRow::decode,
        )
    }

    /// Reads `generated_transaction_object` by `(sender, sender_id)`.
    pub fn get_generated_transaction_by_sender_id(
        &self,
        sender: u64,
        sender_id: u128,
    ) -> Result<Option<GeneratedTransactionRow>, StateError> {
        let Some(trx_id_bytes) = self.get_slot(
            StorageSlot::GeneratedTransactionBySenderId,
            &encode_gen_tx_sender_key(sender, sender_id),
        )?
        else {
            return Ok(None);
        };
        let trx_id: [u8; 32] = trx_id_bytes.try_into().map_err(|_| {
            StateError::InvalidOperation("corrupt GeneratedTransactionBySenderId value".to_owned())
        })?;
        self.get_generated_transaction(&trx_id)
    }

    /// Upserts a `generated_transaction_object` and maintains `(sender, sender_id)` index.
    pub fn put_generated_transaction(
        &mut self,
        row: &GeneratedTransactionRow,
    ) -> Result<(), StateError> {
        if let Some(old) = self.get_generated_transaction(&row.trx_id)? {
            self.delete_slot(
                StorageSlot::GeneratedTransactionBySenderId,
                &encode_gen_tx_sender_key(old.sender, old.sender_id),
            )?;
        }
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::GeneratedTransaction,
            row.trx_id.to_vec(),
            w.into_bytes(),
        )?;
        self.put_slot(
            StorageSlot::GeneratedTransactionBySenderId,
            encode_gen_tx_sender_key(row.sender, row.sender_id).to_vec(),
            row.trx_id.to_vec(),
        )
    }

    /// Deletes a `generated_transaction_object` by `trx_id`.
    pub fn delete_generated_transaction(&mut self, trx_id: &[u8; 32]) -> Result<bool, StateError> {
        let Some(old) = self.get_generated_transaction(trx_id)? else {
            return Ok(false);
        };
        self.delete_slot(
            StorageSlot::GeneratedTransactionBySenderId,
            &encode_gen_tx_sender_key(old.sender, old.sender_id),
        )?;
        self.delete_slot(StorageSlot::GeneratedTransaction, trx_id)
    }

    /// Reads `code_object` by `(code_hash, vm_type, vm_version)`.
    pub fn get_code(
        &self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<Option<CodeRow>, StateError> {
        decode_opt(
            self.get_slot(
                StorageSlot::Code,
                &encode_code_key(code_hash, vm_type, vm_version),
            )?,
            CodeRow::decode,
        )
    }

    /// Upserts a `code_object`.
    pub fn put_code(&mut self, row: &CodeRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::Code,
            encode_code_key(&row.code_hash, row.vm_type, row.vm_version).to_vec(),
            w.into_bytes(),
        )
    }

    /// Deletes a `code_object` by `(code_hash, vm_type, vm_version)`.
    pub fn delete_code(
        &mut self,
        code_hash: &[u8; 32],
        vm_type: u8,
        vm_version: u8,
    ) -> Result<bool, StateError> {
        self.delete_slot(
            StorageSlot::Code,
            &encode_code_key(code_hash, vm_type, vm_version),
        )
    }

    /// Returns `true` if `permission_object` `(owner, name)` exists, regardless of key variants
    /// (supports core `K1`/`R1`/`WebAuthn` as well as Alcor fork `EM`/`ED` keys).
    pub fn has_permission(&self, owner: u64, name: u64) -> Result<bool, StateError> {
        let key = encode_permission_key(owner, name);
        Ok(self.get_slot(StorageSlot::Permission, &key)?.is_some())
    }

    /// Reads raw `fc::raw` `permission_object` bytes for `(owner, name)` with `last_used`
    /// (bytes `32..40`) synchronized from `permission_usage_object`. Supports all core and
    /// fork (`EM`/`ED`) authority key types.
    pub fn get_permission_raw(&self, owner: u64, name: u64) -> Result<Option<Vec<u8>>, StateError> {
        let key = encode_permission_key(owner, name);
        let Some(mut raw) = self.get_slot(StorageSlot::Permission, &key)? else {
            return Ok(None);
        };
        if raw.len() < 40 {
            return Err(StateError::InvalidOperation(
                "corrupt permission_object payload (< 40 bytes)".to_owned(),
            ));
        }
        if let Some(usage) = self.get_permission_usage(owner, name)? {
            raw[32..40].copy_from_slice(&usage.last_used.to_le_bytes());
        }
        Ok(Some(raw))
    }

    /// Upserts raw `fc::raw` `permission_object` bytes (supporting core + `EM`/`ED` keys)
    /// and synchronizes its paired `permission_usage_object`.
    pub fn put_permission_raw(
        &mut self,
        owner: u64,
        name: u64,
        last_used: i64,
        mut raw: Vec<u8>,
    ) -> Result<(), StateError> {
        if raw.len() < 40 {
            return Err(StateError::InvalidOperation(
                "corrupt permission_object payload (< 40 bytes)".to_owned(),
            ));
        }
        raw[32..40].copy_from_slice(&last_used.to_le_bytes());
        let key = encode_permission_key(owner, name);
        self.put_slot(StorageSlot::Permission, key.to_vec(), raw)?;
        self.put_permission_usage(owner, name, last_used)
    }

    /// Reads `permission_object` by `(owner, name)`, merging current `last_used` from
    /// `permission_usage_object`.
    pub fn get_permission(
        &self,
        owner: u64,
        name: u64,
    ) -> Result<Option<PermissionRow>, StateError> {
        let key = encode_permission_key(owner, name);
        let Some(mut perm) = decode_opt(
            self.get_slot(StorageSlot::Permission, &key)?,
            PermissionRow::decode,
        )?
        else {
            return Ok(None);
        };
        if let Some(usage) = self.get_permission_usage(owner, name)? {
            perm.last_used = usage.last_used;
        }
        Ok(Some(perm))
    }

    /// Upserts a `permission_object` and synchronizes its paired `permission_usage_object`.
    pub fn put_permission(&mut self, row: &PermissionRow) -> Result<(), StateError> {
        let key = encode_permission_key(row.owner, row.name);
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(StorageSlot::Permission, key.to_vec(), w.into_bytes())?;
        self.put_permission_usage(row.owner, row.name, row.last_used)
    }

    /// Deletes a `permission_object` and its paired `permission_usage_object`.
    pub fn delete_permission(&mut self, owner: u64, name: u64) -> Result<bool, StateError> {
        let key = encode_permission_key(owner, name);
        let _ = self.delete_slot(StorageSlot::PermissionUsage, &key)?;
        self.delete_slot(StorageSlot::Permission, &key)
    }

    /// Reads `permission_usage_object` (`last_used` microseconds) by `(owner, name)`.
    pub fn get_permission_usage(
        &self,
        owner: u64,
        name: u64,
    ) -> Result<Option<PermissionUsageRow>, StateError> {
        let Some(bytes) = self.get_slot(
            StorageSlot::PermissionUsage,
            &encode_permission_key(owner, name),
        )?
        else {
            return Ok(None);
        };
        let arr: [u8; 8] = bytes.try_into().map_err(|_| {
            StateError::InvalidOperation("corrupt permission_usage_object bytes".to_owned())
        })?;
        Ok(Some(PermissionUsageRow {
            last_used: i64::from_le_bytes(arr),
        }))
    }

    /// Updates `permission_usage_object::last_used` for `(owner, name)`.
    pub fn put_permission_usage(
        &mut self,
        owner: u64,
        name: u64,
        last_used: i64,
    ) -> Result<(), StateError> {
        self.put_slot(
            StorageSlot::PermissionUsage,
            encode_permission_key(owner, name).to_vec(),
            last_used.to_le_bytes().to_vec(),
        )
    }

    /// Reads `permission_link_object` by `(account, code, message_type)`.
    pub fn get_permission_link(
        &self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<Option<PermissionLinkRow>, StateError> {
        decode_opt(
            self.get_slot(
                StorageSlot::PermissionLink,
                &encode_permission_link_key(account, code, message_type),
            )?,
            PermissionLinkRow::decode,
        )
    }

    /// Upserts a `permission_link_object`.
    pub fn put_permission_link(&mut self, row: &PermissionLinkRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::PermissionLink,
            encode_permission_link_key(row.account, row.code, row.message_type).to_vec(),
            w.into_bytes(),
        )
    }

    /// Deletes a `permission_link_object`.
    pub fn delete_permission_link(
        &mut self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<bool, StateError> {
        self.delete_slot(
            StorageSlot::PermissionLink,
            &encode_permission_link_key(account, code, message_type),
        )
    }

    /// Reads `resource_limits_object` by `owner`.
    pub fn get_resource_limits(&self, owner: u64) -> Result<Option<ResourceLimitsRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::ResourceLimits, &encode_u64_key(owner))?,
            ResourceLimitsRow::decode,
        )
    }

    /// Upserts a `resource_limits_object`.
    pub fn put_resource_limits(&mut self, row: &ResourceLimitsRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::ResourceLimits,
            encode_u64_key(row.owner).to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads `resource_usage_object` by `owner`.
    pub fn get_resource_usage(&self, owner: u64) -> Result<Option<ResourceUsageRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::ResourceUsage, &encode_u64_key(owner))?,
            ResourceUsageRow::decode,
        )
    }

    /// Upserts a `resource_usage_object`.
    pub fn put_resource_usage(&mut self, row: &ResourceUsageRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::ResourceUsage,
            encode_u64_key(row.owner).to_vec(),
            w.into_bytes(),
        )
    }

    /// Applies a signed RAM delta directly to `resource_usage_object::ram_usage` and
    /// `resource_limits_state_object::total_ram_bytes`, returning the account's updated `ram_usage`.
    pub fn add_account_ram_usage(&mut self, owner: u64, delta: i64) -> Result<u64, StateError> {
        let mut usage = self
            .get_resource_usage(owner)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::ResourceUsage,
            })?;
        let new_usage = apply_signed_u64_delta(usage.ram_usage, delta)?;
        usage.ram_usage = new_usage;
        self.put_resource_usage(&usage)?;

        if let Some(mut rls) = self.get_resource_limits_state()? {
            rls.total_ram_bytes = apply_signed_u64_delta(rls.total_ram_bytes, delta)?;
            self.put_resource_limits_state(&rls)?;
        }
        Ok(new_usage)
    }

    /// Reads the singleton `resource_limits_state_object`.
    pub fn get_resource_limits_state(&self) -> Result<Option<ResourceLimitsStateRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::ResourceLimitsState, &SINGLETON_KEY)?,
            ResourceLimitsStateRow::decode,
        )
    }

    /// Writes the singleton `resource_limits_state_object`.
    pub fn put_resource_limits_state(
        &mut self,
        row: &ResourceLimitsStateRow,
    ) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::ResourceLimitsState,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads the singleton `resource_limits_config_object`.
    pub fn get_resource_limits_config(
        &self,
    ) -> Result<Option<ResourceLimitsConfigRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::ResourceLimitsConfig, &SINGLETON_KEY)?,
            ResourceLimitsConfigRow::decode,
        )
    }

    /// Writes the singleton `resource_limits_config_object`.
    pub fn put_resource_limits_config(
        &mut self,
        row: &ResourceLimitsConfigRow,
    ) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::ResourceLimitsConfig,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    /// Reads local non-consensus `database_header_object` bytes.
    pub fn get_database_header(&self) -> Result<Option<Vec<u8>>, StateError> {
        self.get_slot(StorageSlot::DatabaseHeader, &SINGLETON_KEY)
    }

    /// Writes local non-consensus `database_header_object` bytes.
    pub fn put_database_header(&mut self, bytes: Vec<u8>) -> Result<(), StateError> {
        self.put_slot(StorageSlot::DatabaseHeader, SINGLETON_KEY.to_vec(), bytes)
    }

    /// Reads non-chainbase v8 `eosio::chain::block_state` (`BlockStateDataV8`).
    pub fn get_block_state(&self) -> Result<Option<BlockStateDataV8>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::BlockState, &SINGLETON_KEY)?,
            BlockStateDataV8::decode,
        )
    }

    /// Reads raw `fc::raw` bytes of non-chainbase v8 `eosio::chain::block_state`.
    pub fn get_block_state_raw(&self) -> Result<Option<Vec<u8>>, StateError> {
        self.get_slot(StorageSlot::BlockState, &SINGLETON_KEY)
    }

    /// Persists raw `fc::raw` bytes of non-chainbase v8 `eosio::chain::block_state` directly
    /// to the finalized backend (clearing any stale overlay entry) without creating an
    /// uncommitted block write set.
    pub fn set_block_state_raw(&mut self, bytes: Vec<u8>) -> Result<(), StateError> {
        overlay_remove_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_bytes,
            StorageSlot::BlockState,
            &SINGLETON_KEY[..],
        );
        self.backend.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::BlockState,
                key: SINGLETON_KEY.to_vec(),
                value: bytes,
            }],
            None,
        )
    }

    /// Stages raw `fc::raw` bytes of non-chainbase v8 `eosio::chain::block_state` inside the
    /// active block/undo session so reversible rollbacks revert it and `commit_irreversible`
    /// flushes it atomically in the exact same backend transaction as all finalized tables.
    pub fn put_block_state_raw_staged(&mut self, bytes: Vec<u8>) -> Result<(), StateError> {
        self.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), bytes)
    }

    /// Stages an atomic [`FinalizedCheckpoint`] marker inside the active block/undo session so
    /// `commit_irreversible` persists it atomically with `StorageSlot::BlockState` and all
    /// finalized tables.
    pub fn put_checkpoint_staged(
        &mut self,
        checkpoint: FinalizedCheckpoint,
    ) -> Result<(), StateError> {
        self.put_slot(
            StorageSlot::SnapshotMeta,
            META_CHECKPOINT_KEY.to_vec(),
            checkpoint.encode().to_vec(),
        )
    }

    /// Reads the durable [`FinalizedCheckpoint`] persisted directly in the finalized backend
    /// (ignoring unfinalized reversible overlay entries).
    pub fn get_finalized_checkpoint(&self) -> Result<Option<FinalizedCheckpoint>, StateError> {
        let Some(raw) = self
            .backend
            .get(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)?
        else {
            return Ok(None);
        };
        FinalizedCheckpoint::decode(&raw)
            .map(Some)
            .ok_or_else(|| StateError::Snapshot("corrupt finalized checkpoint metadata".to_owned()))
    }

    /// Reads the current merged (`live_overlay ∪ backend`) [`FinalizedCheckpoint`].
    pub fn get_checkpoint(&self) -> Result<Option<FinalizedCheckpoint>, StateError> {
        let Some(raw) = self.get_slot(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)? else {
            return Ok(None);
        };
        FinalizedCheckpoint::decode(&raw)
            .map(Some)
            .ok_or_else(|| StateError::Snapshot("corrupt checkpoint metadata".to_owned()))
    }

    /// Writes non-chainbase v8 `eosio::chain::block_state` (`BlockStateDataV8`).
    pub fn put_block_state(&mut self, state: &BlockStateDataV8) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        state.encode(&mut w);
        self.put_slot(
            StorageSlot::BlockState,
            SINGLETON_KEY.to_vec(),
            w.into_bytes(),
        )
    }

    // ========================================================================
    // Contract Database Tables: table_id, key_value, & all 5 secondary indexes
    // ========================================================================

    /// Reads `table_id_object` by `(code, scope, table)`.
    pub fn get_table_id(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<TableIdRow>, StateError> {
        decode_opt(
            self.get_slot(StorageSlot::TableId, &encode_table_key(code, scope, table))?,
            TableIdRow::decode,
        )
    }

    /// Upserts a `table_id_object`.
    pub fn put_table_id(&mut self, row: &TableIdRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot(
            StorageSlot::TableId,
            encode_table_key(row.code, row.scope, row.table).to_vec(),
            w.into_bytes(),
        )
    }

    fn find_or_create_table_id(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
    ) -> Result<(TableIdRow, bool), StateError> {
        if let Some(existing) = self.get_table_id(code, scope, table)? {
            return Ok((existing, false));
        }
        let created = TableIdRow {
            code,
            scope,
            table,
            payer,
            count: 0,
        };
        self.put_table_id(&created)?;
        Ok((created, true))
    }

    fn decrement_table_count(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<u64>, StateError> {
        let mut tab = self
            .get_table_id(code, scope, table)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::TableId,
            })?;
        tab.count = tab.count.saturating_sub(1);
        if tab.count == 0 {
            self.delete_slot(StorageSlot::TableId, &encode_table_key(code, scope, table))?;
            Ok(Some(tab.payer))
        } else {
            self.put_table_id(&tab)?;
            Ok(None)
        }
    }

    /// Stores a new primary contract row (`key_value_object`), auto-creating `table_id_object`,
    /// incrementing `table.count`, and returning exact Spring signed RAM deltas.
    pub fn kv_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        value: &[u8],
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let key = encode_primary_row_key(code, scope, table, primary_key);
        if self.get_slot(StorageSlot::KeyValue, &key)?.is_some() {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::KeyValue,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;
        self.put_slot(
            StorageSlot::KeyValue,
            key.to_vec(),
            encode_kv_value(payer, value),
        )?;
        Ok(kv_store_deltas(payer, value.len(), created))
    }

    /// Updates an existing primary contract row (`key_value_object`), returning exact Spring
    /// signed RAM deltas (`new_payer == 0` retains the existing payer).
    pub fn kv_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        value: &[u8],
    ) -> Result<RamDeltaList, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let existing = self
            .get_slot(StorageSlot::KeyValue, &key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::KeyValue,
            })?;
        let (old_payer, old_val) = decode_kv_value(&existing)?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        let deltas = kv_update_deltas(old_payer, old_val.len(), effective_payer, value.len());
        self.put_slot(
            StorageSlot::KeyValue,
            key.to_vec(),
            encode_kv_value(effective_payer, value),
        )?;
        Ok(deltas)
    }

    /// Removes an existing primary contract row (`key_value_object`), decrementing `table.count`
    /// and removing `table_id_object` when `count == 0`, returning exact Spring RAM deltas.
    pub fn kv_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let existing = self
            .get_slot(StorageSlot::KeyValue, &key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::KeyValue,
            })?;
        let (old_payer, old_val) = decode_kv_value(&existing)?;
        self.delete_slot(StorageSlot::KeyValue, &key)?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(kv_remove_deltas(
            old_payer,
            old_val.len(),
            removed_table_payer,
        ))
    }

    /// Exact primary lookup in `key_value_object`.
    pub fn kv_get(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<ContractKvRecord>, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let Some(raw) = self.get_slot(StorageSlot::KeyValue, &key)? else {
            return Ok(None);
        };
        let (payer, value) = decode_kv_value(&raw)?;
        Ok(Some(ContractKvRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            value: value.to_vec(),
        }))
    }

    /// First row with `primary_key >= target` inside `(code, scope, table)`.
    pub fn kv_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<ContractKvRecord>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key(code, scope, table, target);
        decode_kv_if_prefix(
            self.lower_bound_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// First row with `primary_key > target` inside `(code, scope, table)`.
    pub fn kv_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<ContractKvRecord>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key(code, scope, table, target);
        decode_kv_if_prefix(
            self.upper_bound_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// Largest row with `primary_key < target` inside `(code, scope, table)`.
    pub fn kv_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<ContractKvRecord>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key(code, scope, table, target);
        decode_kv_if_prefix(
            self.prev_before_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// Largest row in `(code, scope, table)` (used by `db_previous_i64` on a negative end-iterator).
    pub fn kv_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<ContractKvRecord>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let max_key = encode_primary_row_key(code, scope, table, u64::MAX);
        decode_kv_if_prefix(self.prev_le_slot(StorageSlot::KeyValue, &max_key)?, &prefix)
    }

    // ---- Secondary Index 1: index64_object (u64) ----

    /// Stores a new `index64_object` entry, returning exact Spring RAM deltas (`128` B + optional `112` B table).
    pub fn idx64_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: u64,
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        if self.get_slot(StorageSlot::Index64, &pk_key)?.is_some() {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index64,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;

        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..16].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot(StorageSlot::Index64, pk_key.to_vec(), val.to_vec())?;
        self.put_slot(
            StorageSlot::Index64BySecondary,
            encode_idx64_secondary_key(code, scope, table, secondary, primary_key).to_vec(),
            Vec::new(),
        )?;
        Ok(secondary_store_deltas(
            SecondaryIndexKind::I64,
            payer,
            created,
        ))
    }

    /// Updates an `index64_object` entry, returning exact Spring RAM deltas.
    pub fn idx64_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx64_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index64,
            })?;
        let effective_payer = if new_payer == 0 { old.payer } else { new_payer };
        if old.secondary_key != new_secondary {
            self.delete_slot(
                StorageSlot::Index64BySecondary,
                &encode_idx64_secondary_key(code, scope, table, old.secondary_key, primary_key),
            )?;
            self.put_slot(
                StorageSlot::Index64BySecondary,
                encode_idx64_secondary_key(code, scope, table, new_secondary, primary_key).to_vec(),
                Vec::new(),
            )?;
        }
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..16].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot(
            StorageSlot::Index64,
            encode_primary_row_key(code, scope, table, primary_key).to_vec(),
            val.to_vec(),
        )?;
        Ok(secondary_update_deltas(
            SecondaryIndexKind::I64,
            old.payer,
            effective_payer,
        ))
    }

    /// Removes an `index64_object` entry, returning exact Spring RAM deltas.
    pub fn idx64_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx64_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index64,
            })?;
        self.delete_slot(
            StorageSlot::Index64,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?;
        self.delete_slot(
            StorageSlot::Index64BySecondary,
            &encode_idx64_secondary_key(code, scope, table, old.secondary_key, primary_key),
        )?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(secondary_remove_deltas(
            SecondaryIndexKind::I64,
            old.payer,
            removed_table_payer,
        ))
    }

    /// Looks up `index64_object` by primary key.
    pub fn idx64_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<u64>>, StateError> {
        let Some(raw) = self.get_slot(
            StorageSlot::Index64,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?
        else {
            return Ok(None);
        };
        if raw.len() != 16 {
            return Err(StateError::InvalidOperation(
                "corrupt index64 primary row".to_owned(),
            ));
        }
        let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
        let secondary_key = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key,
        }))
    }

    /// Looks up the first `index64_object` matching `secondary` (lowest `primary_key`).
    pub fn idx64_find_secondary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let Some((pk, sec)) = self.idx64_lowerbound(code, scope, table, secondary)? else {
            return Ok(None);
        };
        Ok((sec == secondary).then_some((pk, sec)))
    }

    /// First `(primary_key, secondary_key)` with `secondary_key >= target` in `index64_object`.
    pub fn idx64_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key(code, scope, table, target, 0);
        decode_idx64_sec(
            self.lower_bound_slot(StorageSlot::Index64BySecondary, &seek)?,
            &prefix,
        )
    }

    /// First `(primary_key, secondary_key)` with `secondary_key > target` in `index64_object`.
    pub fn idx64_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key(code, scope, table, target, u64::MAX);
        decode_idx64_sec(
            self.upper_bound_slot(StorageSlot::Index64BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Next `(primary_key, secondary_key)` after `(secondary, primary_key)` in `index64_object`.
    pub fn idx64_next(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
        primary_key: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx64_sec(
            self.upper_bound_slot(StorageSlot::Index64BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Previous `(primary_key, secondary_key)` before `(secondary, primary_key)` in `index64_object`.
    pub fn idx64_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
        primary_key: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx64_sec(
            self.prev_before_slot(StorageSlot::Index64BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Last `(primary_key, secondary_key)` in `index64_object` for `(code, scope, table)`.
    pub fn idx64_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key(code, scope, table, u64::MAX, u64::MAX);
        decode_idx64_sec(
            self.prev_le_slot(StorageSlot::Index64BySecondary, &seek)?,
            &prefix,
        )
    }

    // ---- Secondary Index 2: index128_object (u128) ----

    /// Stores a new `index128_object` entry (`144` B).
    pub fn idx128_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: u128,
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        if self.get_slot(StorageSlot::Index128, &pk_key)?.is_some() {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index128,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;

        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..24].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot(StorageSlot::Index128, pk_key.to_vec(), val.to_vec())?;
        self.put_slot(
            StorageSlot::Index128BySecondary,
            encode_idx128_secondary_key(code, scope, table, secondary, primary_key).to_vec(),
            Vec::new(),
        )?;
        Ok(secondary_store_deltas(
            SecondaryIndexKind::I128,
            payer,
            created,
        ))
    }

    /// Updates an `index128_object` entry.
    pub fn idx128_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: u128,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx128_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index128,
            })?;
        let effective_payer = if new_payer == 0 { old.payer } else { new_payer };
        if old.secondary_key != new_secondary {
            self.delete_slot(
                StorageSlot::Index128BySecondary,
                &encode_idx128_secondary_key(code, scope, table, old.secondary_key, primary_key),
            )?;
            self.put_slot(
                StorageSlot::Index128BySecondary,
                encode_idx128_secondary_key(code, scope, table, new_secondary, primary_key)
                    .to_vec(),
                Vec::new(),
            )?;
        }
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..24].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot(
            StorageSlot::Index128,
            encode_primary_row_key(code, scope, table, primary_key).to_vec(),
            val.to_vec(),
        )?;
        Ok(secondary_update_deltas(
            SecondaryIndexKind::I128,
            old.payer,
            effective_payer,
        ))
    }

    /// Removes an `index128_object` entry.
    pub fn idx128_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx128_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index128,
            })?;
        self.delete_slot(
            StorageSlot::Index128,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?;
        self.delete_slot(
            StorageSlot::Index128BySecondary,
            &encode_idx128_secondary_key(code, scope, table, old.secondary_key, primary_key),
        )?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(secondary_remove_deltas(
            SecondaryIndexKind::I128,
            old.payer,
            removed_table_payer,
        ))
    }

    /// Looks up `index128_object` by primary key.
    pub fn idx128_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<u128>>, StateError> {
        let Some(raw) = self.get_slot(
            StorageSlot::Index128,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?
        else {
            return Ok(None);
        };
        if raw.len() != 24 {
            return Err(StateError::InvalidOperation(
                "corrupt index128 primary row".to_owned(),
            ));
        }
        let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
        let secondary_key = u128::from_le_bytes(raw[8..24].try_into().expect("16 bytes"));
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key,
        }))
    }

    /// Looks up the first `index128_object` matching `secondary`.
    pub fn idx128_find_secondary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let Some((pk, sec)) = self.idx128_lowerbound(code, scope, table, secondary)? else {
            return Ok(None);
        };
        Ok((sec == secondary).then_some((pk, sec)))
    }

    /// First `(primary_key, secondary_key)` with `secondary_key >= target` in `index128_object`.
    pub fn idx128_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u128,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key(code, scope, table, target, 0);
        decode_idx128_sec(
            self.lower_bound_slot(StorageSlot::Index128BySecondary, &seek)?,
            &prefix,
        )
    }

    /// First `(primary_key, secondary_key)` with `secondary_key > target` in `index128_object`.
    pub fn idx128_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u128,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key(code, scope, table, target, u64::MAX);
        decode_idx128_sec(
            self.upper_bound_slot(StorageSlot::Index128BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Next `(primary_key, secondary_key)` after `(secondary, primary_key)` in `index128_object`.
    pub fn idx128_next(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
        primary_key: u64,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx128_sec(
            self.upper_bound_slot(StorageSlot::Index128BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Previous `(primary_key, secondary_key)` before `(secondary, primary_key)` in `index128_object`.
    pub fn idx128_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
        primary_key: u64,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx128_sec(
            self.prev_before_slot(StorageSlot::Index128BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Last `(primary_key, secondary_key)` in `index128_object` for `(code, scope, table)`.
    pub fn idx128_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key(code, scope, table, u128::MAX, u64::MAX);
        decode_idx128_sec(
            self.prev_le_slot(StorageSlot::Index128BySecondary, &seek)?,
            &prefix,
        )
    }

    // ---- Secondary Index 3: index256_object (Key256) ----

    /// Stores a new `index256_object` entry (`160` B).
    pub fn idx256_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Key256,
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        if self.get_slot(StorageSlot::Index256, &pk_key)?.is_some() {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index256,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;

        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..40].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot(StorageSlot::Index256, pk_key.to_vec(), val.to_vec())?;
        self.put_slot(
            StorageSlot::Index256BySecondary,
            encode_idx256_secondary_key(code, scope, table, secondary, primary_key).to_vec(),
            Vec::new(),
        )?;
        Ok(secondary_store_deltas(
            SecondaryIndexKind::I256,
            payer,
            created,
        ))
    }

    /// Updates an `index256_object` entry.
    pub fn idx256_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Key256,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx256_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index256,
            })?;
        let effective_payer = if new_payer == 0 { old.payer } else { new_payer };
        if old.secondary_key != new_secondary {
            self.delete_slot(
                StorageSlot::Index256BySecondary,
                &encode_idx256_secondary_key(code, scope, table, old.secondary_key, primary_key),
            )?;
            self.put_slot(
                StorageSlot::Index256BySecondary,
                encode_idx256_secondary_key(code, scope, table, new_secondary, primary_key)
                    .to_vec(),
                Vec::new(),
            )?;
        }
        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..40].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot(
            StorageSlot::Index256,
            encode_primary_row_key(code, scope, table, primary_key).to_vec(),
            val.to_vec(),
        )?;
        Ok(secondary_update_deltas(
            SecondaryIndexKind::I256,
            old.payer,
            effective_payer,
        ))
    }

    /// Removes an `index256_object` entry.
    pub fn idx256_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx256_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index256,
            })?;
        self.delete_slot(
            StorageSlot::Index256,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?;
        self.delete_slot(
            StorageSlot::Index256BySecondary,
            &encode_idx256_secondary_key(code, scope, table, old.secondary_key, primary_key),
        )?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(secondary_remove_deltas(
            SecondaryIndexKind::I256,
            old.payer,
            removed_table_payer,
        ))
    }

    /// Looks up `index256_object` by primary key.
    pub fn idx256_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Key256>>, StateError> {
        let Some(raw) = self.get_slot(
            StorageSlot::Index256,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?
        else {
            return Ok(None);
        };
        if raw.len() != 40 {
            return Err(StateError::InvalidOperation(
                "corrupt index256 primary row".to_owned(),
            ));
        }
        let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
        let sec = Key256::from_le_bytes(raw[8..40].try_into().expect("32 bytes"));
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key: sec,
        }))
    }

    /// Looks up the first `index256_object` matching `secondary`.
    pub fn idx256_find_secondary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let Some((pk, sec)) = self.idx256_lowerbound(code, scope, table, secondary)? else {
            return Ok(None);
        };
        Ok((sec == secondary).then_some((pk, sec)))
    }

    /// First `(primary_key, Key256)` with `secondary_key >= target` in `index256_object`.
    pub fn idx256_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Key256,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key(code, scope, table, target, 0);
        decode_idx256_sec(
            self.lower_bound_slot(StorageSlot::Index256BySecondary, &seek)?,
            &prefix,
        )
    }

    /// First `(primary_key, Key256)` with `secondary_key > target` in `index256_object`.
    pub fn idx256_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Key256,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key(code, scope, table, target, u64::MAX);
        decode_idx256_sec(
            self.upper_bound_slot(StorageSlot::Index256BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Next `(primary_key, Key256)` after `(secondary, primary_key)` in `index256_object`.
    pub fn idx256_next(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
        primary_key: u64,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx256_sec(
            self.upper_bound_slot(StorageSlot::Index256BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Previous `(primary_key, Key256)` before `(secondary, primary_key)` in `index256_object`.
    pub fn idx256_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
        primary_key: u64,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx256_sec(
            self.prev_before_slot(StorageSlot::Index256BySecondary, &seek)?,
            &prefix,
        )
    }

    /// Last `(primary_key, Key256)` in `index256_object` for `(code, scope, table)`.
    pub fn idx256_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key(
            code,
            scope,
            table,
            Key256([u128::MAX, u128::MAX]),
            u64::MAX,
        );
        decode_idx256_sec(
            self.prev_le_slot(StorageSlot::Index256BySecondary, &seek)?,
            &prefix,
        )
    }

    // ---- Secondary Index 4: index_double_object (Float64Key, exact -0.0 == +0.0) ----

    /// Stores a new `index_double_object` entry (`128` B), preserving exact IEEE-754 bits
    /// while ordering `-0.0 == +0.0` with tie-breaking by `primary_key`.
    pub fn idx_double_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Float64Key,
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        if self.get_slot(StorageSlot::IndexDouble, &pk_key)?.is_some() {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::IndexDouble,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;

        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..16].copy_from_slice(&secondary.to_bits().to_le_bytes());
        self.put_slot(StorageSlot::IndexDouble, pk_key.to_vec(), val.to_vec())?;
        self.put_slot(
            StorageSlot::IndexDoubleBySecondary,
            encode_idx_double_secondary_key(code, scope, table, secondary, primary_key).to_vec(),
            secondary.to_bits().to_le_bytes().to_vec(),
        )?;
        Ok(secondary_store_deltas(
            SecondaryIndexKind::Double,
            payer,
            created,
        ))
    }

    /// Updates an `index_double_object` entry.
    pub fn idx_double_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Float64Key,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx_double_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexDouble,
            })?;
        let effective_payer = if new_payer == 0 { old.payer } else { new_payer };
        let old_sec_key =
            encode_idx_double_secondary_key(code, scope, table, old.secondary_key, primary_key);
        let new_sec_key =
            encode_idx_double_secondary_key(code, scope, table, new_secondary, primary_key);
        if old_sec_key != new_sec_key {
            self.delete_slot(StorageSlot::IndexDoubleBySecondary, &old_sec_key)?;
        }
        self.put_slot(
            StorageSlot::IndexDoubleBySecondary,
            new_sec_key.to_vec(),
            new_secondary.to_bits().to_le_bytes().to_vec(),
        )?;
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..16].copy_from_slice(&new_secondary.to_bits().to_le_bytes());
        self.put_slot(
            StorageSlot::IndexDouble,
            encode_primary_row_key(code, scope, table, primary_key).to_vec(),
            val.to_vec(),
        )?;
        Ok(secondary_update_deltas(
            SecondaryIndexKind::Double,
            old.payer,
            effective_payer,
        ))
    }

    /// Removes an `index_double_object` entry.
    pub fn idx_double_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx_double_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexDouble,
            })?;
        self.delete_slot(
            StorageSlot::IndexDouble,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?;
        self.delete_slot(
            StorageSlot::IndexDoubleBySecondary,
            &encode_idx_double_secondary_key(code, scope, table, old.secondary_key, primary_key),
        )?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(secondary_remove_deltas(
            SecondaryIndexKind::Double,
            old.payer,
            removed_table_payer,
        ))
    }

    /// Looks up `index_double_object` by primary key, preserving exact IEEE-754 sign bits.
    pub fn idx_double_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Float64Key>>, StateError> {
        let Some(raw) = self.get_slot(
            StorageSlot::IndexDouble,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?
        else {
            return Ok(None);
        };
        if raw.len() != 16 {
            return Err(StateError::InvalidOperation(
                "corrupt index_double primary row".to_owned(),
            ));
        }
        let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
        let bits = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
        let secondary_key = Float64Key::from_bits(bits)?;
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key,
        }))
    }

    /// Looks up the first `index_double_object` matching `secondary` (`-0.0 == +0.0`, lowest `pk`).
    pub fn idx_double_find_secondary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float64Key,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let Some((pk, sec)) = self.idx_double_lowerbound(code, scope, table, secondary)? else {
            return Ok(None);
        };
        Ok((sec == secondary).then_some((pk, sec)))
    }

    /// First `(primary_key, Float64Key)` with `secondary_key >= target` (under `f64_lt`).
    pub fn idx_double_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Float64Key,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_double_secondary_key(code, scope, table, target, 0);
        decode_idx_double_sec(
            self.lower_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// First `(primary_key, Float64Key)` with `secondary_key > target` (under `f64_lt`).
    pub fn idx_double_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Float64Key,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_double_secondary_key(code, scope, table, target, u64::MAX);
        decode_idx_double_sec(
            self.upper_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Next `(primary_key, Float64Key)` after `(secondary, primary_key)`.
    pub fn idx_double_next(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float64Key,
        primary_key: u64,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_double_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx_double_sec(
            self.upper_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Previous `(primary_key, Float64Key)` before `(secondary, primary_key)`.
    pub fn idx_double_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float64Key,
        primary_key: u64,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_double_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx_double_sec(
            self.prev_before_slot(StorageSlot::IndexDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Last `(primary_key, Float64Key)` in `index_double_object` for `(code, scope, table)`.
    pub fn idx_double_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, Float64Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let mut seek = [0xFFu8; 40];
        seek[..24].copy_from_slice(&prefix);
        decode_idx_double_sec(
            self.prev_le_slot(StorageSlot::IndexDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    // ---- Secondary Index 5: index_long_double_object (Float128Key, exact f128_lt) ----

    /// Stores a new `index_long_double_object` entry (`144` B), preserving exact 16-byte
    /// IEEE-754 binary128 bits while ordering `-0.0 == +0.0` via `f128_lt`.
    pub fn idx_long_double_store(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Float128Key,
    ) -> Result<RamDeltaList, StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        if self
            .get_slot(StorageSlot::IndexLongDouble, &pk_key)?
            .is_some()
        {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::IndexLongDouble,
            });
        }
        let (mut tab, created) = self.find_or_create_table_id(code, scope, table, payer)?;
        tab.count = tab.count.checked_add(1).ok_or_else(|| {
            StateError::InvalidOperation("table_id_object.count overflow".to_owned())
        })?;
        self.put_table_id(&tab)?;

        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..24].copy_from_slice(&secondary.to_bytes());
        self.put_slot(StorageSlot::IndexLongDouble, pk_key.to_vec(), val.to_vec())?;
        self.put_slot(
            StorageSlot::IndexLongDoubleBySecondary,
            encode_idx_long_double_secondary_key(code, scope, table, secondary, primary_key)
                .to_vec(),
            secondary.to_bytes().to_vec(),
        )?;
        Ok(secondary_store_deltas(
            SecondaryIndexKind::LongDouble,
            payer,
            created,
        ))
    }

    /// Updates an `index_long_double_object` entry.
    pub fn idx_long_double_update(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Float128Key,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx_long_double_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexLongDouble,
            })?;
        let effective_payer = if new_payer == 0 { old.payer } else { new_payer };
        let old_sec_key = encode_idx_long_double_secondary_key(
            code,
            scope,
            table,
            old.secondary_key,
            primary_key,
        );
        let new_sec_key =
            encode_idx_long_double_secondary_key(code, scope, table, new_secondary, primary_key);
        if old_sec_key != new_sec_key {
            self.delete_slot(StorageSlot::IndexLongDoubleBySecondary, &old_sec_key)?;
        }
        self.put_slot(
            StorageSlot::IndexLongDoubleBySecondary,
            new_sec_key.to_vec(),
            new_secondary.to_bytes().to_vec(),
        )?;
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..24].copy_from_slice(&new_secondary.to_bytes());
        self.put_slot(
            StorageSlot::IndexLongDouble,
            encode_primary_row_key(code, scope, table, primary_key).to_vec(),
            val.to_vec(),
        )?;
        Ok(secondary_update_deltas(
            SecondaryIndexKind::LongDouble,
            old.payer,
            effective_payer,
        ))
    }

    /// Removes an `index_long_double_object` entry.
    pub fn idx_long_double_remove(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<RamDeltaList, StateError> {
        let old = self
            .idx_long_double_find_primary(code, scope, table, primary_key)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexLongDouble,
            })?;
        self.delete_slot(
            StorageSlot::IndexLongDouble,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?;
        self.delete_slot(
            StorageSlot::IndexLongDoubleBySecondary,
            &encode_idx_long_double_secondary_key(
                code,
                scope,
                table,
                old.secondary_key,
                primary_key,
            ),
        )?;
        let removed_table_payer = self.decrement_table_count(code, scope, table)?;
        Ok(secondary_remove_deltas(
            SecondaryIndexKind::LongDouble,
            old.payer,
            removed_table_payer,
        ))
    }

    /// Looks up `index_long_double_object` by primary key.
    pub fn idx_long_double_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Float128Key>>, StateError> {
        let Some(raw) = self.get_slot(
            StorageSlot::IndexLongDouble,
            &encode_primary_row_key(code, scope, table, primary_key),
        )?
        else {
            return Ok(None);
        };
        if raw.len() != 24 {
            return Err(StateError::InvalidOperation(
                "corrupt index_long_double primary row".to_owned(),
            ));
        }
        let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
        let bits: [u8; 16] = raw[8..24].try_into().expect("16 bytes");
        let secondary_key = Float128Key::from_bytes(bits)?;
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key,
        }))
    }

    /// Looks up the first `index_long_double_object` matching `secondary`.
    pub fn idx_long_double_find_secondary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float128Key,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let Some((pk, sec)) = self.idx_long_double_lowerbound(code, scope, table, secondary)?
        else {
            return Ok(None);
        };
        Ok((sec == secondary).then_some((pk, sec)))
    }

    /// First `(primary_key, Float128Key)` with `secondary_key >= target` (under `f128_lt`).
    pub fn idx_long_double_lowerbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Float128Key,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_long_double_secondary_key(code, scope, table, target, 0);
        decode_idx_long_double_sec(
            self.lower_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// First `(primary_key, Float128Key)` with `secondary_key > target` (under `f128_lt`).
    pub fn idx_long_double_upperbound(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: Float128Key,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_long_double_secondary_key(code, scope, table, target, u64::MAX);
        decode_idx_long_double_sec(
            self.upper_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Next `(primary_key, Float128Key)` after `(secondary, primary_key)`.
    pub fn idx_long_double_next(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float128Key,
        primary_key: u64,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_long_double_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx_long_double_sec(
            self.upper_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Previous `(primary_key, Float128Key)` before `(secondary, primary_key)`.
    pub fn idx_long_double_previous(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Float128Key,
        primary_key: u64,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx_long_double_secondary_key(code, scope, table, secondary, primary_key);
        decode_idx_long_double_sec(
            self.prev_before_slot(StorageSlot::IndexLongDoubleBySecondary, &seek)?,
            &prefix,
        )
    }

    /// Last `(primary_key, Float128Key)` in `index_long_double_object` for `(code, scope, table)`.
    pub fn idx_long_double_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, Float128Key)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let mut seek = [0xFFu8; 48];
        seek[..24].copy_from_slice(&prefix);
        decode_idx_long_double_sec(
            self.prev_le_slot(StorageSlot::IndexLongDoubleBySecondary, &seek)?,
            &prefix,
        )
    }
}

// ============================================================================
// Frozen StateStore + RAII StateUndoSession + BlockSession implementations
// ============================================================================

/// RAII nested undo session implementing the frozen [`UndoSession`] trait.
///
/// Mirrors Spring `chainbase::database::session`: implements `Deref`/`DerefMut` to the
/// underlying [`ChainState`] so arbitrarily nested sessions (`Block` -> `ScheduledTx` ->
/// `Transaction`) compose naturally, and automatically rolls back on [`Drop`] unless
/// explicitly squashed via [`UndoSession::squash`].
pub struct StateUndoSession<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    level: UndoLevel,
    depth: usize,
    resolved: bool,
}

impl<B: FinalizedBackend> Deref for StateUndoSession<'_, B> {
    type Target = ChainState<B>;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl<B: FinalizedBackend> DerefMut for StateUndoSession<'_, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state
    }
}

impl<B: FinalizedBackend> UndoSession for StateUndoSession<'_, B> {
    fn level(&self) -> UndoLevel {
        self.level
    }

    fn depth(&self) -> usize {
        self.depth
    }

    fn squash(mut self) -> Result<(), StateError> {
        self.resolved = true;
        self.state.squash_session()
    }

    fn undo(mut self) -> Result<(), StateError> {
        self.resolved = true;
        self.state.undo_session()
    }
}

impl<B: FinalizedBackend> Drop for StateUndoSession<'_, B> {
    fn drop(&mut self) {
        if !self.resolved {
            let _ = self.state.undo_session();
        }
    }
}

impl<B: FinalizedBackend> StateStore for ChainState<B> {
    type Session<'a>
        = StateUndoSession<'a, B>
    where
        Self: 'a;

    fn begin_undo_session(&mut self, level: UndoLevel) -> Result<Self::Session<'_>, StateError> {
        let depth = self.start_session(level);
        Ok(StateUndoSession {
            state: self,
            level,
            depth,
            resolved: false,
        })
    }

    fn reversible_limits(&self) -> &ReversibleLimits {
        self.reversible.limits()
    }

    fn get(&self, table: ChainbaseTable, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.get_slot(StorageSlot::from_chainbase_table(table), key)
    }

    fn put(&mut self, table: ChainbaseTable, key: &[u8], value: &[u8]) -> Result<(), StateError> {
        self.put_slot(
            StorageSlot::from_chainbase_table(table),
            key.to_vec(),
            value.to_vec(),
        )
    }

    fn delete(&mut self, table: ChainbaseTable, key: &[u8]) -> Result<bool, StateError> {
        self.delete_slot(StorageSlot::from_chainbase_table(table), key)
    }

    fn lower_bound(
        &self,
        table: ChainbaseTable,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.lower_bound_slot(StorageSlot::from_chainbase_table(table), target)
    }

    fn commit_irreversible(&mut self, lib_block_num: u32) -> Result<(), StateError> {
        let _ = self.commit_irreversible_with_hook(lib_block_num, None)?;
        Ok(())
    }
}

/// High-level single-block execution session managing the outer [`UndoLevel::Block`] frame
/// and nested `ScheduledTx` / `Transaction` frames.
///
/// Automatically aborts and rolls back the entire block on [`Drop`] unless
/// [`BlockSession::commit_block`] (or [`BlockSession::commit_block_with_sink`]) succeeds.
pub struct BlockSession<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    finished: bool,
}

impl<B: FinalizedBackend> Deref for BlockSession<'_, B> {
    type Target = ChainState<B>;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl<B: FinalizedBackend> DerefMut for BlockSession<'_, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state
    }
}

impl<B: FinalizedBackend> BlockSession<'_, B> {
    /// Opens a nested [`UndoLevel::ScheduledTx`] session (depth 2).
    pub fn begin_scheduled_tx(&mut self) -> Result<StateUndoSession<'_, B>, StateError> {
        self.state.begin_undo_session(UndoLevel::ScheduledTx)
    }

    /// Opens a nested [`UndoLevel::Transaction`] session (depth 2 or 3).
    pub fn begin_transaction(&mut self) -> Result<StateUndoSession<'_, B>, StateError> {
        self.state.begin_undo_session(UndoLevel::Transaction)
    }

    /// Atomically promotes the outer block session into [`ReversibleOverlay`].
    ///
    /// If promoting the block fails (e.g., [`StateError::ReversibleLimitExceeded`] or WAL I/O
    /// error), the outer block undo session remains intact and is rolled back automatically on
    /// drop, leaving `live_overlay` identical to pre-block state.
    pub fn commit_block(
        mut self,
        block_num: u32,
        block_id: Checksum256,
    ) -> Result<BlockWriteSet, StateError> {
        let res = self
            .state
            .commit_block_inner(block_num, block_id, None, true);
        if res.is_ok() {
            self.finished = true;
        }
        res
    }

    /// Atomically promotes the outer block session into [`ReversibleOverlay`] and notifies `sink`.
    ///
    /// If promoting the block or notifying `sink` fails, all writes from this block are rolled
    /// back so `live_overlay` stays identical to pre-block state.
    pub fn commit_block_with_sink(
        mut self,
        block_num: u32,
        block_id: Checksum256,
        sink: &mut dyn DeltaSink,
    ) -> Result<BlockWriteSet, StateError> {
        let res = self
            .state
            .commit_block_inner(block_num, block_id, Some(sink), true);
        if res.is_ok() {
            self.finished = true;
        }
        res
    }

    /// Explicitly aborts and discards all mutations made during this block session.
    pub fn abort_block(mut self) -> Result<(), StateError> {
        self.finished = true;
        while self.state.undo_depth() > 0 {
            self.state.undo_session()?;
        }
        Ok(())
    }
}

impl<B: FinalizedBackend> Drop for BlockSession<'_, B> {
    fn drop(&mut self) {
        if !self.finished {
            while self.state.undo_depth() > 0 {
                let _ = self.state.undo_session();
            }
        }
    }
}

// ============================================================================
// Internal row encoding helpers
// ============================================================================

fn decode_opt<T>(
    bytes: Option<Vec<u8>>,
    decode: fn(&mut BinReader<'_>) -> Result<T, hyperion_snapshot::SnapshotError>,
) -> Result<Option<T>, StateError> {
    let Some(buf) = bytes else {
        return Ok(None);
    };
    let mut reader = BinReader::new(&buf);
    let val = decode(&mut reader)
        .map_err(|e| StateError::InvalidOperation(format!("decode state row: {e}")))?;
    Ok(Some(val))
}

fn apply_signed_u64_delta(current: u64, delta: i64) -> Result<u64, StateError> {
    if delta >= 0 {
        current
            .checked_add(delta as u64)
            .ok_or_else(|| StateError::InvalidOperation("u64 RAM usage overflow".to_owned()))
    } else {
        current
            .checked_sub(delta.unsigned_abs())
            .ok_or_else(|| StateError::InvalidOperation("u64 RAM usage underflow".to_owned()))
    }
}

pub(crate) fn encode_kv_value(payer: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    out.extend_from_slice(&payer.to_le_bytes());
    out.extend_from_slice(value);
    out
}

pub(crate) fn decode_kv_value(raw: &[u8]) -> Result<(u64, &[u8]), StateError> {
    if raw.len() < 8 {
        return Err(StateError::InvalidOperation(
            "corrupt key_value_object payload (< 8 bytes)".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    Ok((payer, &raw[8..]))
}

fn decode_kv_if_prefix(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<ContractKvRecord>, StateError> {
    let Some((k, v)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    let (code, scope, table, primary_key) = decode_primary_row_key(&k).ok_or_else(|| {
        StateError::InvalidOperation("corrupt key_value_object key length".to_owned())
    })?;
    let (payer, value) = decode_kv_value(&v)?;
    Ok(Some(ContractKvRecord {
        code,
        scope,
        table,
        primary_key,
        payer,
        value: value.to_vec(),
    }))
}

fn decode_idx64_sec(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<(u64, u64)>, StateError> {
    let Some((k, _)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 40 {
        return Err(StateError::InvalidOperation(
            "corrupt index64 secondary key".to_owned(),
        ));
    }
    let sec = u64::from_be_bytes(k[24..32].try_into().expect("8 bytes"));
    let pk = u64::from_be_bytes(k[32..40].try_into().expect("8 bytes"));
    Ok(Some((pk, sec)))
}

fn decode_idx128_sec(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<(u64, u128)>, StateError> {
    let Some((k, _)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 48 {
        return Err(StateError::InvalidOperation(
            "corrupt index128 secondary key".to_owned(),
        ));
    }
    let sec = u128::from_be_bytes(k[24..40].try_into().expect("16 bytes"));
    let pk = u64::from_be_bytes(k[40..48].try_into().expect("8 bytes"));
    Ok(Some((pk, sec)))
}

fn decode_idx256_sec(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<(u64, Key256)>, StateError> {
    let Some((k, _)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 64 {
        return Err(StateError::InvalidOperation(
            "corrupt index256 secondary key".to_owned(),
        ));
    }
    let lo = u128::from_be_bytes(k[24..40].try_into().expect("16 bytes"));
    let hi = u128::from_be_bytes(k[40..56].try_into().expect("16 bytes"));
    let pk = u64::from_be_bytes(k[56..64].try_into().expect("8 bytes"));
    Ok(Some((pk, Key256([lo, hi]))))
}

fn decode_idx_double_sec(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<(u64, Float64Key)>, StateError> {
    let Some((k, v)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 40 || v.len() != 8 {
        return Err(StateError::InvalidOperation(
            "corrupt index_double secondary entry".to_owned(),
        ));
    }
    let pk = u64::from_be_bytes(k[32..40].try_into().expect("8 bytes"));
    let raw_bits = u64::from_le_bytes(v[0..8].try_into().expect("8 bytes"));
    Ok(Some((pk, Float64Key::from_bits(raw_bits)?)))
}

fn decode_idx_long_double_sec(
    pair: Option<KeyValuePair>,
    prefix: &[u8; 24],
) -> Result<Option<(u64, Float128Key)>, StateError> {
    let Some((k, v)) = pair else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 48 || v.len() != 16 {
        return Err(StateError::InvalidOperation(
            "corrupt index_long_double secondary entry".to_owned(),
        ));
    }
    let pk = u64::from_be_bytes(k[40..48].try_into().expect("8 bytes"));
    let raw_bits: [u8; 16] = v[0..16].try_into().expect("16 bytes");
    Ok(Some((pk, Float128Key::from_bytes(raw_bits)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_undo_journal_reuses_capacity_across_transactions() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let initial_cap = state.undo_journal_capacity();
        assert!(initial_cap >= INITIAL_UNDO_JOURNAL_CAP);
        assert_eq!(state.undo_journal_len(), 0);

        for blk_num in 1u32..=10 {
            let mut blk = state.open_block_session().unwrap();
            for tx_idx in 0u64..15 {
                let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.put(
                    ChainbaseTable::Account,
                    &encode_u64_key(tx_idx + 1),
                    &blk_num.to_le_bytes(),
                )
                .unwrap();
                if tx_idx % 3 == 0 {
                    tx.undo().unwrap();
                } else {
                    tx.squash().unwrap();
                }
            }
            blk.commit_block(blk_num, Checksum256::from([blk_num as u8; 32]))
                .unwrap();
            assert_eq!(state.undo_journal_len(), 0);
            assert_eq!(state.undo_journal_capacity(), initial_cap);
        }
    }

    #[test]
    fn uncommitted_table_diffs_resolves_pre_post_and_skips_noops() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());

        // Seed block 1 with two accounts (k1=1, k2=2) and finalize into backend.
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(1), b"old_1")
                .unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(2), b"old_2")
                .unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(5), b"same_5")
                .unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
        }
        state.commit_irreversible(1).unwrap();

        // Block 2: update k1, delete k2, insert k3, insert+delete k4 (no-op),
        // update+revert k5 to identical bytes (no-op).
        let mut blk = state.open_block_session().unwrap();
        blk.put(ChainbaseTable::Account, &encode_u64_key(1), b"new_1")
            .unwrap();
        blk.delete(ChainbaseTable::Account, &encode_u64_key(2))
            .unwrap();
        blk.put(ChainbaseTable::Account, &encode_u64_key(3), b"ins_3")
            .unwrap();
        blk.put(ChainbaseTable::Account, &encode_u64_key(4), b"tmp_4")
            .unwrap();
        blk.delete(ChainbaseTable::Account, &encode_u64_key(4))
            .unwrap();
        blk.put(ChainbaseTable::Account, &encode_u64_key(5), b"chg_5")
            .unwrap();
        blk.put(ChainbaseTable::Account, &encode_u64_key(5), b"same_5")
            .unwrap();

        let diffs = blk.uncommitted_table_diffs().unwrap();
        assert_eq!(
            diffs,
            vec![
                (
                    ChainbaseTable::Account,
                    encode_u64_key(1).to_vec(),
                    Some(b"old_1".to_vec()),
                    Some(b"new_1".to_vec()),
                ),
                (
                    ChainbaseTable::Account,
                    encode_u64_key(2).to_vec(),
                    Some(b"old_2".to_vec()),
                    None,
                ),
                (
                    ChainbaseTable::Account,
                    encode_u64_key(3).to_vec(),
                    None,
                    Some(b"ins_3".to_vec()),
                ),
            ]
        );
        blk.commit_block(2, Checksum256::from([2u8; 32])).unwrap();
    }

    #[test]
    fn set_block_state_raw_and_capture_last_write_set_work_cleanly() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state.set_capture_last_write_set(true);
        assert!(state.take_last_write_set().is_none());

        {
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(7), b"alice")
                .unwrap();
            blk.commit_block(10, Checksum256::from([10u8; 32])).unwrap();
        }
        let ws = state
            .take_last_write_set()
            .expect("captured write set on commit");
        assert_eq!(ws.block_num, 10);
        assert_eq!(ws.mutations.len(), 1);
        assert!(state.take_last_write_set().is_none());

        state.set_block_state_raw(vec![0xAA, 0xBB, 0xCC]).unwrap();
        assert_eq!(
            state.get_block_state_raw().unwrap(),
            Some(vec![0xAA, 0xBB, 0xCC])
        );
        // Must not dirty uncommitted tracking or block fork rollback!
        assert!(state.uncommitted_table_diffs().unwrap().is_empty());
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((10, Checksum256::from([10u8; 32])))
        );
        assert_eq!(state.live_overlay_bytes(), 0);
    }

    #[test]
    fn failed_commit_block_atomically_rolls_back_live_overlay_and_bytes() {
        let limits = ReversibleLimits {
            max_resident_bytes: 1024 * 1024,
            max_in_memory_blocks: 2,
            wal_spill_dir: None,
            shared_finality_refs: true,
        };
        let mut state = ChainState::new_in_memory(limits);

        for bn in 1..=2u32 {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &bn.to_le_bytes(),
            )
            .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        let pre_bytes = state.live_overlay_bytes();
        assert!(pre_bytes > 0);
        assert_eq!(state.spillover_stats().live_overlay_bytes, pre_bytes);

        // Block 3 exceeds max_in_memory_blocks == 2 without WAL -> MUST fail AND roll back!
        {
            let mut blk3 = state.open_block_session().unwrap();
            blk3.put(ChainbaseTable::Account, &encode_u64_key(1), b"corrupted")
                .unwrap();
            blk3.put(ChainbaseTable::Account, &encode_u64_key(99), b"leaked")
                .unwrap();
            let err = blk3
                .commit_block(3, Checksum256::from([3u8; 32]))
                .unwrap_err();
            assert!(matches!(err, StateError::ReversibleLimitExceeded { .. }));
        }

        // Exact pre-block state and overlay byte count MUST remain intact!
        assert_eq!(state.undo_depth(), 0);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(1))
                .unwrap(),
            Some(1u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(99))
                .unwrap(),
            None
        );
        assert_eq!(state.live_overlay_bytes(), pre_bytes);

        // Finalizing block 1 frees room and subsequent valid block 3 commits cleanly!
        state.commit_irreversible(1).unwrap();
        let mut blk3_retry = state.open_block_session().unwrap();
        blk3_retry
            .put(ChainbaseTable::Account, &encode_u64_key(3), b"ok_3")
            .unwrap();
        blk3_retry
            .commit_block(3, Checksum256::from([3u8; 32]))
            .unwrap();
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(3))
                .unwrap(),
            Some(b"ok_3".to_vec())
        );
    }

    #[test]
    fn failed_commit_irreversible_hook_preserves_reversible_blocks_and_retries_cleanly() {
        struct FlakyHook {
            fail_on_block: Option<u32>,
            seen: Vec<u32>,
        }
        impl StateCommitmentHook for FlakyHook {
            fn on_irreversible_write_set(
                &mut self,
                ws: &BlockWriteSet,
            ) -> Result<Option<Checksum256>, StateError> {
                if self.fail_on_block == Some(ws.block_num) {
                    return Err(StateError::Backend("injected hook failure".to_owned()));
                }
                self.seen.push(ws.block_num);
                Ok(Some(ws.block_id))
            }
        }

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        for bn in 1..=3u32 {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &bn.to_le_bytes(),
            )
            .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        assert_eq!(state.reversible_block_count(), 3);
        assert!(state.live_overlay_bytes() > 0);

        let mut hook = FlakyHook {
            fail_on_block: Some(2),
            seen: Vec::new(),
        };
        let err = state
            .commit_irreversible_with_hook(3, Some(&mut hook))
            .unwrap_err();
        assert!(matches!(err, StateError::Backend(_)));
        // ZERO reversible blocks dropped, LIB unchanged, overlay uncompacted!
        assert_eq!(state.reversible_block_count(), 3);
        assert_eq!(state.committed_lib_block_num(), 0);
        assert!(state.live_overlay_bytes() > 0);

        // Clear fault and retry -> all 3 blocks finalize durably and compact cleanly!
        hook.fail_on_block = None;
        hook.seen.clear();
        let commits = state
            .commit_irreversible_with_hook(3, Some(&mut hook))
            .unwrap();
        assert_eq!(commits.len(), 3);
        assert_eq!(hook.seen, vec![1, 2, 3]);
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(state.committed_lib_block_num(), 3);
        assert_eq!(state.live_overlay_bytes(), 0);
    }

    #[test]
    fn live_overlay_bytes_enforced_under_max_resident_bytes_and_compacts_to_zero() {
        let limits = ReversibleLimits {
            max_resident_bytes: 2 * 1024,
            max_in_memory_blocks: 64,
            wal_spill_dir: None,
            shared_finality_refs: true,
        };
        let mut state = ChainState::new_in_memory(limits);

        // Single huge write exceeding 2 KiB cap MUST be rejected and rolled back!
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(1),
                &vec![0xABu8; 3 * 1024],
            )
            .unwrap();
            let err = blk
                .commit_block(1, Checksum256::from([1u8; 32]))
                .unwrap_err();
            assert!(matches!(err, StateError::ReversibleLimitExceeded { .. }));
        }
        assert_eq!(state.live_overlay_bytes(), 0);
        assert_eq!(state.reversible_block_count(), 0);

        // Small write fits cleanly, and finalization compacts live_overlay_bytes back to 0.
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(1), &[1, 2, 3, 4])
                .unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
        }
        assert!(state.live_overlay_bytes() > 0);
        assert!(state.total_unfinalized_ram_bytes() <= 2 * 1024);
        state.commit_irreversible(1).unwrap();
        assert_eq!(state.live_overlay_bytes(), 0);
    }

    #[test]
    fn hook_failure_leaves_backend_untouched_so_pop_reversible_block_leaks_nothing() {
        struct AlwaysFailHook;
        impl StateCommitmentHook for AlwaysFailHook {
            fn on_irreversible_write_set(
                &mut self,
                _ws: &BlockWriteSet,
            ) -> Result<Option<Checksum256>, StateError> {
                Err(StateError::Backend(
                    "hook rejected finalized write set".to_owned(),
                ))
            }
        }

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put_slot(
                StorageSlot::Account,
                b"audit-key".to_vec(),
                b"block-one".to_vec(),
            )
            .unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
        }
        assert_eq!(state.reversible_block_count(), 1);

        let mut hook = AlwaysFailHook;
        let err = state
            .commit_irreversible_with_hook(1, Some(&mut hook))
            .unwrap_err();
        assert!(matches!(err, StateError::Backend(_)));

        // Persistent backend MUST remain completely untouched!
        assert_eq!(
            state
                .backend()
                .get(StorageSlot::Account, b"audit-key")
                .unwrap(),
            None
        );
        assert_eq!(state.committed_lib_block_num(), 0);
        assert_eq!(state.reversible_block_count(), 1);

        // Popping the reversible block MUST revert all state cleanly with zero ghost writes!
        let popped = state.pop_reversible_block().unwrap();
        assert_eq!(popped, Some((1, Checksum256::from([1u8; 32]))));
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(
            state.get_slot(StorageSlot::Account, b"audit-key").unwrap(),
            None
        );
    }

    #[test]
    fn redb_deferred_commit_irreversible_persists_durably_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "antelope_state_redb_durability_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.redb");

        {
            let mut state = ChainState::open_redb(
                &db_path,
                DurabilityMode::Deferred,
                ReversibleLimits::default(),
            )
            .unwrap();
            let mut blk = state.open_block_session().unwrap();
            blk.put_slot(
                StorageSlot::Account,
                b"durable-lib-key".to_vec(),
                b"finalized-val".to_vec(),
            )
            .unwrap();
            blk.commit_block(1, Checksum256::from([9u8; 32])).unwrap();
            state.commit_irreversible(1).unwrap();
            assert_eq!(state.committed_lib_block_num(), 1);
            assert_eq!(state.reversible_block_count(), 0);
        }

        // Reopen fresh RedbBackend and verify finalized write is durably present.
        let reopened = RedbBackend::open_or_create(&db_path, DurabilityMode::Deferred).unwrap();
        assert_eq!(
            reopened
                .get(StorageSlot::Account, b"durable-lib-key")
                .unwrap(),
            Some(b"finalized-val".to_vec())
        );
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uncommitted_table_diffs_ordered_tracks_lifo_first_modify_and_remove_across_inner_undo() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        // Seed pre-existing rows PK 10, 20, 30, 40 in finalized block 1.
        {
            let mut blk = state.open_block_session().unwrap();
            for pk in [10u64, 20, 30, 40] {
                blk.put(ChainbaseTable::Account, &encode_u64_key(pk), b"v0")
                    .unwrap();
            }
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
            state.commit_irreversible(1).unwrap();
        }

        // Block 2: test first_modify_seq, repeat-modify stability, remove_seq, and inner undo!
        let mut blk2 = state.open_block_session().unwrap();
        // Modify PK 10 first, then PK 20, then modify PK 10 AGAIN -> PK 10 keeps earlier seq!
        blk2.put(ChainbaseTable::Account, &encode_u64_key(10), b"v1")
            .unwrap();
        blk2.put(ChainbaseTable::Account, &encode_u64_key(20), b"v1")
            .unwrap();
        blk2.put(ChainbaseTable::Account, &encode_u64_key(10), b"v2")
            .unwrap();
        // Remove PK 30 first, then PK 40 -> PK 40 has higher remove_seq (LIFO emits 40 then 30).
        assert!(
            blk2.delete(ChainbaseTable::Account, &encode_u64_key(30))
                .unwrap()
        );
        assert!(
            blk2.delete(ChainbaseTable::Account, &encode_u64_key(40))
                .unwrap()
        );

        // Inner failed tx modifies PK 10 and deletes PK 20, then rolls back -> MUST restore seqs!
        blk2.start_session(UndoLevel::Transaction);
        blk2.put(ChainbaseTable::Account, &encode_u64_key(10), b"rolled_back")
            .unwrap();
        assert!(
            blk2.delete(ChainbaseTable::Account, &encode_u64_key(20))
                .unwrap()
        );
        blk2.put(ChainbaseTable::Account, &encode_u64_key(99), b"ghost")
            .unwrap();
        blk2.undo_session().unwrap();

        let diffs = blk2.uncommitted_table_diffs_ordered().unwrap();
        assert_eq!(diffs.len(), 4);
        let d10 = diffs.iter().find(|d| d.key == encode_u64_key(10)).unwrap();
        let d20 = diffs.iter().find(|d| d.key == encode_u64_key(20)).unwrap();
        let d30 = diffs.iter().find(|d| d.key == encode_u64_key(30)).unwrap();
        let d40 = diffs.iter().find(|d| d.key == encode_u64_key(40)).unwrap();

        assert_eq!(d10.post_value.as_deref(), Some(b"v2".as_slice()));
        assert_eq!(d20.post_value.as_deref(), Some(b"v1".as_slice()));
        assert!(d10.first_modify_seq < d20.first_modify_seq);
        assert_eq!(d10.remove_seq, None);
        assert_eq!(d20.remove_seq, None);

        assert_eq!(d30.post_value, None);
        assert_eq!(d40.post_value, None);
        assert!(d30.remove_seq < d40.remove_seq);
    }

    #[test]
    fn wal_reset_failure_preserves_metadata_and_short_write_truncates_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "antelope_state_wal_atomic_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let limits = ReversibleLimits {
            max_resident_bytes: 512,
            max_in_memory_blocks: 1,
            wal_spill_dir: Some(dir.clone()),
            shared_finality_refs: true,
        };
        let mut state = ChainState::new_in_memory(limits);

        // Push block 1 and block 2 -> block 1 spills to WAL, block 2 stays hot.
        for bn in 1..=2u32 {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &[bn as u8; 64],
            )
            .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        assert_eq!(state.spillover_stats().blocks_spilled_to_wal, 1);
        let wal_path = state.wal_path().expect("WAL path must exist").to_path_buf();
        let wal_len_after_blk1 = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len_after_blk1 > 0);

        // Pop hot block 2 so only spilled block 1 remains in WAL.
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((2, Checksum256::from([2u8; 32])))
        );
        assert_eq!(state.spillover_stats().blocks_spilled_to_wal, 1);

        // Make WAL read-only so reset_wal_file fails during pop_reversible_block(1)!
        let mut ro = std::fs::metadata(&wal_path).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(&wal_path, ro).unwrap();

        let err = state.pop_reversible_block().unwrap_err();
        assert!(matches!(err, StateError::Backend(_)));
        // Spilled block 1 metadata & live overlay MUST remain completely intact!
        assert_eq!(state.spillover_stats().blocks_spilled_to_wal, 1);
        assert_eq!(state.reversible_block_count(), 1);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(1))
                .unwrap(),
            Some(vec![1u8; 64])
        );

        // Clear read-only and retry -> pop_reversible_block succeeds and resets WAL to 0!
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut rw = std::fs::metadata(&wal_path).unwrap().permissions();
            rw.set_readonly(false);
            std::fs::set_permissions(&wal_path, rw).unwrap();
        }
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((1, Checksum256::from([1u8; 32])))
        );
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(1))
                .unwrap(),
            None
        );
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);

        // Also verify `ensure_wal_open` preserves spilled frames and truncates dirty tail bytes!
        for bn in 1..=2u32 {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &[bn as u8; 64],
            )
            .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        let clean_len = state.spillover_stats().wal_bytes_on_disk;
        // Simulate partial/dirty tail bytes appended beyond `clean_len` + failed write recovery.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .unwrap();
            f.write_all(b"PARTIAL_SHORT_WRITE_GARBAGE").unwrap();
        }
        assert!(std::fs::metadata(&wal_path).unwrap().len() > clean_len);
        state.reversible.recover_wal_after_failed_write(clean_len);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), clean_len);

        // Next spill (block 3 pushes block 2 to WAL) + finalize all 3 succeeds cleanly!
        {
            let mut blk3 = state.open_block_session().unwrap();
            blk3.put(ChainbaseTable::Account, &encode_u64_key(3), &[3u8; 64])
                .unwrap();
            blk3.commit_block(3, Checksum256::from([3u8; 32])).unwrap();
        }
        state.commit_irreversible(3).unwrap();
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(2))
                .unwrap(),
            Some(vec![2u8; 64])
        );

        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batched_commit_irreversible_deduplicates_writes_and_tracks_block_sync_cadence() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::backend::SlotVisitor;

        struct CountingBackend {
            inner: MemBackend,
            batches: Mutex<Vec<(usize, Option<DurabilityMode>)>>,
            syncs: AtomicUsize,
        }

        impl CountingBackend {
            fn new() -> Self {
                Self {
                    inner: MemBackend::new(),
                    batches: Mutex::new(Vec::new()),
                    syncs: AtomicUsize::new(0),
                }
            }

            fn batches(&self) -> Vec<(usize, Option<DurabilityMode>)> {
                self.batches.lock().unwrap().clone()
            }

            fn sync_count(&self) -> usize {
                self.syncs.load(Ordering::Relaxed)
            }
        }

        impl FinalizedBackend for CountingBackend {
            fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                self.inner.get(slot, key)
            }
            fn lower_bound(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.lower_bound(slot, target)
            }
            fn upper_bound(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.upper_bound(slot, target)
            }
            fn prev_before(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.prev_before(slot, target)
            }
            fn prev_le(
                &self,
                slot: StorageSlot,
                target: &[u8],
            ) -> Result<Option<KeyValuePair>, StateError> {
                self.inner.prev_le(slot, target)
            }
            fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
                self.inner.slot_len(slot)
            }
            fn for_each_in_slot(
                &self,
                slot: StorageSlot,
                f: SlotVisitor<'_>,
            ) -> Result<(), StateError> {
                self.inner.for_each_in_slot(slot, f)
            }
            fn apply_batch(
                &self,
                ops: &[StorageWriteOp],
                durability_override: Option<DurabilityMode>,
            ) -> Result<(), StateError> {
                self.batches
                    .lock()
                    .unwrap()
                    .push((ops.len(), durability_override));
                self.inner.apply_batch(ops, durability_override)
            }
            fn clear_all(&self) -> Result<(), StateError> {
                self.inner.clear_all()
            }
            fn sync(&self) -> Result<(), StateError> {
                self.syncs.fetch_add(1, Ordering::Relaxed);
                self.inner.sync()
            }
            fn disk_bytes(&self) -> u64 {
                self.inner.disk_bytes()
            }
        }

        // Pre-seed key 900 in backend so deleting it inside a multi-block batch is verified.
        let mut state =
            ChainState::with_backend(CountingBackend::new(), ReversibleLimits::default());
        {
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(900), b"seed_900")
                .unwrap();
            blk.commit_block(0, Checksum256::from([0u8; 32])).unwrap();
        }
        state.commit_irreversible(0).unwrap();
        // Default interval = 1 -> durable override on every commit.
        assert_eq!(
            state.backend().batches(),
            vec![(1, Some(DurabilityMode::Durable))]
        );

        // Configure 10-block batch sync cadence and accumulate 10 blocks overwriting singletons.
        state.set_lib_sync_interval(10);
        for bn in 1u32..=10 {
            let mut blk = state.open_block_session().unwrap();
            blk.put_block_state_raw_staged(vec![bn as u8; 16]).unwrap();
            blk.put_checkpoint_staged(FinalizedCheckpoint {
                block_num: bn,
                block_id: [bn as u8; 32],
            })
            .unwrap();
            blk.put_slot(
                StorageSlot::DynamicGlobalProperty,
                SINGLETON_KEY.to_vec(),
                bn.to_le_bytes().to_vec(),
            )
            .unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(42),
                format!("shared-{bn}").as_bytes(),
            )
            .unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &bn.to_le_bytes(),
            )
            .unwrap();
            if bn == 2 {
                blk.put(
                    ChainbaseTable::Account,
                    &encode_u64_key(900),
                    b"updated_900",
                )
                .unwrap();
            }
            if bn == 5 {
                blk.put(ChainbaseTable::Account, &encode_u64_key(901), b"temp_901")
                    .unwrap();
            }
            if bn == 8 {
                assert!(
                    blk.delete(ChainbaseTable::Account, &encode_u64_key(901))
                        .unwrap()
                );
            }
            if bn == 9 {
                assert!(
                    blk.delete(ChainbaseTable::Account, &encode_u64_key(900))
                        .unwrap()
                );
            }
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        assert_eq!(state.reversible_block_count(), 10);
        assert_eq!(state.backend().batches().len(), 1);

        // Commit all 10 finalized blocks in ONE batched backend apply_batch call!
        state.commit_irreversible(10).unwrap();
        let batches = state.backend().batches();
        assert_eq!(batches.len(), 2, "10 blocks must coalesce into 1 batch");
        // 3 singletons + 1 shared key(42) + 10 unique keys(1..=10) + 2 tombstones(900, 901) = 16 ops
        // (down from 54 raw forward_ops across the 10 blocks).
        assert_eq!(
            batches[1],
            (16, Some(DurabilityMode::Durable)),
            "10-block batch must deduplicate writes to 16 unique ops and trigger Durable sync"
        );
        assert_eq!(state.committed_lib_block_num(), 10);
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(state.live_overlay_bytes(), 0);

        // Verify exact final last-writer-wins values in backend.
        assert_eq!(
            state
                .backend()
                .get(StorageSlot::BlockState, &SINGLETON_KEY)
                .unwrap(),
            Some(vec![10u8; 16])
        );
        assert_eq!(
            state.get_finalized_checkpoint().unwrap(),
            Some(FinalizedCheckpoint {
                block_num: 10,
                block_id: [10u8; 32],
            })
        );
        assert_eq!(
            state
                .backend()
                .get(StorageSlot::Account, &encode_u64_key(42))
                .unwrap(),
            Some(b"shared-10".to_vec())
        );
        assert_eq!(
            state
                .backend()
                .get(StorageSlot::Account, &encode_u64_key(900))
                .unwrap(),
            None
        );
        assert_eq!(
            state
                .backend()
                .get(StorageSlot::Account, &encode_u64_key(901))
                .unwrap(),
            None
        );
        for bn in 1u32..=10 {
            assert_eq!(
                state
                    .backend()
                    .get(StorageSlot::Account, &encode_u64_key(u64::from(bn)))
                    .unwrap(),
                Some(bn.to_le_bytes().to_vec())
            );
        }

        // Sub-interval batch (3 < 10) commits in NoMetaSync (None override) and preserves tail
        // reversible blocks cleanly for fork rollback!
        for bn in 11u32..=15 {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(42),
                format!("shared-{bn}").as_bytes(),
            )
            .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
        }
        state.commit_irreversible(13).unwrap();
        assert_eq!(state.backend().batches().len(), 3);
        assert_eq!(state.backend().batches()[2], (1, None));
        assert_eq!(state.committed_lib_block_num(), 13);
        assert_eq!(state.reversible_block_count(), 2);

        // Roll back reversible blocks 15 and 14 -> falls back cleanly to block 13 in backend.
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((15, Checksum256::from([15u8; 32])))
        );
        assert_eq!(
            state.pop_reversible_block().unwrap(),
            Some((14, Checksum256::from([14u8; 32])))
        );
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(state.live_overlay_bytes(), 0);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(42))
                .unwrap(),
            Some(b"shared-13".to_vec())
        );

        state.sync_backend().unwrap();
        assert_eq!(state.backend().sync_count(), 1);
    }
}
