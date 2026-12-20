//! Core 25-table Antelope state store ([`ChainState`]), 3-level nested RAII undo sessions
//! ([`StateUndoSession`], [`BlockSession`]), exact ordered overlay+backend queries, and full
//! typed accessors for all 25 Spring chainbase tables + non-chainbase `block_state`.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Bound, ControlFlow, Deref, DerefMut};
use std::path::Path;

use antelope_primitives::{
    Checksum256, PROFILE_INTERFACE_VERSION, PersistedIdentity, SPRING_MODULE_NAME,
    SPRING_MODULE_VERSION, SPRING_PROFILE_ID, SPRING_STORAGE_SCHEMA_VERSION,
};
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, BlockStateDataV8, BlockSummaryRow,
    CodeRow, DynamicGlobalPropertyRow, GeneratedTransactionRow, GlobalPropertyRow,
    PermissionLinkRow, PermissionRow, PermissionUsageRow, ProtocolStateRow,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    TableIdRow, TransactionRow, UsageAccumulator,
};
use hyperion_snapshot::{BinReader, BinWriter};

use crate::backend::{DurabilityMode, FinalizedBackend, MemBackend, RedbBackend, StorageWriteOp};
use crate::keys::{
    Float64Key, Float128Key, Key256, SINGLETON_KEY, StackKey, decode_primary_row_key,
    encode_block_summary_key, encode_code_key, encode_gen_tx_sender_key,
    encode_idx_double_secondary_key_with_prefix, encode_idx_long_double_secondary_key_with_prefix,
    encode_idx64_secondary_key_with_prefix, encode_idx128_secondary_key_with_prefix,
    encode_idx256_secondary_key_with_prefix, encode_permission_key, encode_permission_link_key,
    encode_primary_row_key, encode_primary_row_key_with_prefix, encode_table_key,
    encode_tx_expiration_key, encode_u64_key,
};
use crate::mdbx_backend::{MdbxBackend, MdbxOptions};
use crate::ram::{
    BILLABLE_SIZE_KEY_VALUE, BILLABLE_SIZE_TABLE_ID, RamDelta, RamDeltaList, SecondaryIndexKind,
};
use crate::reversible::{
    BlockReverseOp, OverlayEntry, ReversibleBlock, ReversibleOverlay, SpilloverStats,
};
use crate::slot_map::SlotMap;
use crate::snapshot_io::SnapshotSectionRegistry;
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

/// Versioned key inside [`StorageSlot::SnapshotMeta`] storing the atomic finalized state
/// checkpoint plus LIB block timestamp (`u32 LE block_num || [u8; 32] block_id || i64 LE block_time_us`,
/// PRR-045). Outside `trail:` / `unk:` so Spring v8 snapshot exports ignore it completely.
pub const META_CHECKPOINT_V2_KEY: &[u8] = b"ckpt:v2";

/// In-DB crash-atomicity sentinel persisted in `StorageSlot::SnapshotMeta` before streaming
/// a Spring v8 portable snapshot and deleted atomically alongside writing [`META_CHECKPOINT_KEY`]
/// in the final `DurabilityMode::Sync` batch (`PRR-058`).
///
/// Outside `trail:` / `unk:` so Spring v8 snapshot exports ignore it completely.
pub const META_SNAPSHOT_LOADING_KEY: &[u8] = b"snap_loading:v1";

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

/// Versioned atomic finalized checkpoint carrying the finalized LIB block timestamp
/// (`ckpt:v2`, 44 bytes LE, PRR-045).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedCheckpointV2 {
    /// Canonical block height of the finalized state stored in the backend.
    pub block_num: u32,
    /// Canonical 32-byte block ID corresponding to `block_num`.
    pub block_id: [u8; 32],
    /// Finalized (LIB) block timestamp in microseconds since Unix epoch.
    pub block_time_us: i64,
}

impl FinalizedCheckpointV2 {
    /// Encodes the v2 checkpoint into a fixed 44-byte little-endian representation.
    #[must_use]
    pub fn encode(self) -> [u8; 44] {
        let mut out = [0u8; 44];
        out[0..4].copy_from_slice(&self.block_num.to_le_bytes());
        out[4..36].copy_from_slice(&self.block_id);
        out[36..44].copy_from_slice(&self.block_time_us.to_le_bytes());
        out
    }

    /// Decodes a fixed 44-byte little-endian v2 checkpoint record.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 44 {
            return None;
        }
        let block_num = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let block_id: [u8; 32] = bytes[4..36].try_into().ok()?;
        let block_time_us = i64::from_le_bytes(bytes[36..44].try_into().ok()?);
        Some(Self {
            block_num,
            block_id,
            block_time_us,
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

/// Zero-allocation stack buffer holding up to 2 [`RamDelta`] events produced by a single
/// contract database mutation (`kv_*` or `idx*_*`).
///
/// Mirrors [`RamDeltaList`] event ordering verbatim while avoiding per-op `Vec` allocations
/// on the WASM host execution hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackRamDeltas {
    entries: [RamDelta; 2],
    len: u8,
}

impl Default for StackRamDeltas {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl StackRamDeltas {
    const EMPTY_DELTA: RamDelta = RamDelta {
        account: 0,
        delta: 0,
    };

    /// Creates an empty stack-allocated RAM delta pair.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [Self::EMPTY_DELTA; 2],
            len: 0,
        }
    }

    /// Appends a non-zero signed RAM delta event (matching [`RamDeltaList::push`]).
    #[inline]
    pub fn push(&mut self, account: u64, delta: i64) {
        if delta != 0 {
            let idx = usize::from(self.len);
            debug_assert!(idx < self.entries.len());
            self.entries[idx] = RamDelta { account, delta };
            self.len += 1;
        }
    }

    /// Borrows the recorded RAM delta events in exact emission order.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[RamDelta] {
        &self.entries[..usize::from(self.len)]
    }

    /// Returns `true` if no non-zero RAM deltas were recorded.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Materializes these deltas into a heap-backed [`RamDeltaList`].
    #[inline]
    #[must_use]
    pub fn to_delta_list(self) -> RamDeltaList {
        let mut list = RamDeltaList::new();
        for entry in self.as_slice() {
            list.push(entry.account, entry.delta);
        }
        list
    }
}

/// Outcome of probing a primary contract row (`key_value_object`) during `db_find_i64`.
///
/// Avoids cloning payload bytes when the row resides in `live_overlay` while preserving
/// already-fetched finalized backend bytes (`[payer: 8B LE][payload...]`) so an immediately
/// following `db_get_i64` can serve the row without a duplicate backend B+tree probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvProbeResult {
    /// Row does not exist in either `live_overlay` or finalized `backend`.
    Missing,
    /// Row exists in `live_overlay` (cheap in-RAM read, zero clone on probe).
    OverlayPresent,
    /// Row was loaded from finalized `backend` (`raw.len() >= 8`, prefixed with 8-byte LE payer).
    BackendRaw(Vec<u8>),
}

/// Primary-key scan hit returned by [`ChainState::kv_lowerbound_pk_and_raw`],
/// [`ChainState::kv_upperbound_pk_and_raw`], [`ChainState::kv_previous_pk_and_raw`], and
/// [`ChainState::kv_last_pk_and_raw`]: `(primary_key, optional_backend_raw_bytes)`.
pub type KvScanMatch = (u64, Option<Vec<u8>>);

enum SlotBoundMatch<'a> {
    Overlay(&'a [u8], &'a [u8]),
    Backend(Vec<u8>, Vec<u8>),
}

/// Initial pre-allocated capacity for the reusable flat undo journal across transactions/blocks.
const INITIAL_UNDO_JOURNAL_CAP: usize = 256;

/// Initial pre-allocated capacity for the reusable per-block dirty-key buffer.
const INITIAL_DIRTY_ENTRIES_CAP: usize = 256;

/// High-water capacity threshold above which an idle `undo_journal` becomes eligible to shrink.
const UNDO_JOURNAL_SHRINK_HIGH_WATER: usize = 4_096;

/// Post-burst steady-state floor capacity retained when shrinking an oversized `undo_journal`.
const UNDO_JOURNAL_SHRINK_FLOOR: usize = 512;

/// High-water capacity threshold above which an idle `dirty_entries` buffer becomes eligible to shrink.
const DIRTY_ENTRIES_SHRINK_HIGH_WATER: usize = 4_096;

/// Post-burst steady-state floor capacity retained when shrinking an oversized `dirty_entries` buffer.
const DIRTY_ENTRIES_SHRINK_FLOOR: usize = 512;

/// Per-slot high-water capacity threshold above which an idle `dirty_index[slot]` becomes eligible to shrink.
const DIRTY_INDEX_SHRINK_HIGH_WATER: usize = 2_048;

/// Post-burst steady-state floor capacity retained when shrinking an oversized `dirty_index[slot]`.
const DIRTY_INDEX_SHRINK_FLOOR: usize = 256;

/// Consecutive quiet blocks required after a burst before shrinking oversized transient buffers.
/// Prevents per-block reallocation churn during sustained bursts or alternating big/small blocks.
const TRANSIENT_SHRINK_QUIET_BLOCKS: u32 = 16;

/// Single uncommitted chainbase table diff carrying exact chronological first-modification,
/// removal, and same-block recreation sequence numbers matching Spring `chainbase::undo_index`
/// `on_modify` / `on_remove` / `emplace` semantics (`undo_index.hpp:755-855`, PRR-060).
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
    /// When `pre_value.is_some()`, `post_value.is_some()`, and `remove_seq.is_some()`, the
    /// pre-existing object was removed and a new object was created in the same block!
    pub remove_seq: Option<u64>,
    /// Monotonic block-local sequence number of a creation following a same-block removal
    /// (ascending `recreate_seq` reproduces Spring `new_values` object-ID creation order).
    pub recreate_seq: Option<u64>,
}

/// Single uncommitted raw-slot diff for a registry-assigned module storage slot (`>= 64`),
/// carrying the same chronological first-modification, removal, and same-block recreation
/// sequence numbers as [`OrderedTableDiff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedModuleSlotDiff {
    /// Raw storage slot ID, resolved strictly through [`crate::SlotMap::resolve`].
    pub slot_id: u8,
    /// Canonical primary/domain key bytes.
    pub key: Vec<u8>,
    /// Pre-block serialized row bytes (`None` if created in this block).
    pub pre_value: Option<Vec<u8>>,
    /// Post-block serialized row bytes (`None` if deleted in this block).
    pub post_value: Option<Vec<u8>>,
    /// Monotonic block-local sequence number of the first modification to this key.
    pub first_modify_seq: Option<u64>,
    /// Monotonic block-local sequence number of the removal of this key.
    pub remove_seq: Option<u64>,
    /// Monotonic block-local sequence number of a creation following a same-block removal.
    pub recreate_seq: Option<u64>,
}

/// Single flat undo journal record capturing the prior overlay entry before one mutation.
#[derive(Debug, Clone)]
struct UndoEntry {
    slot: StorageSlot,
    key: StackKey,
    prev_overlay: Option<OverlayEntry>,
    prev_first_modify_seq: Option<u64>,
    prev_remove_seq: Option<u64>,
    prev_recreate_seq: Option<u64>,
    prev_last_undo_id: u64,
}

/// Watermark marking one nested undo session frame inside `undo_journal` and `dirty_entries`.
#[derive(Debug, Clone, Copy)]
struct UndoFrameMark {
    level: UndoLevel,
    journal_start: usize,
    dirty_start: usize,
    start_undo_id: u64,
}

/// Per-block unique dirty key entry recording the pre-block `live_overlay` entry and
/// chronological first-modification / removal / recreation sequence numbers.
#[derive(Debug, Clone)]
struct DirtyEntry {
    slot: StorageSlot,
    key: StackKey,
    prev_at_start: Option<OverlayEntry>,
    first_modify_seq: Option<u64>,
    remove_seq: Option<u64>,
    recreate_seq: Option<u64>,
    last_undo_id: u64,
}

/// Complete 25-table Antelope state store combining:
/// - A finalized persistent or in-memory [`FinalizedBackend`] (`MemBackend` or `RedbBackend`),
/// - A live ordered in-RAM overlay for unfinalized blocks and active block execution,
/// - Allocation-free reusable flat 3-level nested undo journal (`Block` -> `ScheduledTx` -> `Transaction`), and
/// - A bounded-RAM [`ReversibleOverlay`] with checksummed disk WAL spillover.
pub struct ChainState<B: FinalizedBackend> {
    pub(crate) backend: B,
    pub(crate) live_overlay: Box<[BTreeMap<StackKey, OverlayEntry>; NUM_STORAGE_SLOTS]>,
    /// Live-only (`entry.value.is_some()`) mirror of `live_overlay` for O(log N) range queries
    /// with zero tombstone scanning.
    live_overlay_live: Box<[BTreeSet<StackKey>; NUM_STORAGE_SLOTS]>,
    /// Sound lazy cache of disjoint coalesced `[start, end]` key intervals where every finalized
    /// backend key in `[start, end]` is known tombstoned in `live_overlay[slot]`.
    tombstone_skips: RefCell<Box<[BTreeMap<StackKey, StackKey>; NUM_STORAGE_SLOTS]>>,
    live_overlay_tombstones: [usize; NUM_STORAGE_SLOTS],
    live_overlay_bytes: usize,
    peak_live_overlay_bytes: usize,
    undo_frames: Vec<UndoFrameMark>,
    /// Whether an explicit speculative pending block session (`UndoLevel::Block` at depth 1) is
    /// currently held open across speculative transaction calls.
    speculative_block_open: bool,
    /// Monotonic generation counter bumped whenever a speculative pending block session is opened,
    /// aborted, or cleared, so multi-pass rebuild cursors detect any direct controller abort.
    speculative_block_generation: u64,
    undo_journal: Vec<UndoEntry>,
    dirty_entries: Vec<DirtyEntry>,
    dirty_index: Box<[HashMap<StackKey, usize, RandomState>; NUM_STORAGE_SLOTS]>,
    dirty_slot_mask: u64,
    /// Bitmask of storage slots whose `dirty_index[slot]` capacity exceeded
    /// [`DIRTY_INDEX_SHRINK_HIGH_WATER`] and is awaiting post-burst hysteresis shrink.
    oversized_dirty_slots_mask: u64,
    /// Peak `undo_journal.len()` reached within the current uncommitted block before mid-block
    /// transaction squashes/rollbacks cleared it.
    block_peak_undo_journal_len: usize,
    /// Peak `dirty_entries.len()` reached within the current uncommitted block before mid-block
    /// transaction rollbacks drained entries.
    block_peak_dirty_entries_len: usize,
    /// Consecutive quiet blocks observed while `undo_journal` capacity exceeded its high-water mark.
    undo_journal_quiet_blocks: u32,
    /// Consecutive quiet blocks observed while `dirty_entries` or `dirty_index` capacity exceeded
    /// its high-water mark.
    dirty_quiet_blocks: u32,
    dirty_op_seq: u64,
    next_undo_id: u64,
    pub(crate) reversible: ReversibleOverlay,
    pub(crate) slot_map: SlotMap,
    /// Startup-fixed snapshot section registry of the active profile (built-in Spring by
    /// default); drives snapshot import routing and v8 export order.
    pub(crate) snapshot_registry: std::sync::Arc<SnapshotSectionRegistry>,
    pub(crate) committed_lib: u32,
    lib_sync_interval: u32,
    lib_commits_since_sync: u32,
    async_periodic_sync: bool,
    capture_last_write_set: bool,
    last_write_set: Option<BlockWriteSet>,
}

#[inline]
fn overlay_kv_bytes(key: &[u8], entry: &OverlayEntry) -> usize {
    32usize
        .saturating_add(key.len())
        .saturating_add(entry.approx_bytes())
}

#[inline]
fn invalidate_tombstone_skip_key(skips: &mut BTreeMap<StackKey, StackKey>, key: &[u8]) {
    if skips.is_empty() {
        return;
    }
    let cover_start = skips
        .range::<[u8], _>((Bound::Unbounded, Bound::Included(key)))
        .next_back()
        .and_then(|(s, e)| (key <= e.as_slice()).then(|| s.clone()));
    if let Some(start) = cover_start {
        skips.remove(&start);
    }
}

fn merge_tombstone_skip_interval(
    skips: &mut BTreeMap<StackKey, StackKey>,
    mut lo: StackKey,
    mut hi: StackKey,
) {
    debug_assert!(lo <= hi);
    if let Some((ps, pe)) = skips
        .range::<[u8], _>((Bound::Unbounded, Bound::Included(lo.as_slice())))
        .next_back()
        && pe >= &lo
    {
        lo = ps.clone();
        if pe > &hi {
            hi = pe.clone();
        }
    }
    let mut to_remove: Vec<StackKey> = Vec::new();
    for (s, e) in skips.range::<[u8], _>((
        Bound::Included(lo.as_slice()),
        Bound::Included(hi.as_slice()),
    )) {
        if e > &hi {
            hi = e.clone();
        }
        to_remove.push(s.clone());
    }
    for s in to_remove {
        skips.remove(&s);
    }
    skips.insert(lo, hi);
}

#[allow(clippy::too_many_arguments)]
fn overlay_insert_tracked(
    live_overlay: &mut [BTreeMap<StackKey, OverlayEntry>; NUM_STORAGE_SLOTS],
    live_overlay_live: &mut [BTreeSet<StackKey>; NUM_STORAGE_SLOTS],
    tombstone_skips: &mut [BTreeMap<StackKey, StackKey>; NUM_STORAGE_SLOTS],
    live_overlay_tombstones: &mut [usize; NUM_STORAGE_SLOTS],
    live_overlay_bytes: &mut usize,
    peak_live_overlay_bytes: &mut usize,
    slot: StorageSlot,
    key: StackKey,
    entry: OverlayEntry,
) -> Option<OverlayEntry> {
    let key_slice = key.as_slice();
    let added = overlay_kv_bytes(key_slice, &entry);
    let new_is_tomb = entry.value.is_none();
    let slot_idx = slot as usize;
    let map = &mut live_overlay[slot_idx];
    let prev = if let Some(existing) = map.get_mut(key_slice) {
        let old_is_tomb = existing.value.is_none();
        if new_is_tomb && !old_is_tomb {
            live_overlay_tombstones[slot_idx] = live_overlay_tombstones[slot_idx].saturating_add(1);
            live_overlay_live[slot_idx].remove(key_slice);
        } else if !new_is_tomb && old_is_tomb {
            live_overlay_tombstones[slot_idx] = live_overlay_tombstones[slot_idx].saturating_sub(1);
            live_overlay_live[slot_idx].insert(key.clone());
            invalidate_tombstone_skip_key(&mut tombstone_skips[slot_idx], key_slice);
        } else if !new_is_tomb {
            invalidate_tombstone_skip_key(&mut tombstone_skips[slot_idx], key_slice);
        }
        let removed = overlay_kv_bytes(key_slice, existing);
        *live_overlay_bytes = live_overlay_bytes
            .saturating_sub(removed)
            .saturating_add(added);
        Some(std::mem::replace(existing, entry))
    } else {
        if new_is_tomb {
            live_overlay_tombstones[slot_idx] = live_overlay_tombstones[slot_idx].saturating_add(1);
        } else {
            live_overlay_live[slot_idx].insert(key.clone());
            invalidate_tombstone_skip_key(&mut tombstone_skips[slot_idx], key_slice);
        }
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
    live_overlay: &mut [BTreeMap<StackKey, OverlayEntry>; NUM_STORAGE_SLOTS],
    live_overlay_live: &mut [BTreeSet<StackKey>; NUM_STORAGE_SLOTS],
    tombstone_skips: &mut [BTreeMap<StackKey, StackKey>; NUM_STORAGE_SLOTS],
    live_overlay_tombstones: &mut [usize; NUM_STORAGE_SLOTS],
    live_overlay_bytes: &mut usize,
    slot: StorageSlot,
    key: &[u8],
) -> Option<OverlayEntry> {
    let slot_idx = slot as usize;
    let prev = live_overlay[slot_idx].remove(key);
    if let Some(ref old) = prev {
        if old.value.is_none() {
            live_overlay_tombstones[slot_idx] = live_overlay_tombstones[slot_idx].saturating_sub(1);
            invalidate_tombstone_skip_key(&mut tombstone_skips[slot_idx], key);
        } else {
            live_overlay_live[slot_idx].remove(key);
        }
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

/// Outcome of a read-only persisted-identity check via
/// [`ChainState::check_identity_without_stamping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityCheckOutcome {
    /// Database already carried a valid persisted identity matching `expected`.
    Matched,
    /// Database was unstamped and completely empty (no finalized, reversible, or live-overlay rows,
    /// and no non-empty reserved Wire slots 34/35); eligible to stamp on a writable open.
    UnstampedEmpty,
    /// Database was an unstamped pre-Step-3 Spring (`beta.2`) database with matching
    /// `GlobalPropertyRow.chain_id` and absent/empty reserved Wire slots 34/35; eligible to migrate
    /// on a writable open.
    UnstampedSpringMigratable,
}

/// Outcome of [`ChainState::verify_or_stamp_identity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityVerificationOutcome {
    /// Database already carried a valid persisted identity matching `expected`.
    Matched,
    /// Database was empty; durably stamped `expected` for the first time.
    StampedNew,
    /// Database was an unstamped pre-Step-3 Spring (`beta.2`) database whose
    /// `GlobalPropertyRow.chain_id` matched `expected.chain_id` and whose reserved Wire slots
    /// 34/35 were absent or empty; durably stamped `expected` once.
    MigratedUnstampedSpring,
}

/// Outcome of strictly read-only identity + slot-map verification via
/// [`ChainState::check_identity_and_slot_map_without_stamping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityAndSlotMapCheckOutcome {
    /// Both persisted `identity:v1` and persisted `slot_map:v1` matched the expected profile.
    Matched,
    /// Existing pre-PR-5 built-in Spring database (`identity:v1` matched Spring, `slot_map:v1`
    /// absent): opens cleanly assuming canonical core-only Spring [`SlotMap`] in memory with
    /// zero silent on-disk migration.
    PrePr5SpringWithoutSlotMap,
    /// Brand-new empty state DB (neither `identity:v1` nor `slot_map:v1` stamped yet).
    UnstampedEmpty,
    /// Existing unstamped pre-Step-3 Spring database with valid `GlobalPropertyRow`: eligible
    /// for Spring `identity:v1` stamp while leaving `slot_map:v1` unmigrated (canonical Spring
    /// slot map assumed in memory, zero silent slot-map migration).
    UnstampedSpringMigratableWithoutSlotMap,
}

/// Outcome of [`ChainState::verify_or_stamp_identity_and_slot_map`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityAndSlotMapOutcome {
    /// Existing persisted `identity:v1` and `slot_map:v1` both matched.
    Matched,
    /// Existing pre-PR-5 Spring database (`identity:v1` matched, `slot_map:v1` absent) opened
    /// cleanly assuming canonical Spring [`SlotMap`] in memory with ZERO silent on-disk
    /// migration (`slot_map:v1` was NOT written).
    MatchedPrePr5SpringInMemory,
    /// Brand-new empty database stamped atomically with both `identity:v1` and `slot_map:v1`.
    StampedNew,
    /// Existing unstamped pre-Step-3 Spring database stamped with Spring `identity:v1` only;
    /// `slot_map:v1` left absent with canonical Spring [`SlotMap`] assumed in memory (ZERO
    /// silent slot-map migration).
    MigratedUnstampedSpringInMemorySlotMap,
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

    /// Opens an existing `redb 5.0`-backed [`ChainState`] strictly read-only without creating files
    /// or writing identity stamps.
    pub fn open_redb_read_only(
        db_path: impl AsRef<Path>,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = RedbBackend::open_read_only(db_path)?;
        Ok(Self::with_backend(backend, limits))
    }

    /// Opens an existing `redb 5.0`-backed [`ChainState`] strictly read-only with an explicit page
    /// cache size.
    pub fn open_redb_read_only_with_cache(
        db_path: impl AsRef<Path>,
        cache_bytes: usize,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = RedbBackend::open_read_only_with_cache(db_path, cache_bytes)?;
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

    /// Opens an existing `libmdbx 0.9`-backed [`ChainState`] directory strictly read-only
    /// (`MDBX_RDONLY`) without creating directories, running write transactions, or stamping.
    pub fn open_mdbx_read_only(
        db_dir: impl AsRef<Path>,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = MdbxBackend::open_read_only(db_dir)?;
        Ok(Self::with_backend(backend, limits))
    }

    /// Opens an existing `libmdbx 0.9`-backed [`ChainState`] directory strictly read-only with
    /// explicit table/reader limits.
    pub fn open_mdbx_read_only_with_options(
        db_dir: impl AsRef<Path>,
        options: MdbxOptions,
        limits: ReversibleLimits,
    ) -> Result<Self, StateError> {
        let backend = MdbxBackend::open_read_only_with_options(db_dir, options)?;
        Ok(Self::with_backend(backend, limits))
    }
}

impl<B: FinalizedBackend> ChainState<B> {
    /// Wraps any [`FinalizedBackend`] with reversible overlay and flat reusable nested undo support.
    #[must_use]
    pub fn with_backend(backend: B, limits: ReversibleLimits) -> Self {
        Self {
            backend,
            live_overlay: Box::new(std::array::from_fn(|_| BTreeMap::new())),
            live_overlay_live: Box::new(std::array::from_fn(|_| BTreeSet::new())),
            tombstone_skips: RefCell::new(Box::new(std::array::from_fn(|_| BTreeMap::new()))),
            live_overlay_tombstones: [0usize; NUM_STORAGE_SLOTS],
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            undo_frames: Vec::with_capacity(8),
            speculative_block_open: false,
            speculative_block_generation: 0,
            undo_journal: Vec::with_capacity(INITIAL_UNDO_JOURNAL_CAP),
            dirty_entries: Vec::with_capacity(INITIAL_DIRTY_ENTRIES_CAP),
            dirty_index: Box::new(std::array::from_fn(|_| {
                HashMap::with_hasher(RandomState::new())
            })),
            dirty_slot_mask: 0,
            oversized_dirty_slots_mask: 0,
            block_peak_undo_journal_len: 0,
            block_peak_dirty_entries_len: 0,
            undo_journal_quiet_blocks: 0,
            dirty_quiet_blocks: 0,
            dirty_op_seq: 0,
            next_undo_id: 1,
            reversible: ReversibleOverlay::new(limits),
            slot_map: SlotMap::spring(),
            snapshot_registry: SnapshotSectionRegistry::spring(),
            committed_lib: 0,
            lib_sync_interval: 1,
            lib_commits_since_sync: 0,
            async_periodic_sync: false,
            capture_last_write_set: false,
            last_write_set: None,
        }
    }

    #[inline]
    fn clear_tombstone_skips(&mut self) {
        for map in self.tombstone_skips.get_mut().iter_mut() {
            map.clear();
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

    /// Enables or disables off-thread asynchronous periodic `fsync` barriers via
    /// [`FinalizedBackend::sync_async`] during `commit_irreversible` (preserving atomic CoW
    /// MDBX commits on the writer thread and synchronous [`Self::sync_backend`] on shutdown and
    /// snapshot export).
    pub fn set_async_periodic_sync(&mut self, enabled: bool) {
        self.async_periodic_sync = enabled;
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

    /// Reads the persisted chain/profile [`PersistedIdentity`] from backend metadata strictly
    /// outside [`StorageSlot::ALL`] (`Ok(None)` if unstamped; fails closed on corruption).
    pub fn persisted_identity(&self) -> Result<Option<PersistedIdentity>, StateError> {
        self.backend.read_persisted_identity()
    }

    /// Reads the persisted [`SlotMap`] (`slot_map:v1`) from backend metadata strictly outside
    /// [`StorageSlot::ALL`] (`Ok(None)` if absent; fails closed on corruption).
    pub fn persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
        self.backend.read_persisted_slot_map()
    }

    /// Returns the active in-memory [`SlotMap`] governing slot-ID validation on WAL decode and
    /// legacy snapshot sort-tag decoding.
    #[must_use]
    pub const fn slot_map(&self) -> &SlotMap {
        &self.slot_map
    }

    /// Sets the active in-memory [`SlotMap`] for this [`ChainState`] and its [`ReversibleOverlay`].
    ///
    /// Restricted to `pub(crate)` so external callers can only activate a slot map through a
    /// verified entry point ([`Self::verify_or_stamp_identity_and_activate_slot_map`] or
    /// [`Self::verify_read_only_and_activate_slot_map`]).
    pub(crate) fn set_slot_map(&mut self, slot_map: SlotMap) {
        self.reversible.set_slot_map(slot_map.clone());
        self.slot_map = slot_map;
    }

    /// Returns `true` iff both finalized backend slots (`StorageSlot::ALL`) and in-memory
    /// uncommitted/reversible overlays are completely empty.
    pub fn is_empty_state(&self) -> Result<bool, StateError> {
        if self.reversible.total_blocks() > 0 {
            return Ok(false);
        }
        if self.live_overlay.iter().any(|m| !m.is_empty()) {
            return Ok(false);
        }
        self.backend.is_empty_finalized()
    }

    /// Returns `true` iff any permanently retired pre-#116 Wire database artifact is present:
    /// either a non-empty reserved Wire table (`wire_kv` / `wire_kv_index`, slots 34/35) OR the
    /// retired `wire_kv_limits:v1` metadata key inside [`StorageSlot::SnapshotMeta`].
    pub fn has_reserved_wire_artifacts(&self) -> Result<bool, StateError> {
        if self.backend.has_non_empty_reserved_wire_slots()? {
            return Ok(true);
        }
        Ok(self
            .get_slot(
                StorageSlot::SnapshotMeta,
                crate::backend::RESERVED_WIRE_KV_LIMITS_META_KEY,
            )?
            .is_some())
    }

    /// Strictly read-only identity check that NEVER writes a stamp.
    ///
    /// - Validates `expected` (non-empty strings, non-zero `chain_id`).
    /// - If an identity record is already persisted: fails closed on corruption, ANY field
    ///   mismatch (`profile_id`, `module_name`, `module_version`, `interface_version`,
    ///   `storage_schema_version`, `chain_id`), OR a non-zero `GlobalPropertyRow.chain_id`
    ///   contradicting `expected.chain_id`.
    /// - If unstamped:
    ///   - Refuses immediately if any permanently retired pre-#116 Wire artifact is present
    ///     (non-empty `wire_kv` / `wire_kv_index` slots 34/35 OR `wire_kv_limits:v1` in
    ///     [`StorageSlot::SnapshotMeta`]).
    ///   - If the state DB is empty (zero finalized, reversible, and live-overlay rows): returns
    ///     [`IdentityCheckOutcome::UnstampedEmpty`].
    ///   - If non-empty: enforces Spring-only migration (refuses any non-Spring `expected`
    ///     identity), decodes `GlobalPropertyRow`, requires non-zero `chain_id` matching
    ///     `expected.chain_id`, and returns [`IdentityCheckOutcome::UnstampedSpringMigratable`].
    pub fn check_identity_without_stamping(
        &self,
        expected: &PersistedIdentity,
    ) -> Result<IdentityCheckOutcome, StateError> {
        expected.validate().map_err(|e| {
            StateError::InvalidOperation(format!("invalid expected persisted identity: {e}"))
        })?;

        if let Some(found) = self.backend.read_persisted_identity()? {
            if let Some(mismatch) = expected.describe_mismatch(&found) {
                return Err(StateError::InvalidOperation(format!(
                    "state database persisted identity mismatch: {mismatch} (found: {found}; expected: {expected})"
                )));
            }
            if let Some(gp) = self.get_global_property()? {
                let gp_chain_id = Checksum256::from_bytes(gp.chain_id);
                if !gp_chain_id.is_zero() && gp_chain_id != expected.chain_id {
                    return Err(StateError::InvalidOperation(format!(
                        "state database persisted identity chain_id {} contradicts global_property_object (belongs to chain_id {gp_chain_id})",
                        expected.chain_id
                    )));
                }
            }
            return Ok(IdentityCheckOutcome::Matched);
        }

        // Pre-#116 Wire DB guard: permanently retired slots 34 (`wire_kv`) and 35
        // (`wire_kv_index`) MUST be absent or empty AND `wire_kv_limits:v1` MUST be absent
        // before accepting or stamping an unstamped DB.
        if self.has_reserved_wire_artifacts()? {
            return Err(StateError::InvalidOperation(
                "refusing to open or migrate unstamped state database: pre-#116 Wire storage artifacts (`wire_kv` / `wire_kv_index` slots 34/35 or `wire_kv_limits:v1`) are present"
                    .to_owned(),
            ));
        }

        if self.is_empty_state()? {
            return Ok(IdentityCheckOutcome::UnstampedEmpty);
        }

        // Non-empty unstamped DB (`beta.2`): strictly Spring-only migration.
        if !expected.is_builtin_spring() {
            return Err(StateError::InvalidOperation(format!(
                "refusing to migrate unstamped non-empty state database for non-Spring identity ({expected}): only built-in Spring (profile='{SPRING_PROFILE_ID}', module='{SPRING_MODULE_NAME}@{SPRING_MODULE_VERSION}', interface_version={PROFILE_INTERFACE_VERSION}, storage_schema_version={SPRING_STORAGE_SCHEMA_VERSION}) may migrate unstamped databases"
            )));
        }

        let gp = self.get_global_property()?.ok_or_else(|| {
            StateError::InvalidOperation(
                "refusing to migrate unstamped non-empty state database: missing global_property_object"
                    .to_owned(),
            )
        })?;
        let found_cid = Checksum256::from_bytes(gp.chain_id);
        if found_cid.is_zero() {
            return Err(StateError::InvalidOperation(
                "refusing to migrate unstamped non-empty state database: global_property_object has all-zero chain_id"
                    .to_owned(),
            ));
        }
        if found_cid != expected.chain_id {
            return Err(StateError::InvalidOperation(format!(
                "unstamped state database belongs to chain_id {found_cid}, refusing to open against expected chain_id {}",
                expected.chain_id
            )));
        }
        Ok(IdentityCheckOutcome::UnstampedSpringMigratable)
    }

    /// Verifies the persisted identity against `expected`, stamping `expected` durably once if the
    /// database is newly created/empty or an eligible unstamped Spring (`beta.2`) database.
    ///
    /// Fails closed on any corruption, mismatch, non-empty reserved Wire slots 34/35, missing/zero
    /// `GlobalPropertyRow.chain_id`, or non-Spring migration attempt — without modifying on-disk
    /// state.
    pub fn verify_or_stamp_identity(
        &self,
        expected: &PersistedIdentity,
    ) -> Result<IdentityVerificationOutcome, StateError> {
        match self.check_identity_without_stamping(expected)? {
            IdentityCheckOutcome::Matched => Ok(IdentityVerificationOutcome::Matched),
            IdentityCheckOutcome::UnstampedEmpty => {
                self.backend.write_persisted_identity(expected)?;
                Ok(IdentityVerificationOutcome::StampedNew)
            }
            IdentityCheckOutcome::UnstampedSpringMigratable => {
                self.backend.write_persisted_identity(expected)?;
                Ok(IdentityVerificationOutcome::MigratedUnstampedSpring)
            }
        }
    }

    /// Strictly read-only verification of BOTH persisted [`PersistedIdentity`] (`identity:v1`)
    /// and persisted [`SlotMap`] (`slot_map:v1`), NEVER writing or mutating on-disk metadata.
    ///
    /// # Pre-PR-5 Compatibility (Zero Silent Migration)
    /// - If `slot_map:v1` is present on disk: fails closed on any corruption or layout mismatch
    ///   against `expected_slot_map` (including core slot changes, retired slot tampering, or
    ///   module slot additions/removals/renames; runtime L1 cache policy is not part of persisted
    ///   slot-map layout equality).
    /// - If `slot_map:v1` is absent and `identity:v1` already matches built-in `"spring"` (or
    ///   the database is an eligible unstamped pre-Step-3 Spring DB) and `expected_slot_map` is
    ///   canonical core-only Spring: returns a pre-PR-5 compatibility outcome so the caller
    ///   assumes [`SlotMap::spring`] in memory without migrating on disk.
    /// - If `slot_map:v1` is absent on an existing non-Spring database (or when a non-Spring
    ///   slot map is expected on an already-stamped database): fails closed.
    /// - If `slot_map:v1` is present without `identity:v1`: fails closed (inconsistent metadata).
    pub fn check_identity_and_slot_map_without_stamping(
        &self,
        expected_identity: &PersistedIdentity,
        expected_slot_map: &SlotMap,
    ) -> Result<IdentityAndSlotMapCheckOutcome, StateError> {
        let id_outcome = self.check_identity_without_stamping(expected_identity)?;
        let persisted_map = self.backend.read_persisted_slot_map()?;

        match (id_outcome, persisted_map) {
            (IdentityCheckOutcome::Matched, Some(found_map)) => {
                if let Some(mismatch) = expected_slot_map.describe_mismatch(&found_map) {
                    return Err(StateError::InvalidOperation(format!(
                        "state database persisted slot map mismatch: {mismatch}"
                    )));
                }
                Ok(IdentityAndSlotMapCheckOutcome::Matched)
            }
            (IdentityCheckOutcome::Matched, None) => {
                if expected_identity.is_builtin_spring() && expected_slot_map.is_canonical_spring()
                {
                    Ok(IdentityAndSlotMapCheckOutcome::PrePr5SpringWithoutSlotMap)
                } else {
                    Err(StateError::InvalidOperation(format!(
                        "refusing to open non-Spring state database ({expected_identity}) without persisted slot map (`slot_map:v1`): only pre-PR-5 built-in Spring databases may open without a persisted slot map"
                    )))
                }
            }
            (IdentityCheckOutcome::UnstampedEmpty, Some(_)) => Err(StateError::InvalidOperation(
                "state database contains persisted slot map (`slot_map:v1`) without persisted identity (`identity:v1`); refusing inconsistent metadata".to_owned(),
            )),
            (IdentityCheckOutcome::UnstampedEmpty, None) => {
                Ok(IdentityAndSlotMapCheckOutcome::UnstampedEmpty)
            }
            (IdentityCheckOutcome::UnstampedSpringMigratable, Some(_)) => {
                Err(StateError::InvalidOperation(
                    "unstamped state database contains persisted slot map (`slot_map:v1`) without persisted identity (`identity:v1`); refusing inconsistent metadata".to_owned(),
                ))
            }
            (IdentityCheckOutcome::UnstampedSpringMigratable, None) => {
                if expected_identity.is_builtin_spring() && expected_slot_map.is_canonical_spring()
                {
                    Ok(IdentityAndSlotMapCheckOutcome::UnstampedSpringMigratableWithoutSlotMap)
                } else {
                    Err(StateError::InvalidOperation(format!(
                        "refusing to open unstamped state database without persisted slot map for non-Spring profile ({expected_identity})"
                    )))
                }
            }
        }
    }

    /// Verifies both [`PersistedIdentity`] and [`SlotMap`] against the database, stamping both
    /// atomically ONLY when creating a brand-new empty database.
    ///
    /// Existing pre-PR-5 Spring databases (no `slot_map:v1` yet) open cleanly assuming
    /// [`SlotMap::spring`] in memory with **ZERO silent migration** of `slot_map:v1` on disk.
    /// Non-Spring profiles fail closed if `slot_map:v1` is missing on an existing database.
    pub fn verify_or_stamp_identity_and_slot_map(
        &self,
        expected_identity: &PersistedIdentity,
        expected_slot_map: &SlotMap,
    ) -> Result<IdentityAndSlotMapOutcome, StateError> {
        match self
            .check_identity_and_slot_map_without_stamping(expected_identity, expected_slot_map)?
        {
            IdentityAndSlotMapCheckOutcome::Matched => Ok(IdentityAndSlotMapOutcome::Matched),
            IdentityAndSlotMapCheckOutcome::PrePr5SpringWithoutSlotMap => {
                // Zero silent migration: leave `slot_map:v1` absent on pre-PR-5 Spring DBs
                // and operate with canonical `SlotMap::spring()` in memory.
                Ok(IdentityAndSlotMapOutcome::MatchedPrePr5SpringInMemory)
            }
            IdentityAndSlotMapCheckOutcome::UnstampedEmpty => {
                self.backend
                    .write_persisted_identity_and_slot_map(expected_identity, expected_slot_map)?;
                Ok(IdentityAndSlotMapOutcome::StampedNew)
            }
            IdentityAndSlotMapCheckOutcome::UnstampedSpringMigratableWithoutSlotMap => {
                // Preserve PR 1a Spring identity stamp while performing zero silent `slot_map:v1`
                // migration on pre-PR-5 Spring databases.
                self.backend.write_persisted_identity(expected_identity)?;
                Ok(IdentityAndSlotMapOutcome::MigratedUnstampedSpringInMemorySlotMap)
            }
        }
    }

    /// Runs [`Self::verify_or_stamp_identity_and_slot_map`] and activates `expected_slot_map`
    /// in memory on this [`ChainState`] and its [`ReversibleOverlay`].
    pub fn verify_or_stamp_identity_and_activate_slot_map(
        &mut self,
        expected_identity: &PersistedIdentity,
        expected_slot_map: &SlotMap,
    ) -> Result<IdentityAndSlotMapOutcome, StateError> {
        let outcome =
            self.verify_or_stamp_identity_and_slot_map(expected_identity, expected_slot_map)?;
        self.set_slot_map(expected_slot_map.clone());
        Ok(outcome)
    }

    /// Strictly read-only verification of [`PersistedIdentity`] (`identity:v1`) and [`SlotMap`]
    /// (`slot_map:v1`), activating `expected_slot_map` in memory ONLY if verification succeeds.
    ///
    /// Never writes or mutates on-disk metadata. When `allow_incomplete_snapshot_recovery` is
    /// `true` (used by `--reset-from-snapshot` when recovering an interrupted snapshot import),
    /// still fails closed on any persisted identity/slot-map mismatch, corrupt metadata bytes,
    /// orphan `slot_map:v1` without `identity:v1`, retired slot 34/35 artifacts, non-Spring
    /// missing slot map, non-Spring unstamped non-empty DB, or contradicting
    /// `GlobalPropertyRow.chain_id`.
    pub fn verify_read_only_and_activate_slot_map(
        &mut self,
        expected_identity: &PersistedIdentity,
        expected_slot_map: &SlotMap,
        allow_incomplete_snapshot_recovery: bool,
    ) -> Result<(), StateError> {
        expected_identity.validate().map_err(|e| {
            StateError::InvalidOperation(format!("invalid expected persisted identity: {e}"))
        })?;

        if allow_incomplete_snapshot_recovery {
            let persisted = self.backend.read_persisted_identity()?;
            let persisted_slot_map = self.backend.read_persisted_slot_map()?;
            if let Some(found) = persisted {
                if let Some(mismatch) = expected_identity.describe_mismatch(&found) {
                    return Err(StateError::InvalidOperation(format!(
                        "state database persisted identity mismatch: {mismatch} (found: {found}; expected: {expected_identity})"
                    )));
                }
                match persisted_slot_map {
                    Some(found_map) => {
                        if let Some(mismatch) = expected_slot_map.describe_mismatch(&found_map) {
                            return Err(StateError::InvalidOperation(format!(
                                "state database persisted slot map mismatch: {mismatch}"
                            )));
                        }
                    }
                    None => {
                        if !(expected_identity.is_builtin_spring()
                            && expected_slot_map.is_canonical_spring())
                        {
                            return Err(StateError::InvalidOperation(format!(
                                "refusing to reset or open non-Spring state database ({expected_identity}) without persisted slot map (`slot_map:v1`)"
                            )));
                        }
                    }
                }
            } else {
                if persisted_slot_map.is_some() {
                    return Err(StateError::InvalidOperation(
                        "state database contains persisted slot map (`slot_map:v1`) without persisted identity (`identity:v1`); refusing inconsistent metadata".to_owned(),
                    ));
                }
                if self.has_reserved_wire_artifacts()? {
                    return Err(StateError::InvalidOperation(
                        "refusing to reset or migrate unstamped state database: pre-#116 Wire storage artifacts (`wire_kv` / `wire_kv_index` slots 34/35 or `wire_kv_limits:v1`) are present"
                            .to_owned(),
                    ));
                }
                if !self.is_empty_state()? && !expected_identity.is_builtin_spring() {
                    return Err(StateError::InvalidOperation(format!(
                        "refusing to reset or migrate unstamped non-empty state database for non-Spring identity ({expected_identity}): only built-in Spring may migrate unstamped databases"
                    )));
                }
            }
            if let Some(gp) = self.get_global_property()? {
                let found_cid = Checksum256::from_bytes(gp.chain_id);
                if !found_cid.is_zero() && found_cid != expected_identity.chain_id {
                    return Err(StateError::InvalidOperation(format!(
                        "existing persistent state belongs to chain_id {found_cid}, refusing to run against expected chain_id {}",
                        expected_identity.chain_id
                    )));
                }
            }
        } else {
            let _ = self.check_identity_and_slot_map_without_stamping(
                expected_identity,
                expected_slot_map,
            )?;
        }

        self.set_slot_map(expected_slot_map.clone());
        Ok(())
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

    /// Allocated capacity of the reusable per-block dirty-entry vector.
    #[must_use]
    pub fn dirty_entries_capacity(&self) -> usize {
        self.dirty_entries.capacity()
    }

    /// Sum of allocated capacities across all per-slot `dirty_index` hash maps.
    #[must_use]
    pub fn dirty_index_total_capacity(&self) -> usize {
        self.dirty_index.iter().map(HashMap::capacity).sum()
    }

    /// Conservative allocated byte footprint of transient per-block undo/dirty buffers
    /// (`undo_journal`, `dirty_entries`, and all `dirty_index` slot tables).
    #[must_use]
    pub fn transient_buffer_allocated_bytes(&self) -> usize {
        let journal_bytes = self
            .undo_journal
            .capacity()
            .saturating_mul(std::mem::size_of::<UndoEntry>());
        let dirty_vec_bytes = self
            .dirty_entries
            .capacity()
            .saturating_mul(std::mem::size_of::<DirtyEntry>());
        let dirty_index_bytes = self
            .dirty_index_total_capacity()
            .saturating_mul(std::mem::size_of::<StackKey>() + std::mem::size_of::<usize>());
        journal_bytes
            .saturating_add(dirty_vec_bytes)
            .saturating_add(dirty_index_bytes)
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
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            let post_val = match self.live_overlay[entry.slot as usize].get(entry.key.as_slice()) {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            if pre_val == post_val {
                continue;
            }
            diffs.push((table, entry.key.as_slice().to_vec(), pre_val, post_val));
        }
        diffs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(diffs)
    }

    /// Returns uncommitted chainbase table diffs enriched with exact block-local
    /// `first_modify_seq`, `remove_seq`, and `recreate_seq` sequence numbers so Layer 4 SHiP
    /// emission reproduces Spring `chainbase::undo_index` semantics (`undo_index.hpp:755-855`,
    /// PRR-060):
    /// - Preserves surviving no-op writes (`pre == post` with `first_modify_seq.is_some()`),
    /// - Preserves same-block remove+recreate (`pre.is_some() && post.is_some() && remove_seq.is_some()`),
    /// - Skips keys created and removed in the same block (`pre.is_none() && post.is_none()`), and
    /// - Skips keys whose every mutation was undone by nested `undo_session()` rollbacks.
    pub fn uncommitted_table_diffs_ordered(&self) -> Result<Vec<OrderedTableDiff>, StateError> {
        let mut diffs = Vec::with_capacity(self.dirty_entries.len());
        for entry in &self.dirty_entries {
            let Some(table) = entry.slot.as_chainbase_table() else {
                continue;
            };
            if entry.first_modify_seq.is_none()
                && entry.remove_seq.is_none()
                && entry.recreate_seq.is_none()
            {
                continue;
            }
            let pre_value = match &entry.prev_at_start {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            let post_value = match self.live_overlay[entry.slot as usize].get(entry.key.as_slice())
            {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            if pre_value.is_none() && post_value.is_none() {
                continue;
            }
            diffs.push(OrderedTableDiff {
                table,
                key: entry.key.as_slice().to_vec(),
                pre_value,
                post_value,
                first_modify_seq: entry.first_modify_seq,
                remove_seq: entry.remove_seq,
                recreate_seq: entry.recreate_seq,
            });
        }
        diffs.sort_unstable_by(|a, b| a.table.cmp(&b.table).then_with(|| a.key.cmp(&b.key)));
        Ok(diffs)
    }

    /// Returns uncommitted chronologically sequenced diffs for registry-assigned module storage
    /// slots (`>= 64`) in this block session.
    ///
    /// Scans uncommitted [`StorageSlot::SnapshotMeta`] mutations via
    /// `snapshot_io::registry::parse_module_row_key` (single source of truth for
    /// [`crate::MODULE_TABLE_ROW_META_PREFIX`] = `mtbl:<slot_id>:<key>`), failing closed with
    /// [`StateError::InvalidOperation`] on any malformed `mtbl:` key and returning
    /// [`OrderedModuleSlotDiff`] entries preserving exact `pre_value`, `post_value`,
    /// `first_modify_seq`, `remove_seq`, and `recreate_seq` semantics.
    pub fn uncommitted_module_slot_diffs_ordered(
        &self,
    ) -> Result<Vec<OrderedModuleSlotDiff>, StateError> {
        let mut diffs = Vec::new();
        for entry in &self.dirty_entries {
            if entry.slot != StorageSlot::SnapshotMeta {
                continue;
            }
            let Some((slot_id, row_key)) =
                crate::snapshot_io::parse_module_row_key(entry.key.as_slice())?
            else {
                continue;
            };
            if entry.first_modify_seq.is_none()
                && entry.remove_seq.is_none()
                && entry.recreate_seq.is_none()
            {
                continue;
            }
            let pre_value = match &entry.prev_at_start {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            let post_value = match self.live_overlay[entry.slot as usize].get(entry.key.as_slice())
            {
                Some(ov) => ov.value.clone(),
                None => self.backend.get(entry.slot, entry.key.as_slice())?,
            };
            if pre_value.is_none() && post_value.is_none() {
                continue;
            }
            diffs.push(OrderedModuleSlotDiff {
                slot_id,
                key: row_key.to_vec(),
                pre_value,
                post_value,
                first_modify_seq: entry.first_modify_seq,
                remove_seq: entry.remove_seq,
                recreate_seq: entry.recreate_seq,
            });
        }
        diffs.sort_unstable_by(|a, b| a.slot_id.cmp(&b.slot_id).then_with(|| a.key.cmp(&b.key)));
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
        if self.speculative_block_open || !self.undo_frames.is_empty() {
            return Err(StateError::InvalidOperation(format!(
                "cannot open BlockSession while {} undo session(s) are already open (speculative_block_open={})",
                self.undo_frames.len(),
                self.speculative_block_open
            )));
        }
        self.start_session(UndoLevel::Block);
        let read_scope = self.backend.begin_read_scope()?;
        Ok(BlockSession {
            state: self,
            _read_scope: read_scope,
            finished: false,
        })
    }

    /// Returns `true` iff an explicit speculative pending block session (`UndoLevel::Block` at
    /// depth 1) is currently open on this [`ChainState`].
    #[must_use]
    pub const fn has_speculative_block(&self) -> bool {
        self.speculative_block_open
    }

    /// Monotonic generation counter bumped whenever a speculative pending block is opened,
    /// aborted, or cleared. Multi-pass rebuild cursors compare against this counter so any direct
    /// controller abort invalidates stale continuation state.
    #[must_use]
    pub const fn speculative_block_generation(&self) -> u64 {
        self.speculative_block_generation
    }

    /// Opens an unborrowed root [`UndoLevel::Block`] undo session (depth 1) for speculative
    /// pending-block transactions without pinning a long-lived backend MVCC read scope.
    ///
    /// Fails closed if any undo session or uncommitted dirty state is already open. Callers
    /// MUST abort this session via [`Self::abort_speculative_block`] before any canonical block
    /// apply, production, fork switch, LIB commit, snapshot export, or shutdown.
    pub fn begin_speculative_block(&mut self) -> Result<(), StateError> {
        if self.speculative_block_open
            || !self.undo_frames.is_empty()
            || !self.dirty_entries.is_empty()
        {
            return Err(StateError::InvalidOperation(format!(
                "cannot begin speculative block while speculative_block_open={}, undo_depth={}, dirty_entries={}",
                self.speculative_block_open,
                self.undo_frames.len(),
                self.dirty_entries.len()
            )));
        }
        self.start_session(UndoLevel::Block);
        self.speculative_block_open = true;
        self.speculative_block_generation = self.speculative_block_generation.wrapping_add(1);
        Ok(())
    }

    /// Opens a nested [`UndoLevel::Transaction`] session (depth 2) inside an already-open
    /// speculative pending block session.
    ///
    /// Automatically rolls back on drop unless [`UndoSession::squash`] is called.
    pub fn begin_speculative_transaction(&mut self) -> Result<StateUndoSession<'_, B>, StateError> {
        if !self.speculative_block_open
            || self.undo_frames.len() != 1
            || self.undo_frames[0].level != UndoLevel::Block
        {
            return Err(StateError::InvalidOperation(format!(
                "cannot begin speculative transaction without an active root speculative block (speculative_block_open={}, undo_depth={})",
                self.speculative_block_open,
                self.undo_frames.len()
            )));
        }
        self.begin_undo_session(UndoLevel::Transaction)
    }

    /// Aborts any open speculative pending block session and restores `live_overlay` to the exact
    /// pre-speculative head state (`undo_depth == 0`).
    ///
    /// Enforces the exact undo-depth invariant:
    /// - when `speculative_block_open == true`, requires `undo_depth == 1` (`UndoLevel::Block`),
    ///   rolls it back, and verifies `undo_depth == 0`;
    /// - when `speculative_block_open == false`, verifies `undo_depth == 0`.
    ///
    /// Any other depth fails closed with [`StateError::InvalidOperation`].
    pub fn abort_speculative_block(&mut self) -> Result<(), StateError> {
        if self.speculative_block_open {
            if self.undo_frames.len() != 1 || self.undo_frames[0].level != UndoLevel::Block {
                return Err(StateError::InvalidOperation(format!(
                    "corrupt speculative block undo depth: expected 1 Block session, found {}",
                    self.undo_frames.len()
                )));
            }
            self.undo_session()?;
            self.speculative_block_open = false;
            self.speculative_block_generation = self.speculative_block_generation.wrapping_add(1);
            if !self.undo_frames.is_empty() {
                return Err(StateError::InvalidOperation(format!(
                    "speculative block abort left {} undo session(s) open",
                    self.undo_frames.len()
                )));
            }
            Ok(())
        } else if !self.undo_frames.is_empty() {
            Err(StateError::InvalidOperation(format!(
                "expected undo depth 0 with no speculative block open, found {}",
                self.undo_frames.len()
            )))
        } else {
            self.speculative_block_generation = self.speculative_block_generation.wrapping_add(1);
            Ok(())
        }
    }

    /// Pushes a new nested undo session watermark (`Block`, `ScheduledTx`, or `Transaction`)
    /// onto the flat reusable undo journal with zero heap allocation in the common case.
    pub fn start_session(&mut self, level: UndoLevel) -> usize {
        self.undo_frames.push(UndoFrameMark {
            level,
            journal_start: self.undo_journal.len(),
            dirty_start: self.dirty_entries.len(),
            start_undo_id: self.next_undo_id,
        });
        self.undo_frames.len()
    }

    /// Returns `true` iff the only active undo session is a root block session opened from a clean
    /// dirty-entry table (`dirty_start == 0`), where `dirty_entries[..].prev_at_start` already
    /// preserves every modified key's exact pre-block overlay state.
    #[inline]
    fn is_root_block_frame(&self) -> bool {
        self.undo_frames.len() == 1
            && self.undo_frames[0].level == UndoLevel::Block
            && self.undo_frames[0].dirty_start == 0
    }

    /// Squashes the top undo session into its parent session (or uncommitted block staging at depth 1)
    /// in `O(1)` time without moving records or freeing journal capacity.
    pub fn squash_session(&mut self) -> Result<(), StateError> {
        let Some(_mark) = self.undo_frames.pop() else {
            return Err(StateError::NoActiveUndoSession);
        };
        if self.undo_frames.is_empty() || self.is_root_block_frame() {
            // Outermost block session squashed into uncommitted block staging, OR a child
            // transaction squashed back into a clean root `BlockSession` (whose rollback restores
            // directly from `dirty_entries.prev_at_start`): clear journal immediately while
            // retaining backing heap capacity so `undo_journal` stays L1-hot across hundreds of
            // transactions per block instead of accumulating thousands of per-tx `UndoEntry` clones.
            self.block_peak_undo_journal_len = self
                .block_peak_undo_journal_len
                .max(self.undo_journal.len());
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
        if mark.level == UndoLevel::Block && mark.dirty_start == 0 && self.undo_frames.is_empty() {
            // Clean root block session rolled back: restore every key modified during the block
            // directly from `dirty_entries[..].prev_at_start`.
            let peak_dirty = self
                .block_peak_dirty_entries_len
                .max(self.dirty_entries.len());
            let skips = self.tombstone_skips.get_mut();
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
                            &mut self.live_overlay_live,
                            skips,
                            &mut self.live_overlay_tombstones,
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
                            &mut self.live_overlay_live,
                            skips,
                            &mut self.live_overlay_tombstones,
                            &mut self.live_overlay_bytes,
                            slot,
                            key.as_slice(),
                        );
                    }
                }
            }
            self.clear_tombstone_skips();
            self.clear_block_transient_buffers(peak_dirty, false, false);
            return Ok(());
        }
        self.block_peak_undo_journal_len = self
            .block_peak_undo_journal_len
            .max(self.undo_journal.len());
        self.block_peak_dirty_entries_len = self
            .block_peak_dirty_entries_len
            .max(self.dirty_entries.len());
        {
            let skips = self.tombstone_skips.get_mut();
            for rec in self.undo_journal.drain(mark.journal_start..).rev() {
                if let Some(&dirty_idx) =
                    self.dirty_index[rec.slot as usize].get(rec.key.as_slice())
                    && dirty_idx < mark.dirty_start
                {
                    let d = &mut self.dirty_entries[dirty_idx];
                    d.first_modify_seq = rec.prev_first_modify_seq;
                    d.remove_seq = rec.prev_remove_seq;
                    d.recreate_seq = rec.prev_recreate_seq;
                    d.last_undo_id = rec.prev_last_undo_id;
                }
                match rec.prev_overlay {
                    Some(prev) => {
                        overlay_insert_tracked(
                            &mut self.live_overlay,
                            &mut self.live_overlay_live,
                            skips,
                            &mut self.live_overlay_tombstones,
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
                            &mut self.live_overlay_live,
                            skips,
                            &mut self.live_overlay_tombstones,
                            &mut self.live_overlay_bytes,
                            rec.slot,
                            rec.key.as_slice(),
                        );
                    }
                }
            }
        }
        self.clear_tombstone_skips();
        for dirty in self.dirty_entries.drain(mark.dirty_start..) {
            let slot_idx = dirty.slot as usize;
            let idx_map = &mut self.dirty_index[slot_idx];
            idx_map.remove(dirty.key.as_slice());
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
                    || entry.first_modify_seq.is_some()
                    || entry.remove_seq.is_some()
                    || entry.recreate_seq.is_some()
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

    /// Clears all per-block dirty/undo tracking buffers and applies hysteresis-guarded shrinking
    /// when transient buffers have remained below their steady-state floor for
    /// [`TRANSIENT_SHRINK_QUIET_BLOCKS`] consecutive quiet **committed blocks** (`tick_hysteresis
    /// == true`), or immediately on full state reset/flush (`immediate_shrink == true`).
    ///
    /// Speculative rollbacks and failed block commits pass `tick_hysteresis = false` so repeated
    /// speculative transactions in `head` mode can never advance the quiet-block counter or induce
    /// shrink/regrow churn within a single block; a busy rollback still resets the quiet counter.
    fn clear_block_transient_buffers(
        &mut self,
        peak_dirty_len: usize,
        tick_hysteresis: bool,
        immediate_shrink: bool,
    ) {
        let peak_undo = self
            .block_peak_undo_journal_len
            .max(self.undo_journal.len());
        let peak_dirty = self
            .block_peak_dirty_entries_len
            .max(peak_dirty_len)
            .max(self.dirty_entries.len());
        self.block_peak_undo_journal_len = 0;
        self.block_peak_dirty_entries_len = 0;

        let mut mask = self.dirty_slot_mask;
        while mask != 0 {
            let slot_idx = mask.trailing_zeros() as usize;
            let idx_map = &mut self.dirty_index[slot_idx];
            idx_map.clear();
            if idx_map.capacity() > DIRTY_INDEX_SHRINK_HIGH_WATER {
                self.oversized_dirty_slots_mask |= 1u64 << slot_idx;
            }
            mask &= mask - 1;
        }
        self.dirty_slot_mask = 0;
        self.dirty_entries.clear();
        self.dirty_op_seq = 0;
        self.undo_journal.clear();

        if self.undo_journal.capacity() <= UNDO_JOURNAL_SHRINK_HIGH_WATER {
            self.undo_journal_quiet_blocks = 0;
        } else if immediate_shrink {
            self.undo_journal.shrink_to(UNDO_JOURNAL_SHRINK_FLOOR);
            self.undo_journal_quiet_blocks = 0;
        } else if peak_undo > UNDO_JOURNAL_SHRINK_FLOOR {
            self.undo_journal_quiet_blocks = 0;
        } else if tick_hysteresis {
            self.undo_journal_quiet_blocks = self.undo_journal_quiet_blocks.saturating_add(1);
            if self.undo_journal_quiet_blocks >= TRANSIENT_SHRINK_QUIET_BLOCKS {
                self.undo_journal.shrink_to(UNDO_JOURNAL_SHRINK_FLOOR);
                self.undo_journal_quiet_blocks = 0;
            }
        }

        let dirty_vec_oversized = self.dirty_entries.capacity() > DIRTY_ENTRIES_SHRINK_HIGH_WATER;
        let dirty_oversized = dirty_vec_oversized || self.oversized_dirty_slots_mask != 0;
        if !dirty_oversized {
            self.dirty_quiet_blocks = 0;
        } else if immediate_shrink {
            self.shrink_oversized_dirty_buffers();
            self.dirty_quiet_blocks = 0;
        } else if peak_dirty > DIRTY_ENTRIES_SHRINK_FLOOR {
            self.dirty_quiet_blocks = 0;
        } else if tick_hysteresis {
            self.dirty_quiet_blocks = self.dirty_quiet_blocks.saturating_add(1);
            if self.dirty_quiet_blocks >= TRANSIENT_SHRINK_QUIET_BLOCKS {
                self.shrink_oversized_dirty_buffers();
                self.dirty_quiet_blocks = 0;
            }
        }
    }

    fn shrink_oversized_dirty_buffers(&mut self) {
        if self.dirty_entries.capacity() > DIRTY_ENTRIES_SHRINK_HIGH_WATER {
            debug_assert!(self.dirty_entries.is_empty());
            self.dirty_entries.shrink_to(DIRTY_ENTRIES_SHRINK_FLOOR);
        }
        let mut oversized = self.oversized_dirty_slots_mask;
        while oversized != 0 {
            let slot_idx = oversized.trailing_zeros() as usize;
            let idx_map = &mut self.dirty_index[slot_idx];
            debug_assert!(idx_map.is_empty());
            if idx_map.capacity() > DIRTY_INDEX_SHRINK_HIGH_WATER {
                idx_map.shrink_to(DIRTY_INDEX_SHRINK_FLOOR);
            }
            oversized &= oversized - 1;
        }
        self.oversized_dirty_slots_mask = 0;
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
        self.commit_block_inner(block_num, block_id, sink, false, true, false)
    }

    fn commit_block_inner(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        sink: Option<&mut dyn DeltaSink>,
        from_open_block_session: bool,
        emit_write_set: bool,
        allow_over_cap_for_lib_advance: bool,
    ) -> Result<BlockWriteSet, StateError> {
        if self.speculative_block_open {
            return Err(StateError::InvalidOperation(
                "cannot commit reversible block while a speculative block session is open"
                    .to_owned(),
            ));
        }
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

        let build_mutations = emit_write_set || sink.is_some() || self.capture_last_write_set;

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
        let mut mutations = if build_mutations {
            Vec::with_capacity(dirty_len)
        } else {
            Vec::new()
        };
        let mut committed_indices = Vec::with_capacity(dirty_len);

        let is_root_block = from_open_block_session && self.is_root_block_frame();
        for idx in order {
            let entry = &mut self.dirty_entries[idx];
            let slot = entry.slot;
            let cur_opt = self.live_overlay[slot as usize].get(entry.key.as_slice());
            if cur_opt == entry.prev_at_start.as_ref() {
                continue;
            }
            let Some(cur_entry) = cur_opt else {
                continue;
            };
            committed_indices.push(idx);
            let key_vec = entry.key.as_slice().to_vec();

            match &cur_entry.value {
                Some(val) => {
                    forward_ops.push(StorageWriteOp::Put {
                        slot,
                        key: key_vec.clone(),
                        value: val.clone(),
                    });
                    if build_mutations && let Some(table) = slot.as_chainbase_table() {
                        mutations.push(TableMutation::Upsert {
                            table,
                            key: key_vec.clone(),
                            value: val.clone(),
                        });
                    }
                }
                None => {
                    forward_ops.push(StorageWriteOp::Delete {
                        slot,
                        key: key_vec.clone(),
                    });
                    if build_mutations && let Some(table) = slot.as_chainbase_table() {
                        mutations.push(TableMutation::Delete {
                            table,
                            key: key_vec.clone(),
                        });
                    }
                }
            }

            // Preserve `entry.prev_at_start` for clean root `BlockSession` commits (where
            // `undo_journal` was cleared on child tx squashes so `BlockSession::drop` rolls back
            // directly from `dirty_entries.prev_at_start` if `push_block_with_overlay_bytes` fails).
            let prev_entry = if from_open_block_session && !is_root_block {
                entry.prev_at_start.take()
            } else {
                entry.prev_at_start.clone()
            };
            reverse_ops.push(BlockReverseOp {
                slot,
                key: key_vec,
                prev_entry,
            });
        }

        let rev_block = ReversibleBlock::new(block_num, block_id, forward_ops, reverse_ops);
        if let Err(err) = self.reversible.push_block_with_options(
            rev_block,
            self.live_overlay_bytes,
            allow_over_cap_for_lib_advance,
        ) {
            if !from_open_block_session {
                // Revert all uncommitted mutations back to pre-block `live_overlay` state.
                let peak_dirty = self
                    .block_peak_dirty_entries_len
                    .max(self.dirty_entries.len());
                let skips = self.tombstone_skips.get_mut();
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
                                &mut self.live_overlay_live,
                                skips,
                                &mut self.live_overlay_tombstones,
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
                                &mut self.live_overlay_live,
                                skips,
                                &mut self.live_overlay_tombstones,
                                &mut self.live_overlay_bytes,
                                slot,
                                key.as_slice(),
                            );
                        }
                    }
                }
                self.clear_tombstone_skips();
                self.clear_block_transient_buffers(peak_dirty, false, false);
            }
            // When called from `BlockSession`, `undo_frames` (depth 1) remains intact so
            // `BlockSession::drop` atomically rolls back every mutation in reverse order!
            return Err(err);
        }

        // Point of no return for reversible state: stamp `modified_at_block` & finalize session.
        for idx in committed_indices {
            let entry = &self.dirty_entries[idx];
            if let Some(cur_entry) =
                self.live_overlay[entry.slot as usize].get_mut(entry.key.as_slice())
            {
                cur_entry.modified_at_block = Some(block_num);
            }
        }
        if self.speculative_block_open {
            return Err(StateError::InvalidOperation(
                "cannot commit reversible block while a speculative block session is open"
                    .to_owned(),
            ));
        }
        if from_open_block_session {
            let _ = self.undo_frames.pop();
        }
        let peak_dirty = self.dirty_entries.len();
        self.clear_block_transient_buffers(peak_dirty, true, false);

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
        Ok(self
            .pop_reversible_block_with_restore(false)?
            .map(|(bn, id, _)| (bn, id)))
    }

    /// Pops and reverts the head reversible block (for Savanna / DPoS fork switches), optionally
    /// collecting exact post-rollback chainbase pre-images (`Vec<TableMutation>`) for every
    /// chainbase key touched by the popped block (`PRR-079`).
    ///
    /// When `collect_restore == false`, returns an empty `Vec` with zero extra allocations or
    /// backend reads. When `collect_restore == true`, returns deterministic `(slot, key)`-ordered
    /// [`TableMutation::Upsert`] / [`TableMutation::Delete`] operations restoring a downstream
    /// mirror (e.g., WormDB / deep indexers) to the exact pre-block state — including keys written
    /// multiple times in the popped block, keys shadowing finalized state, and tombstoned deletes.
    #[allow(clippy::type_complexity)]
    pub fn pop_reversible_block_with_restore(
        &mut self,
        collect_restore: bool,
    ) -> Result<Option<(u32, Checksum256, Vec<TableMutation>)>, StateError> {
        if !self.undo_frames.is_empty() || !self.dirty_entries.is_empty() {
            return Err(StateError::InvalidOperation(
                "cannot pop reversible block while uncommitted mutations or undo sessions are active"
                    .to_owned(),
            ));
        }
        let Some(blk) = self.reversible.pop_head_block()? else {
            return Ok(None);
        };
        let mut touched_chainbase: Vec<(StorageSlot, ChainbaseTable, Vec<u8>)> = if collect_restore
        {
            Vec::with_capacity(blk.reverse_ops.len())
        } else {
            Vec::new()
        };
        {
            let skips = self.tombstone_skips.get_mut();
            for rec in blk.reverse_ops.into_iter().rev() {
                let maybe_table = if collect_restore {
                    rec.slot.as_chainbase_table()
                } else {
                    None
                };
                match rec.prev_entry {
                    None => {
                        overlay_remove_tracked(
                            &mut self.live_overlay,
                            &mut self.live_overlay_live,
                            skips,
                            &mut self.live_overlay_tombstones,
                            &mut self.live_overlay_bytes,
                            rec.slot,
                            &rec.key,
                        );
                        if let Some(table) = maybe_table {
                            touched_chainbase.push((rec.slot, table, rec.key));
                        }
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
                                &mut self.live_overlay_live,
                                skips,
                                &mut self.live_overlay_tombstones,
                                &mut self.live_overlay_bytes,
                                rec.slot,
                                &rec.key,
                            );
                            if let Some(table) = maybe_table {
                                touched_chainbase.push((rec.slot, table, rec.key));
                            }
                        } else {
                            let key_for_restore = if maybe_table.is_some() {
                                Some(rec.key.clone())
                            } else {
                                None
                            };
                            overlay_insert_tracked(
                                &mut self.live_overlay,
                                &mut self.live_overlay_live,
                                skips,
                                &mut self.live_overlay_tombstones,
                                &mut self.live_overlay_bytes,
                                &mut self.peak_live_overlay_bytes,
                                rec.slot,
                                StackKey::from_vec(rec.key),
                                prev,
                            );
                            if let (Some(table), Some(key_vec)) = (maybe_table, key_for_restore) {
                                touched_chainbase.push((rec.slot, table, key_vec));
                            }
                        }
                    }
                }
            }
        }
        self.clear_tombstone_skips();

        let mut restore = Vec::new();
        if collect_restore && !touched_chainbase.is_empty() {
            // `blk.reverse_ops` was iterated in reverse; restore deterministic ascending `(slot, key)` order.
            touched_chainbase.reverse();
            let _read_scope = self.begin_read_scope()?;
            restore.reserve(touched_chainbase.len());
            for (slot, table, key) in touched_chainbase {
                match self.get_slot(slot, &key)? {
                    Some(value) => restore.push(TableMutation::Upsert { table, key, value }),
                    None => restore.push(TableMutation::Delete { table, key }),
                }
            }
        }

        Ok(Some((blk.block_num, blk.block_id, restore)))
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
        if self.speculative_block_open || !self.undo_frames.is_empty() {
            return Err(StateError::InvalidOperation(format!(
                "cannot commit_irreversible while {} undo session(s) are open (speculative_block_open={})",
                self.undo_frames.len(),
                self.speculative_block_open
            )));
        }
        let backend = &self.backend;
        let lib_sync_interval = self.lib_sync_interval;
        let lib_commits_since_sync = &mut self.lib_commits_since_sync;
        let async_periodic_sync = self.async_periodic_sync;
        let live_overlay = &mut self.live_overlay;
        let live_overlay_live = &mut self.live_overlay_live;
        let tombstone_skips = self.tombstone_skips.get_mut();
        let live_overlay_tombstones = &mut self.live_overlay_tombstones;
        let live_overlay_bytes = &mut self.live_overlay_bytes;
        let committed_lib_ref = &self.committed_lib;

        let (spilled_count, hot_count, (commitments, max_finalized_bn, slot_op_counts, empty)) =
            self.reversible
                .with_finalized_up_to(lib_block_num, |blocks, spilled_count| {
                    if blocks.is_empty() {
                        return Ok((
                            Vec::new(),
                            *committed_lib_ref,
                            [0usize; NUM_STORAGE_SLOTS],
                            true,
                        ));
                    }

                    // Step 1: Run optional commitment hook across all newly finalized blocks STRICTLY BEFORE
                    // touching the durable backend, so a hook failure never pollutes persistent storage.
                    let mut commitments = Vec::with_capacity(blocks.len());
                    if let Some(h) = hook {
                        for blk in blocks {
                            let mutations = blk
                                .forward_ops
                                .iter()
                                .filter_map(|op| match op {
                                    StorageWriteOp::Put { slot, key, value } => slot
                                        .as_chainbase_table()
                                        .map(|table| TableMutation::Upsert {
                                            table,
                                            key: key.clone(),
                                            value: value.clone(),
                                        }),
                                    StorageWriteOp::Delete { slot, key } => slot
                                        .as_chainbase_table()
                                        .map(|table| TableMutation::Delete {
                                            table,
                                            key: key.clone(),
                                        }),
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

                    // Step 2: Atomic finalized backend commit. Bucket ops by `StorageSlot` (each
                    // block's `forward_ops` is already sorted by `(slot, key)` so Rust's driftsort
                    // merges runs in near-O(N)), deduplicate keeping the final write per key in
                    // ascending block order, and deliver strictly sorted per-slot slices to MDBX.
                    let total_raw_ops: usize = blocks.iter().map(|b| b.forward_ops.len()).sum();
                    let mut slot_op_counts = [0usize; NUM_STORAGE_SLOTS];
                    let combined_refs: Vec<&StorageWriteOp> = if total_raw_ops == 0 {
                        Vec::new()
                    } else {
                        let mut per_slot: [Vec<(&[u8], usize, &StorageWriteOp)>;
                            NUM_STORAGE_SLOTS] = std::array::from_fn(|_| Vec::new());
                        let mut seq = 0usize;
                        for blk in blocks {
                            for op in &blk.forward_ops {
                                let (slot, key) = match op {
                                    StorageWriteOp::Put { slot, key, .. }
                                    | StorageWriteOp::Delete { slot, key } => {
                                        (*slot, key.as_slice())
                                    }
                                };
                                per_slot[slot as usize].push((key, seq, op));
                                seq += 1;
                            }
                        }
                        let mut deduped = Vec::with_capacity(total_raw_ops);
                        for (slot_idx, bucket) in per_slot.iter_mut().enumerate() {
                            if bucket.is_empty() {
                                continue;
                            }
                            if blocks.len() > 1 {
                                bucket.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
                            }
                            let start_len = deduped.len();
                            for idx in 0..bucket.len() {
                                let is_last_for_key =
                                    idx + 1 == bucket.len() || bucket[idx].0 != bucket[idx + 1].0;
                                if is_last_for_key {
                                    deduped.push(bucket[idx].2);
                                }
                            }
                            slot_op_counts[slot_idx] = deduped.len() - start_len;
                        }
                        deduped
                    };

                    let finalized_blocks = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
                    let next_since_sync = lib_commits_since_sync.saturating_add(finalized_blocks);
                    let force_durable = if lib_sync_interval <= 1 {
                        true
                    } else {
                        allow_periodic_sync && next_since_sync >= lib_sync_interval
                    };
                    let use_async_barrier = force_durable && async_periodic_sync;
                    let durability_override =
                        (force_durable && !use_async_barrier).then_some(DurabilityMode::Durable);
                    if combined_refs.is_empty() {
                        if force_durable && *lib_commits_since_sync > 0 {
                            if use_async_barrier {
                                backend.sync_async()?;
                            } else {
                                backend.sync()?;
                            }
                        }
                    } else {
                        backend.apply_batch_refs(&combined_refs, durability_override)?;
                        if use_async_barrier {
                            backend.sync_async()?;
                        }
                    }
                    if force_durable {
                        *lib_commits_since_sync = 0;
                    } else {
                        *lib_commits_since_sync = next_since_sync;
                    }

                    let max_finalized_bn = blocks
                        .iter()
                        .map(|b| b.block_num)
                        .max()
                        .unwrap_or(*committed_lib_ref);

                    // Fast path when `spilled_count == 0`: subsequent `pop_hot_finalized` is
                    // infallible, so compact `live_overlay` immediately while we still hold the
                    // per-slot slices (linear `retain` for dense flushes, targeted lookup for
                    // sparse single-block flushes).
                    if spilled_count == 0 {
                        let mut offset = 0usize;
                        for (slot_idx, &count) in slot_op_counts.iter().enumerate() {
                            let slice = &combined_refs[offset..offset + count];
                            offset += count;
                            if count == 0 {
                                continue;
                            }
                            tombstone_skips[slot_idx].clear();
                            let map = &mut live_overlay[slot_idx];
                            if map.is_empty() {
                                continue;
                            }
                            if count.saturating_mul(4) >= map.len() {
                                let live_set = &mut live_overlay_live[slot_idx];
                                let tombstones = &mut live_overlay_tombstones[slot_idx];
                                map.retain(|k, entry| {
                                    if entry
                                        .modified_at_block
                                        .is_some_and(|bn| bn <= max_finalized_bn)
                                    {
                                        if entry.value.is_none() {
                                            *tombstones = tombstones.saturating_sub(1);
                                        } else {
                                            live_set.remove(k.as_slice());
                                        }
                                        *live_overlay_bytes = live_overlay_bytes
                                            .saturating_sub(overlay_kv_bytes(k.as_slice(), entry));
                                        false
                                    } else {
                                        true
                                    }
                                });
                            } else {
                                for op in slice {
                                    let (slot, key) = match *op {
                                        StorageWriteOp::Put { slot, key, .. }
                                        | StorageWriteOp::Delete { slot, key } => {
                                            (*slot, key.as_slice())
                                        }
                                    };
                                    if let Some(old) = live_overlay[slot_idx].get(key)
                                        && old
                                            .modified_at_block
                                            .is_some_and(|bn| bn <= max_finalized_bn)
                                    {
                                        overlay_remove_tracked(
                                            live_overlay,
                                            live_overlay_live,
                                            tombstone_skips,
                                            live_overlay_tombstones,
                                            live_overlay_bytes,
                                            slot,
                                            key,
                                        );
                                    }
                                }
                            }
                        }
                    }

                    Ok((commitments, max_finalized_bn, slot_op_counts, false))
                })?;

        if empty {
            if lib_block_num > self.committed_lib {
                self.committed_lib = lib_block_num;
            }
            return Ok(Vec::new());
        }

        // Step 3: Prune reversible/WAL metadata (resets WAL before popping metadata), then
        // compact `live_overlay` if WAL spillover path deferred compaction until after WAL reset.
        if spilled_count == 0 {
            self.reversible.pop_hot_finalized(hot_count);
        } else {
            self.reversible
                .commit_finalized_counts(spilled_count, hot_count)?;
            for (slot_idx, &count) in slot_op_counts.iter().enumerate() {
                if count == 0 {
                    continue;
                }
                self.tombstone_skips.get_mut()[slot_idx].clear();
                let map = &mut self.live_overlay[slot_idx];
                if map.is_empty() {
                    continue;
                }
                let live_set = &mut self.live_overlay_live[slot_idx];
                let tombstones = &mut self.live_overlay_tombstones[slot_idx];
                let overlay_bytes = &mut self.live_overlay_bytes;
                map.retain(|k, entry| {
                    if entry
                        .modified_at_block
                        .is_some_and(|bn| bn <= max_finalized_bn)
                    {
                        if entry.value.is_none() {
                            *tombstones = tombstones.saturating_sub(1);
                        } else {
                            live_set.remove(k.as_slice());
                        }
                        *overlay_bytes =
                            overlay_bytes.saturating_sub(overlay_kv_bytes(k.as_slice(), entry));
                        false
                    } else {
                        true
                    }
                });
            }
        }
        self.clear_tombstone_skips();
        if max_finalized_bn > self.committed_lib {
            self.committed_lib = max_finalized_bn;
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
    #[inline]
    pub fn get_slot(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key)
        {
            return Ok(entry.value.clone());
        }
        self.backend.get(slot, key)
    }

    /// Returns `true` iff a live entry exists for `(slot, key)` across `(live_overlay ∪ backend)`
    /// without allocating or cloning value bytes.
    #[inline]
    pub fn slot_exists(&self, slot: StorageSlot, key: &[u8]) -> Result<bool, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key)
        {
            return Ok(entry.value.is_some());
        }
        self.backend.get_with_bytes(slot, key, &mut |_| {})
    }

    /// Reads `(slot, key)` and passes the raw value bytes directly to `f` without cloning
    /// or allocating an intermediate `Vec<u8>` (borrowing directly from `live_overlay` or
    /// the `MdbxBackend` mmap page).
    #[inline]
    pub fn with_slot_bytes<R>(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let ov_map = &self.live_overlay[slot as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key)
        {
            return match entry.value.as_deref() {
                Some(bytes) => Ok(Some(f(bytes)?)),
                None => Ok(None),
            };
        }
        let mut f_opt = Some(f);
        let mut out: Option<Result<R, StateError>> = None;
        let found = self.backend.get_with_bytes(slot, key, &mut |bytes| {
            if let Some(cb) = f_opt.take() {
                out = Some(cb(bytes));
            }
        })?;
        if !found {
            return Ok(None);
        }
        match out {
            Some(Ok(val)) => Ok(Some(val)),
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }

    /// Inserts or updates `(slot, key) -> value` in `live_overlay` from a borrowed value slice,
    /// reusing the existing `live_overlay` buffer in place (zero heap allocation and zero
    /// duplicate undo journal entries) when `(slot, key)` is already live-upserted in the
    /// current innermost undo frame.
    #[inline]
    pub fn put_slot_bytes(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StateError> {
        let slot_idx = slot as usize;
        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key) {
            let entry = &self.dirty_entries[entry_idx];
            let same_frame_live = entry.first_modify_seq.is_some()
                && entry.remove_seq.is_none()
                && self
                    .undo_frames
                    .last()
                    .is_none_or(|top| entry.last_undo_id >= top.start_undo_id);
            if same_frame_live
                && let Some(ov) = self.live_overlay[slot_idx].get_mut(key)
                && let Some(ref mut existing_vec) = ov.value
            {
                let old_len = existing_vec.len();
                let new_len = value.len();
                existing_vec.clear();
                existing_vec.extend_from_slice(value);
                ov.modified_at_block = None;
                if new_len >= old_len {
                    self.live_overlay_bytes =
                        self.live_overlay_bytes.saturating_add(new_len - old_len);
                    if self.live_overlay_bytes > self.peak_live_overlay_bytes {
                        self.peak_live_overlay_bytes = self.live_overlay_bytes;
                    }
                } else {
                    self.live_overlay_bytes =
                        self.live_overlay_bytes.saturating_sub(old_len - new_len);
                }
                return Ok(());
            }
        }
        self.put_slot_key(slot, StackKey::from_slice(key), value.to_vec())
    }

    /// Inserts or updates `(slot, key) -> value` in `live_overlay` using a stack-borrowed key
    /// slice (zero key heap allocation for all keys `<= 64` bytes), recording undo metadata.
    #[inline]
    pub fn put_slot_slice(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        let slot_idx = slot as usize;
        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key) {
            let entry = &self.dirty_entries[entry_idx];
            let same_frame_live = entry.first_modify_seq.is_some()
                && entry.remove_seq.is_none()
                && self
                    .undo_frames
                    .last()
                    .is_none_or(|top| entry.last_undo_id >= top.start_undo_id);
            if same_frame_live
                && let Some(ov) = self.live_overlay[slot_idx].get_mut(key)
                && let Some(ref mut existing_vec) = ov.value
            {
                let old_len = existing_vec.len();
                let new_len = value.len();
                *existing_vec = value;
                ov.modified_at_block = None;
                if new_len >= old_len {
                    self.live_overlay_bytes =
                        self.live_overlay_bytes.saturating_add(new_len - old_len);
                    if self.live_overlay_bytes > self.peak_live_overlay_bytes {
                        self.peak_live_overlay_bytes = self.live_overlay_bytes;
                    }
                } else {
                    self.live_overlay_bytes =
                        self.live_overlay_bytes.saturating_sub(old_len - new_len);
                }
                return Ok(());
            }
        }
        self.put_slot_key(slot, StackKey::from_slice(key), value)
    }

    /// Inserts or updates `(slot, key) -> value` in `live_overlay`, recording undo metadata.
    #[inline]
    pub fn put_slot(
        &mut self,
        slot: StorageSlot,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        self.put_slot_key(slot, StackKey::from_vec(key), value)
    }

    fn put_slot_key(
        &mut self,
        slot: StorageSlot,
        key: StackKey,
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        let new_entry = OverlayEntry {
            value: Some(value),
            modified_at_block: None,
        };
        let skips = self.tombstone_skips.get_mut();
        let prev = overlay_insert_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_live,
            skips,
            &mut self.live_overlay_tombstones,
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
        if !self.slot_exists(slot, key)? {
            return Ok(false);
        }
        self.delete_slot_known_present(slot, key);
        Ok(true)
    }

    #[inline]
    fn delete_slot_known_present(&mut self, slot: StorageSlot, key: &[u8]) {
        let tombstone = OverlayEntry {
            value: None,
            modified_at_block: None,
        };
        let stack_key = StackKey::from_slice(key);
        let skips = self.tombstone_skips.get_mut();
        let prev = overlay_insert_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_live,
            skips,
            &mut self.live_overlay_tombstones,
            &mut self.live_overlay_bytes,
            &mut self.peak_live_overlay_bytes,
            slot,
            stack_key.clone(),
            tombstone,
        );
        self.record_mutation(slot, stack_key, prev, true);
    }

    fn record_mutation(
        &mut self,
        slot: StorageSlot,
        key: StackKey,
        prev: Option<OverlayEntry>,
        is_delete: bool,
    ) {
        self.dirty_op_seq = self.dirty_op_seq.wrapping_add(1);
        let seq = self.dirty_op_seq;
        let slot_idx = slot as usize;

        let bypass_journal = self.undo_frames.is_empty() || self.is_root_block_frame();

        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key.as_slice()) {
            let entry = &mut self.dirty_entries[entry_idx];
            let prev_first_modify_seq = entry.first_modify_seq;
            let prev_remove_seq = entry.remove_seq;
            let prev_recreate_seq = entry.recreate_seq;
            let prev_last_undo_id = entry.last_undo_id;
            if is_delete {
                // Preserve the FIRST removal seq of a pre-existing object (Spring `on_remove`),
                // while clearing any prior same-block recreation (erased from `new_values`).
                if entry.remove_seq.is_none() {
                    entry.remove_seq = Some(seq);
                }
                entry.recreate_seq = None;
            } else if entry.remove_seq.is_some() {
                // Re-creating a key that was removed earlier in this block allocates a fresh
                // chainbase object (`new_values`) while keeping the pre-existing object in
                // `removed_values` (`PRR-060`).
                if entry.recreate_seq.is_none() {
                    entry.recreate_seq = Some(seq);
                }
            } else if entry.first_modify_seq.is_none() {
                entry.first_modify_seq = Some(seq);
            }
            if !self.undo_frames.is_empty() {
                let uid = self.next_undo_id;
                self.next_undo_id = self.next_undo_id.wrapping_add(1);
                entry.last_undo_id = uid;
                if !bypass_journal {
                    self.undo_journal.push(UndoEntry {
                        slot,
                        key,
                        prev_overlay: prev,
                        prev_first_modify_seq,
                        prev_remove_seq,
                        prev_recreate_seq,
                        prev_last_undo_id,
                    });
                }
            }
            return;
        }

        let entry_idx = self.dirty_entries.len();
        let idx_map = &mut self.dirty_index[slot_idx];
        idx_map.insert(key.clone(), entry_idx);
        if idx_map.capacity() > DIRTY_INDEX_SHRINK_HIGH_WATER {
            self.oversized_dirty_slots_mask |= 1u64 << slot_idx;
        }
        self.dirty_slot_mask |= 1u64 << slot_idx;
        let (first_modify_seq, remove_seq) = if is_delete {
            (None, Some(seq))
        } else {
            (Some(seq), None)
        };
        if bypass_journal {
            let uid = if self.undo_frames.is_empty() {
                0
            } else {
                let uid = self.next_undo_id;
                self.next_undo_id = self.next_undo_id.wrapping_add(1);
                uid
            };
            self.dirty_entries.push(DirtyEntry {
                slot,
                key,
                prev_at_start: prev,
                first_modify_seq,
                remove_seq,
                recreate_seq: None,
                last_undo_id: uid,
            });
        } else {
            let uid = self.next_undo_id;
            self.next_undo_id = self.next_undo_id.wrapping_add(1);
            self.dirty_entries.push(DirtyEntry {
                slot,
                key: key.clone(),
                prev_at_start: prev.clone(),
                first_modify_seq,
                remove_seq,
                recreate_seq: None,
                last_undo_id: uid,
            });
            self.undo_journal.push(UndoEntry {
                slot,
                key,
                prev_overlay: prev,
                prev_first_modify_seq: None,
                prev_remove_seq: None,
                prev_recreate_seq: None,
                prev_last_undo_id: 0,
            });
        }
    }

    #[inline]
    fn find_tombstone_skip(&self, slot_idx: usize, key: &[u8]) -> Option<(StackKey, StackKey)> {
        let skips_all = self.tombstone_skips.borrow();
        let skips = &skips_all[slot_idx];
        if skips.is_empty() {
            return None;
        }
        skips
            .range::<[u8], _>((Bound::Unbounded, Bound::Included(key)))
            .next_back()
            .and_then(|(s, e)| (key <= e.as_slice()).then(|| (s.clone(), e.clone())))
    }

    #[inline]
    fn has_tombstone_skips(&self, slot_idx: usize) -> bool {
        !self.tombstone_skips.borrow()[slot_idx].is_empty()
    }

    #[inline]
    fn record_tombstone_skip(&self, slot_idx: usize, lo: StackKey, hi: StackKey) {
        let mut skips_all = self.tombstone_skips.borrow_mut();
        merge_tombstone_skip_interval(&mut skips_all[slot_idx], lo, hi);
    }

    #[inline]
    fn overlay_live_forward(
        &self,
        slot_idx: usize,
        target: &[u8],
        inclusive: bool,
    ) -> Option<(&[u8], &[u8])> {
        let live_set = &self.live_overlay_live[slot_idx];
        if live_set.is_empty() {
            return None;
        }
        let lower = if inclusive {
            Bound::Included(target)
        } else {
            Bound::Excluded(target)
        };
        let k = live_set
            .range::<[u8], _>((lower, Bound::Unbounded))
            .next()?;
        let ks = k.as_slice();
        let ov_val = self.live_overlay[slot_idx]
            .get(ks)
            .and_then(|e| e.value.as_deref())
            .expect("live_overlay_live invariant: key must be live in live_overlay");
        Some((ks, ov_val))
    }

    #[inline]
    fn overlay_live_backward(
        &self,
        slot_idx: usize,
        target: &[u8],
        inclusive: bool,
    ) -> Option<(&[u8], &[u8])> {
        let live_set = &self.live_overlay_live[slot_idx];
        if live_set.is_empty() {
            return None;
        }
        let upper = if inclusive {
            Bound::Included(target)
        } else {
            Bound::Excluded(target)
        };
        let k = live_set
            .range::<[u8], _>((Bound::Unbounded, upper))
            .next_back()?;
        let ks = k.as_slice();
        let ov_val = self.live_overlay[slot_idx]
            .get(ks)
            .and_then(|e| e.value.as_deref())
            .expect("live_overlay_live invariant: key must be live in live_overlay");
        Some((ks, ov_val))
    }

    #[inline]
    fn backend_forward_live<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        inclusive: bool,
        ov_stop: Option<&[u8]>,
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let ov_map = &self.live_overlay[slot_idx];
        let has_tombstones = self.live_overlay_tombstones[slot_idx] > 0;
        let mut f_opt = Some(f);

        if !has_tombstones {
            let mut out: Option<Result<R, StateError>> = None;
            let mut visitor = |bk: &[u8], bv: &[u8]| {
                if ov_stop.is_some_and(|ok| ok <= bk) {
                    return;
                }
                if let Some(cb) = f_opt.take() {
                    out = Some(cb(bk, bv));
                }
            };
            if inclusive {
                let _ = self
                    .backend
                    .lower_bound_with_bytes(slot, target, &mut visitor)?;
            } else {
                let _ = self
                    .backend
                    .upper_bound_with_bytes(slot, target, &mut visitor)?;
            }
            return out.transpose();
        }

        let mut cursor: Option<StackKey> = None;
        let mut strict_after = !inclusive;
        let mut proven_lo: Option<StackKey> = None;
        let mut overall_hi: Option<StackKey> = None;
        let mut dirty_skip = false;

        if let Some((s, e)) = self.find_tombstone_skip(slot_idx, target) {
            if ov_stop.is_some_and(|ok| ok <= e.as_slice()) {
                return Ok(None);
            }
            proven_lo = Some(s);
            cursor = Some(e);
            strict_after = true;
        } else if inclusive {
            proven_lo = Some(StackKey::from_slice(target));
        }

        let has_skips = self.has_tombstone_skips(slot_idx);
        let mut out: Option<Result<R, StateError>> = None;

        loop {
            let mut jump_target: Option<(StackKey, StackKey)> = None;
            let cur_slice = cursor.as_deref().unwrap_or(target);
            {
                let mut visitor = |bk: &[u8], bv: &[u8]| {
                    if ov_stop.is_some_and(|ok| ok <= bk) {
                        return std::ops::ControlFlow::Break(());
                    }
                    if ov_map.get(bk).is_some_and(|e| e.value.is_none()) {
                        if proven_lo.is_none() {
                            proven_lo = Some(StackKey::from_slice(bk));
                        }
                        if has_skips && let Some((s, e)) = self.find_tombstone_skip(slot_idx, bk) {
                            jump_target = Some((s, e));
                            return std::ops::ControlFlow::Break(());
                        }
                        overall_hi = Some(StackKey::from_slice(bk));
                        dirty_skip = true;
                        return std::ops::ControlFlow::Continue(());
                    }
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                    std::ops::ControlFlow::Break(())
                };
                if strict_after {
                    self.backend
                        .upper_bound_while(slot, cur_slice, &mut visitor)?;
                } else {
                    self.backend
                        .lower_bound_while(slot, cur_slice, &mut visitor)?;
                }
            }

            if let Some((skip_s, skip_e)) = jump_target {
                let prev_lo_lt_s = proven_lo.as_ref().is_some_and(|lo| lo < &skip_s);
                if prev_lo_lt_s {
                    dirty_skip = true;
                }
                proven_lo = Some(match proven_lo.take() {
                    Some(lo) if lo < skip_s => lo,
                    _ => skip_s,
                });
                overall_hi = Some(skip_e.clone());
                if ov_stop.is_some_and(|ok| ok <= skip_e.as_slice()) {
                    break;
                }
                cursor = Some(skip_e);
                strict_after = true;
            } else {
                break;
            }
        }

        if dirty_skip && let (Some(lo), Some(hi)) = (proven_lo, overall_hi) {
            self.record_tombstone_skip(slot_idx, lo, hi);
        }
        out.transpose()
    }

    #[inline]
    fn backend_backward_live<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        inclusive: bool,
        ov_stop: Option<&[u8]>,
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let ov_map = &self.live_overlay[slot_idx];
        let has_tombstones = self.live_overlay_tombstones[slot_idx] > 0;
        let mut f_opt = Some(f);

        if !has_tombstones {
            let mut out: Option<Result<R, StateError>> = None;
            let mut visitor = |bk: &[u8], bv: &[u8]| {
                if ov_stop.is_some_and(|ok| ok >= bk) {
                    return;
                }
                if let Some(cb) = f_opt.take() {
                    out = Some(cb(bk, bv));
                }
            };
            if inclusive {
                let _ = self
                    .backend
                    .prev_le_with_bytes(slot, target, &mut visitor)?;
            } else {
                let _ = self
                    .backend
                    .prev_before_with_bytes(slot, target, &mut visitor)?;
            }
            return out.transpose();
        }

        let mut cursor: Option<StackKey> = None;
        let mut strict_before = !inclusive;
        let mut proven_hi: Option<StackKey> = None;
        let mut overall_lo: Option<StackKey> = None;
        let mut dirty_skip = false;

        if let Some((s, e)) = self.find_tombstone_skip(slot_idx, target) {
            if ov_stop.is_some_and(|ok| ok >= s.as_slice()) {
                return Ok(None);
            }
            proven_hi = Some(e);
            cursor = Some(s);
            strict_before = true;
        } else if inclusive {
            proven_hi = Some(StackKey::from_slice(target));
        }

        let has_skips = self.has_tombstone_skips(slot_idx);
        let mut out: Option<Result<R, StateError>> = None;

        loop {
            let mut jump_target: Option<(StackKey, StackKey)> = None;
            let cur_slice = cursor.as_deref().unwrap_or(target);
            {
                let mut visitor = |bk: &[u8], bv: &[u8]| {
                    if ov_stop.is_some_and(|ok| ok >= bk) {
                        return std::ops::ControlFlow::Break(());
                    }
                    if ov_map.get(bk).is_some_and(|e| e.value.is_none()) {
                        if proven_hi.is_none() {
                            proven_hi = Some(StackKey::from_slice(bk));
                        }
                        if has_skips && let Some((s, e)) = self.find_tombstone_skip(slot_idx, bk) {
                            jump_target = Some((s, e));
                            return std::ops::ControlFlow::Break(());
                        }
                        overall_lo = Some(StackKey::from_slice(bk));
                        dirty_skip = true;
                        return std::ops::ControlFlow::Continue(());
                    }
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                    std::ops::ControlFlow::Break(())
                };
                if strict_before {
                    self.backend
                        .prev_before_while(slot, cur_slice, &mut visitor)?;
                } else {
                    self.backend.prev_le_while(slot, cur_slice, &mut visitor)?;
                }
            }

            if let Some((skip_s, skip_e)) = jump_target {
                let prev_hi_gt_e = proven_hi.as_ref().is_some_and(|hi| hi > &skip_e);
                if prev_hi_gt_e {
                    dirty_skip = true;
                }
                proven_hi = Some(match proven_hi.take() {
                    Some(hi) if hi > skip_e => hi,
                    _ => skip_e,
                });
                overall_lo = Some(skip_s.clone());
                if ov_stop.is_some_and(|ok| ok >= skip_s.as_slice()) {
                    break;
                }
                cursor = Some(skip_s);
                strict_before = true;
            } else {
                break;
            }
        }

        if dirty_skip && let (Some(lo), Some(hi)) = (overall_lo, proven_hi) {
            self.record_tombstone_skip(slot_idx, lo, hi);
        }
        out.transpose()
    }

    fn find_lower_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<SlotBoundMatch<'_>>, StateError> {
        let slot_idx = slot as usize;
        if self.live_overlay[slot_idx].is_empty() {
            return Ok(self
                .backend
                .lower_bound(slot, target)?
                .map(|(bk, bv)| SlotBoundMatch::Backend(bk, bv)));
        }
        let ov_live = self.overlay_live_forward(slot_idx, target, true);
        if let Some((ok, ov)) = ov_live
            && ok == target
        {
            return Ok(Some(SlotBoundMatch::Overlay(ok, ov)));
        }
        if let Some((bk, bv)) =
            self.backend_forward_live(slot, target, true, ov_live.map(|(ok, _)| ok), |bk, bv| {
                Ok((bk.to_vec(), bv.to_vec()))
            })?
        {
            return Ok(Some(SlotBoundMatch::Backend(bk, bv)));
        }
        Ok(ov_live.map(|(ok, ov)| SlotBoundMatch::Overlay(ok, ov)))
    }

    fn find_upper_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<SlotBoundMatch<'_>>, StateError> {
        let slot_idx = slot as usize;
        if self.live_overlay[slot_idx].is_empty() {
            return Ok(self
                .backend
                .upper_bound(slot, target)?
                .map(|(bk, bv)| SlotBoundMatch::Backend(bk, bv)));
        }
        let ov_live = self.overlay_live_forward(slot_idx, target, false);
        if let Some((bk, bv)) =
            self.backend_forward_live(slot, target, false, ov_live.map(|(ok, _)| ok), |bk, bv| {
                Ok((bk.to_vec(), bv.to_vec()))
            })?
        {
            return Ok(Some(SlotBoundMatch::Backend(bk, bv)));
        }
        Ok(ov_live.map(|(ok, ov)| SlotBoundMatch::Overlay(ok, ov)))
    }

    fn find_prev_before_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<SlotBoundMatch<'_>>, StateError> {
        let slot_idx = slot as usize;
        if self.live_overlay[slot_idx].is_empty() {
            return Ok(self
                .backend
                .prev_before(slot, target)?
                .map(|(bk, bv)| SlotBoundMatch::Backend(bk, bv)));
        }
        let ov_live = self.overlay_live_backward(slot_idx, target, false);
        if let Some((bk, bv)) =
            self.backend_backward_live(slot, target, false, ov_live.map(|(ok, _)| ok), |bk, bv| {
                Ok((bk.to_vec(), bv.to_vec()))
            })?
        {
            return Ok(Some(SlotBoundMatch::Backend(bk, bv)));
        }
        Ok(ov_live.map(|(ok, ov)| SlotBoundMatch::Overlay(ok, ov)))
    }

    fn find_prev_le_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<SlotBoundMatch<'_>>, StateError> {
        let slot_idx = slot as usize;
        if self.live_overlay[slot_idx].is_empty() {
            return Ok(self
                .backend
                .prev_le(slot, target)?
                .map(|(bk, bv)| SlotBoundMatch::Backend(bk, bv)));
        }
        let ov_live = self.overlay_live_backward(slot_idx, target, true);
        if let Some((ok, ov)) = ov_live
            && ok == target
        {
            return Ok(Some(SlotBoundMatch::Overlay(ok, ov)));
        }
        if let Some((bk, bv)) =
            self.backend_backward_live(slot, target, true, ov_live.map(|(ok, _)| ok), |bk, bv| {
                Ok((bk.to_vec(), bv.to_vec()))
            })?
        {
            return Ok(Some(SlotBoundMatch::Backend(bk, bv)));
        }
        Ok(ov_live.map(|(ok, ov)| SlotBoundMatch::Overlay(ok, ov)))
    }

    /// First live `(key, value)` with `key >= target` across `(live_overlay ∪ backend)`,
    /// borrowing slices directly into `f` with ZERO heap allocations on `MdbxBackend`.
    #[inline]
    pub fn with_lower_bound_slot<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let mut f_opt = Some(f);
        if self.live_overlay[slot_idx].is_empty() {
            let mut out: Option<Result<R, StateError>> = None;
            let _ = self
                .backend
                .lower_bound_with_bytes(slot, target, &mut |bk, bv| {
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                })?;
            return out.transpose();
        }
        let ov_live = self.overlay_live_forward(slot_idx, target, true);
        if let Some((ok, ov)) = ov_live
            && ok == target
        {
            return Ok(Some((f_opt.take().expect("once"))(ok, ov)?));
        }
        if let Some(res) =
            self.backend_forward_live(slot, target, true, ov_live.map(|(ok, _)| ok), |bk, bv| {
                (f_opt.take().expect("once"))(bk, bv)
            })?
        {
            return Ok(Some(res));
        }
        match ov_live {
            Some((ok, ov)) => Ok(Some((f_opt.take().expect("once"))(ok, ov)?)),
            None => Ok(None),
        }
    }

    /// First live `(key, value)` with `key > target` across `(live_overlay ∪ backend)`,
    /// borrowing slices directly into `f` with ZERO heap allocations on `MdbxBackend`.
    #[inline]
    pub fn with_upper_bound_slot<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let mut f_opt = Some(f);
        if self.live_overlay[slot_idx].is_empty() {
            let mut out: Option<Result<R, StateError>> = None;
            let _ = self
                .backend
                .upper_bound_with_bytes(slot, target, &mut |bk, bv| {
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                })?;
            return out.transpose();
        }
        let ov_live = self.overlay_live_forward(slot_idx, target, false);
        if let Some(res) =
            self.backend_forward_live(slot, target, false, ov_live.map(|(ok, _)| ok), |bk, bv| {
                (f_opt.take().expect("once"))(bk, bv)
            })?
        {
            return Ok(Some(res));
        }
        match ov_live {
            Some((ok, ov)) => Ok(Some((f_opt.take().expect("once"))(ok, ov)?)),
            None => Ok(None),
        }
    }

    /// Largest live `(key, value)` with `key < target` across `(live_overlay ∪ backend)`,
    /// borrowing slices directly into `f` with ZERO heap allocations on `MdbxBackend`.
    #[inline]
    pub fn with_prev_before_slot<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let mut f_opt = Some(f);
        if self.live_overlay[slot_idx].is_empty() {
            let mut out: Option<Result<R, StateError>> = None;
            let _ = self
                .backend
                .prev_before_with_bytes(slot, target, &mut |bk, bv| {
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                })?;
            return out.transpose();
        }
        let ov_live = self.overlay_live_backward(slot_idx, target, false);
        if let Some(res) =
            self.backend_backward_live(slot, target, false, ov_live.map(|(ok, _)| ok), |bk, bv| {
                (f_opt.take().expect("once"))(bk, bv)
            })?
        {
            return Ok(Some(res));
        }
        match ov_live {
            Some((ok, ov)) => Ok(Some((f_opt.take().expect("once"))(ok, ov)?)),
            None => Ok(None),
        }
    }

    /// Largest live `(key, value)` with `key <= target` across `(live_overlay ∪ backend)`,
    /// borrowing slices directly into `f` with ZERO heap allocations on `MdbxBackend`.
    #[inline]
    pub fn with_prev_le_slot<R>(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: impl FnOnce(&[u8], &[u8]) -> Result<R, StateError>,
    ) -> Result<Option<R>, StateError> {
        let slot_idx = slot as usize;
        let mut f_opt = Some(f);
        if self.live_overlay[slot_idx].is_empty() {
            let mut out: Option<Result<R, StateError>> = None;
            let _ = self
                .backend
                .prev_le_with_bytes(slot, target, &mut |bk, bv| {
                    if let Some(cb) = f_opt.take() {
                        out = Some(cb(bk, bv));
                    }
                })?;
            return out.transpose();
        }
        let ov_live = self.overlay_live_backward(slot_idx, target, true);
        if let Some((ok, ov)) = ov_live
            && ok == target
        {
            return Ok(Some((f_opt.take().expect("once"))(ok, ov)?));
        }
        if let Some(res) =
            self.backend_backward_live(slot, target, true, ov_live.map(|(ok, _)| ok), |bk, bv| {
                (f_opt.take().expect("once"))(bk, bv)
            })?
        {
            return Ok(Some(res));
        }
        match ov_live {
            Some((ok, ov)) => Ok(Some((f_opt.take().expect("once"))(ok, ov)?)),
            None => Ok(None),
        }
    }

    /// First live `(key, value)` with `key >= target` across `(live_overlay ∪ backend)`.
    pub fn lower_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(self.find_lower_bound_slot(slot, target)?.map(|m| match m {
            SlotBoundMatch::Overlay(k, v) => (k.to_vec(), v.to_vec()),
            SlotBoundMatch::Backend(k, v) => (k, v),
        }))
    }

    /// First live `(key, value)` with `key > target` across `(live_overlay ∪ backend)`.
    pub fn upper_bound_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(self.find_upper_bound_slot(slot, target)?.map(|m| match m {
            SlotBoundMatch::Overlay(k, v) => (k.to_vec(), v.to_vec()),
            SlotBoundMatch::Backend(k, v) => (k, v),
        }))
    }

    /// Largest live `(key, value)` with `key < target` across `(live_overlay ∪ backend)`.
    pub fn prev_before_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(self.find_prev_before_slot(slot, target)?.map(|m| match m {
            SlotBoundMatch::Overlay(k, v) => (k.to_vec(), v.to_vec()),
            SlotBoundMatch::Backend(k, v) => (k, v),
        }))
    }

    /// Largest live `(key, value)` with `key <= target` across `(live_overlay ∪ backend)`.
    pub fn prev_le_slot(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(self.find_prev_le_slot(slot, target)?.map(|m| match m {
            SlotBoundMatch::Overlay(k, v) => (k.to_vec(), v.to_vec()),
            SlotBoundMatch::Backend(k, v) => (k, v),
        }))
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

    /// Returns `true` iff no uncommitted undo sessions or reversible overlay mutations exist,
    /// meaning the finalized backend holds 100% of the logical chain state (`PRR-061`).
    #[must_use]
    pub fn is_overlay_empty(&self) -> bool {
        self.undo_frames.is_empty() && self.live_overlay.iter().all(BTreeMap::is_empty)
    }

    /// Returns the exact number of live entries in `slot`.
    ///
    /// When `live_overlay[slot]` is empty, delegates directly to `backend.slot_len(slot)` in
    /// `O(1)` time (MDBX `table_stat().entries()`, Redb `table.len()`, Mem `map.len()`) without
    /// reading any row values (`PRR-061`).
    pub fn slot_entry_count(&self, slot: StorageSlot) -> Result<u64, StateError> {
        let mut count = self.backend.slot_len(slot)?;
        let ov = &self.live_overlay[slot as usize];
        if ov.is_empty() {
            return Ok(count);
        }
        for (k, entry) in ov {
            let in_backend = self
                .backend
                .get_with_bytes(slot, k.as_slice(), &mut |_| {})?;
            match (in_backend, entry.value.is_some()) {
                (false, true) => count = count.saturating_add(1),
                (true, false) => count = count.saturating_sub(1),
                _ => {}
            }
        }
        Ok(count)
    }

    /// Begins an optional backend MVCC read scope pinning one consistent read snapshot on the
    /// current thread until the returned guard is dropped.
    pub fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        self.backend.begin_read_scope()
    }

    /// Streams every finalized `(key, value)` entry persisted directly in `slot` of the
    /// underlying backend in ascending key order with `O(1)` extra RAM (`PRR-061`).
    pub fn for_each_finalized_in_slot(
        &self,
        slot: StorageSlot,
        f: crate::backend::SlotVisitor<'_>,
    ) -> Result<(), StateError> {
        self.backend.for_each_in_slot(slot, f)
    }

    /// Resets both finalized backend and in-memory reversible state completely.
    pub fn clear_all_state(&mut self) -> Result<(), StateError> {
        self.backend.clear_all()?;
        for map in self.live_overlay.iter_mut() {
            map.clear();
        }
        for set in self.live_overlay_live.iter_mut() {
            set.clear();
        }
        self.clear_tombstone_skips();
        self.live_overlay_tombstones = [0usize; NUM_STORAGE_SLOTS];
        self.live_overlay_bytes = 0;
        self.peak_live_overlay_bytes = 0;
        self.undo_frames.clear();
        self.speculative_block_open = false;
        self.speculative_block_generation = self.speculative_block_generation.wrapping_add(1);
        self.clear_block_transient_buffers(0, false, true);
        self.reversible.clear()?;
        self.committed_lib = 0;
        self.lib_commits_since_sync = 0;
        self.last_write_set = None;
        Ok(())
    }

    /// Flushes all uncommitted entries currently buffered in `live_overlay` directly to the
    /// finalized backend in one `DurabilityMode::Deferred` batch and resets overlay/dirty
    /// tracking without entering the reversible block ring.
    ///
    /// Intended for chunked snapshot import while an in-DB loading sentinel
    /// (`META_SNAPSHOT_LOADING_KEY`) is durably held on disk; fails closed if any undo session
    /// or reversible block is active.
    pub fn flush_uncommitted_to_finalized(&mut self) -> Result<usize, StateError> {
        if !self.undo_frames.is_empty() {
            return Err(StateError::InvalidOperation(
                "cannot flush_uncommitted_to_finalized while undo sessions are open".to_owned(),
            ));
        }
        if self.reversible.total_blocks() > 0 {
            return Err(StateError::InvalidOperation(
                "cannot flush_uncommitted_to_finalized while reversible blocks are present"
                    .to_owned(),
            ));
        }
        let mut ops: Vec<StorageWriteOp> = Vec::new();
        for (slot_idx, map) in self.live_overlay.iter().enumerate() {
            let slot = StorageSlot::ALL[slot_idx];
            for (key, entry) in map {
                match &entry.value {
                    Some(value) => ops.push(StorageWriteOp::Put {
                        slot,
                        key: key.as_slice().to_vec(),
                        value: value.clone(),
                    }),
                    None => ops.push(StorageWriteOp::Delete {
                        slot,
                        key: key.as_slice().to_vec(),
                    }),
                }
            }
        }
        let count = ops.len();
        if count > 0 {
            self.backend
                .apply_batch(&ops, Some(DurabilityMode::Deferred))?;
        }
        for map in self.live_overlay.iter_mut() {
            map.clear();
        }
        for set in self.live_overlay_live.iter_mut() {
            set.clear();
        }
        self.clear_tombstone_skips();
        self.live_overlay_tombstones = [0usize; NUM_STORAGE_SLOTS];
        self.live_overlay_bytes = 0;
        self.clear_block_transient_buffers(0, false, true);
        Ok(count)
    }

    // ========================================================================
    // Typed 25-Table API (controller, auth, resource, & block_state tables)
    // ========================================================================

    #[inline]
    fn decode_slot<T>(
        &self,
        slot: StorageSlot,
        key: &[u8],
        decode: fn(&mut BinReader<'_>) -> Result<T, hyperion_snapshot::SnapshotError>,
    ) -> Result<Option<T>, StateError> {
        self.with_slot_bytes(slot, key, |buf| {
            let mut reader = BinReader::new(buf);
            decode(&mut reader)
                .map_err(|e| StateError::InvalidOperation(format!("decode state row: {e}")))
        })
    }

    /// Reads `account_object` by account `name`.
    pub fn get_account(&self, name: u64) -> Result<Option<AccountRow>, StateError> {
        self.decode_slot(
            StorageSlot::Account,
            &encode_u64_key(name),
            AccountRow::decode,
        )
    }

    /// Upserts an `account_object`.
    pub fn put_account(&mut self, row: &AccountRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot_slice(
            StorageSlot::Account,
            &encode_u64_key(row.name),
            w.into_bytes(),
        )
    }

    /// Reads `account_metadata_object` by account `name`.
    #[inline]
    pub fn get_account_metadata(
        &self,
        name: u64,
    ) -> Result<Option<AccountMetadataRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::AccountMetadata,
            &encode_u64_key(name),
            decode_account_metadata_row,
        )
    }

    /// Upserts an `account_metadata_object`.
    #[inline]
    pub fn put_account_metadata(&mut self, row: &AccountMetadataRow) -> Result<(), StateError> {
        let encoded = encode_account_metadata_row(row);
        self.put_slot_bytes(
            StorageSlot::AccountMetadata,
            &encode_u64_key(row.name),
            &encoded,
        )
    }

    /// Increments `account_metadata_object::recv_sequence` and returns the new sequence number.
    #[inline]
    pub fn next_recv_sequence(&mut self, account: u64) -> Result<u64, StateError> {
        let key = encode_u64_key(account);
        let slot_idx = StorageSlot::AccountMetadata as usize;
        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key.as_slice()) {
            let entry = &self.dirty_entries[entry_idx];
            let same_frame_live = entry.first_modify_seq.is_some()
                && entry.remove_seq.is_none()
                && self
                    .undo_frames
                    .last()
                    .is_none_or(|top| entry.last_undo_id >= top.start_undo_id);
            if same_frame_live
                && let Some(ov) = self.live_overlay[slot_idx].get_mut(key.as_slice())
                && let Some(ref mut raw) = ov.value
                && raw.len() >= 86
            {
                let next =
                    u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes")).wrapping_add(1);
                raw[8..16].copy_from_slice(&next.to_le_bytes());
                ov.modified_at_block = None;
                return Ok(next);
            }
        }
        let mut buf = self
            .with_slot_bytes(StorageSlot::AccountMetadata, &key, |raw| {
                if raw.len() < 86 {
                    return Err(StateError::InvalidOperation(
                        "decode state row: unexpected EOF decoding account_metadata_object"
                            .to_owned(),
                    ));
                }
                let mut arr = [0u8; 86];
                arr.copy_from_slice(&raw[..86]);
                Ok(arr)
            })?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::AccountMetadata,
            })?;
        let next = u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")).wrapping_add(1);
        buf[8..16].copy_from_slice(&next.to_le_bytes());
        self.put_slot_bytes(StorageSlot::AccountMetadata, &key, &buf)?;
        Ok(next)
    }

    /// Increments `account_metadata_object::auth_sequence` and returns the new sequence number.
    #[inline]
    pub fn next_auth_sequence(&mut self, account: u64) -> Result<u64, StateError> {
        let key = encode_u64_key(account);
        let slot_idx = StorageSlot::AccountMetadata as usize;
        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(key.as_slice()) {
            let entry = &self.dirty_entries[entry_idx];
            let same_frame_live = entry.first_modify_seq.is_some()
                && entry.remove_seq.is_none()
                && self
                    .undo_frames
                    .last()
                    .is_none_or(|top| entry.last_undo_id >= top.start_undo_id);
            if same_frame_live
                && let Some(ov) = self.live_overlay[slot_idx].get_mut(key.as_slice())
                && let Some(ref mut raw) = ov.value
                && raw.len() >= 86
            {
                let next =
                    u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes")).wrapping_add(1);
                raw[16..24].copy_from_slice(&next.to_le_bytes());
                ov.modified_at_block = None;
                return Ok(next);
            }
        }
        let mut buf = self
            .with_slot_bytes(StorageSlot::AccountMetadata, &key, |raw| {
                if raw.len() < 86 {
                    return Err(StateError::InvalidOperation(
                        "decode state row: unexpected EOF decoding account_metadata_object"
                            .to_owned(),
                    ));
                }
                let mut arr = [0u8; 86];
                arr.copy_from_slice(&raw[..86]);
                Ok(arr)
            })?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::AccountMetadata,
            })?;
        let next = u64::from_le_bytes(buf[16..24].try_into().expect("8 bytes")).wrapping_add(1);
        buf[16..24].copy_from_slice(&next.to_le_bytes());
        self.put_slot_bytes(StorageSlot::AccountMetadata, &key, &buf)?;
        Ok(next)
    }

    /// Reads `account_ram_correction_object` by account `name`.
    pub fn get_account_ram_correction(
        &self,
        name: u64,
    ) -> Result<Option<AccountRamCorrectionRow>, StateError> {
        self.decode_slot(
            StorageSlot::AccountRamCorrection,
            &encode_u64_key(name),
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
        self.put_slot_slice(
            StorageSlot::AccountRamCorrection,
            &encode_u64_key(row.name),
            w.into_bytes(),
        )
    }

    /// Reads the singleton `global_property_object`.
    pub fn get_global_property(&self) -> Result<Option<GlobalPropertyRow>, StateError> {
        self.decode_slot(
            StorageSlot::GlobalProperty,
            &SINGLETON_KEY,
            GlobalPropertyRow::decode,
        )
    }

    /// Writes the singleton `global_property_object`.
    pub fn put_global_property(&mut self, row: &GlobalPropertyRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot_slice(StorageSlot::GlobalProperty, &SINGLETON_KEY, w.into_bytes())
    }

    /// Reads the singleton `protocol_state_object`.
    pub fn get_protocol_state(&self) -> Result<Option<ProtocolStateRow>, StateError> {
        self.decode_slot(
            StorageSlot::ProtocolState,
            &SINGLETON_KEY,
            ProtocolStateRow::decode,
        )
    }

    /// Writes the singleton `protocol_state_object`.
    pub fn put_protocol_state(&mut self, row: &ProtocolStateRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot_slice(StorageSlot::ProtocolState, &SINGLETON_KEY, w.into_bytes())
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
    #[inline]
    pub fn get_dynamic_global_property(
        &self,
    ) -> Result<Option<DynamicGlobalPropertyRow>, StateError> {
        self.with_slot_bytes(StorageSlot::DynamicGlobalProperty, &SINGLETON_KEY, |raw| {
            if raw.len() < 8 {
                return Err(StateError::InvalidOperation(
                    "decode state row: unexpected EOF decoding dynamic_global_property_object"
                        .to_owned(),
                ));
            }
            Ok(DynamicGlobalPropertyRow {
                global_action_sequence: u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")),
            })
        })
    }

    /// Writes the singleton `dynamic_global_property_object`.
    #[inline]
    pub fn put_dynamic_global_property(
        &mut self,
        row: &DynamicGlobalPropertyRow,
    ) -> Result<(), StateError> {
        self.put_slot_bytes(
            StorageSlot::DynamicGlobalProperty,
            &SINGLETON_KEY,
            &row.global_action_sequence.to_le_bytes(),
        )
    }

    /// Increments `dynamic_global_property_object::global_action_sequence` and returns the new value.
    #[inline]
    pub fn next_global_action_sequence(&mut self) -> Result<u64, StateError> {
        let slot_idx = StorageSlot::DynamicGlobalProperty as usize;
        if let Some(&entry_idx) = self.dirty_index[slot_idx].get(SINGLETON_KEY.as_slice()) {
            let entry = &self.dirty_entries[entry_idx];
            let same_frame_live = entry.first_modify_seq.is_some()
                && entry.remove_seq.is_none()
                && self
                    .undo_frames
                    .last()
                    .is_none_or(|top| entry.last_undo_id >= top.start_undo_id);
            if same_frame_live
                && let Some(ov) = self.live_overlay[slot_idx].get_mut(SINGLETON_KEY.as_slice())
                && let Some(ref mut raw) = ov.value
                && raw.len() >= 8
            {
                let next =
                    u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")).wrapping_add(1);
                raw[0..8].copy_from_slice(&next.to_le_bytes());
                ov.modified_at_block = None;
                return Ok(next);
            }
        }
        let mut dgp = self.get_dynamic_global_property()?.unwrap_or_default();
        dgp.global_action_sequence = dgp.global_action_sequence.wrapping_add(1);
        self.put_dynamic_global_property(&dgp)?;
        Ok(dgp.global_action_sequence)
    }

    /// Reads `block_summary_object` for `slot = block_num & 0xffff`.
    #[inline]
    pub fn get_block_summary(&self, slot: u16) -> Result<Option<BlockSummaryRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::BlockSummary,
            &encode_block_summary_key(slot),
            |raw| {
                if raw.len() < 32 {
                    return Err(StateError::InvalidOperation(
                        "decode state row: unexpected EOF decoding block_summary_object".to_owned(),
                    ));
                }
                let mut block_id = [0u8; 32];
                block_id.copy_from_slice(&raw[0..32]);
                Ok(BlockSummaryRow { block_id })
            },
        )
    }

    /// Writes `block_summary_object` for `slot = block_num & 0xffff`.
    #[inline]
    pub fn put_block_summary(
        &mut self,
        slot: u16,
        row: &BlockSummaryRow,
    ) -> Result<(), StateError> {
        self.put_slot_bytes(
            StorageSlot::BlockSummary,
            &encode_block_summary_key(slot),
            &row.block_id,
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
    #[inline]
    pub fn get_transaction(&self, trx_id: &[u8; 32]) -> Result<Option<TransactionRow>, StateError> {
        self.with_slot_bytes(StorageSlot::Transaction, trx_id, |raw| {
            if raw.len() < 36 {
                return Err(StateError::InvalidOperation(
                    "decode state row: unexpected EOF decoding transaction_object".to_owned(),
                ));
            }
            let expiration = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes"));
            let mut id = [0u8; 32];
            id.copy_from_slice(&raw[4..36]);
            Ok(TransactionRow {
                expiration,
                trx_id: id,
            })
        })
    }

    /// Inserts a brand-new `transaction_object` whose absence in `StorageSlot::Transaction`
    /// was already verified by the caller (skips redundant lookup + zero-alloc stack encoding).
    #[inline]
    pub fn put_transaction_new(&mut self, row: &TransactionRow) -> Result<(), StateError> {
        let mut encoded = [0u8; 36];
        encoded[0..4].copy_from_slice(&row.expiration.to_le_bytes());
        encoded[4..36].copy_from_slice(&row.trx_id);
        self.put_slot_bytes(StorageSlot::Transaction, &row.trx_id, &encoded)?;
        self.put_slot_bytes(
            StorageSlot::TransactionByExpiration,
            &encode_tx_expiration_key(row.expiration, &row.trx_id),
            &[],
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
        self.put_transaction_new(row)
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
        // Collect all expired 36-byte `(expiration_be4 || trx_id32)` keys in a SINGLE pass across
        // `live_overlay` and ONE open MDBX cursor (eliminating O(N^2) tombstone cursor reopens).
        let ov_map = &self.live_overlay[StorageSlot::TransactionByExpiration as usize];
        let mut expired: Vec<[u8; 36]> = Vec::new();
        let mut from_overlay = false;
        let mut from_backend = false;

        for (k, entry) in ov_map {
            let ks = k.as_slice();
            if ks.len() != 36 {
                return Err(StateError::InvalidOperation(
                    "corrupt TransactionByExpiration key length".to_owned(),
                ));
            }
            let exp_sec = u32::from_be_bytes(ks[0..4].try_into().expect("4 bytes"));
            if now_us <= i64::from(exp_sec) * 1_000_000 {
                break;
            }
            if entry.value.is_some() {
                let mut arr = [0u8; 36];
                arr.copy_from_slice(ks);
                expired.push(arr);
                from_overlay = true;
            }
        }

        let mut corrupt_err: Option<StateError> = None;
        self.backend.lower_bound_while(
            StorageSlot::TransactionByExpiration,
            &[],
            &mut |bk, _| {
                if bk.len() != 36 {
                    corrupt_err = Some(StateError::InvalidOperation(
                        "corrupt TransactionByExpiration key length".to_owned(),
                    ));
                    return std::ops::ControlFlow::Break(());
                }
                let exp_sec = u32::from_be_bytes(bk[0..4].try_into().expect("4 bytes"));
                if now_us <= i64::from(exp_sec) * 1_000_000 {
                    return std::ops::ControlFlow::Break(());
                }
                if !ov_map.contains_key(bk) {
                    let mut arr = [0u8; 36];
                    arr.copy_from_slice(bk);
                    expired.push(arr);
                    from_backend = true;
                }
                std::ops::ControlFlow::Continue(())
            },
        )?;
        if let Some(err) = corrupt_err {
            return Err(err);
        }
        if expired.is_empty() {
            return Ok(0);
        }
        // Preserve exact ascending `(expiration, trx_id)` deletion order when merging both sources.
        if from_overlay && from_backend {
            expired.sort_unstable();
        }
        let removed = expired.len() as u32;
        for key_arr in &expired {
            let trx_id: [u8; 32] = key_arr[4..36].try_into().expect("32 bytes");
            self.delete_slot_known_present(StorageSlot::TransactionByExpiration, key_arr);
            self.delete_slot(StorageSlot::Transaction, &trx_id)?;
        }
        Ok(removed)
    }

    /// Reads `generated_transaction_object` by `trx_id`.
    pub fn get_generated_transaction(
        &self,
        trx_id: &[u8; 32],
    ) -> Result<Option<GeneratedTransactionRow>, StateError> {
        self.decode_slot(
            StorageSlot::GeneratedTransaction,
            trx_id,
            GeneratedTransactionRow::decode,
        )
    }

    /// Reads `generated_transaction_object` by `(sender, sender_id)`.
    pub fn get_generated_transaction_by_sender_id(
        &self,
        sender: u64,
        sender_id: u128,
    ) -> Result<Option<GeneratedTransactionRow>, StateError> {
        let Some(trx_id) = self.with_slot_bytes(
            StorageSlot::GeneratedTransactionBySenderId,
            &encode_gen_tx_sender_key(sender, sender_id),
            |bytes| {
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    StateError::InvalidOperation(
                        "corrupt GeneratedTransactionBySenderId value".to_owned(),
                    )
                })?;
                Ok(arr)
            },
        )?
        else {
            return Ok(None);
        };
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
        self.put_slot_slice(
            StorageSlot::GeneratedTransaction,
            &row.trx_id,
            w.into_bytes(),
        )?;
        self.put_slot_slice(
            StorageSlot::GeneratedTransactionBySenderId,
            &encode_gen_tx_sender_key(row.sender, row.sender_id),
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
        self.decode_slot(
            StorageSlot::Code,
            &encode_code_key(code_hash, vm_type, vm_version),
            CodeRow::decode,
        )
    }

    /// Upserts a `code_object`.
    pub fn put_code(&mut self, row: &CodeRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot_slice(
            StorageSlot::Code,
            &encode_code_key(&row.code_hash, row.vm_type, row.vm_version),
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
        self.slot_exists(StorageSlot::Permission, &key)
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
        self.put_slot_slice(StorageSlot::Permission, &key, raw)?;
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
        let Some(mut perm) =
            self.decode_slot(StorageSlot::Permission, &key, PermissionRow::decode)?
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
        self.put_slot_slice(StorageSlot::Permission, &key, w.into_bytes())?;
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
        self.with_slot_bytes(
            StorageSlot::PermissionUsage,
            &encode_permission_key(owner, name),
            |bytes| {
                let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                    StateError::InvalidOperation("corrupt permission_usage_object bytes".to_owned())
                })?;
                Ok(PermissionUsageRow {
                    last_used: i64::from_le_bytes(arr),
                })
            },
        )
    }

    /// Updates `permission_usage_object::last_used` for `(owner, name)`.
    #[inline]
    pub fn put_permission_usage(
        &mut self,
        owner: u64,
        name: u64,
        last_used: i64,
    ) -> Result<(), StateError> {
        let key = encode_permission_key(owner, name);
        let val = last_used.to_le_bytes();
        // Fast path: if this permission's usage was ALREADY updated to this exact `last_used`
        // timestamp earlier in the same uncommitted block, writing identical bytes is a pure
        // consensus & SHiP no-op (avoids redundant undo-journal / overlay writes on hot accounts).
        let slot_idx = StorageSlot::PermissionUsage as usize;
        if let Some(ov) = self.live_overlay[slot_idx].get(&key[..])
            && ov.modified_at_block.is_none()
            && ov.value.as_deref() == Some(val.as_slice())
            && self.dirty_index[slot_idx].contains_key(&key[..])
        {
            return Ok(());
        }
        self.put_slot_bytes(StorageSlot::PermissionUsage, &key, &val)
    }

    /// Reads `permission_link_object` by `(account, code, message_type)`.
    pub fn get_permission_link(
        &self,
        account: u64,
        code: u64,
        message_type: u64,
    ) -> Result<Option<PermissionLinkRow>, StateError> {
        self.decode_slot(
            StorageSlot::PermissionLink,
            &encode_permission_link_key(account, code, message_type),
            PermissionLinkRow::decode,
        )
    }

    /// Upserts a `permission_link_object`.
    pub fn put_permission_link(&mut self, row: &PermissionLinkRow) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.put_slot_slice(
            StorageSlot::PermissionLink,
            &encode_permission_link_key(row.account, row.code, row.message_type),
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
    #[inline]
    pub fn get_resource_limits(&self, owner: u64) -> Result<Option<ResourceLimitsRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::ResourceLimits,
            &encode_u64_key(owner),
            decode_resource_limits_row,
        )
    }

    /// Upserts a `resource_limits_object`.
    #[inline]
    pub fn put_resource_limits(&mut self, row: &ResourceLimitsRow) -> Result<(), StateError> {
        let encoded = encode_resource_limits_row(row);
        self.put_slot_bytes(
            StorageSlot::ResourceLimits,
            &encode_u64_key(row.owner),
            &encoded,
        )
    }

    /// Reads `resource_usage_object` by `owner`.
    #[inline]
    pub fn get_resource_usage(&self, owner: u64) -> Result<Option<ResourceUsageRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::ResourceUsage,
            &encode_u64_key(owner),
            decode_resource_usage_row,
        )
    }

    /// Upserts a `resource_usage_object`.
    #[inline]
    pub fn put_resource_usage(&mut self, row: &ResourceUsageRow) -> Result<(), StateError> {
        let encoded = encode_resource_usage_row(row);
        self.put_slot_bytes(
            StorageSlot::ResourceUsage,
            &encode_u64_key(row.owner),
            &encoded,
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
    #[inline]
    pub fn get_resource_limits_state(&self) -> Result<Option<ResourceLimitsStateRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::ResourceLimitsState,
            &SINGLETON_KEY,
            decode_resource_limits_state_row,
        )
    }

    /// Writes the singleton `resource_limits_state_object`.
    #[inline]
    pub fn put_resource_limits_state(
        &mut self,
        row: &ResourceLimitsStateRow,
    ) -> Result<(), StateError> {
        let encoded = encode_resource_limits_state_row(row);
        self.put_slot_bytes(StorageSlot::ResourceLimitsState, &SINGLETON_KEY, &encoded)
    }

    /// Reads the singleton `resource_limits_config_object`.
    pub fn get_resource_limits_config(
        &self,
    ) -> Result<Option<ResourceLimitsConfigRow>, StateError> {
        self.decode_slot(
            StorageSlot::ResourceLimitsConfig,
            &SINGLETON_KEY,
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
        self.put_slot_slice(
            StorageSlot::ResourceLimitsConfig,
            &SINGLETON_KEY,
            w.into_bytes(),
        )
    }

    /// Reads local non-consensus `database_header_object` bytes.
    pub fn get_database_header(&self) -> Result<Option<Vec<u8>>, StateError> {
        self.get_slot(StorageSlot::DatabaseHeader, &SINGLETON_KEY)
    }

    /// Writes local non-consensus `database_header_object` bytes.
    pub fn put_database_header(&mut self, bytes: Vec<u8>) -> Result<(), StateError> {
        self.put_slot_slice(StorageSlot::DatabaseHeader, &SINGLETON_KEY, bytes)
    }

    /// Reads non-chainbase v8 `eosio::chain::block_state` (`BlockStateDataV8`).
    pub fn get_block_state(&self) -> Result<Option<BlockStateDataV8>, StateError> {
        self.decode_slot(
            StorageSlot::BlockState,
            &SINGLETON_KEY,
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
        let skips = self.tombstone_skips.get_mut();
        overlay_remove_tracked(
            &mut self.live_overlay,
            &mut self.live_overlay_live,
            skips,
            &mut self.live_overlay_tombstones,
            &mut self.live_overlay_bytes,
            StorageSlot::BlockState,
            &SINGLETON_KEY[..],
        );
        skips[StorageSlot::BlockState as usize].clear();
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
        self.put_slot_slice(StorageSlot::BlockState, &SINGLETON_KEY, bytes)
    }

    /// Stages an atomic [`FinalizedCheckpoint`] marker inside the active block/undo session so
    /// `commit_irreversible` persists it atomically with `StorageSlot::BlockState` and all
    /// finalized tables.
    pub fn put_checkpoint_staged(
        &mut self,
        checkpoint: FinalizedCheckpoint,
    ) -> Result<(), StateError> {
        self.put_slot_slice(
            StorageSlot::SnapshotMeta,
            META_CHECKPOINT_KEY,
            checkpoint.encode().to_vec(),
        )
    }

    /// Stages both the legacy v1 [`FinalizedCheckpoint`] (`ckpt:v1`) and the versioned v2
    /// [`FinalizedCheckpointV2`] (`ckpt:v2`, carrying `block_time_us`, PRR-045) inside the active
    /// block/undo session so `commit_irreversible` persists both atomically.
    pub fn put_checkpoint_v2_staged(
        &mut self,
        checkpoint: FinalizedCheckpointV2,
    ) -> Result<(), StateError> {
        self.put_checkpoint_staged(FinalizedCheckpoint {
            block_num: checkpoint.block_num,
            block_id: checkpoint.block_id,
        })?;
        self.put_slot_slice(
            StorageSlot::SnapshotMeta,
            META_CHECKPOINT_V2_KEY,
            checkpoint.encode().to_vec(),
        )
    }

    /// Reads the durable [`FinalizedCheckpointV2`] persisted directly in the finalized backend
    /// (`ckpt:v2`, carrying `block_time_us`). Fails closed if [`META_SNAPSHOT_LOADING_KEY`] is present.
    pub fn get_finalized_checkpoint_v2(&self) -> Result<Option<FinalizedCheckpointV2>, StateError> {
        if self.has_incomplete_snapshot_load()? {
            return Err(StateError::Snapshot(
                "incomplete v8 snapshot load detected in state backend; reload snapshot or wipe state DB"
                    .to_owned(),
            ));
        }
        let Some(raw) = self
            .backend
            .get(StorageSlot::SnapshotMeta, META_CHECKPOINT_V2_KEY)?
        else {
            return Ok(None);
        };
        FinalizedCheckpointV2::decode(&raw)
            .map(Some)
            .ok_or_else(|| {
                StateError::Snapshot("corrupt finalized checkpoint v2 metadata".to_owned())
            })
    }

    /// Returns `true` if the finalized backend carries an uncleared in-DB snapshot loading
    /// sentinel (`META_SNAPSHOT_LOADING_KEY`), indicating a prior `load_from_v8_snapshot`
    /// terminated mid-import and the store MUST NOT be resumed (`PRR-058`).
    pub fn has_incomplete_snapshot_load(&self) -> Result<bool, StateError> {
        Ok(self
            .backend
            .get(StorageSlot::SnapshotMeta, META_SNAPSHOT_LOADING_KEY)?
            .is_some())
    }

    /// Reads the durable [`FinalizedCheckpoint`] persisted directly in the finalized backend
    /// (ignoring unfinalized reversible overlay entries).
    ///
    /// Fails closed if [`META_SNAPSHOT_LOADING_KEY`] is present (`PRR-058`).
    pub fn get_finalized_checkpoint(&self) -> Result<Option<FinalizedCheckpoint>, StateError> {
        if self.has_incomplete_snapshot_load()? {
            return Err(StateError::Snapshot(
                "incomplete v8 snapshot load detected in state backend; reload snapshot or wipe state DB"
                    .to_owned(),
            ));
        }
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
        self.with_slot_bytes(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY, |raw| {
            FinalizedCheckpoint::decode(raw)
                .ok_or_else(|| StateError::Snapshot("corrupt checkpoint metadata".to_owned()))
        })
    }

    /// Writes non-chainbase v8 `eosio::chain::block_state` (`BlockStateDataV8`).
    pub fn put_block_state(&mut self, state: &BlockStateDataV8) -> Result<(), StateError> {
        let mut w = BinWriter::new();
        state.encode(&mut w);
        self.put_slot_slice(StorageSlot::BlockState, &SINGLETON_KEY, w.into_bytes())
    }

    // ========================================================================
    // Contract Database Tables: table_id, key_value, & all 5 secondary indexes
    // ========================================================================

    /// Reads `table_id_object` by `(code, scope, table)`.
    #[inline]
    pub fn get_table_id(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<TableIdRow>, StateError> {
        self.with_slot_bytes(
            StorageSlot::TableId,
            &encode_table_key(code, scope, table),
            decode_table_id_row,
        )
    }

    /// Returns `true` iff `table_id_object` exists for `(code, scope, table)` without
    /// cloning or decoding its row payload when satisfied from `live_overlay`.
    #[inline]
    pub fn table_id_exists(&self, code: u64, scope: u64, table: u64) -> Result<bool, StateError> {
        self.slot_exists(StorageSlot::TableId, &encode_table_key(code, scope, table))
    }

    /// Upserts a `table_id_object`.
    #[inline]
    pub fn put_table_id(&mut self, row: &TableIdRow) -> Result<(), StateError> {
        let encoded = encode_table_id_row(row);
        self.put_slot_bytes(
            StorageSlot::TableId,
            &encode_table_key(row.code, row.scope, row.table),
            &encoded,
        )
    }

    fn increment_table_count(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
    ) -> Result<(TableIdRow, bool), StateError> {
        let key = encode_table_key(code, scope, table);
        let (tab, created) = if let Some(mut existing) =
            self.with_slot_bytes(StorageSlot::TableId, &key, decode_table_id_row)?
        {
            existing.count = existing.count.checked_add(1).ok_or_else(|| {
                StateError::InvalidOperation("table_id_object.count overflow".to_owned())
            })?;
            (existing, false)
        } else {
            (
                TableIdRow {
                    code,
                    scope,
                    table,
                    payer,
                    count: 1,
                },
                true,
            )
        };
        let encoded = encode_table_id_row(&tab);
        self.put_slot_bytes(StorageSlot::TableId, &key, &encoded)?;
        Ok((tab, created))
    }

    fn decrement_table_count_row(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<(Option<TableIdRow>, Option<u64>), StateError> {
        let key = encode_table_key(code, scope, table);
        let mut tab = self
            .with_slot_bytes(StorageSlot::TableId, &key, decode_table_id_row)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::TableId,
            })?;
        tab.count = tab.count.saturating_sub(1);
        if tab.count == 0 {
            self.delete_slot_known_present(StorageSlot::TableId, &key);
            Ok((None, Some(tab.payer)))
        } else {
            let encoded = encode_table_id_row(&tab);
            self.put_slot_bytes(StorageSlot::TableId, &key, &encoded)?;
            Ok((Some(tab), None))
        }
    }

    #[inline]
    fn put_kv_value_fast(
        &mut self,
        key: &[u8],
        payer: u64,
        value: &[u8],
    ) -> Result<(), StateError> {
        const STACK_MAX_VAL: usize = 248;
        if value.len() <= STACK_MAX_VAL {
            let mut stack = [0u8; 8 + STACK_MAX_VAL];
            stack[..8].copy_from_slice(&payer.to_le_bytes());
            stack[8..8 + value.len()].copy_from_slice(value);
            self.put_slot_bytes(StorageSlot::KeyValue, key, &stack[..8 + value.len()])
        } else {
            self.put_slot_slice(StorageSlot::KeyValue, key, encode_kv_value(payer, value))
        }
    }

    /// Zero-allocation fast-path variant of [`Self::kv_store`], returning stack-allocated
    /// RAM deltas and the updated [`TableIdRow`] (for inline per-action table caching).
    pub fn kv_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        value: &[u8],
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let key = encode_primary_row_key(code, scope, table, primary_key);
        if self.slot_exists(StorageSlot::KeyValue, &key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::KeyValue,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;
        self.put_kv_value_fast(&key, payer, value)?;
        Ok((stack_kv_store_deltas(payer, value.len(), created), tab))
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
        let (deltas, _) = self.kv_store_fast(code, scope, table, payer, primary_key, value)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::kv_update`], avoiding cloning the prior
    /// row bytes when satisfied from `live_overlay` and returning stack-allocated RAM deltas.
    pub fn kv_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        value: &[u8],
    ) -> Result<StackRamDeltas, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let (old_payer, old_val_len) = self
            .with_slot_bytes(StorageSlot::KeyValue, &key, decode_kv_payer_and_len)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::KeyValue,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        let deltas = stack_kv_update_deltas(old_payer, old_val_len, effective_payer, value.len());
        self.put_kv_value_fast(&key, effective_payer, value)?;
        Ok(deltas)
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
        Ok(self
            .kv_update_fast(code, scope, table, primary_key, new_payer, value)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::kv_remove`], returning stack-allocated
    /// RAM deltas and the remaining [`TableIdRow`] (`None` when `count` dropped to `0` and
    /// `table_id_object` was deleted).
    pub fn kv_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let (old_payer, old_val_len) = self
            .with_slot_bytes(StorageSlot::KeyValue, &key, decode_kv_payer_and_len)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::KeyValue,
            })?;
        self.delete_slot_known_present(StorageSlot::KeyValue, &key);
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_kv_remove_deltas(old_payer, old_val_len, removed_table_payer),
            remaining_tab,
        ))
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
        let (deltas, _) = self.kv_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Returns `true` iff `(code, scope, table, primary_key)` exists in `key_value_object`
    /// without cloning payload bytes from `live_overlay`.
    #[inline]
    pub fn kv_exists(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<bool, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        self.slot_exists(StorageSlot::KeyValue, &key)
    }

    /// Probes `(code, scope, table, primary_key)` in `key_value_object` without cloning
    /// `live_overlay` bytes, returning finalized backend raw bytes (`[payer: 8B LE][payload...]`)
    /// when loaded from `backend` so an immediately following `db_get_i64` avoids a duplicate
    /// backend B+tree lookup.
    #[inline]
    pub fn kv_probe_raw(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<KvProbeResult, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let ov_map = &self.live_overlay[StorageSlot::KeyValue as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key.as_slice())
        {
            return match entry.value.as_deref() {
                Some(raw) => {
                    if raw.len() < 8 {
                        return Err(StateError::InvalidOperation(
                            "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                        ));
                    }
                    Ok(KvProbeResult::OverlayPresent)
                }
                None => Ok(KvProbeResult::Missing),
            };
        }
        match self.backend.get(StorageSlot::KeyValue, &key)? {
            Some(raw) => {
                if raw.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                Ok(KvProbeResult::BackendRaw(raw))
            }
            None => Ok(KvProbeResult::Missing),
        }
    }

    /// Zero-allocation variant of [`Self::kv_probe_raw`]: copies raw bytes (`[payer: 8B LE][payload...]`)
    /// into caller-provided reusable `buf` when found, returning `Ok(true)` if present or `Ok(false)` if absent.
    #[inline]
    pub fn kv_probe_into_buf(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        buf: &mut Vec<u8>,
    ) -> Result<bool, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        Ok(self
            .with_slot_bytes(StorageSlot::KeyValue, &key, |raw| {
                if raw.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                buf.clear();
                buf.extend_from_slice(raw);
                Ok(())
            })?
            .is_some())
    }

    /// Zero-allocation primary-key lowerbound copying raw value bytes into `buf`.
    #[inline]
    pub fn kv_lowerbound_pk_into_buf(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
        buf: &mut Vec<u8>,
    ) -> Result<Option<u64>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        Ok(self
            .with_lower_bound_slot(StorageSlot::KeyValue, &seek, |k, v| {
                if k.len() != 32 || &k[..24] != prefix.as_slice() {
                    return Ok(None);
                }
                if v.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                buf.clear();
                buf.extend_from_slice(v);
                Ok(Some(u64::from_be_bytes(
                    k[24..32].try_into().expect("8 bytes"),
                )))
            })?
            .flatten())
    }

    /// Zero-allocation primary-key upperbound copying raw value bytes into `buf`.
    #[inline]
    pub fn kv_upperbound_pk_into_buf(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
        buf: &mut Vec<u8>,
    ) -> Result<Option<u64>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        Ok(self
            .with_upper_bound_slot(StorageSlot::KeyValue, &seek, |k, v| {
                if k.len() != 32 || &k[..24] != prefix.as_slice() {
                    return Ok(None);
                }
                if v.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                buf.clear();
                buf.extend_from_slice(v);
                Ok(Some(u64::from_be_bytes(
                    k[24..32].try_into().expect("8 bytes"),
                )))
            })?
            .flatten())
    }

    /// Zero-allocation primary-key previous copying raw value bytes into `buf`.
    #[inline]
    pub fn kv_previous_pk_into_buf(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
        buf: &mut Vec<u8>,
    ) -> Result<Option<u64>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        Ok(self
            .with_prev_before_slot(StorageSlot::KeyValue, &seek, |k, v| {
                if k.len() != 32 || &k[..24] != prefix.as_slice() {
                    return Ok(None);
                }
                if v.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                buf.clear();
                buf.extend_from_slice(v);
                Ok(Some(u64::from_be_bytes(
                    k[24..32].try_into().expect("8 bytes"),
                )))
            })?
            .flatten())
    }

    /// Zero-allocation primary-key last copying raw value bytes into `buf`.
    #[inline]
    pub fn kv_last_pk_into_buf(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        buf: &mut Vec<u8>,
    ) -> Result<Option<u64>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let max_key = encode_primary_row_key_with_prefix(&prefix, u64::MAX);
        Ok(self
            .with_prev_le_slot(StorageSlot::KeyValue, &max_key, |k, v| {
                if k.len() != 32 || &k[..24] != prefix.as_slice() {
                    return Ok(None);
                }
                if v.len() < 8 {
                    return Err(StateError::InvalidOperation(
                        "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                    ));
                }
                buf.clear();
                buf.extend_from_slice(v);
                Ok(Some(u64::from_be_bytes(
                    k[24..32].try_into().expect("8 bytes"),
                )))
            })?
            .flatten())
    }

    /// Zero-copy visitor over a `key_value_object`'s raw payload bytes (excluding the 8-byte payer prefix).
    #[inline]
    pub fn with_kv_value_bytes<R>(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Result<Option<R>, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        self.with_slot_bytes(StorageSlot::KeyValue, &key, |raw| {
            let (_, value) = decode_kv_value(raw)?;
            Ok(f(value))
        })
    }

    /// Reads ONLY the raw contract payload bytes for `(code, scope, table, primary_key)`,
    /// avoiding double allocation on both `live_overlay` (1 slice-to-Vec copy) and finalized
    /// `backend` (in-place 8-byte header strip on the returned `Vec`).
    #[inline]
    pub fn kv_get_value(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<Vec<u8>>, StateError> {
        let key = encode_primary_row_key(code, scope, table, primary_key);
        let ov_map = &self.live_overlay[StorageSlot::KeyValue as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key.as_slice())
        {
            return match entry.value.as_deref() {
                Some(raw) => {
                    let (_, value) = decode_kv_value(raw)?;
                    Ok(Some(value.to_vec()))
                }
                None => Ok(None),
            };
        }
        let Some(mut raw) = self.backend.get(StorageSlot::KeyValue, &key)? else {
            return Ok(None);
        };
        let payload_len = decode_kv_value(&raw)?.1.len();
        raw.copy_within(8.., 0);
        raw.truncate(payload_len);
        Ok(Some(raw))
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
        let ov_map = &self.live_overlay[StorageSlot::KeyValue as usize];
        if !ov_map.is_empty()
            && let Some(entry) = ov_map.get(key.as_slice())
        {
            return match entry.value.as_deref() {
                Some(raw) => {
                    let (payer, value) = decode_kv_value(raw)?;
                    Ok(Some(ContractKvRecord {
                        code,
                        scope,
                        table,
                        primary_key,
                        payer,
                        value: value.to_vec(),
                    }))
                }
                None => Ok(None),
            };
        }
        let Some(mut raw) = self.backend.get(StorageSlot::KeyValue, &key)? else {
            return Ok(None);
        };
        let (payer, payload_len) = decode_kv_payer_and_len(&raw)?;
        raw.copy_within(8.., 0);
        raw.truncate(payload_len);
        Ok(Some(ContractKvRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            value: raw,
        }))
    }

    /// First `primary_key >= target` inside `(code, scope, table)`, avoiding value cloning on
    /// `live_overlay` and returning `Some(raw)` when fetched from `backend`.
    pub fn kv_lowerbound_pk_and_raw(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<KvScanMatch>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_pk_and_raw_if_prefix(
            self.find_lower_bound_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// First `primary_key > target` inside `(code, scope, table)`, avoiding value cloning on
    /// `live_overlay` and returning `Some(raw)` when fetched from `backend`.
    pub fn kv_upperbound_pk_and_raw(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<KvScanMatch>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_pk_and_raw_if_prefix(
            self.find_upper_bound_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// Largest `primary_key < target` inside `(code, scope, table)`, avoiding value cloning on
    /// `live_overlay` and returning `Some(raw)` when fetched from `backend`.
    pub fn kv_previous_pk_and_raw(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        target: u64,
    ) -> Result<Option<KvScanMatch>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_pk_and_raw_if_prefix(
            self.find_prev_before_slot(StorageSlot::KeyValue, &seek)?,
            &prefix,
        )
    }

    /// Largest `primary_key` in `(code, scope, table)`, avoiding value cloning on `live_overlay`
    /// and returning `Some(raw)` when fetched from `backend`.
    pub fn kv_last_pk_and_raw(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<KvScanMatch>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let max_key = encode_primary_row_key_with_prefix(&prefix, u64::MAX);
        decode_kv_pk_and_raw_if_prefix(
            self.find_prev_le_slot(StorageSlot::KeyValue, &max_key)?,
            &prefix,
        )
    }

    /// Walks the rows of `(code, scope, table)` in primary-key order, handing `visit` each row's
    /// primary key and data borrowed from storage, until `visit` breaks or the table ends. No
    /// row is copied: `visit` decides what to keep.
    pub fn kv_scan_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        mut visit: impl FnMut(u64, &[u8]) -> ControlFlow<()>,
    ) -> Result<(), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let mut last_pk: Option<u64> = None;
        loop {
            let step = |k: &[u8], v: &[u8]| -> Result<Option<(u64, ControlFlow<()>)>, StateError> {
                if k.len() != 32 || &k[..24] != prefix.as_slice() {
                    return Ok(None);
                }
                let primary_key = u64::from_be_bytes(k[24..32].try_into().expect("8 bytes"));
                let (_payer, data) = decode_kv_value(v)?;
                Ok(Some((primary_key, visit(primary_key, data))))
            };
            let found = match last_pk {
                None => self.with_lower_bound_slot(
                    StorageSlot::KeyValue,
                    &encode_primary_row_key_with_prefix(&prefix, 0),
                    step,
                )?,
                Some(pk) => self.with_upper_bound_slot(
                    StorageSlot::KeyValue,
                    &encode_primary_row_key_with_prefix(&prefix, pk),
                    step,
                )?,
            };
            match found.flatten() {
                Some((primary_key, ControlFlow::Continue(()))) => last_pk = Some(primary_key),
                Some((_, ControlFlow::Break(()))) | None => return Ok(()),
            }
        }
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
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_match_if_prefix(
            self.find_lower_bound_slot(StorageSlot::KeyValue, &seek)?,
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
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_match_if_prefix(
            self.find_upper_bound_slot(StorageSlot::KeyValue, &seek)?,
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
        let seek = encode_primary_row_key_with_prefix(&prefix, target);
        decode_kv_match_if_prefix(
            self.find_prev_before_slot(StorageSlot::KeyValue, &seek)?,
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
        let max_key = encode_primary_row_key_with_prefix(&prefix, u64::MAX);
        decode_kv_match_if_prefix(
            self.find_prev_le_slot(StorageSlot::KeyValue, &max_key)?,
            &prefix,
        )
    }

    // ---- Secondary Index 1: index64_object (u64) ----

    /// Zero-allocation fast-path variant of [`Self::idx64_store`], returning stack RAM deltas
    /// and the updated [`TableIdRow`].
    pub fn idx64_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: u64,
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        if self.slot_exists(StorageSlot::Index64, &pk_key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index64,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;

        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..16].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index64, &pk_key, &val)?;
        self.put_slot_bytes(
            StorageSlot::Index64BySecondary,
            &encode_idx64_secondary_key_with_prefix(&prefix, secondary, primary_key),
            &[],
        )?;
        Ok((
            stack_secondary_store_deltas(SecondaryIndexKind::I64, payer, created),
            tab,
        ))
    }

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
        let (deltas, _) =
            self.idx64_store_fast(code, scope, table, payer, primary_key, secondary)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx64_update`].
    pub fn idx64_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: u64,
    ) -> Result<StackRamDeltas, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index64, &pk_key, decode_idx64_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index64,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        if old_secondary != new_secondary {
            self.delete_slot_known_present(
                StorageSlot::Index64BySecondary,
                &encode_idx64_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
            );
            self.put_slot_bytes(
                StorageSlot::Index64BySecondary,
                &encode_idx64_secondary_key_with_prefix(&prefix, new_secondary, primary_key),
                &[],
            )?;
        }
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..16].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index64, &pk_key, &val)?;
        Ok(stack_secondary_update_deltas(
            SecondaryIndexKind::I64,
            old_payer,
            effective_payer,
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
        Ok(self
            .idx64_update_fast(code, scope, table, primary_key, new_payer, new_secondary)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx64_remove`], returning stack RAM deltas
    /// and the remaining [`TableIdRow`] (`None` when the table was erased).
    pub fn idx64_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index64, &pk_key, decode_idx64_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index64,
            })?;
        self.delete_slot_known_present(StorageSlot::Index64, &pk_key);
        self.delete_slot_known_present(
            StorageSlot::Index64BySecondary,
            &encode_idx64_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
        );
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_secondary_remove_deltas(SecondaryIndexKind::I64, old_payer, removed_table_payer),
            remaining_tab,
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
        let (deltas, _) = self.idx64_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Looks up `index64_object` by primary key.
    pub fn idx64_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<u64>>, StateError> {
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        let Some((payer, secondary_key)) =
            self.with_slot_bytes(StorageSlot::Index64, &pk_key, decode_idx64_primary_raw)?
        else {
            return Ok(None);
        };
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
        let seek = encode_idx64_secondary_key_with_prefix(&prefix, target, 0);
        Ok(self
            .with_lower_bound_slot(StorageSlot::Index64BySecondary, &seek, |k, _| {
                decode_idx64_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx64_secondary_key_with_prefix(&prefix, target, u64::MAX);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index64BySecondary, &seek, |k, _| {
                decode_idx64_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx64_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index64BySecondary, &seek, |k, _| {
                decode_idx64_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx64_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_prev_before_slot(StorageSlot::Index64BySecondary, &seek, |k, _| {
                decode_idx64_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    /// Last `(primary_key, secondary_key)` in `index64_object` for `(code, scope, table)`.
    pub fn idx64_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, u64)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx64_secondary_key_with_prefix(&prefix, u64::MAX, u64::MAX);
        Ok(self
            .with_prev_le_slot(StorageSlot::Index64BySecondary, &seek, |k, _| {
                decode_idx64_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    // ---- Secondary Index 2: index128_object (u128) ----

    /// Zero-allocation fast-path variant of [`Self::idx128_store`].
    pub fn idx128_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: u128,
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        if self.slot_exists(StorageSlot::Index128, &pk_key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index128,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;

        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..24].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index128, &pk_key, &val)?;
        self.put_slot_bytes(
            StorageSlot::Index128BySecondary,
            &encode_idx128_secondary_key_with_prefix(&prefix, secondary, primary_key),
            &[],
        )?;
        Ok((
            stack_secondary_store_deltas(SecondaryIndexKind::I128, payer, created),
            tab,
        ))
    }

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
        let (deltas, _) =
            self.idx128_store_fast(code, scope, table, payer, primary_key, secondary)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx128_update`].
    pub fn idx128_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: u128,
    ) -> Result<StackRamDeltas, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index128, &pk_key, decode_idx128_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index128,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        if old_secondary != new_secondary {
            self.delete_slot_known_present(
                StorageSlot::Index128BySecondary,
                &encode_idx128_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
            );
            self.put_slot_bytes(
                StorageSlot::Index128BySecondary,
                &encode_idx128_secondary_key_with_prefix(&prefix, new_secondary, primary_key),
                &[],
            )?;
        }
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..24].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index128, &pk_key, &val)?;
        Ok(stack_secondary_update_deltas(
            SecondaryIndexKind::I128,
            old_payer,
            effective_payer,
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
        Ok(self
            .idx128_update_fast(code, scope, table, primary_key, new_payer, new_secondary)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx128_remove`].
    pub fn idx128_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index128, &pk_key, decode_idx128_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index128,
            })?;
        self.delete_slot_known_present(StorageSlot::Index128, &pk_key);
        self.delete_slot_known_present(
            StorageSlot::Index128BySecondary,
            &encode_idx128_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
        );
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_secondary_remove_deltas(SecondaryIndexKind::I128, old_payer, removed_table_payer),
            remaining_tab,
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
        let (deltas, _) = self.idx128_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Looks up `index128_object` by primary key.
    pub fn idx128_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<u128>>, StateError> {
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        let Some((payer, secondary_key)) =
            self.with_slot_bytes(StorageSlot::Index128, &pk_key, decode_idx128_primary_raw)?
        else {
            return Ok(None);
        };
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
        let seek = encode_idx128_secondary_key_with_prefix(&prefix, target, 0);
        Ok(self
            .with_lower_bound_slot(StorageSlot::Index128BySecondary, &seek, |k, _| {
                decode_idx128_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx128_secondary_key_with_prefix(&prefix, target, u64::MAX);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index128BySecondary, &seek, |k, _| {
                decode_idx128_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx128_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index128BySecondary, &seek, |k, _| {
                decode_idx128_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx128_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_prev_before_slot(StorageSlot::Index128BySecondary, &seek, |k, _| {
                decode_idx128_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    /// Last `(primary_key, secondary_key)` in `index128_object` for `(code, scope, table)`.
    pub fn idx128_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, u128)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx128_secondary_key_with_prefix(&prefix, u128::MAX, u64::MAX);
        Ok(self
            .with_prev_le_slot(StorageSlot::Index128BySecondary, &seek, |k, _| {
                decode_idx128_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    // ---- Secondary Index 3: index256_object (Key256) ----

    /// Zero-allocation fast-path variant of [`Self::idx256_store`].
    pub fn idx256_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Key256,
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        if self.slot_exists(StorageSlot::Index256, &pk_key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::Index256,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;

        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..40].copy_from_slice(&secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index256, &pk_key, &val)?;
        self.put_slot_bytes(
            StorageSlot::Index256BySecondary,
            &encode_idx256_secondary_key_with_prefix(&prefix, secondary, primary_key),
            &[],
        )?;
        Ok((
            stack_secondary_store_deltas(SecondaryIndexKind::I256, payer, created),
            tab,
        ))
    }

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
        let (deltas, _) =
            self.idx256_store_fast(code, scope, table, payer, primary_key, secondary)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx256_update`].
    pub fn idx256_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Key256,
    ) -> Result<StackRamDeltas, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index256, &pk_key, decode_idx256_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index256,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        if old_secondary != new_secondary {
            self.delete_slot_known_present(
                StorageSlot::Index256BySecondary,
                &encode_idx256_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
            );
            self.put_slot_bytes(
                StorageSlot::Index256BySecondary,
                &encode_idx256_secondary_key_with_prefix(&prefix, new_secondary, primary_key),
                &[],
            )?;
        }
        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..40].copy_from_slice(&new_secondary.to_le_bytes());
        self.put_slot_bytes(StorageSlot::Index256, &pk_key, &val)?;
        Ok(stack_secondary_update_deltas(
            SecondaryIndexKind::I256,
            old_payer,
            effective_payer,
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
        Ok(self
            .idx256_update_fast(code, scope, table, primary_key, new_payer, new_secondary)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx256_remove`].
    pub fn idx256_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(StorageSlot::Index256, &pk_key, decode_idx256_primary_raw)?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::Index256,
            })?;
        self.delete_slot_known_present(StorageSlot::Index256, &pk_key);
        self.delete_slot_known_present(
            StorageSlot::Index256BySecondary,
            &encode_idx256_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
        );
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_secondary_remove_deltas(SecondaryIndexKind::I256, old_payer, removed_table_payer),
            remaining_tab,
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
        let (deltas, _) = self.idx256_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Looks up `index256_object` by primary key.
    pub fn idx256_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Key256>>, StateError> {
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        let Some((payer, secondary_key)) =
            self.with_slot_bytes(StorageSlot::Index256, &pk_key, decode_idx256_primary_raw)?
        else {
            return Ok(None);
        };
        Ok(Some(SecondaryIndexRecord {
            code,
            scope,
            table,
            primary_key,
            payer,
            secondary_key,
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
        let seek = encode_idx256_secondary_key_with_prefix(&prefix, target, 0);
        Ok(self
            .with_lower_bound_slot(StorageSlot::Index256BySecondary, &seek, |k, _| {
                decode_idx256_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx256_secondary_key_with_prefix(&prefix, target, u64::MAX);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index256BySecondary, &seek, |k, _| {
                decode_idx256_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx256_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_upper_bound_slot(StorageSlot::Index256BySecondary, &seek, |k, _| {
                decode_idx256_sec_slice(k, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx256_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_prev_before_slot(StorageSlot::Index256BySecondary, &seek, |k, _| {
                decode_idx256_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    /// Last `(primary_key, Key256)` in `index256_object` for `(code, scope, table)`.
    pub fn idx256_last(
        &self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<Option<(u64, Key256)>, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let seek = encode_idx256_secondary_key_with_prefix(
            &prefix,
            Key256([u128::MAX, u128::MAX]),
            u64::MAX,
        );
        Ok(self
            .with_prev_le_slot(StorageSlot::Index256BySecondary, &seek, |k, _| {
                decode_idx256_sec_slice(k, &prefix)
            })?
            .flatten())
    }

    // ---- Secondary Index 4: index_double_object (Float64Key, exact -0.0 == +0.0) ----

    /// Zero-allocation fast-path variant of [`Self::idx_double_store`].
    pub fn idx_double_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Float64Key,
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        if self.slot_exists(StorageSlot::IndexDouble, &pk_key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::IndexDouble,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;

        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..16].copy_from_slice(&secondary.to_bits().to_le_bytes());
        self.put_slot_bytes(StorageSlot::IndexDouble, &pk_key, &val)?;
        self.put_slot_bytes(
            StorageSlot::IndexDoubleBySecondary,
            &encode_idx_double_secondary_key_with_prefix(&prefix, secondary, primary_key),
            &secondary.to_bits().to_le_bytes(),
        )?;
        Ok((
            stack_secondary_store_deltas(SecondaryIndexKind::Double, payer, created),
            tab,
        ))
    }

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
        let (deltas, _) =
            self.idx_double_store_fast(code, scope, table, payer, primary_key, secondary)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx_double_update`].
    pub fn idx_double_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Float64Key,
    ) -> Result<StackRamDeltas, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(
                StorageSlot::IndexDouble,
                &pk_key,
                decode_idx_double_primary_raw,
            )?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexDouble,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        let old_sec_key =
            encode_idx_double_secondary_key_with_prefix(&prefix, old_secondary, primary_key);
        let new_sec_key =
            encode_idx_double_secondary_key_with_prefix(&prefix, new_secondary, primary_key);
        if old_sec_key != new_sec_key {
            self.delete_slot_known_present(StorageSlot::IndexDoubleBySecondary, &old_sec_key);
        }
        self.put_slot_bytes(
            StorageSlot::IndexDoubleBySecondary,
            &new_sec_key,
            &new_secondary.to_bits().to_le_bytes(),
        )?;
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..16].copy_from_slice(&new_secondary.to_bits().to_le_bytes());
        self.put_slot_bytes(StorageSlot::IndexDouble, &pk_key, &val)?;
        Ok(stack_secondary_update_deltas(
            SecondaryIndexKind::Double,
            old_payer,
            effective_payer,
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
        Ok(self
            .idx_double_update_fast(code, scope, table, primary_key, new_payer, new_secondary)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx_double_remove`].
    pub fn idx_double_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(
                StorageSlot::IndexDouble,
                &pk_key,
                decode_idx_double_primary_raw,
            )?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexDouble,
            })?;
        self.delete_slot_known_present(StorageSlot::IndexDouble, &pk_key);
        self.delete_slot_known_present(
            StorageSlot::IndexDoubleBySecondary,
            &encode_idx_double_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
        );
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_secondary_remove_deltas(
                SecondaryIndexKind::Double,
                old_payer,
                removed_table_payer,
            ),
            remaining_tab,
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
        let (deltas, _) = self.idx_double_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Looks up `index_double_object` by primary key, preserving exact IEEE-754 sign bits.
    pub fn idx_double_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Float64Key>>, StateError> {
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        let Some((payer, secondary_key)) = self.with_slot_bytes(
            StorageSlot::IndexDouble,
            &pk_key,
            decode_idx_double_primary_raw,
        )?
        else {
            return Ok(None);
        };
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
        let seek = encode_idx_double_secondary_key_with_prefix(&prefix, target, 0);
        Ok(self
            .with_lower_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek, |k, v| {
                decode_idx_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx_double_secondary_key_with_prefix(&prefix, target, u64::MAX);
        Ok(self
            .with_upper_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek, |k, v| {
                decode_idx_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx_double_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_upper_bound_slot(StorageSlot::IndexDoubleBySecondary, &seek, |k, v| {
                decode_idx_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx_double_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_prev_before_slot(StorageSlot::IndexDoubleBySecondary, &seek, |k, v| {
                decode_idx_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        Ok(self
            .with_prev_le_slot(StorageSlot::IndexDoubleBySecondary, &seek, |k, v| {
                decode_idx_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
    }

    // ---- Secondary Index 5: index_long_double_object (Float128Key, exact f128_lt) ----

    /// Zero-allocation fast-path variant of [`Self::idx_long_double_store`].
    pub fn idx_long_double_store_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        payer: u64,
        primary_key: u64,
        secondary: Float128Key,
    ) -> Result<(StackRamDeltas, TableIdRow), StateError> {
        if payer == 0 {
            return Err(StateError::InvalidPayer);
        }
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        if self.slot_exists(StorageSlot::IndexLongDouble, &pk_key)? {
            return Err(StateError::DuplicateKey {
                table: ChainbaseTable::IndexLongDouble,
            });
        }
        let (tab, created) = self.increment_table_count(code, scope, table, payer)?;

        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&payer.to_le_bytes());
        val[8..24].copy_from_slice(&secondary.to_bytes());
        self.put_slot_bytes(StorageSlot::IndexLongDouble, &pk_key, &val)?;
        self.put_slot_bytes(
            StorageSlot::IndexLongDoubleBySecondary,
            &encode_idx_long_double_secondary_key_with_prefix(&prefix, secondary, primary_key),
            &secondary.to_bytes(),
        )?;
        Ok((
            stack_secondary_store_deltas(SecondaryIndexKind::LongDouble, payer, created),
            tab,
        ))
    }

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
        let (deltas, _) =
            self.idx_long_double_store_fast(code, scope, table, payer, primary_key, secondary)?;
        Ok(deltas.to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx_long_double_update`].
    pub fn idx_long_double_update_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
        new_payer: u64,
        new_secondary: Float128Key,
    ) -> Result<StackRamDeltas, StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(
                StorageSlot::IndexLongDouble,
                &pk_key,
                decode_idx_long_double_primary_raw,
            )?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexLongDouble,
            })?;
        let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
        let old_sec_key =
            encode_idx_long_double_secondary_key_with_prefix(&prefix, old_secondary, primary_key);
        let new_sec_key =
            encode_idx_long_double_secondary_key_with_prefix(&prefix, new_secondary, primary_key);
        if old_sec_key != new_sec_key {
            self.delete_slot_known_present(StorageSlot::IndexLongDoubleBySecondary, &old_sec_key);
        }
        self.put_slot_bytes(
            StorageSlot::IndexLongDoubleBySecondary,
            &new_sec_key,
            &new_secondary.to_bytes(),
        )?;
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&effective_payer.to_le_bytes());
        val[8..24].copy_from_slice(&new_secondary.to_bytes());
        self.put_slot_bytes(StorageSlot::IndexLongDouble, &pk_key, &val)?;
        Ok(stack_secondary_update_deltas(
            SecondaryIndexKind::LongDouble,
            old_payer,
            effective_payer,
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
        Ok(self
            .idx_long_double_update_fast(code, scope, table, primary_key, new_payer, new_secondary)?
            .to_delta_list())
    }

    /// Zero-allocation fast-path variant of [`Self::idx_long_double_remove`].
    pub fn idx_long_double_remove_fast(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<(StackRamDeltas, Option<TableIdRow>), StateError> {
        let prefix = encode_table_key(code, scope, table);
        let pk_key = encode_primary_row_key_with_prefix(&prefix, primary_key);
        let (old_payer, old_secondary) = self
            .with_slot_bytes(
                StorageSlot::IndexLongDouble,
                &pk_key,
                decode_idx_long_double_primary_raw,
            )?
            .ok_or(StateError::NotFound {
                table: ChainbaseTable::IndexLongDouble,
            })?;
        self.delete_slot_known_present(StorageSlot::IndexLongDouble, &pk_key);
        self.delete_slot(
            StorageSlot::IndexLongDoubleBySecondary,
            &encode_idx_long_double_secondary_key_with_prefix(&prefix, old_secondary, primary_key),
        )?;
        let (remaining_tab, removed_table_payer) =
            self.decrement_table_count_row(code, scope, table)?;
        Ok((
            stack_secondary_remove_deltas(
                SecondaryIndexKind::LongDouble,
                old_payer,
                removed_table_payer,
            ),
            remaining_tab,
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
        let (deltas, _) = self.idx_long_double_remove_fast(code, scope, table, primary_key)?;
        Ok(deltas.to_delta_list())
    }

    /// Looks up `index_long_double_object` by primary key.
    pub fn idx_long_double_find_primary(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        primary_key: u64,
    ) -> Result<Option<SecondaryIndexRecord<Float128Key>>, StateError> {
        let pk_key = encode_primary_row_key(code, scope, table, primary_key);
        let Some((payer, secondary_key)) = self.with_slot_bytes(
            StorageSlot::IndexLongDouble,
            &pk_key,
            decode_idx_long_double_primary_raw,
        )?
        else {
            return Ok(None);
        };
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
        let seek = encode_idx_long_double_secondary_key_with_prefix(&prefix, target, 0);
        Ok(self
            .with_lower_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek, |k, v| {
                decode_idx_long_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek = encode_idx_long_double_secondary_key_with_prefix(&prefix, target, u64::MAX);
        Ok(self
            .with_upper_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek, |k, v| {
                decode_idx_long_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek =
            encode_idx_long_double_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_upper_bound_slot(StorageSlot::IndexLongDoubleBySecondary, &seek, |k, v| {
                decode_idx_long_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        let seek =
            encode_idx_long_double_secondary_key_with_prefix(&prefix, secondary, primary_key);
        Ok(self
            .with_prev_before_slot(StorageSlot::IndexLongDoubleBySecondary, &seek, |k, v| {
                decode_idx_long_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        Ok(self
            .with_prev_le_slot(StorageSlot::IndexLongDoubleBySecondary, &seek, |k, v| {
                decode_idx_long_double_sec_slice(k, v, &prefix)
            })?
            .flatten())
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
        self.put_slot_slice(
            StorageSlot::from_chainbase_table(table),
            key,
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
    _read_scope: Option<Box<dyn std::any::Any>>,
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
            .commit_block_inner(block_num, block_id, None, true, true, false);
        if res.is_ok() {
            self.finished = true;
        }
        res
    }

    /// Atomically promotes the outer block session into [`ReversibleOverlay`] without
    /// materializing the per-block [`BlockWriteSet::mutations`] vector (unless
    /// [`ChainState::set_capture_last_write_set`] is enabled).
    pub fn commit_block_without_write_set(
        mut self,
        block_num: u32,
        block_id: Checksum256,
    ) -> Result<BlockWriteSet, StateError> {
        let res = self
            .state
            .commit_block_inner(block_num, block_id, None, true, false, false);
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
            .commit_block_inner(block_num, block_id, Some(sink), true, true, false);
        if res.is_ok() {
            self.finished = true;
        }
        res
    }

    /// Full-options variant of [`Self::commit_block`] supporting `allow_over_cap_for_lib_advance`
    /// so a finality-restoring block whose QC advances LIB can always commit and immediately
    /// drain stalled reversible blocks (`PRR-052`).
    pub fn commit_block_with_options(
        mut self,
        block_num: u32,
        block_id: Checksum256,
        sink: Option<&mut dyn DeltaSink>,
        emit_write_set: bool,
        allow_over_cap_for_lib_advance: bool,
    ) -> Result<BlockWriteSet, StateError> {
        let res = self.state.commit_block_inner(
            block_num,
            block_id,
            sink,
            true,
            emit_write_set,
            allow_over_cap_for_lib_advance,
        );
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

#[inline]
fn encode_account_metadata_row(row: &AccountMetadataRow) -> [u8; 86] {
    let mut out = [0u8; 86];
    out[0..8].copy_from_slice(&row.name.to_le_bytes());
    out[8..16].copy_from_slice(&row.recv_sequence.to_le_bytes());
    out[16..24].copy_from_slice(&row.auth_sequence.to_le_bytes());
    out[24..32].copy_from_slice(&row.code_sequence.to_le_bytes());
    out[32..40].copy_from_slice(&row.abi_sequence.to_le_bytes());
    out[40..72].copy_from_slice(&row.code_hash);
    out[72..80].copy_from_slice(&row.last_code_update.to_le_bytes());
    out[80..84].copy_from_slice(&row.flags.to_le_bytes());
    out[84] = row.vm_type;
    out[85] = row.vm_version;
    out
}

#[inline]
fn decode_account_metadata_row(raw: &[u8]) -> Result<AccountMetadataRow, StateError> {
    if raw.len() < 86 {
        return Err(StateError::InvalidOperation(
            "decode state row: unexpected EOF decoding account_metadata_object".to_owned(),
        ));
    }
    let mut code_hash = [0u8; 32];
    code_hash.copy_from_slice(&raw[40..72]);
    Ok(AccountMetadataRow {
        name: u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")),
        recv_sequence: u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes")),
        auth_sequence: u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes")),
        code_sequence: u64::from_le_bytes(raw[24..32].try_into().expect("8 bytes")),
        abi_sequence: u64::from_le_bytes(raw[32..40].try_into().expect("8 bytes")),
        code_hash,
        last_code_update: i64::from_le_bytes(raw[72..80].try_into().expect("8 bytes")),
        flags: u32::from_le_bytes(raw[80..84].try_into().expect("4 bytes")),
        vm_type: raw[84],
        vm_version: raw[85],
    })
}

#[inline]
fn encode_resource_limits_row(row: &ResourceLimitsRow) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&row.owner.to_le_bytes());
    out[8..16].copy_from_slice(&row.net_weight.to_le_bytes());
    out[16..24].copy_from_slice(&row.cpu_weight.to_le_bytes());
    out[24..32].copy_from_slice(&row.ram_bytes.to_le_bytes());
    out
}

#[inline]
fn decode_resource_limits_row(raw: &[u8]) -> Result<ResourceLimitsRow, StateError> {
    if raw.len() < 32 {
        return Err(StateError::InvalidOperation(
            "decode state row: unexpected EOF decoding resource_limits_object".to_owned(),
        ));
    }
    Ok(ResourceLimitsRow {
        owner: u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")),
        net_weight: i64::from_le_bytes(raw[8..16].try_into().expect("8 bytes")),
        cpu_weight: i64::from_le_bytes(raw[16..24].try_into().expect("8 bytes")),
        ram_bytes: i64::from_le_bytes(raw[24..32].try_into().expect("8 bytes")),
    })
}

#[inline]
fn encode_resource_limits_state_row(row: &ResourceLimitsStateRow) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[0..4].copy_from_slice(&row.average_block_net_usage.last_ordinal.to_le_bytes());
    out[4..12].copy_from_slice(&row.average_block_net_usage.value_ex.to_le_bytes());
    out[12..20].copy_from_slice(&row.average_block_net_usage.consumed.to_le_bytes());
    out[20..24].copy_from_slice(&row.average_block_cpu_usage.last_ordinal.to_le_bytes());
    out[24..32].copy_from_slice(&row.average_block_cpu_usage.value_ex.to_le_bytes());
    out[32..40].copy_from_slice(&row.average_block_cpu_usage.consumed.to_le_bytes());
    out[40..48].copy_from_slice(&row.pending_net_usage.to_le_bytes());
    out[48..56].copy_from_slice(&row.pending_cpu_usage.to_le_bytes());
    out[56..64].copy_from_slice(&row.total_net_weight.to_le_bytes());
    out[64..72].copy_from_slice(&row.total_cpu_weight.to_le_bytes());
    out[72..80].copy_from_slice(&row.total_ram_bytes.to_le_bytes());
    out[80..88].copy_from_slice(&row.virtual_net_limit.to_le_bytes());
    out[88..96].copy_from_slice(&row.virtual_cpu_limit.to_le_bytes());
    out
}

#[inline]
fn decode_resource_limits_state_row(raw: &[u8]) -> Result<ResourceLimitsStateRow, StateError> {
    if raw.len() < 96 {
        return Err(StateError::InvalidOperation(
            "decode state row: unexpected EOF decoding resource_limits_state_object".to_owned(),
        ));
    }
    Ok(ResourceLimitsStateRow {
        average_block_net_usage: UsageAccumulator {
            last_ordinal: u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes")),
            value_ex: u64::from_le_bytes(raw[4..12].try_into().expect("8 bytes")),
            consumed: u64::from_le_bytes(raw[12..20].try_into().expect("8 bytes")),
        },
        average_block_cpu_usage: UsageAccumulator {
            last_ordinal: u32::from_le_bytes(raw[20..24].try_into().expect("4 bytes")),
            value_ex: u64::from_le_bytes(raw[24..32].try_into().expect("8 bytes")),
            consumed: u64::from_le_bytes(raw[32..40].try_into().expect("8 bytes")),
        },
        pending_net_usage: u64::from_le_bytes(raw[40..48].try_into().expect("8 bytes")),
        pending_cpu_usage: u64::from_le_bytes(raw[48..56].try_into().expect("8 bytes")),
        total_net_weight: u64::from_le_bytes(raw[56..64].try_into().expect("8 bytes")),
        total_cpu_weight: u64::from_le_bytes(raw[64..72].try_into().expect("8 bytes")),
        total_ram_bytes: u64::from_le_bytes(raw[72..80].try_into().expect("8 bytes")),
        virtual_net_limit: u64::from_le_bytes(raw[80..88].try_into().expect("8 bytes")),
        virtual_cpu_limit: u64::from_le_bytes(raw[88..96].try_into().expect("8 bytes")),
    })
}

#[inline]
fn encode_table_id_row(row: &TableIdRow) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..8].copy_from_slice(&row.code.to_le_bytes());
    out[8..16].copy_from_slice(&row.scope.to_le_bytes());
    out[16..24].copy_from_slice(&row.table.to_le_bytes());
    out[24..32].copy_from_slice(&row.payer.to_le_bytes());
    out[32..36].copy_from_slice(&row.count.to_le_bytes());
    out
}

#[inline]
fn decode_table_id_row(raw: &[u8]) -> Result<TableIdRow, StateError> {
    if raw.len() < 36 {
        return Err(StateError::InvalidOperation(
            "decode state row: unexpected EOF decoding table_id_object".to_owned(),
        ));
    }
    Ok(TableIdRow {
        code: u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")),
        scope: u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes")),
        table: u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes")),
        payer: u64::from_le_bytes(raw[24..32].try_into().expect("8 bytes")),
        count: u32::from_le_bytes(raw[32..36].try_into().expect("4 bytes")),
    })
}

#[inline]
fn encode_resource_usage_row(row: &ResourceUsageRow) -> [u8; 56] {
    let mut out = [0u8; 56];
    out[0..8].copy_from_slice(&row.owner.to_le_bytes());
    out[8..12].copy_from_slice(&row.net_usage.last_ordinal.to_le_bytes());
    out[12..20].copy_from_slice(&row.net_usage.value_ex.to_le_bytes());
    out[20..28].copy_from_slice(&row.net_usage.consumed.to_le_bytes());
    out[28..32].copy_from_slice(&row.cpu_usage.last_ordinal.to_le_bytes());
    out[32..40].copy_from_slice(&row.cpu_usage.value_ex.to_le_bytes());
    out[40..48].copy_from_slice(&row.cpu_usage.consumed.to_le_bytes());
    out[48..56].copy_from_slice(&row.ram_usage.to_le_bytes());
    out
}

#[inline]
fn decode_resource_usage_row(raw: &[u8]) -> Result<ResourceUsageRow, StateError> {
    if raw.len() < 56 {
        return Err(StateError::InvalidOperation(
            "decode state row: unexpected EOF decoding resource_usage_object".to_owned(),
        ));
    }
    Ok(ResourceUsageRow {
        owner: u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes")),
        net_usage: UsageAccumulator {
            last_ordinal: u32::from_le_bytes(raw[8..12].try_into().expect("4 bytes")),
            value_ex: u64::from_le_bytes(raw[12..20].try_into().expect("8 bytes")),
            consumed: u64::from_le_bytes(raw[20..28].try_into().expect("8 bytes")),
        },
        cpu_usage: UsageAccumulator {
            last_ordinal: u32::from_le_bytes(raw[28..32].try_into().expect("4 bytes")),
            value_ex: u64::from_le_bytes(raw[32..40].try_into().expect("8 bytes")),
            consumed: u64::from_le_bytes(raw[40..48].try_into().expect("8 bytes")),
        },
        ram_usage: u64::from_le_bytes(raw[48..56].try_into().expect("8 bytes")),
    })
}

#[inline]
fn stack_kv_store_deltas(payer: u64, value_len: usize, table_created: bool) -> StackRamDeltas {
    let mut deltas = StackRamDeltas::new();
    if table_created {
        deltas.push(payer, BILLABLE_SIZE_TABLE_ID as i64);
    }
    deltas.push(payer, (BILLABLE_SIZE_KEY_VALUE + value_len as u64) as i64);
    deltas
}

#[inline]
fn stack_kv_update_deltas(
    old_payer: u64,
    old_len: usize,
    new_payer: u64,
    new_len: usize,
) -> StackRamDeltas {
    let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
    let old_size = (old_len as i64) + (BILLABLE_SIZE_KEY_VALUE as i64);
    let new_size = (new_len as i64) + (BILLABLE_SIZE_KEY_VALUE as i64);
    let mut deltas = StackRamDeltas::new();
    if old_payer != effective_payer {
        deltas.push(old_payer, -old_size);
        deltas.push(effective_payer, new_size);
    } else if old_size != new_size {
        deltas.push(old_payer, new_size - old_size);
    }
    deltas
}

#[inline]
fn stack_kv_remove_deltas(
    row_payer: u64,
    value_len: usize,
    removed_table_payer: Option<u64>,
) -> StackRamDeltas {
    let mut deltas = StackRamDeltas::new();
    deltas.push(
        row_payer,
        -((BILLABLE_SIZE_KEY_VALUE + value_len as u64) as i64),
    );
    if let Some(tp) = removed_table_payer {
        deltas.push(tp, -(BILLABLE_SIZE_TABLE_ID as i64));
    }
    deltas
}

#[inline]
fn stack_secondary_store_deltas(
    kind: SecondaryIndexKind,
    payer: u64,
    table_created: bool,
) -> StackRamDeltas {
    let mut deltas = StackRamDeltas::new();
    if table_created {
        deltas.push(payer, BILLABLE_SIZE_TABLE_ID as i64);
    }
    deltas.push(payer, kind.billable_size() as i64);
    deltas
}

#[inline]
fn stack_secondary_update_deltas(
    kind: SecondaryIndexKind,
    old_payer: u64,
    new_payer: u64,
) -> StackRamDeltas {
    let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
    let mut deltas = StackRamDeltas::new();
    if old_payer != effective_payer {
        let size = kind.billable_size() as i64;
        deltas.push(old_payer, -size);
        deltas.push(effective_payer, size);
    }
    deltas
}

#[inline]
fn stack_secondary_remove_deltas(
    kind: SecondaryIndexKind,
    row_payer: u64,
    removed_table_payer: Option<u64>,
) -> StackRamDeltas {
    let mut deltas = StackRamDeltas::new();
    deltas.push(row_payer, -(kind.billable_size() as i64));
    if let Some(tp) = removed_table_payer {
        deltas.push(tp, -(BILLABLE_SIZE_TABLE_ID as i64));
    }
    deltas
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

#[inline]
fn decode_kv_payer_and_len(raw: &[u8]) -> Result<(u64, usize), StateError> {
    let (payer, payload) = decode_kv_value(raw)?;
    Ok((payer, payload.len()))
}

fn decode_kv_pk_and_raw_if_prefix(
    matched: Option<SlotBoundMatch<'_>>,
    prefix: &[u8; 24],
) -> Result<Option<KvScanMatch>, StateError> {
    let Some(m) = matched else {
        return Ok(None);
    };
    let (k, v_slice, backend_raw) = match m {
        SlotBoundMatch::Overlay(k, v) => (k, v, None),
        SlotBoundMatch::Backend(k, v) => {
            if !k.starts_with(prefix) {
                return Ok(None);
            }
            if k.len() != 32 {
                return Err(StateError::InvalidOperation(
                    "corrupt key_value_object key length".to_owned(),
                ));
            }
            if v.len() < 8 {
                return Err(StateError::InvalidOperation(
                    "corrupt key_value_object payload (< 8 bytes)".to_owned(),
                ));
            }
            let pk = u64::from_be_bytes(k[24..32].try_into().expect("8 bytes"));
            return Ok(Some((pk, Some(v))));
        }
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    if k.len() != 32 {
        return Err(StateError::InvalidOperation(
            "corrupt key_value_object key length".to_owned(),
        ));
    }
    if v_slice.len() < 8 {
        return Err(StateError::InvalidOperation(
            "corrupt key_value_object payload (< 8 bytes)".to_owned(),
        ));
    }
    let pk = u64::from_be_bytes(k[24..32].try_into().expect("8 bytes"));
    Ok(Some((pk, backend_raw)))
}

fn decode_kv_match_if_prefix(
    matched: Option<SlotBoundMatch<'_>>,
    prefix: &[u8; 24],
) -> Result<Option<ContractKvRecord>, StateError> {
    let Some(m) = matched else {
        return Ok(None);
    };
    match m {
        SlotBoundMatch::Overlay(k, v) => {
            if !k.starts_with(prefix) {
                return Ok(None);
            }
            let (code, scope, table, primary_key) = decode_primary_row_key(k).ok_or_else(|| {
                StateError::InvalidOperation("corrupt key_value_object key length".to_owned())
            })?;
            let (payer, value) = decode_kv_value(v)?;
            Ok(Some(ContractKvRecord {
                code,
                scope,
                table,
                primary_key,
                payer,
                value: value.to_vec(),
            }))
        }
        SlotBoundMatch::Backend(k, mut v) => {
            if !k.starts_with(prefix) {
                return Ok(None);
            }
            let (code, scope, table, primary_key) =
                decode_primary_row_key(&k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt key_value_object key length".to_owned())
                })?;
            let (payer, payload_len) = decode_kv_payer_and_len(&v)?;
            v.copy_within(8.., 0);
            v.truncate(payload_len);
            Ok(Some(ContractKvRecord {
                code,
                scope,
                table,
                primary_key,
                payer,
                value: v,
            }))
        }
    }
}

#[inline]
fn decode_idx64_primary_raw(raw: &[u8]) -> Result<(u64, u64), StateError> {
    if raw.len() != 16 {
        return Err(StateError::InvalidOperation(
            "corrupt index64 primary row".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let sec = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    Ok((payer, sec))
}

#[inline]
fn decode_idx128_primary_raw(raw: &[u8]) -> Result<(u64, u128), StateError> {
    if raw.len() != 24 {
        return Err(StateError::InvalidOperation(
            "corrupt index128 primary row".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let sec = u128::from_le_bytes(raw[8..24].try_into().expect("16 bytes"));
    Ok((payer, sec))
}

#[inline]
fn decode_idx256_primary_raw(raw: &[u8]) -> Result<(u64, Key256), StateError> {
    if raw.len() != 40 {
        return Err(StateError::InvalidOperation(
            "corrupt index256 primary row".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let sec = Key256::from_le_bytes(raw[8..40].try_into().expect("32 bytes"));
    Ok((payer, sec))
}

#[inline]
fn decode_idx_double_primary_raw(raw: &[u8]) -> Result<(u64, Float64Key), StateError> {
    if raw.len() != 16 {
        return Err(StateError::InvalidOperation(
            "corrupt index_double primary row".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let bits = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let sec = Float64Key::from_bits(bits)?;
    Ok((payer, sec))
}

#[inline]
fn decode_idx_long_double_primary_raw(raw: &[u8]) -> Result<(u64, Float128Key), StateError> {
    if raw.len() != 24 {
        return Err(StateError::InvalidOperation(
            "corrupt index_long_double primary row".to_owned(),
        ));
    }
    let payer = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
    let bits: [u8; 16] = raw[8..24].try_into().expect("16 bytes");
    let sec = Float128Key::from_bytes(bits)?;
    Ok((payer, sec))
}

#[inline]
fn decode_idx64_sec_slice(k: &[u8], prefix: &[u8; 24]) -> Result<Option<(u64, u64)>, StateError> {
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

#[inline]
fn decode_idx128_sec_slice(k: &[u8], prefix: &[u8; 24]) -> Result<Option<(u64, u128)>, StateError> {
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

#[inline]
fn decode_idx256_sec_slice(
    k: &[u8],
    prefix: &[u8; 24],
) -> Result<Option<(u64, Key256)>, StateError> {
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

#[inline]
fn decode_idx_double_sec_slice(
    k: &[u8],
    v: &[u8],
    prefix: &[u8; 24],
) -> Result<Option<(u64, Float64Key)>, StateError> {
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

#[inline]
fn decode_idx_long_double_sec_slice(
    k: &[u8],
    v: &[u8],
    prefix: &[u8; 24],
) -> Result<Option<(u64, Float128Key)>, StateError> {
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
    fn uncommitted_module_slot_diffs_ordered_fails_closed_on_malformed_mtbl_keys() {
        let malformed_cases: &[(&str, &[u8])] = &[
            ("prefix_only", b"mtbl:"),
            ("slot_without_colon", b"mtbl:\x40"),
            ("wrong_separator", b"mtbl:\x40xrow"),
            ("empty_row_key", b"mtbl:\x40:"),
        ];
        for (label, bad_key) in malformed_cases {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut blk = state.open_block_session().unwrap();
            // Non-`mtbl:` SnapshotMeta keys remain ignored.
            blk.put_slot(
                StorageSlot::SnapshotMeta,
                b"ckpt:v1".to_vec(),
                b"meta".to_vec(),
            )
            .unwrap();
            blk.put_slot(
                StorageSlot::SnapshotMeta,
                bad_key.to_vec(),
                b"payload".to_vec(),
            )
            .unwrap();
            let err = blk
                .uncommitted_module_slot_diffs_ordered()
                .expect_err(&format!(
                    "{label}: malformed mtbl: key must fail closed instead of being skipped"
                ));
            assert!(
                matches!(err, StateError::InvalidOperation(_)),
                "{label}: expected InvalidOperation, got {err:?}"
            );
            assert!(
                err.to_string().contains("malformed module table row key"),
                "{label}: unexpected error text: {err}"
            );
        }

        // Valid `mtbl:<slot>:<key>` key alongside non-`mtbl:` metadata succeeds.
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut blk = state.open_block_session().unwrap();
        blk.put_slot(
            StorageSlot::SnapshotMeta,
            b"ckpt:v1".to_vec(),
            b"meta".to_vec(),
        )
        .unwrap();
        blk.put_slot(
            StorageSlot::SnapshotMeta,
            b"mtbl:\x40:ok_key".to_vec(),
            b"ok_val".to_vec(),
        )
        .unwrap();
        let diffs = blk.uncommitted_module_slot_diffs_ordered().unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].slot_id, 64);
        assert_eq!(diffs[0].key, b"ok_key");
        assert_eq!(diffs[0].post_value.as_deref(), Some(b"ok_val".as_slice()));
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
            fn read_persisted_identity(&self) -> Result<Option<PersistedIdentity>, StateError> {
                self.inner.read_persisted_identity()
            }
            fn write_persisted_identity(
                &self,
                identity: &PersistedIdentity,
            ) -> Result<(), StateError> {
                self.inner.write_persisted_identity(identity)
            }
            fn is_empty_finalized(&self) -> Result<bool, StateError> {
                self.inner.is_empty_finalized()
            }
            fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
                self.inner.has_non_empty_reserved_wire_slots()
            }
            fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
                self.inner.read_persisted_slot_map()
            }
            fn write_persisted_identity_and_slot_map(
                &self,
                identity: &PersistedIdentity,
                slot_map: &SlotMap,
            ) -> Result<(), StateError> {
                self.inner
                    .write_persisted_identity_and_slot_map(identity, slot_map)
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

    #[test]
    fn fast_fixed_row_codecs_and_stack_ram_deltas_match_canonical_wire_format_bit_exact() {
        use crate::ram::{
            kv_remove_deltas, kv_store_deltas, kv_update_deltas, secondary_remove_deltas,
            secondary_store_deltas, secondary_update_deltas,
        };

        let tab = TableIdRow {
            code: 0x1122_3344_5566_7788,
            scope: 0x99aa_bbcc_ddee_ff00,
            table: 0x0102_0304_0506_0708,
            payer: 0xfedc_ba98_7654_3210,
            count: 0x1234_5678,
        };
        let mut w_tab = BinWriter::new();
        tab.encode(&mut w_tab);
        let fast_tab = encode_table_id_row(&tab);
        assert_eq!(fast_tab.as_slice(), w_tab.as_slice());
        assert_eq!(decode_table_id_row(&fast_tab).unwrap(), tab);

        let ru = ResourceUsageRow {
            owner: 0xabcd_ef01_2345_6789,
            net_usage: UsageAccumulator {
                last_ordinal: 123_456,
                value_ex: 9_876_543_210,
                consumed: 42_000,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 654_321,
                value_ex: 1_234_567_890,
                consumed: 84_000,
            },
            ram_usage: 999_999_111,
        };
        let mut w_ru = BinWriter::new();
        ru.encode(&mut w_ru);
        let fast_ru = encode_resource_usage_row(&ru);
        assert_eq!(fast_ru.as_slice(), w_ru.as_slice());
        assert_eq!(decode_resource_usage_row(&fast_ru).unwrap(), ru);

        // Verify StackRamDeltas matches RamDeltaList helpers bit-for-bit across all cases.
        for created in [false, true] {
            assert_eq!(
                stack_kv_store_deltas(10, 77, created).to_delta_list(),
                kv_store_deltas(10, 77, created)
            );
            for kind in [
                SecondaryIndexKind::I64,
                SecondaryIndexKind::I128,
                SecondaryIndexKind::I256,
                SecondaryIndexKind::Double,
                SecondaryIndexKind::LongDouble,
            ] {
                assert_eq!(
                    stack_secondary_store_deltas(kind, 10, created).to_delta_list(),
                    secondary_store_deltas(kind, 10, created)
                );
            }
        }
        for (old_p, old_l, new_p, new_l) in [
            (10, 50, 0, 50),
            (10, 50, 10, 80),
            (10, 50, 10, 20),
            (10, 50, 20, 50),
            (10, 50, 20, 90),
        ] {
            assert_eq!(
                stack_kv_update_deltas(old_p, old_l, new_p, new_l).to_delta_list(),
                kv_update_deltas(old_p, old_l, new_p, new_l)
            );
        }
        for removed_tab_payer in [None, Some(10), Some(20)] {
            assert_eq!(
                stack_kv_remove_deltas(10, 64, removed_tab_payer).to_delta_list(),
                kv_remove_deltas(10, 64, removed_tab_payer)
            );
            for kind in [
                SecondaryIndexKind::I64,
                SecondaryIndexKind::I128,
                SecondaryIndexKind::I256,
                SecondaryIndexKind::Double,
                SecondaryIndexKind::LongDouble,
            ] {
                assert_eq!(
                    stack_secondary_remove_deltas(kind, 10, removed_tab_payer).to_delta_list(),
                    secondary_remove_deltas(kind, 10, removed_tab_payer)
                );
                assert_eq!(
                    stack_secondary_update_deltas(kind, 10, 20).to_delta_list(),
                    secondary_update_deltas(kind, 10, 20)
                );
                assert_eq!(
                    stack_secondary_update_deltas(kind, 10, 0).to_delta_list(),
                    secondary_update_deltas(kind, 10, 0)
                );
            }
        }
    }

    #[test]
    fn single_cursor_tombstone_skips_and_clear_expired_transactions_match_mdbx_and_mem() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut mdbx = ChainState::open_mdbx(
            tmp.path(),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .unwrap();
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());

        // Populate finalized rows in block 1 and commit LIB so they live in backend.
        {
            let mut b1 = mdbx.open_block_session().unwrap();
            let mut m1 = mem.open_block_session().unwrap();
            for i in 1..=10u64 {
                b1.idx64_store(100, 100, 100, 100, i, i * 10).unwrap();
                m1.idx64_store(100, 100, 100, 100, i, i * 10).unwrap();
                let mut tid = [0u8; 32];
                tid[0] = i as u8;
                let row = TransactionRow {
                    expiration: 100 + (i as u32),
                    trx_id: tid,
                };
                b1.put_transaction_new(&row).unwrap();
                m1.put_transaction_new(&row).unwrap();
            }
            b1.commit_block(1, Checksum256([1; 32])).unwrap();
            m1.commit_block(1, Checksum256([1; 32])).unwrap();
            mdbx.commit_irreversible(1).unwrap();
            mem.commit_irreversible(1).unwrap();
        }

        // Block 2: create a dense run of tombstones in overlay + interleave new live overlay entries.
        let mut b2 = mdbx.open_block_session().unwrap();
        let mut m2 = mem.open_block_session().unwrap();
        for i in 2..=7u64 {
            b2.idx64_remove(100, 100, 100, i).unwrap();
            m2.idx64_remove(100, 100, 100, i).unwrap();
        }
        b2.idx64_store(100, 100, 100, 100, 50, 45).unwrap();
        m2.idx64_store(100, 100, 100, 100, 50, 45).unwrap();

        for target in [0, 10, 20, 45, 50, 80, 100, 999] {
            assert_eq!(
                b2.idx64_lowerbound(100, 100, 100, target).unwrap(),
                m2.idx64_lowerbound(100, 100, 100, target).unwrap(),
                "lowerbound mismatch on {target}"
            );
            assert_eq!(
                b2.idx64_upperbound(100, 100, 100, target).unwrap(),
                m2.idx64_upperbound(100, 100, 100, target).unwrap(),
                "upperbound mismatch on {target}"
            );
            assert_eq!(
                b2.idx64_previous(100, 100, 100, target, 0).unwrap(),
                m2.idx64_previous(100, 100, 100, target, 0).unwrap(),
                "previous mismatch on {target}"
            );
        }
        assert_eq!(
            b2.idx64_last(100, 100, 100).unwrap(),
            m2.idx64_last(100, 100, 100).unwrap()
        );

        // Add overlay transactions interleaved with backend transactions, then expire a prefix.
        for exp in [102u32, 105u32, 112u32] {
            let mut tid = [0xAAu8; 32];
            tid[0] = exp as u8;
            let row = TransactionRow {
                expiration: exp,
                trx_id: tid,
            };
            b2.put_transaction_new(&row).unwrap();
            m2.put_transaction_new(&row).unwrap();
        }
        // Delete one backend tx in overlay before expiring to test tombstone skipping in clear_expired.
        let mut del_tid = [0u8; 32];
        del_tid[0] = 3;
        b2.delete_transaction(&del_tid).unwrap();
        m2.delete_transaction(&del_tid).unwrap();

        let pruned_b = b2.clear_expired_transactions(106_000_000).unwrap();
        let pruned_m = m2.clear_expired_transactions(106_000_000).unwrap();
        assert_eq!(pruned_b, pruned_m);
        // Backend 101, 102, 104, 105 (4, since 103 deleted) + overlay 102, 105 (2) = 6 expired (< 106s).
        assert_eq!(pruned_b, 6);
        assert_eq!(
            b2.uncommitted_table_diffs_ordered().unwrap(),
            m2.uncommitted_table_diffs_ordered().unwrap()
        );
        b2.commit_block_without_write_set(2, Checksum256([2; 32]))
            .unwrap();
        m2.commit_block_without_write_set(2, Checksum256([2; 32]))
            .unwrap();
        mdbx.commit_irreversible(2).unwrap();
        mem.commit_irreversible(2).unwrap();
    }

    #[test]
    fn root_block_session_clears_undo_journal_on_tx_squash_and_rolls_back_cleanly() {
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());

        // Commit block 1 so `live_overlay` holds pre-block reversible keys.
        {
            let mut b1 = st.open_block_session().unwrap();
            b1.put_slot_bytes(StorageSlot::KeyValue, b"k_existing", b"v1")
                .unwrap();
            b1.put_slot_bytes(StorageSlot::KeyValue, b"k_delete", b"del_me")
                .unwrap();
            b1.commit_block(1, Checksum256([1; 32])).unwrap();
        }
        assert_eq!(
            st.get_slot(StorageSlot::KeyValue, b"k_existing").unwrap(),
            Some(b"v1".to_vec())
        );

        // Open clean root BlockSession for block 2: depth-1 writes bypass undo_journal,
        // squashed child transactions immediately clear undo_journal, child tx undo still works,
        // and dropping the BlockSession rolls back every key cleanly from `dirty_entries`.
        {
            let mut b2 = st.open_block_session().unwrap();
            b2.put_slot_bytes(StorageSlot::KeyValue, b"k_depth1", b"d1")
                .unwrap();
            assert!(
                b2.undo_journal.is_empty(),
                "depth-1 write on root BlockSession should bypass undo_journal"
            );

            {
                let mut tx1 = b2.begin_transaction().unwrap();
                tx1.put_slot_bytes(StorageSlot::KeyValue, b"k_existing", b"v2_tx1")
                    .unwrap();
                tx1.put_slot_bytes(StorageSlot::KeyValue, b"k_new_tx1", b"new1")
                    .unwrap();
                assert!(tx1.delete_slot(StorageSlot::KeyValue, b"k_delete").unwrap());
                assert!(!tx1.undo_journal.is_empty());
                tx1.squash().unwrap();
            }
            assert!(
                b2.undo_journal.is_empty(),
                "squashing child tx back into clean root BlockSession must clear undo_journal"
            );

            // Second child tx mutates existing + depth-1 + tx1 keys and rolls back cleanly!
            {
                let mut tx2 = b2.begin_transaction().unwrap();
                tx2.put_slot_bytes(StorageSlot::KeyValue, b"k_existing", b"v2_tx2_aborted")
                    .unwrap();
                tx2.put_slot_bytes(StorageSlot::KeyValue, b"k_depth1", b"d1_aborted")
                    .unwrap();
                tx2.put_slot_bytes(StorageSlot::KeyValue, b"k_tx2_only", b"gone")
                    .unwrap();
                tx2.undo().unwrap();
            }
            assert_eq!(
                b2.get_slot(StorageSlot::KeyValue, b"k_existing").unwrap(),
                Some(b"v2_tx1".to_vec())
            );
            assert_eq!(
                b2.get_slot(StorageSlot::KeyValue, b"k_depth1").unwrap(),
                Some(b"d1".to_vec())
            );
            assert_eq!(
                b2.get_slot(StorageSlot::KeyValue, b"k_tx2_only").unwrap(),
                None
            );
            assert_eq!(
                b2.get_slot(StorageSlot::KeyValue, b"k_delete").unwrap(),
                None
            );
            // Drop `b2` uncommitted -> must roll back EVERY mutation to exact post-block-1 state!
        }

        assert_eq!(
            st.get_slot(StorageSlot::KeyValue, b"k_existing").unwrap(),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            st.get_slot(StorageSlot::KeyValue, b"k_delete").unwrap(),
            Some(b"del_me".to_vec())
        );
        assert_eq!(
            st.get_slot(StorageSlot::KeyValue, b"k_depth1").unwrap(),
            None
        );
        assert_eq!(
            st.get_slot(StorageSlot::KeyValue, b"k_new_tx1").unwrap(),
            None
        );
        assert!(st.dirty_entries.is_empty());
        assert!(st.undo_journal.is_empty());

        // Commit-failure path (`ReversibleLimitExceeded`): `BlockSession::drop` must still roll
        // back every mutation atomically via `dirty_entries.prev_at_start`.
        let mut limited = ChainState::new_in_memory(ReversibleLimits {
            max_in_memory_blocks: 1,
            max_resident_bytes: 1024,
            ..ReversibleLimits::default()
        });
        {
            let mut b1 = limited.open_block_session().unwrap();
            b1.put_slot_bytes(StorageSlot::KeyValue, b"k_keep", b"orig")
                .unwrap();
            b1.commit_block(1, Checksum256([1; 32])).unwrap();
        }
        {
            let mut b2 = limited.open_block_session().unwrap();
            {
                let mut tx = b2.begin_transaction().unwrap();
                tx.put_slot_bytes(StorageSlot::KeyValue, b"k_keep", b"mutated")
                    .unwrap();
                tx.put_slot_bytes(StorageSlot::KeyValue, b"k_ephemeral", b"tmp")
                    .unwrap();
                tx.squash().unwrap();
            }
            let err = b2.commit_block(2, Checksum256([2; 32])).unwrap_err();
            assert!(
                matches!(err, StateError::ReversibleLimitExceeded { .. }),
                "expected ReversibleLimitExceeded, got {err:?}"
            );
            // `b2` drops here and must restore `k_keep` -> `orig` and remove `k_ephemeral`!
        }
        assert_eq!(
            limited.get_slot(StorageSlot::KeyValue, b"k_keep").unwrap(),
            Some(b"orig".to_vec())
        );
        assert_eq!(
            limited
                .get_slot(StorageSlot::KeyValue, b"k_ephemeral")
                .unwrap(),
            None
        );
        assert!(limited.dirty_entries.is_empty());
    }

    #[test]
    fn prr036_dirty_index_resists_20k_fxhash_colliding_primary_keys() {
        use std::time::Instant;

        const K: u64 = 0x517c_c1b7_2722_0a95;
        const N: usize = 20_000;
        let mut k_inv = 1u64;
        for _ in 0..6 {
            k_inv = k_inv.wrapping_mul(2u64.wrapping_sub(K.wrapping_mul(k_inv)));
        }
        assert_eq!(K.wrapping_mul(k_inv), 1);

        let fxhash_bytes = |bytes: &[u8]| -> u64 {
            // Matches Rust `Hash::hash(&[u8])` -> `write_length_prefix(len)` then `write(bytes)`.
            let mut h = (0u64.rotate_left(5) ^ (bytes.len() as u64)).wrapping_mul(K);
            let mut rest = bytes;
            while rest.len() >= 8 {
                let w = u64::from_ne_bytes(rest[..8].try_into().unwrap());
                h = (h.rotate_left(5) ^ w).wrapping_mul(K);
                rest = &rest[8..];
            }
            h
        };

        let (code, scope, table, payer) = (100u64, 200u64, 300u64, 100u64);
        // Compute unseeded FxHash state after length prefix (32) + first 24 bytes of StackKey.
        let sample = encode_primary_row_key(code, scope, table, 0);
        let mut h_prefix = (0u64.rotate_left(5) ^ 32u64).wrapping_mul(K);
        for &chunk in sample[..24].as_chunks::<8>().0 {
            let w = u64::from_ne_bytes(chunk);
            h_prefix = (h_prefix.rotate_left(5) ^ w).wrapping_mul(K);
        }
        let h_prefix_rot = h_prefix.rotate_left(5);

        let base_target = 0xCC00_0000_0005_4321u64;
        let mask = 0xFE00_0000_000F_FFFFu64;
        let mut pks = Vec::with_capacity(N);
        for j in 0..N {
            let target_h = base_target | ((j as u64) << 20);
            let last_word_ne = target_h.wrapping_mul(k_inv) ^ h_prefix_rot;
            // `encode_primary_row_key` writes `pk.to_be_bytes()` in bytes 24..32.
            let pk = u64::from_be_bytes(last_word_ne.to_ne_bytes());
            let key = encode_primary_row_key(code, scope, table, pk);
            assert_eq!(fxhash_bytes(&key) & mask, base_target & mask);
            pks.push(pk);
        }

        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        let t0 = Instant::now();
        {
            let mut blk = st.open_block_session().unwrap();
            for &pk in &pks {
                blk.kv_store(code, scope, table, payer, pk, &pk.to_le_bytes())
                    .unwrap();
            }
            // Second pass updates every colliding key in `dirty_index`.
            for &pk in &pks {
                blk.kv_update(code, scope, table, pk, payer, &(!pk).to_le_bytes())
                    .unwrap();
            }
            blk.commit_block(1, Checksum256([1; 32])).unwrap();
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 10.0,
            "20k FxHash-colliding dirty_index ops took {:.3}s (expected linear with RandomState)",
            elapsed.as_secs_f64()
        );
        // Spot-check stored updated rows.
        for &pk in [pks[0], pks[N / 2], pks[N - 1]].iter() {
            let row = st.kv_get(code, scope, table, pk).unwrap().unwrap();
            assert_eq!(row.value, (!pk).to_le_bytes());
        }
    }

    #[test]
    fn prr037_tombstone_skip_erase_from_front_back_and_reinsert_soundness() {
        use std::time::Instant;

        const N: u64 = 5_000;
        let (code, scope, table, payer) = (10u64, 20u64, 30u64, 10u64);

        // 1. Finalize 5,000 rows in backend, then erase ALL 5,000 from the front via
        //    `kv_lowerbound(0)` -> `kv_remove` (exercises `find_lower_bound_slot`) AND verify
        //    exact ascending order + sub-second completion!
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        {
            let mut blk = st.open_block_session().unwrap();
            for pk in 0..N {
                blk.kv_store(code, scope, table, payer, pk, &pk.to_le_bytes())
                    .unwrap();
            }
            blk.commit_block(1, Checksum256([1; 32])).unwrap();
        }
        st.commit_irreversible(1).unwrap();
        assert_eq!(st.live_overlay_bytes(), 0);

        let t0 = Instant::now();
        let mut erased = 0u64;
        while let Some(row) = st.kv_lowerbound(code, scope, table, 0).unwrap() {
            assert_eq!(row.primary_key, erased);
            st.kv_remove(code, scope, table, row.primary_key).unwrap();
            erased += 1;
        }
        let front_elapsed = t0.elapsed();
        assert_eq!(erased, N);
        assert!(st.kv_lowerbound(code, scope, table, 0).unwrap().is_none());
        assert!(st.kv_last(code, scope, table).unwrap().is_none());
        assert!(
            front_elapsed.as_secs_f64() < 5.0,
            "5,000 erase-from-front took {:.3}s (should be sub-second O(N log N))",
            front_elapsed.as_secs_f64()
        );

        // 2. Re-insert soundness after tombstone skip intervals have coalesced:
        //    re-inserting at front (0), middle (2500), and back (4999) MUST invalidate
        //    covering skip intervals and become immediately visible across all bound queries.
        for &pk in &[0u64, 2_500u64, N - 1] {
            st.kv_store(code, scope, table, payer, pk, b"revived")
                .unwrap();
        }
        assert_eq!(
            st.kv_lowerbound(code, scope, table, 0)
                .unwrap()
                .map(|r| (r.primary_key, r.value)),
            Some((0, b"revived".to_vec()))
        );
        assert_eq!(
            st.kv_upperbound(code, scope, table, 0)
                .unwrap()
                .map(|r| r.primary_key),
            Some(2_500)
        );
        assert_eq!(
            st.kv_upperbound(code, scope, table, 2_500)
                .unwrap()
                .map(|r| r.primary_key),
            Some(N - 1)
        );
        assert_eq!(
            st.kv_last(code, scope, table)
                .unwrap()
                .map(|r| r.primary_key),
            Some(N - 1)
        );
        assert_eq!(
            st.kv_previous(code, scope, table, N - 1)
                .unwrap()
                .map(|r| r.primary_key),
            Some(2_500)
        );
        assert_eq!(
            st.kv_previous(code, scope, table, 2_500)
                .unwrap()
                .map(|r| r.primary_key),
            Some(0)
        );
        // Also verify `with_lower_bound_slot` / `kv_lowerbound_pk_into_buf` zero-copy path!
        let mut scratch = Vec::new();
        assert_eq!(
            st.kv_lowerbound_pk_into_buf(code, scope, table, 1, &mut scratch)
                .unwrap(),
            Some(2_500)
        );
        assert_eq!(&scratch[8..], b"revived");

        // 3. Undo-session soundness: delete 2_500 inside a nested transaction, trigger a
        //    tombstone skip past 2_500, roll back the transaction, and verify 2_500 reappears!
        {
            let mut tx = st.begin_undo_session(UndoLevel::Transaction).unwrap();
            tx.kv_remove(code, scope, table, 2_500).unwrap();
            assert_eq!(
                tx.kv_upperbound(code, scope, table, 0)
                    .unwrap()
                    .map(|r| r.primary_key),
                Some(N - 1)
            );
            // drop `tx` rolls back!
        }
        assert_eq!(
            st.kv_upperbound(code, scope, table, 0)
                .unwrap()
                .map(|r| r.primary_key),
            Some(2_500)
        );
        assert_eq!(
            st.kv_previous(code, scope, table, N - 1)
                .unwrap()
                .map(|r| r.primary_key),
            Some(2_500)
        );

        // 4. Erase-from-back loop over 5,000 finalized rows using `kv_last` + `kv_remove`,
        //    plus verify `upper_bound` / `prev_before` never falsely skip live boundary keys!
        let mut st_back = ChainState::new_in_memory(ReversibleLimits::default());
        {
            let mut blk = st_back.open_block_session().unwrap();
            for pk in 0..N {
                blk.kv_store(code, scope, table, payer, pk, &pk.to_le_bytes())
                    .unwrap();
            }
            blk.commit_block(1, Checksum256([2; 32])).unwrap();
        }
        st_back.commit_irreversible(1).unwrap();

        // Keep pk=0 and pk=N-1 live while deleting 1..N-1 to check upper_bound(0) and
        // prev_before(N-1) do not include live boundary keys 0 or N-1 in tombstone skips.
        for pk in 1..50u64 {
            st_back.kv_remove(code, scope, table, pk).unwrap();
        }
        assert_eq!(
            st_back
                .kv_upperbound(code, scope, table, 0)
                .unwrap()
                .map(|r| r.primary_key),
            Some(50)
        );
        // pk=0 MUST still be visible to lower_bound(0)!
        assert_eq!(
            st_back
                .kv_lowerbound(code, scope, table, 0)
                .unwrap()
                .map(|r| r.primary_key),
            Some(0)
        );
        for pk in (N - 50)..(N - 1) {
            st_back.kv_remove(code, scope, table, pk).unwrap();
        }
        assert_eq!(
            st_back
                .kv_previous(code, scope, table, N - 1)
                .unwrap()
                .map(|r| r.primary_key),
            Some(N - 51)
        );
        // pk=N-1 MUST still be visible to kv_last!
        assert_eq!(
            st_back
                .kv_last(code, scope, table)
                .unwrap()
                .map(|r| r.primary_key),
            Some(N - 1)
        );

        // Now erase all remaining rows from the back via `kv_last` (exercising `prev_le` skips).
        let t1 = Instant::now();
        let mut back_count = 0u64;
        let mut prev_pk = u64::MAX;
        while let Some(row) = st_back.kv_last(code, scope, table).unwrap() {
            assert!(row.primary_key < prev_pk);
            prev_pk = row.primary_key;
            st_back
                .kv_remove(code, scope, table, row.primary_key)
                .unwrap();
            back_count += 1;
        }
        let back_elapsed = t1.elapsed();
        assert_eq!(back_count, N - 98);
        assert!(
            st_back
                .kv_lowerbound(code, scope, table, 0)
                .unwrap()
                .is_none()
        );
        assert!(
            back_elapsed.as_secs_f64() < 5.0,
            "5,000 erase-from-back took {:.3}s (should be sub-second O(N log N))",
            back_elapsed.as_secs_f64()
        );
    }

    #[test]
    fn prr052_frozen_lib_soak_exceeds_1000_blocks_with_wal_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let limits = ReversibleLimits::default().with_wal_spill_dir(dir.path().join("wal"));
        assert_eq!(limits.max_in_memory_blocks, 3_600);
        let mut st = ChainState::new_in_memory(ReversibleLimits {
            max_in_memory_blocks: 64,
            ..limits
        });
        let (code, scope, table, payer) = (0x1111, 0x2222, 0x3333, 0x4444);
        // Simulate 1,200 consecutive blocks with LIB completely frozen (finality stall > 10 min).
        for bn in 1..=1_200u32 {
            let mut blk = st.open_block_session().unwrap();
            blk.kv_store(code, scope, table, payer, u64::from(bn), &bn.to_le_bytes())
                .unwrap();
            let mut id = [0u8; 32];
            id[0..4].copy_from_slice(&bn.to_be_bytes());
            blk.commit_block(bn, Checksum256(id)).unwrap();
        }
        assert_eq!(st.reversible_block_count(), 1_200);
        assert!(st.spillover_stats().blocks_spilled_to_wal > 1_000);
        // Finality restores at block 1200 -> flush all 1200 blocks to finalized backend cleanly!
        st.commit_irreversible(1_200).unwrap();
        assert_eq!(st.reversible_block_count(), 0);
        assert_eq!(
            st.kv_get(code, scope, table, 1_200).unwrap().unwrap().value,
            1_200u32.to_le_bytes()
        );
    }

    #[test]
    fn prr060_uncommitted_diffs_preserve_noop_writes_and_same_block_recreate() {
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        let (code, scope, table, payer) = (10, 20, 30, 40);
        // Block 1: seed 3 rows (pk=1 no-op target, pk=2 remove+recreate target, pk=3 rolled-back target).
        {
            let mut b1 = st.open_block_session().unwrap();
            b1.kv_store(code, scope, table, payer, 1, b"same").unwrap();
            b1.kv_store(code, scope, table, payer, 2, b"old2").unwrap();
            b1.kv_store(code, scope, table, payer, 3, b"keep3").unwrap();
            b1.commit_block(1, Checksum256([1u8; 32])).unwrap();
        }

        // Block 2:
        let mut b2 = st.open_block_session().unwrap();
        // 1. No-op update to pk=1 (`b"same"` -> `b"same"`) MUST still emit a modified diff!
        {
            let mut tx = b2.begin_transaction().unwrap();
            tx.kv_update(code, scope, table, 1, payer, b"same").unwrap();
            tx.squash().unwrap();
        }
        // 2. Remove pk=2 then recreate pk=2 (`b"old2"` -> removed -> `b"old2"` / `b"new2"`):
        //    MUST keep `remove_seq.is_some()` AND `recreate_seq.is_some()`!
        {
            let mut tx = b2.begin_transaction().unwrap();
            tx.kv_remove(code, scope, table, 2).unwrap();
            tx.kv_store(code, scope, table, payer, 2, b"old2").unwrap();
            tx.squash().unwrap();
        }
        // 3. Rolled-back transaction touching pk=3 MUST NOT emit a ghost no-op diff!
        {
            let mut tx = b2.begin_transaction().unwrap();
            tx.kv_update(code, scope, table, 3, payer, b"reverted")
                .unwrap();
            tx.undo().unwrap();
        }
        // 4. Newly created and deleted in same block (pk=4) MUST NOT emit any diff!
        {
            let mut tx = b2.begin_transaction().unwrap();
            tx.kv_store(code, scope, table, payer, 4, b"temp").unwrap();
            tx.kv_remove(code, scope, table, 4).unwrap();
            tx.squash().unwrap();
        }

        let diffs = b2.uncommitted_table_diffs_ordered().unwrap();
        let kv_diffs: Vec<_> = diffs
            .iter()
            .filter(|d| d.table == ChainbaseTable::KeyValue)
            .collect();
        assert_eq!(
            kv_diffs.len(),
            2,
            "expected pk=1 and pk=2 only, got {kv_diffs:?}"
        );
        // pk=1: no-op modify preserved
        assert!(kv_diffs[0].pre_value.is_some());
        assert_eq!(kv_diffs[0].pre_value, kv_diffs[0].post_value);
        assert!(kv_diffs[0].first_modify_seq.is_some());
        assert!(kv_diffs[0].remove_seq.is_none());
        // pk=2: remove + recreate tracked separately even when new bytes == old bytes!
        assert!(kv_diffs[1].pre_value.is_some());
        assert!(kv_diffs[1].post_value.is_some());
        assert!(kv_diffs[1].remove_seq.is_some());
        assert!(kv_diffs[1].recreate_seq.is_some());
        assert!(kv_diffs[1].recreate_seq.unwrap() > kv_diffs[1].remove_seq.unwrap());
    }

    #[test]
    fn prr058_incomplete_snapshot_load_sentinel_fails_closed_and_clears_on_clean_reload() {
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        assert!(!st.has_incomplete_snapshot_load().unwrap());
        assert!(st.get_finalized_checkpoint().unwrap().is_none());

        // Simulate a crash mid-snapshot load where `META_SNAPSHOT_LOADING_KEY` was persisted
        // to the finalized backend before the final atomic commit cleared it.
        st.backend
            .apply_batch(
                &[
                    StorageWriteOp::Put {
                        slot: StorageSlot::SnapshotMeta,
                        key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                        value: b"in_progress".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::SnapshotMeta,
                        key: META_CHECKPOINT_KEY.to_vec(),
                        value: FinalizedCheckpoint {
                            block_num: 42,
                            block_id: [0x42; 32],
                        }
                        .encode()
                        .to_vec(),
                    },
                ],
                Some(DurabilityMode::Durable),
            )
            .unwrap();
        assert!(st.has_incomplete_snapshot_load().unwrap());
        let err = st
            .get_finalized_checkpoint()
            .expect_err("incomplete snapshot load sentinel must fail closed");
        assert!(
            matches!(err, StateError::Snapshot(ref msg) if msg.contains("incomplete v8 snapshot load")),
            "unexpected error: {err:?}"
        );

        // `clear_all_state()` (used at the start of a fresh snapshot load) wipes the sentinel.
        st.clear_all_state().unwrap();
        assert!(!st.has_incomplete_snapshot_load().unwrap());
        assert!(st.get_finalized_checkpoint().unwrap().is_none());

        // Also verify `ReversibleLimits::unlimited_validation(Some(dir))` spills at 3600 blocks
        // with `max_resident_bytes == 0` so WAL mode never hard-errors on live_overlay growth.
        let lim = ReversibleLimits::unlimited_validation(Some(std::path::PathBuf::from("wal")));
        assert_eq!(
            lim.max_in_memory_blocks,
            crate::DEFAULT_MAX_REVERSIBLE_BLOCKS
        );
        assert_eq!(lim.max_resident_bytes, 0);
        assert!(lim.wal_spill_dir.is_some());
    }

    #[test]
    fn mem_backend_corrupt_persisted_identity_fails_closed() {
        let chain_a = Checksum256([0x11; 32]);
        let expected = PersistedIdentity::spring(chain_a);
        let valid_bytes = expected.encode().expect("encode valid identity");

        let mut flipped_crc = valid_bytes.clone();
        let last_idx = flipped_crc.len() - 1;
        flipped_crc[last_idx] ^= 0x01;

        let mut wrong_magic = valid_bytes.clone();
        wrong_magic[0] ^= 0xFF;

        let mut trailing_byte = valid_bytes.clone();
        trailing_byte.push(0x00);

        let truncated = valid_bytes[..valid_bytes.len() - 1].to_vec();

        for (label, raw) in [
            ("empty", Vec::new()),
            ("truncated", truncated),
            ("wrong_magic", wrong_magic),
            ("flipped_crc", flipped_crc),
            ("trailing_byte", trailing_byte),
        ] {
            let backend = MemBackend::new();
            backend.set_raw_identity_bytes_for_test(Some(raw));
            let state = ChainState::with_backend(backend, ReversibleLimits::default());
            assert!(
                state.persisted_identity().is_err(),
                "{label}: persisted_identity must fail closed"
            );
            assert!(
                state.check_identity_without_stamping(&expected).is_err(),
                "{label}: check_identity_without_stamping must fail closed"
            );
            assert!(
                state.verify_or_stamp_identity(&expected).is_err(),
                "{label}: verify_or_stamp_identity must fail closed"
            );
        }
    }

    #[test]
    fn speculative_block_session_squash_undo_abort_and_fail_closed_guards() {
        let mut state = ChainState::with_backend(MemBackend::new(), ReversibleLimits::default());
        let code = 11u64;
        let scope = 22u64;
        let table = 33u64;
        let payer = 44u64;

        // Seed committed block #1 so reversible & LIB guards can be exercised.
        {
            let mut blk = state.open_block_session().unwrap();
            blk.kv_store(code, scope, table, payer, 1, b"base").unwrap();
            blk.commit_block(1, Checksum256::from_bytes([1u8; 32]))
                .unwrap();
        }
        assert!(!state.has_speculative_block());
        assert_eq!(state.undo_depth(), 0);
        // Aborting when no speculative block is open is a clean no-op at depth 0.
        state.abort_speculative_block().unwrap();

        // Open speculative pending block (depth 1).
        state.begin_speculative_block().unwrap();
        assert!(state.has_speculative_block());
        assert_eq!(state.undo_depth(), 1);
        assert!(
            state.begin_speculative_block().is_err(),
            "nested begin_speculative_block must fail closed"
        );

        // Tx1 squashes into the speculative pending block.
        {
            let mut tx1 = state.begin_speculative_transaction().unwrap();
            tx1.kv_store(code, scope, table, payer, 2, b"pending-tx1")
                .unwrap();
            tx1.squash().unwrap();
        }
        assert_eq!(state.undo_depth(), 1);
        assert!(state.has_speculative_block());
        assert_eq!(
            state
                .kv_get(code, scope, table, 2)
                .unwrap()
                .map(|r| r.value),
            Some(b"pending-tx1".to_vec())
        );

        // Tx2 sees Tx1's write, writes its own key, and undoes (dry-run / read-only / failure).
        {
            let mut tx2 = state.begin_speculative_transaction().unwrap();
            assert_eq!(
                tx2.kv_get(code, scope, table, 2).unwrap().map(|r| r.value),
                Some(b"pending-tx1".to_vec())
            );
            tx2.kv_store(code, scope, table, payer, 3, b"undone-tx2")
                .unwrap();
            tx2.undo().unwrap();
        }
        assert_eq!(state.undo_depth(), 1);
        assert_eq!(
            state
                .kv_get(code, scope, table, 2)
                .unwrap()
                .map(|r| r.value),
            Some(b"pending-tx1".to_vec())
        );
        assert!(state.kv_get(code, scope, table, 3).unwrap().is_none());

        // Fail-closed guards while a speculative pending block is open:
        assert!(
            state.open_block_session().is_err(),
            "open_block_session must refuse while speculative block is open"
        );
        assert!(
            state
                .commit_reversible_block(2, Checksum256::from_bytes([2u8; 32]))
                .is_err(),
            "commit_reversible_block must refuse while speculative block is open"
        );
        assert!(
            state.commit_irreversible(1).is_err(),
            "commit_irreversible must refuse while speculative block is open"
        );
        assert!(
            state.pop_reversible_block().is_err(),
            "pop_reversible_block must refuse while speculative block is open"
        );
        let tmp = tempfile::tempdir().unwrap();
        assert!(
            state
                .export_to_v8_snapshot_file(tmp.path().join("blocked.bin"))
                .is_err(),
            "export_to_v8_snapshot_file must refuse while speculative block is open"
        );

        // Abort rolls back all squashed speculative writes cleanly and restores depth 0.
        state.abort_speculative_block().unwrap();
        assert!(!state.has_speculative_block());
        assert_eq!(state.undo_depth(), 0);
        assert_eq!(
            state
                .kv_get(code, scope, table, 1)
                .unwrap()
                .map(|r| r.value),
            Some(b"base".to_vec())
        );
        assert!(state.kv_get(code, scope, table, 2).unwrap().is_none());

        // Corrupted undo depth (depth 1 without speculative_block_open) must fail closed on abort.
        state.start_session(UndoLevel::Transaction);
        assert!(
            state.abort_speculative_block().is_err(),
            "abort_speculative_block must fail closed on stray undo session"
        );
        state.undo_session().unwrap();
        assert_eq!(state.undo_depth(), 0);
    }

    #[test]
    fn transient_buffers_shrink_after_burst_drain_with_hysteresis() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());

        // 1. Trigger a large burst inside a nested transaction so `undo_journal`, `dirty_entries`,
        //    and `dirty_index` all expand well past their high-water shrink thresholds.
        let burst_keys = 8_400u64;
        {
            let mut blk = state.open_block_session().unwrap();
            let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            for k in 1..=burst_keys {
                tx.put(
                    ChainbaseTable::Account,
                    &encode_u64_key(k),
                    &k.to_le_bytes(),
                )
                .unwrap();
            }
            tx.squash().unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
        }

        let peak_journal_cap = state.undo_journal_capacity();
        let peak_dirty_cap = state.dirty_entries_capacity();
        let peak_index_cap = state.dirty_index_total_capacity();
        let peak_bytes = state.transient_buffer_allocated_bytes();
        assert!(peak_journal_cap > UNDO_JOURNAL_SHRINK_HIGH_WATER);
        assert!(peak_dirty_cap > DIRTY_ENTRIES_SHRINK_HIGH_WATER);
        assert!(peak_index_cap > DIRTY_INDEX_SHRINK_HIGH_WATER);

        // 2. Adversarial alternating burst/quiet pattern must NOT trigger per-block shrink churn:
        //    even after several quiet blocks (< TRANSIENT_SHRINK_QUIET_BLOCKS), a single busy
        //    block resets the quiet counter and retains peak capacity without reallocating.
        let mut blk_num = 2u32;
        for _ in 0..3 {
            for _ in 0..(TRANSIENT_SHRINK_QUIET_BLOCKS - 1) {
                let mut blk = state.open_block_session().unwrap();
                blk.put(ChainbaseTable::Account, &encode_u64_key(1), b"quiet")
                    .unwrap();
                blk.commit_block(blk_num, Checksum256::from([blk_num as u8; 32]))
                    .unwrap();
                blk_num += 1;
            }
            assert_eq!(state.undo_journal_capacity(), peak_journal_cap);
            assert_eq!(state.dirty_entries_capacity(), peak_dirty_cap);
            assert_eq!(state.dirty_index_total_capacity(), peak_index_cap);

            // A busy block resets the quiet counter back to zero.
            let mut blk = state.open_block_session().unwrap();
            let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            for k in 1..=(UNDO_JOURNAL_SHRINK_FLOOR as u64 + 32) {
                tx.put(ChainbaseTable::Account, &encode_u64_key(k), b"busy")
                    .unwrap();
            }
            tx.squash().unwrap();
            blk.commit_block(blk_num, Checksum256::from([blk_num as u8; 32]))
                .unwrap();
            blk_num += 1;
        }
        assert_eq!(state.undo_journal_capacity(), peak_journal_cap);
        assert_eq!(state.dirty_entries_capacity(), peak_dirty_cap);
        assert_eq!(state.dirty_index_total_capacity(), peak_index_cap);

        // 3. After `TRANSIENT_SHRINK_QUIET_BLOCKS` consecutive quiet blocks, all three transient
        //    buffers shrink back toward their steady-state floors.
        for step in 0..TRANSIENT_SHRINK_QUIET_BLOCKS {
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(1), b"steady")
                .unwrap();
            blk.commit_block(blk_num, Checksum256::from([blk_num as u8; 32]))
                .unwrap();
            blk_num += 1;
            if step + 1 < TRANSIENT_SHRINK_QUIET_BLOCKS {
                assert_eq!(state.undo_journal_capacity(), peak_journal_cap);
                assert_eq!(state.dirty_entries_capacity(), peak_dirty_cap);
            }
        }

        let shrunk_journal_cap = state.undo_journal_capacity();
        let shrunk_dirty_cap = state.dirty_entries_capacity();
        let shrunk_index_cap = state.dirty_index_total_capacity();
        let shrunk_bytes = state.transient_buffer_allocated_bytes();
        assert_eq!(shrunk_journal_cap, UNDO_JOURNAL_SHRINK_FLOOR);
        assert_eq!(shrunk_dirty_cap, DIRTY_ENTRIES_SHRINK_FLOOR);
        assert!(shrunk_index_cap < peak_index_cap);
        assert!(shrunk_index_cap <= DIRTY_INDEX_SHRINK_HIGH_WATER);
        assert!(shrunk_bytes < peak_bytes / 4);

        // 4. Steady traffic below high-water thresholds must NEVER shrink on subsequent blocks,
        //    and all committed state remains intact.
        for _ in 0..(TRANSIENT_SHRINK_QUIET_BLOCKS * 2) {
            let mut blk = state.open_block_session().unwrap();
            let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            for k in 1..=64u64 {
                tx.put(ChainbaseTable::Account, &encode_u64_key(k), b"post")
                    .unwrap();
            }
            tx.squash().unwrap();
            blk.commit_block(blk_num, Checksum256::from([blk_num as u8; 32]))
                .unwrap();
            blk_num += 1;
            assert_eq!(state.undo_journal_capacity(), shrunk_journal_cap);
            assert_eq!(state.dirty_entries_capacity(), shrunk_dirty_cap);
            assert_eq!(state.dirty_index_total_capacity(), shrunk_index_cap);
        }
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(burst_keys))
                .unwrap(),
            Some(burst_keys.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn speculative_rollbacks_never_tick_quiet_shrink_counter() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());

        // 1. Expand all transient buffers past high-water in block 1.
        {
            let mut blk = state.open_block_session().unwrap();
            let mut tx = blk.begin_undo_session(UndoLevel::Transaction).unwrap();
            for k in 1..=8_400u64 {
                tx.put(
                    ChainbaseTable::Account,
                    &encode_u64_key(k),
                    &k.to_le_bytes(),
                )
                .unwrap();
            }
            tx.squash().unwrap();
            blk.commit_block(1, Checksum256::from([1u8; 32])).unwrap();
        }
        let peak_journal_cap = state.undo_journal_capacity();
        let peak_dirty_cap = state.dirty_entries_capacity();
        let peak_index_cap = state.dirty_index_total_capacity();
        assert!(peak_journal_cap > UNDO_JOURNAL_SHRINK_HIGH_WATER);
        assert!(peak_dirty_cap > DIRTY_ENTRIES_SHRINK_HIGH_WATER);
        assert!(peak_index_cap > DIRTY_INDEX_SHRINK_HIGH_WATER);

        // 2. Drive 32 consecutive speculative root-block rollbacks (as in `head`-mode HTTP/P2P
        //    push_transaction, compute_transaction, or send_read_only_transaction). These must
        //    NEVER advance the quiet-block counter or shrink buffers mid-block.
        for i in 0u64..(u64::from(TRANSIENT_SHRINK_QUIET_BLOCKS) * 2) {
            let mut blk = state.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(1),
                &i.to_le_bytes(),
            )
            .unwrap();
            drop(blk);
            assert_eq!(state.undo_journal_capacity(), peak_journal_cap);
            assert_eq!(state.dirty_entries_capacity(), peak_dirty_cap);
            assert_eq!(state.dirty_index_total_capacity(), peak_index_cap);
        }

        // 3. Only actual quiet committed blocks advance the dwell counter and shrink buffers.
        for step in 0..TRANSIENT_SHRINK_QUIET_BLOCKS {
            let bn = 2 + step;
            let mut blk = state.open_block_session().unwrap();
            blk.put(ChainbaseTable::Account, &encode_u64_key(1), b"committed")
                .unwrap();
            blk.commit_block(bn, Checksum256::from([bn as u8; 32]))
                .unwrap();
            if step + 1 < TRANSIENT_SHRINK_QUIET_BLOCKS {
                assert_eq!(state.undo_journal_capacity(), peak_journal_cap);
                assert_eq!(state.dirty_entries_capacity(), peak_dirty_cap);
            }
        }
        assert_eq!(state.undo_journal_capacity(), UNDO_JOURNAL_SHRINK_FLOOR);
        assert_eq!(state.dirty_entries_capacity(), DIRTY_ENTRIES_SHRINK_FLOOR);
        assert!(state.dirty_index_total_capacity() <= DIRTY_INDEX_SHRINK_HIGH_WATER);
    }
}
