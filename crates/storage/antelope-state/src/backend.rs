//! Finalized persistent and in-memory storage backends implementing [`FinalizedBackend`]:
//! - [`MemBackend`]: fast in-RAM `BTreeMap` backend (unit/golden tests & ephemeral nodes).
//! - [`RedbBackend`]: pure-Rust `redb 5.0` copy-on-write B+tree with MVCC across all 34
//!   physical Antelope [`StorageSlot`]s.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use antelope_primitives::Checksum256;
use hyperion_snapshot::BinReader;
use hyperion_snapshot::types::AccountRow;
use redb::{
    Builder as RedbBuilder, Database as RedbDatabase, Durability as RedbDurability,
    ReadTransaction as RedbReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use serde::{Deserialize, Serialize};

use crate::keys::{encode_table_key, encode_u64_key};
use crate::state::{
    FinalizedCheckpoint, FinalizedCheckpointV2, META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY,
};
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

/// Single-cursor range scan callback returning `ControlFlow::Continue(())` to advance or
/// `ControlFlow::Break(())` to stop immediately.
pub type SlotScanVisitor<'a> = &'a mut dyn FnMut(&[u8], &[u8]) -> std::ops::ControlFlow<()>;

/// Finalized point-in-time checkpoint watermark observed atomically inside an MVCC read transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MvccWatermark {
    /// Finalized (LIB) block number persisted in `StorageSlot::SnapshotMeta` (`0` if absent).
    pub lib_block_num: u32,
    /// Finalized (LIB) block ID corresponding to `lib_block_num` (`Checksum256::ZERO` if absent).
    pub lib_block_id: Checksum256,
    /// Finalized (LIB) block timestamp in microseconds since Unix epoch when persisted via
    /// [`META_CHECKPOINT_V2_KEY`] (`None` when only legacy v1 `ckpt:v1` metadata is present).
    #[serde(default)]
    pub lib_block_time_us: Option<i64>,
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
            lib_block_time_us: None,
        }
    }
}

impl From<FinalizedCheckpointV2> for MvccWatermark {
    fn from(ckpt: FinalizedCheckpointV2) -> Self {
        Self {
            lib_block_num: ckpt.block_num,
            lib_block_id: Checksum256::from_bytes(ckpt.block_id),
            lib_block_time_us: Some(ckpt.block_time_us),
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

/// Decodes raw `META_CHECKPOINT_V2_KEY` / `META_CHECKPOINT_KEY` bytes from
/// `StorageSlot::SnapshotMeta` into an [`MvccWatermark`].
///
/// Prefers `ckpt:v2` (carrying `lib_block_time_us`) whenever it matches the active `ckpt:v1`
/// height and block ID, falling back to `ckpt:v1` (`lib_block_time_us: None`) if only v1 was
/// updated (e.g., fresh v8 snapshot load or legacy test writer).
pub(crate) fn decode_watermark_pair(
    v2_raw: Option<&[u8]>,
    v1_raw: Option<&[u8]>,
) -> Result<MvccWatermark, StateError> {
    let v1 = match v1_raw {
        Some(bytes) => Some(FinalizedCheckpoint::decode(bytes).ok_or_else(|| {
            StateError::Snapshot("corrupt finalized checkpoint metadata".to_owned())
        })?),
        None => None,
    };
    let v2 = match v2_raw {
        Some(bytes) => Some(FinalizedCheckpointV2::decode(bytes).ok_or_else(|| {
            StateError::Snapshot("corrupt finalized checkpoint v2 metadata".to_owned())
        })?),
        None => None,
    };
    match (v2, v1) {
        (Some(c2), Some(c1)) if c2.block_num == c1.block_num && c2.block_id == c1.block_id => {
            Ok(MvccWatermark::from(c2))
        }
        (_, Some(c1)) => Ok(MvccWatermark::from(c1)),
        (Some(c2), None) => Ok(MvccWatermark::from(c2)),
        (None, None) => Ok(MvccWatermark::default()),
    }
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

    /// Reads the finalized [`MvccWatermark`] (reusing any active [`Self::begin_read_scope`]
    /// snapshot on MVCC backends, `PRR-045`).
    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        let v2_raw = self.get(StorageSlot::SnapshotMeta, META_CHECKPOINT_V2_KEY)?;
        let v1_raw = self.get(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)?;
        decode_watermark_pair(v2_raw.as_deref(), v1_raw.as_deref())
    }

    /// Returns `true` iff [`Self::begin_read_scope`] pins a true lock-free MVCC point-in-time
    /// snapshot across multiple read calls without blocking concurrent writers (`MdbxBackend`,
    /// `RedbBackend`), or `false` when multi-call reads do not share a pinned snapshot
    /// (`MemBackend`, `PRR-045`).
    fn supports_snapshot_reads(&self) -> bool {
        false
    }

    /// Atomically reads the finalized [`MvccWatermark`] and scans up to `limit` ascending
    /// `(key, value)` pairs strictly matching `prefix` inside a single MVCC read snapshot
    /// (starting strictly `> after_key` when provided, or `>= prefix` otherwise).
    ///
    /// When `limit == 0`, returns the observed [`MvccWatermark`] with empty `rows`,
    /// `next_cursor = None`, and `has_more = false`.
    ///
    /// Production backends ([`MemBackend`], [`RedbBackend`], [`crate::MdbxBackend`]) override
    /// this with a single atomic read lock / MVCC read transaction and release the snapshot
    /// immediately before returning (or reuse the thread-pinned scope inside
    /// [`Self::begin_read_scope`]).
    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        let watermark = self.read_watermark()?;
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

    /// Byte-bounded variant of [`Self::scan_prefix_at_watermark`] (`PRR-066`).
    ///
    /// When `max_bytes > 0`, stops admitting additional rows once the cumulative
    /// `key.len() + value.len()` byte size would exceed `max_bytes`, while always admitting at
    /// least one matching row so a single oversized row cannot stall pagination (`has_more = true`
    /// with `next_cursor` pointing at the last admitted row). When `max_bytes == 0`, behaves
    /// identically to [`Self::scan_prefix_at_watermark`].
    fn scan_prefix_at_watermark_bounded(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<MvccScanPage, StateError> {
        let mut page = self.scan_prefix_at_watermark(slot, prefix, after_key, limit)?;
        if max_bytes == 0 || page.rows.len() <= 1 {
            return Ok(page);
        }
        let mut used_bytes = 0usize;
        let mut keep = 0usize;
        for (k, v) in &page.rows {
            let row_bytes = k.len().saturating_add(v.len());
            if keep > 0 && used_bytes.saturating_add(row_bytes) > max_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(row_bytes);
            keep += 1;
        }
        if keep < page.rows.len() {
            page.rows.truncate(keep);
            page.has_more = true;
            page.next_cursor = page.rows.last().map(|(k, _)| k.clone());
        }
        Ok(page)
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

    /// Zero-clone variant of [`Self::apply_batch`] accepting borrowed write-op references.
    fn apply_batch_refs(
        &self,
        ops: &[&StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        let owned: Vec<StorageWriteOp> = ops.iter().map(|op| (*op).clone()).collect();
        self.apply_batch(&owned, durability_override)
    }

    /// Zero-copy point read invoking `f` with the raw value slice directly from the backend
    /// (avoiding intermediate `Vec<u8>` heap allocations on mmap backends such as `MdbxBackend`).
    ///
    /// Returns `Ok(true)` if the key existed and `f` was invoked, or `Ok(false)` if absent.
    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        match self.get(slot, key)? {
            Some(v) => {
                f(&v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Zero-copy `lower_bound` (`key >= target`) invoking `f(key, value)` directly on backend bytes.
    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        match self.lower_bound(slot, target)? {
            Some((k, v)) => {
                f(&k, &v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Zero-copy `upper_bound` (`key > target`) invoking `f(key, value)` directly on backend bytes.
    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        match self.upper_bound(slot, target)? {
            Some((k, v)) => {
                f(&k, &v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Zero-copy `prev_before` (`key < target`) invoking `f(key, value)` directly on backend bytes.
    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        match self.prev_before(slot, target)? {
            Some((k, v)) => {
                f(&k, &v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Zero-copy `prev_le` (`key <= target`) invoking `f(key, value)` directly on backend bytes.
    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        match self.prev_le(slot, target)? {
            Some((k, v)) => {
                f(&k, &v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Zero-copy ascending scan from first key `>= target` on a single open cursor while `f`
    /// returns `ControlFlow::Continue(())`, stopping immediately on `ControlFlow::Break(())`.
    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let mut next_key: Option<Vec<u8>> = None;
        loop {
            let mut stopped = false;
            let mut updated_key: Option<Vec<u8>> = None;
            let found = if let Some(ref nk) = next_key {
                self.upper_bound_with_bytes(slot, nk, &mut |k, v| {
                    if f(k, v).is_break() {
                        stopped = true;
                    } else {
                        updated_key = Some(k.to_vec());
                    }
                })?
            } else {
                self.lower_bound_with_bytes(slot, target, &mut |k, v| {
                    if f(k, v).is_break() {
                        stopped = true;
                    } else {
                        updated_key = Some(k.to_vec());
                    }
                })?
            };
            if !found || stopped {
                return Ok(());
            }
            next_key = updated_key;
        }
    }

    /// Zero-copy ascending scan from first key `> target` on a single open cursor while `f`
    /// returns `ControlFlow::Continue(())`, stopping immediately on `ControlFlow::Break(())`.
    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let mut next_key: Option<Vec<u8>> = None;
        loop {
            let mut stopped = false;
            let mut updated_key: Option<Vec<u8>> = None;
            let cur = next_key.as_deref().unwrap_or(target);
            let found = self.upper_bound_with_bytes(slot, cur, &mut |k, v| {
                if f(k, v).is_break() {
                    stopped = true;
                } else {
                    updated_key = Some(k.to_vec());
                }
            })?;
            if !found || stopped {
                return Ok(());
            }
            next_key = updated_key;
        }
    }

    /// Zero-copy descending scan from largest key `< target` on a single open cursor while `f`
    /// returns `ControlFlow::Continue(())`, stopping immediately on `ControlFlow::Break(())`.
    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let mut next_key: Option<Vec<u8>> = None;
        loop {
            let mut stopped = false;
            let mut updated_key: Option<Vec<u8>> = None;
            let cur = next_key.as_deref().unwrap_or(target);
            let found = self.prev_before_with_bytes(slot, cur, &mut |k, v| {
                if f(k, v).is_break() {
                    stopped = true;
                } else {
                    updated_key = Some(k.to_vec());
                }
            })?;
            if !found || stopped {
                return Ok(());
            }
            next_key = updated_key;
        }
    }

    /// Zero-copy descending scan from largest key `<= target` on a single open cursor while `f`
    /// returns `ControlFlow::Continue(())`, stopping immediately on `ControlFlow::Break(())`.
    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let mut next_key: Option<Vec<u8>> = None;
        loop {
            let mut stopped = false;
            let mut updated_key: Option<Vec<u8>> = None;
            let found = if let Some(ref nk) = next_key {
                self.prev_before_with_bytes(slot, nk, &mut |k, v| {
                    if f(k, v).is_break() {
                        stopped = true;
                    } else {
                        updated_key = Some(k.to_vec());
                    }
                })?
            } else {
                self.prev_le_with_bytes(slot, target, &mut |k, v| {
                    if f(k, v).is_break() {
                        stopped = true;
                    } else {
                        updated_key = Some(k.to_vec());
                    }
                })?
            };
            if !found || stopped {
                return Ok(());
            }
            next_key = updated_key;
        }
    }

    /// Begins an optional block-scoped read batch pinning one MVCC read snapshot on the
    /// current thread until the returned RAII guard is dropped (eliminating per-lookup
    /// `RO` transaction renew/reset churn during `BlockSession` execution).
    fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        Ok(None)
    }

    /// Removes all rows across all 34 physical slots atomically (used before fresh snapshot load).
    fn clear_all(&self) -> Result<(), StateError>;

    /// Flushes any deferred dirty pages to stable storage.
    fn sync(&self) -> Result<(), StateError>;

    /// Triggers a non-blocking background durable sync when supported by the backend
    /// (e.g., [`crate::MdbxBackend`] in `NoMetaSync` mode), avoiding writer-thread `fsync` stalls.
    /// Defaults to a synchronous [`Self::sync`] call.
    fn sync_async(&self) -> Result<(), StateError> {
        self.sync()
    }

    /// Current total on-disk bytes occupied by the backend (`0` for [`MemBackend`]).
    fn disk_bytes(&self) -> u64;
}

impl<B: FinalizedBackend + ?Sized> FinalizedBackend for Arc<B> {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        (**self).get(slot, key)
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        (**self).get_with_bytes(slot, key, f)
    }

    fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        (**self).begin_read_scope()
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        (**self).lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        (**self).upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        (**self).prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        (**self).prev_le(slot, target)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        (**self).slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        (**self).for_each_in_slot(slot, f)
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        (**self).read_watermark()
    }

    fn supports_snapshot_reads(&self) -> bool {
        (**self).supports_snapshot_reads()
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        (**self).scan_prefix_at_watermark(slot, prefix, after_key, limit)
    }

    fn scan_prefix_at_watermark_bounded(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<MvccScanPage, StateError> {
        (**self).scan_prefix_at_watermark_bounded(slot, prefix, after_key, limit, max_bytes)
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        (**self).apply_batch(ops, durability_override)
    }

    fn apply_batch_refs(
        &self,
        ops: &[&StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        (**self).apply_batch_refs(ops, durability_override)
    }

    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        (**self).lower_bound_with_bytes(slot, target, f)
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        (**self).upper_bound_with_bytes(slot, target, f)
    }

    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        (**self).prev_before_with_bytes(slot, target, f)
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        (**self).prev_le_with_bytes(slot, target, f)
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        (**self).lower_bound_while(slot, target, f)
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        (**self).upper_bound_while(slot, target, f)
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        (**self).prev_before_while(slot, target, f)
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        (**self).prev_le_while(slot, target, f)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        (**self).clear_all()
    }

    fn sync(&self) -> Result<(), StateError> {
        (**self).sync()
    }

    fn sync_async(&self) -> Result<(), StateError> {
        (**self).sync_async()
    }

    fn disk_bytes(&self) -> u64 {
        (**self).disk_bytes()
    }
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

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        let meta = &guard[StorageSlot::SnapshotMeta as usize];
        decode_watermark_pair(
            meta.get(META_CHECKPOINT_V2_KEY).map(Vec::as_slice),
            meta.get(META_CHECKPOINT_KEY).map(Vec::as_slice),
        )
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
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        let meta = &guard[StorageSlot::SnapshotMeta as usize];
        let watermark = decode_watermark_pair(
            meta.get(META_CHECKPOINT_V2_KEY).map(Vec::as_slice),
            meta.get(META_CHECKPOINT_KEY).map(Vec::as_slice),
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
        let mut used_bytes = 0usize;
        let mut has_more = false;
        for (k, v) in guard[slot as usize].range::<[u8], _>((start_bound, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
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

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        for (k, v) in
            guard[slot as usize].range::<[u8], _>((Bound::Included(target), Bound::Unbounded))
        {
            if f(k.as_slice(), v.as_slice()).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        for (k, v) in
            guard[slot as usize].range::<[u8], _>((Bound::Excluded(target), Bound::Unbounded))
        {
            if f(k.as_slice(), v.as_slice()).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        for (k, v) in guard[slot as usize]
            .range::<[u8], _>((Bound::Unbounded, Bound::Excluded(target)))
            .rev()
        {
            if f(k.as_slice(), v.as_slice()).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        let guard = self
            .slots
            .read()
            .map_err(|e| StateError::Backend(format!("MemBackend read lock poisoned: {e}")))?;
        for (k, v) in guard[slot as usize]
            .range::<[u8], _>((Bound::Unbounded, Bound::Included(target)))
            .rev()
        {
            if f(k.as_slice(), v.as_slice()).is_break() {
                break;
            }
        }
        Ok(())
    }
}

// ============================================================================
// 2. RedbBackend (Pure-Rust redb 5.0 CoW B+tree with MVCC)
// ============================================================================

const DEFAULT_REDB_CACHE_BYTES: usize = 256 * 1024 * 1024;

static NEXT_REDB_DB_ID: AtomicU64 = AtomicU64::new(1);

struct PinnedRedbRoEntry {
    db_id: u64,
    txn: RedbReadTransaction,
}

thread_local! {
    static PINNED_REDB_RO: RefCell<Option<PinnedRedbRoEntry>> = const { RefCell::new(None) };
}

struct PinnedRedbRoScopeGuard {
    db_id: u64,
    prev: Option<PinnedRedbRoEntry>,
}

impl Drop for PinnedRedbRoScopeGuard {
    fn drop(&mut self) {
        let popped = PINNED_REDB_RO.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if borrow.as_ref().is_some_and(|e| e.db_id == self.db_id) {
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
    db_id: u64,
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
            db_id: NEXT_REDB_DB_ID.fetch_add(1, Ordering::Relaxed),
            db_path,
            durability,
        })
    }

    /// Returns the filesystem path to the underlying `.redb` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.db_path
    }

    #[inline]
    fn with_ro_txn<R>(
        &self,
        f: impl FnOnce(&RedbReadTransaction) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        let mut f_opt = Some(f);
        let pinned_res = PINNED_REDB_RO.with(|cell| {
            let borrow = cell.borrow();
            if let Some(entry) = borrow.as_ref()
                && entry.db_id == self.db_id
            {
                return Some((f_opt.take().expect("f available"))(&entry.txn));
            }
            None
        });
        if let Some(res) = pinned_res {
            return res;
        }
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read", e))?;
        (f_opt.expect("f available"))(&txn)
    }

    fn unpin_current_thread(&self) {
        let popped = PINNED_REDB_RO.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if borrow.as_ref().is_some_and(|e| e.db_id == self.db_id) {
                borrow.take()
            } else {
                None
            }
        });
        drop(popped);
    }
}

impl FinalizedBackend for RedbBackend {
    fn supports_snapshot_reads(&self) -> bool {
        true
    }

    fn begin_read_scope(&self) -> Result<Option<Box<dyn std::any::Any>>, StateError> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| map_redb_err("begin_read_scope", e))?;
        let entry = PinnedRedbRoEntry {
            db_id: self.db_id,
            txn,
        };
        let prev = PINNED_REDB_RO.with(|cell| cell.borrow_mut().replace(entry));
        Ok(Some(Box::new(PinnedRedbRoScopeGuard {
            db_id: self.db_id,
            prev,
        })))
    }

    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.with_ro_txn(|txn| {
            let tbl = txn
                .open_table(redb_table_def(slot))
                .map_err(|e| map_redb_err("open_table", e))?;
            let val = tbl
                .get(key)
                .map_err(|e| map_redb_err("get", e))?
                .map(|guard| guard.value().to_vec());
            Ok(val)
        })
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.with_ro_txn(|txn| {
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
        })
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.with_ro_txn(|txn| {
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
        })
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.with_ro_txn(|txn| {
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
        })
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.with_ro_txn(|txn| {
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
        })
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.with_ro_txn(|txn| {
            let tbl = txn
                .open_table(redb_table_def(slot))
                .map_err(|e| map_redb_err("open_table", e))?;
            tbl.len().map_err(|e| map_redb_err("len", e))
        })
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.with_ro_txn(|txn| {
            let tbl = txn
                .open_table(redb_table_def(slot))
                .map_err(|e| map_redb_err("open_table", e))?;
            for entry in tbl.iter().map_err(|e| map_redb_err("iter", e))? {
                let (k, v) = entry.map_err(|e| map_redb_err("iter item", e))?;
                f(k.value(), v.value())?;
            }
            Ok(())
        })
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.with_ro_txn(|txn| {
            let meta_tbl = txn
                .open_table(redb_table_def(StorageSlot::SnapshotMeta))
                .map_err(|e| map_redb_err("read_watermark open meta_table", e))?;
            let v2_guard = meta_tbl
                .get(META_CHECKPOINT_V2_KEY)
                .map_err(|e| map_redb_err("read_watermark v2 get", e))?;
            let v1_guard = meta_tbl
                .get(META_CHECKPOINT_KEY)
                .map_err(|e| map_redb_err("read_watermark v1 get", e))?;
            decode_watermark_pair(
                v2_guard.as_ref().map(|g| g.value()),
                v1_guard.as_ref().map(|g| g.value()),
            )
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
        self.with_ro_txn(|txn| {
            let meta_tbl = txn
                .open_table(redb_table_def(StorageSlot::SnapshotMeta))
                .map_err(|e| map_redb_err("scan_prefix open meta_table", e))?;
            let v2_guard = meta_tbl
                .get(META_CHECKPOINT_V2_KEY)
                .map_err(|e| map_redb_err("scan_prefix watermark v2 get", e))?;
            let v1_guard = meta_tbl
                .get(META_CHECKPOINT_KEY)
                .map_err(|e| map_redb_err("scan_prefix watermark v1 get", e))?;
            let watermark = decode_watermark_pair(
                v2_guard.as_ref().map(|g| g.value()),
                v1_guard.as_ref().map(|g| g.value()),
            )?;
            drop(v2_guard);
            drop(v1_guard);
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
            let mut used_bytes = 0usize;
            let mut has_more = false;
            for entry in tbl
                .range((start_bound, Bound::Unbounded))
                .map_err(|e| map_redb_err("scan_prefix range", e))?
            {
                let (k, v) = entry.map_err(|e| map_redb_err("scan_prefix next", e))?;
                if !k.value().starts_with(prefix) {
                    break;
                }
                let row_bytes = k.value().len().saturating_add(v.value().len());
                if rows.len() == limit
                    || (max_bytes > 0
                        && !rows.is_empty()
                        && used_bytes.saturating_add(row_bytes) > max_bytes)
                {
                    has_more = true;
                    break;
                }
                used_bytes = used_bytes.saturating_add(row_bytes);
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
        self.unpin_current_thread();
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
        self.unpin_current_thread();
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

fn build_contract_kv_prefix(
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
) -> Result<([u8; 24], usize), StateError> {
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
    Ok((prefix, prefix_len))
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
    let (prefix, prefix_len) = build_contract_kv_prefix(code, scope, table)?;
    backend.scan_prefix_at_watermark(
        StorageSlot::KeyValue,
        &prefix[..prefix_len],
        after_key,
        limit,
    )
}

/// Byte-bounded variant of [`scan_contract_kv_at_watermark`] (`PRR-066`).
///
/// Stops admitting additional rows once cumulative `key.len() + value.len()` would exceed
/// `max_bytes` (always returning at least one row when a match exists; `max_bytes == 0` disables
/// the byte cap).
pub fn scan_contract_kv_at_watermark_bounded<B: FinalizedBackend + ?Sized>(
    backend: &B,
    code: u64,
    scope: Option<u64>,
    table: Option<u64>,
    after_key: Option<&[u8]>,
    limit: usize,
    max_bytes: usize,
) -> Result<MvccScanPage, StateError> {
    let (prefix, prefix_len) = build_contract_kv_prefix(code, scope, table)?;
    backend.scan_prefix_at_watermark_bounded(
        StorageSlot::KeyValue,
        &prefix[..prefix_len],
        after_key,
        limit,
        max_bytes,
    )
}

/// Reads the finalized raw binary ABI (`fc::raw`-encoded `abi_def`) for `account` directly
/// from `StorageSlot::Account` without locking any reversible state writer.
///
/// Returns `Ok(Some(abi))` when the finalized account exists and carries a non-empty ABI,
/// or `Ok(None)` when the account does not exist or has an empty ABI.
pub fn get_finalized_account_abi<B: FinalizedBackend + ?Sized>(
    backend: &B,
    account: u64,
) -> Result<Option<Vec<u8>>, StateError> {
    let Some(raw) = backend.get(StorageSlot::Account, &encode_u64_key(account))? else {
        return Ok(None);
    };
    let mut reader = BinReader::new(&raw);
    let row = AccountRow::decode(&mut reader)
        .map_err(|e| StateError::InvalidOperation(format!("decode finalized account row: {e}")))?;
    if row.abi.is_empty() {
        Ok(None)
    } else {
        Ok(Some(row.abi))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_snapshot::BinWriter;

    fn encode_account_row(name: u64, abi: Vec<u8>) -> Vec<u8> {
        let row = AccountRow {
            name,
            creation_date: 0,
            abi,
        };
        let mut w = BinWriter::new();
        row.encode(&mut w);
        w.into_bytes()
    }

    #[test]
    fn arc_finalized_backend_forwards_all_methods_and_reads_finalized_abi() {
        let mem = Arc::new(MemBackend::new());
        let shared: Arc<dyn FinalizedBackend> = Arc::clone(&mem) as Arc<dyn FinalizedBackend>;

        let ckpt = FinalizedCheckpoint {
            block_num: 42,
            block_id: [0xAB; 32],
        };
        let acct_with_abi = 0x1111_2222_3333_4444u64;
        let acct_empty_abi = 0x2222_3333_4444_5555u64;
        let acct_missing = 0x3333_4444_5555_6666u64;
        let expected_abi = vec![0x01, 0x02, 0x03, 0x04];

        mem.apply_batch(
            &[
                StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_KEY.to_vec(),
                    value: ckpt.encode().to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::Account,
                    key: encode_u64_key(acct_with_abi).to_vec(),
                    value: encode_account_row(acct_with_abi, expected_abi.clone()),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::Account,
                    key: encode_u64_key(acct_empty_abi).to_vec(),
                    value: encode_account_row(acct_empty_abi, Vec::new()),
                },
            ],
            None,
        )
        .expect("apply_batch via Arc<MemBackend>");

        // Verify forwarding through both `Arc<MemBackend>` and `Arc<dyn FinalizedBackend>`.
        assert_eq!(shared.slot_len(StorageSlot::Account).unwrap(), 2);
        let page = shared
            .scan_prefix_at_watermark(StorageSlot::Account, &[], None, 10)
            .expect("scan_prefix_at_watermark via Arc<dyn FinalizedBackend>");
        assert_eq!(page.watermark.lib_block_num, 42);
        assert_eq!(
            page.watermark.lib_block_id,
            Checksum256::from_bytes([0xAB; 32])
        );
        assert_eq!(page.rows.len(), 2);
        assert!(!page.has_more);

        assert_eq!(
            get_finalized_account_abi(&*shared, acct_with_abi).unwrap(),
            Some(expected_abi)
        );
        assert_eq!(
            get_finalized_account_abi(&*shared, acct_empty_abi).unwrap(),
            None
        );
        assert_eq!(
            get_finalized_account_abi(&*shared, acct_missing).unwrap(),
            None
        );

        let mut visited = 0usize;
        shared
            .for_each_in_slot(StorageSlot::Account, &mut |_, _| {
                visited += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(visited, 2);
        assert!(
            shared
                .lower_bound(StorageSlot::Account, &[])
                .unwrap()
                .is_some()
        );
        assert!(
            shared
                .upper_bound(StorageSlot::Account, &[])
                .unwrap()
                .is_some()
        );
        assert!(
            shared
                .prev_before(StorageSlot::Account, &[0xFF; 8])
                .unwrap()
                .is_some()
        );
        assert!(
            shared
                .prev_le(StorageSlot::Account, &[0xFF; 8])
                .unwrap()
                .is_some()
        );
        shared.sync().unwrap();
        assert_eq!(shared.disk_bytes(), 0);
        shared.clear_all().unwrap();
        assert_eq!(shared.slot_len(StorageSlot::Account).unwrap(), 0);
    }
}
