//! Exact Spring contract-table iterator caches ([`ActionIteratorCaches`]) and per-action
//! database execution view ([`ActionDbContext`]) implementing all 60 `db_*` contract table
//! intrinsics (`db_*_i64`, `db_idx64_*`, `db_idx128_*`, `db_idx256_*`, `db_idx_double_*`,
//! `db_idx_long_double_*`) with exact negative end-iterator semantics (`apply_context.hpp:23-103`,
//! `apply_context.cpp:783-1035`).

use std::collections::HashMap;
use std::collections::hash_map::RandomState;

/// Threshold below which `TableIteratorCache` scans its compact `Vec` linearly with zero
/// `HashMap` bucket allocation (covers >99% of Antelope actions).
const LINEAR_SCAN_THRESHOLD: usize = 8;

use crate::backend::FinalizedBackend;
use crate::keys::{Float64Key, Float128Key, Key256};
use crate::ram::RamDeltaList;
use crate::state::ChainState;
use crate::store::StateError;

/// Return type for secondary-index `lowerbound` / `upperbound` lookups:
/// `(iterator, Option<(primary_key, found_secondary_key)>)`.
pub type SecondaryBoundResult<K> = Result<(i32, Option<(u64, K)>), StateError>;

type TableTuple = (u64, u64, u64);
type RowTuple = (u64, u64, u64, u64);

/// Resolution result for a negative end iterator (`ei < -1`) inside [`TableIteratorCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndIteratorTarget {
    /// Active table incarnation currently mapped to this end iterator.
    Active(TableTuple),
    /// Previously allocated end iterator whose `table_id_object` incarnation was removed
    /// when its row count reached zero (Spring `apply_context.cpp:886-921`).
    ///
    /// In Spring, `db_previous_*` on a retired end iterator sees zero rows for the old
    /// `table_id_object::id` and returns `(-1, None)` without trapping.
    Retired,
}

/// Mirrors Spring's `apply_context::iterator_cache<T>` (`apply_context.hpp:23-103`).
///
/// Invariants:
/// - `-1` is the invalid / non-existent table iterator.
/// - `-2, -3, -4, ...` (`-(idx + 2)`) are deterministic per-table-incarnation end iterators.
///   Retiring a table when its row count reaches zero leaves a `None` tombstone in `end_to_table`
///   so indices never shift and any subsequent re-creation allocates a fresh end iterator.
/// - `0, 1, 2, ...` are deterministic row iterators deduplicated by `(code, scope, table, pk)`.
#[derive(Debug, Default, Clone)]
pub struct TableIteratorCache {
    table_to_end: HashMap<TableTuple, i32, RandomState>,
    end_to_table: Vec<Option<TableTuple>>,
    itr_to_row: Vec<Option<RowTuple>>,
    row_to_itr: HashMap<RowTuple, i32, RandomState>,
    table_map_active: bool,
    row_map_active: bool,
}

impl TableIteratorCache {
    /// Creates an empty iterator cache for a single action execution.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all cached tables and iterators while retaining allocated buffers for reuse.
    #[inline]
    pub fn clear(&mut self) {
        if self.table_map_active {
            self.table_to_end.clear();
            self.table_map_active = false;
        }
        self.end_to_table.clear();
        self.itr_to_row.clear();
        if self.row_map_active {
            self.row_to_itr.clear();
            self.row_map_active = false;
        }
    }

    /// Caches `table` and returns its stable negative end iterator (`-2, -3, ...`).
    #[inline]
    pub fn cache_table(&mut self, table: TableTuple) -> i32 {
        if self.table_map_active {
            if let Some(&ei) = self.table_to_end.get(&table) {
                return ei;
            }
            let idx = self.end_to_table.len();
            let ei = -((idx as i32) + 2);
            self.end_to_table.push(Some(table));
            self.table_to_end.insert(table, ei);
            return ei;
        }
        for (idx, &slot) in self.end_to_table.iter().enumerate() {
            if slot == Some(table) {
                return -((idx as i32) + 2);
            }
        }
        let idx = self.end_to_table.len();
        let ei = -((idx as i32) + 2);
        self.end_to_table.push(Some(table));
        if self.end_to_table.len() > LINEAR_SCAN_THRESHOLD {
            self.table_to_end.clear();
            for (i, &slot) in self.end_to_table.iter().enumerate() {
                if let Some(t) = slot {
                    self.table_to_end.insert(t, -((i as i32) + 2));
                }
            }
            self.table_map_active = true;
        }
        ei
    }

    /// Retires the active end-iterator mapping for `table` when its `table_id_object` is removed
    /// (`count == 0`). Preserves the slot index in `end_to_table` as `None` (retired marker) so
    /// existing end iterators never shift, stale end iterators never resolve to a re-created
    /// table incarnation, and a subsequent [`Self::cache_table`] allocates a fresh end iterator.
    #[inline]
    pub fn retire_table(&mut self, table: TableTuple) {
        if self.table_map_active {
            if let Some(ei) = self.table_to_end.remove(&table)
                && let Some(neg) = ei.checked_neg()
            {
                let idx = (neg - 2) as usize;
                if let Some(slot) = self.end_to_table.get_mut(idx) {
                    *slot = None;
                }
            }
            return;
        }
        for slot in &mut self.end_to_table {
            if *slot == Some(table) {
                *slot = None;
                break;
            }
        }
    }

    /// Returns the cached negative end iterator for `table`, erroring if not yet cached.
    #[inline]
    pub fn end_iterator_for(&self, table: TableTuple) -> Result<i32, StateError> {
        if self.table_map_active {
            return self.table_to_end.get(&table).copied().ok_or_else(|| {
                StateError::InvalidIterator("table not in iterator cache".to_owned())
            });
        }
        for (idx, &slot) in self.end_to_table.iter().enumerate() {
            if slot == Some(table) {
                return Ok(-((idx as i32) + 2));
            }
        }
        Err(StateError::InvalidIterator(
            "table not in iterator cache".to_owned(),
        ))
    }

    /// Resolves a negative end iterator (`ei < -1`), distinguishing an active table incarnation
    /// ([`EndIteratorTarget::Active`]), a retired table incarnation ([`EndIteratorTarget::Retired`]),
    /// and an out-of-range / never-allocated end iterator (`Ok(None)`).
    #[inline]
    pub fn resolve_end_iterator(&self, ei: i32) -> Result<Option<EndIteratorTarget>, StateError> {
        if ei >= -1 {
            return Err(StateError::InvalidIterator(
                "not an end iterator".to_owned(),
            ));
        }
        // Guard against i32::MIN overflow on negation.
        let Some(neg) = ei.checked_neg() else {
            return Ok(None);
        };
        let idx = (neg - 2) as usize;
        Ok(self.end_to_table.get(idx).map(|slot| match *slot {
            Some(tab) => EndIteratorTarget::Active(tab),
            None => EndIteratorTarget::Retired,
        }))
    }

    /// Resolves a negative end iterator (`ei < -1`) back to its active `(code, scope, table)`,
    /// returning `Ok(None)` for both unallocated and retired end iterators.
    #[inline]
    pub fn find_table_by_end_iterator(&self, ei: i32) -> Result<Option<TableTuple>, StateError> {
        if ei >= -1 {
            return Err(StateError::InvalidIterator(
                "not an end iterator".to_owned(),
            ));
        }
        // Guard against i32::MIN overflow on negation.
        let Some(neg) = ei.checked_neg() else {
            return Ok(None);
        };
        let idx = (neg - 2) as usize;
        Ok(self.end_to_table.get(idx).copied().flatten())
    }

    /// Adds or deduplicates `row = (code, scope, table, primary_key)` and returns its `i32` iterator `>= 0`.
    #[inline]
    pub fn add(&mut self, row: RowTuple) -> i32 {
        if self.row_map_active {
            if let Some(&itr) = self.row_to_itr.get(&row) {
                return itr;
            }
            let itr = self.itr_to_row.len() as i32;
            self.itr_to_row.push(Some(row));
            self.row_to_itr.insert(row, itr);
            return itr;
        }
        for (idx, slot) in self.itr_to_row.iter().enumerate() {
            if *slot == Some(row) {
                return idx as i32;
            }
        }
        let itr = self.itr_to_row.len() as i32;
        self.itr_to_row.push(Some(row));
        if self.itr_to_row.len() > LINEAR_SCAN_THRESHOLD {
            self.row_to_itr.clear();
            for (idx, slot) in self.itr_to_row.iter().enumerate() {
                if let Some(r) = *slot {
                    self.row_to_itr.insert(r, idx as i32);
                }
            }
            self.row_map_active = true;
        }
        itr
    }

    /// Resolves a valid row iterator (`>= 0`) to `(code, scope, table, primary_key)`.
    #[inline]
    pub fn get(&self, iterator: i32) -> Result<RowTuple, StateError> {
        if iterator == -1 {
            return Err(StateError::InvalidIterator(
                "invalid iterator (-1)".to_owned(),
            ));
        }
        if iterator < 0 {
            return Err(StateError::InvalidIterator(
                "dereference of end iterator".to_owned(),
            ));
        }
        let idx = iterator as usize;
        let slot = self
            .itr_to_row
            .get(idx)
            .ok_or_else(|| StateError::InvalidIterator("iterator out of range".to_owned()))?;
        slot.ok_or_else(|| StateError::InvalidIterator("dereference of deleted object".to_owned()))
    }

    /// Marks `iterator` as deleted (no-op if already deleted; errors on `-1`, end iterators, or OOB).
    #[inline]
    pub fn remove(&mut self, iterator: i32) -> Result<(), StateError> {
        if iterator == -1 {
            return Err(StateError::InvalidIterator(
                "invalid iterator (-1)".to_owned(),
            ));
        }
        if iterator < 0 {
            return Err(StateError::InvalidIterator(
                "cannot call remove on end iterators".to_owned(),
            ));
        }
        let idx = iterator as usize;
        let slot = self
            .itr_to_row
            .get_mut(idx)
            .ok_or_else(|| StateError::InvalidIterator("iterator out of range".to_owned()))?;
        if let Some(row) = slot.take()
            && self.row_map_active
        {
            self.row_to_itr.remove(&row);
        }
        Ok(())
    }
}

/// Complete set of 6 per-action contract table iterator caches matching `apply_context`'s
/// `keyval_cache`, `idx64`, `idx128`, `idx256`, `idx_double`, and `idx_long_double`.
#[derive(Debug, Default, Clone)]
pub struct ActionIteratorCaches {
    /// Primary `key_value_object` iterator cache.
    pub kv: TableIteratorCache,
    /// `index64_object` iterator cache.
    pub idx64: TableIteratorCache,
    /// `index128_object` iterator cache.
    pub idx128: TableIteratorCache,
    /// `index256_object` iterator cache.
    pub idx256: TableIteratorCache,
    /// `index_double_object` iterator cache.
    pub idx_double: TableIteratorCache,
    /// `index_long_double_object` iterator cache.
    pub idx_long_double: TableIteratorCache,
    /// Reusable per-action KV row read buffer (pooled across actions to avoid per-action malloc).
    pub kv_scratch_buf: Vec<u8>,
}

impl ActionIteratorCaches {
    /// Creates fresh iterator caches for one action execution.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all 6 table iterator caches while retaining allocated capacity for reuse.
    #[inline]
    pub fn clear(&mut self) {
        self.kv.clear();
        self.idx64.clear();
        self.idx128.clear();
        self.idx256.clear();
        self.idx_double.clear();
        self.idx_long_double.clear();
        self.kv_scratch_buf.clear();
    }

    /// Retires `table = (code, scope, table)` across all 6 per-action iterator caches when its
    /// shared `table_id_object` is deleted (`count == 0`).
    #[inline]
    pub fn retire_table(&mut self, table: TableTuple) {
        self.kv.retire_table(table);
        self.idx64.retire_table(table);
        self.idx128.retire_table(table);
        self.idx256.retire_table(table);
        self.idx_double.retire_table(table);
        self.idx_long_double.retire_table(table);
    }
}

/// Per-action contract database execution context wiring [`ChainState`] + [`ActionIteratorCaches`]
/// + `receiver` + accumulated [`RamDeltaList`].
///
/// Directly implements all 60 Spring `db_*` contract table operations with exact negative
/// end-iterator semantics, ownership enforcement (`table.code == receiver`), NaN rejection,
/// and exact signed RAM billing deltas.
pub struct ActionDbContext<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    caches: &'a mut ActionIteratorCaches,
    receiver: u64,
    ram_deltas: RamDeltaList,
}

impl<'a, B: FinalizedBackend> ActionDbContext<'a, B> {
    /// Creates an [`ActionDbContext`] for executing contract `receiver`.
    pub fn new(
        state: &'a mut ChainState<B>,
        caches: &'a mut ActionIteratorCaches,
        receiver: u64,
    ) -> Self {
        Self {
            state,
            caches,
            receiver,
            ram_deltas: RamDeltaList::new(),
        }
    }

    /// Returns the executing contract receiver account.
    #[must_use]
    pub const fn receiver(&self) -> u64 {
        self.receiver
    }

    /// Returns accumulated RAM deltas produced by DB mutations in this context.
    #[must_use]
    pub const fn ram_deltas(&self) -> &RamDeltaList {
        &self.ram_deltas
    }

    /// Consumes the context and returns all accumulated RAM deltas.
    #[must_use]
    pub fn into_ram_deltas(self) -> RamDeltaList {
        self.ram_deltas
    }

    fn check_owner(&self, table_code: u64) -> Result<(), StateError> {
        if table_code != self.receiver {
            return Err(StateError::TableAccessViolation {
                table_code,
                receiver: self.receiver,
            });
        }
        Ok(())
    }

    // ========================================================================
    // Primary key_value_object (db_*_i64, all 10 ops)
    // ========================================================================

    /// `db_store_i64(scope, table, payer, id, data)` (`apply_context.cpp:783-827`).
    pub fn db_store_i64(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        data: &[u8],
    ) -> Result<i32, StateError> {
        let code = self.receiver;
        let deltas = self.state.kv_store(code, scope, table, payer, id, data)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.kv.cache_table((code, scope, table));
        Ok(self.caches.kv.add((code, scope, table, id)))
    }

    /// `db_update_i64(iterator, payer, data)` (`apply_context.cpp:829-884`).
    pub fn db_update_i64(
        &mut self,
        iterator: i32,
        payer: u64,
        data: &[u8],
    ) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.kv.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self.state.kv_update(code, scope, table, pk, payer, data)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_remove_i64(iterator)` (`apply_context.cpp:886-921`).
    pub fn db_remove_i64(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.kv.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self.state.kv_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.kv.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_get_i64(iterator)` (`apply_context.cpp:923-933`), returning raw row bytes.
    pub fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, StateError> {
        let (code, scope, table, pk) = self.caches.kv.get(iterator)?;
        let row = self
            .state
            .kv_get(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached kv row missing".to_owned()))?;
        Ok(row.value)
    }

    /// `db_find_i64(code, scope, table, id)` (`apply_context.cpp:982-994`).
    pub fn db_find_i64(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        id: u64,
    ) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        let end_itr = self.caches.kv.cache_table((code, scope, table));
        if self.state.kv_get(code, scope, table, id)?.is_none() {
            return Ok(end_itr);
        }
        Ok(self.caches.kv.add((code, scope, table, id)))
    }

    /// `db_lowerbound_i64(code, scope, table, id)` (`apply_context.cpp:996-1010`).
    pub fn db_lowerbound_i64(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        id: u64,
    ) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        let end_itr = self.caches.kv.cache_table((code, scope, table));
        let Some(rec) = self.state.kv_lowerbound(code, scope, table, id)? else {
            return Ok(end_itr);
        };
        Ok(self.caches.kv.add((code, scope, table, rec.primary_key)))
    }

    /// `db_upperbound_i64(code, scope, table, id)` (`apply_context.cpp:1012-1026`).
    pub fn db_upperbound_i64(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        id: u64,
    ) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        let end_itr = self.caches.kv.cache_table((code, scope, table));
        let Some(rec) = self.state.kv_upperbound(code, scope, table, id)? else {
            return Ok(end_itr);
        };
        Ok(self.caches.kv.add((code, scope, table, rec.primary_key)))
    }

    /// `db_end_i64(code, scope, table)` (`apply_context.cpp:1028-1035`).
    pub fn db_end_i64(&mut self, code: u64, scope: u64, table: u64) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self.caches.kv.cache_table((code, scope, table)))
    }

    /// `db_next_i64(iterator)` (`apply_context.cpp:935-948`), returning `(next_itr, Option<primary>)`.
    pub fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.kv.get(iterator)?;
        let Some(next) = self.state.kv_upperbound(code, scope, table, pk)? else {
            return Ok((self.caches.kv.end_iterator_for((code, scope, table))?, None));
        };
        let itr = self.caches.kv.add((code, scope, table, next.primary_key));
        Ok((itr, Some(next.primary_key)))
    }

    /// `db_previous_i64(iterator)` (`apply_context.cpp:950-980`), returning `(prev_itr, Option<primary>)`.
    pub fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.kv.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some(last) = self.state.kv_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            let itr = self.caches.kv.add((tab.0, tab.1, tab.2, last.primary_key));
            return Ok((itr, Some(last.primary_key)));
        }
        let (code, scope, table, pk) = self.caches.kv.get(iterator)?;
        let Some(prev) = self.state.kv_previous(code, scope, table, pk)? else {
            return Ok((-1, None));
        };
        let itr = self.caches.kv.add((code, scope, table, prev.primary_key));
        Ok((itr, Some(prev.primary_key)))
    }

    // ========================================================================
    // Secondary index: db_idx64_* (10 ops)
    // ========================================================================

    /// `db_idx64_store(scope, table, payer, id, secondary)`.
    pub fn db_idx64_store(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        secondary: u64,
    ) -> Result<i32, StateError> {
        let code = self.receiver;
        let deltas = self
            .state
            .idx64_store(code, scope, table, payer, id, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx64.cache_table((code, scope, table));
        Ok(self.caches.idx64.add((code, scope, table, id)))
    }

    /// `db_idx64_update(iterator, payer, secondary)`.
    pub fn db_idx64_update(
        &mut self,
        iterator: i32,
        payer: u64,
        secondary: u64,
    ) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx64.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self
            .state
            .idx64_update(code, scope, table, pk, payer, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_idx64_remove(iterator)`.
    pub fn db_idx64_remove(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx64.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self.state.idx64_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.idx64.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_idx64_find_primary(code, scope, table, primary)` -> `(itr, Option<secondary>)`.
    pub fn db_idx64_find_primary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary: u64,
    ) -> Result<(i32, Option<u64>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx64.cache_table((code, scope, table));
        let Some(rec) = self.state.idx64_find_primary(code, scope, table, primary)? else {
            return Ok((end_itr, None));
        };
        let itr = self.caches.idx64.add((code, scope, table, primary));
        Ok((itr, Some(rec.secondary_key)))
    }

    /// `db_idx64_find_secondary(code, scope, table, secondary)` -> `(itr, Option<primary>)`.
    pub fn db_idx64_find_secondary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
    ) -> Result<(i32, Option<u64>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx64.cache_table((code, scope, table));
        let Some((pk, _)) = self
            .state
            .idx64_find_secondary(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((self.caches.idx64.add((code, scope, table, pk)), Some(pk)))
    }

    /// `db_idx64_lowerbound(code, scope, table, secondary)` -> `(itr, Option<(primary, found_sec)>)`.
    pub fn db_idx64_lowerbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
    ) -> Result<(i32, Option<(u64, u64)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx64.cache_table((code, scope, table));
        let Some((pk, sec)) = self.state.idx64_lowerbound(code, scope, table, secondary)? else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx64.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx64_upperbound(code, scope, table, secondary)` -> `(itr, Option<(primary, found_sec)>)`.
    pub fn db_idx64_upperbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u64,
    ) -> Result<(i32, Option<(u64, u64)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx64.cache_table((code, scope, table));
        let Some((pk, sec)) = self.state.idx64_upperbound(code, scope, table, secondary)? else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx64.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx64_end(code, scope, table)`.
    pub fn db_idx64_end(&mut self, code: u64, scope: u64, table: u64) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self.caches.idx64.cache_table((code, scope, table)))
    }

    /// `db_idx64_next(iterator)` -> `(next_itr, Option<primary>)`.
    pub fn db_idx64_next(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.idx64.get(iterator)?;
        let cur = self
            .state
            .idx64_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx64 row missing".to_owned()))?;
        let Some((next_pk, _)) =
            self.state
                .idx64_next(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((
                self.caches.idx64.end_iterator_for((code, scope, table))?,
                None,
            ));
        };
        Ok((
            self.caches.idx64.add((code, scope, table, next_pk)),
            Some(next_pk),
        ))
    }

    /// `db_idx64_previous(iterator)` -> `(prev_itr, Option<primary>)`.
    pub fn db_idx64_previous(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.idx64.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some((pk, _)) = self.state.idx64_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            return Ok((self.caches.idx64.add((tab.0, tab.1, tab.2, pk)), Some(pk)));
        }
        let (code, scope, table, pk) = self.caches.idx64.get(iterator)?;
        let cur = self
            .state
            .idx64_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx64 row missing".to_owned()))?;
        let Some((prev_pk, _)) =
            self.state
                .idx64_previous(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((-1, None));
        };
        Ok((
            self.caches.idx64.add((code, scope, table, prev_pk)),
            Some(prev_pk),
        ))
    }

    // ========================================================================
    // Secondary index: db_idx128_* (10 ops)
    // ========================================================================

    /// `db_idx128_store(scope, table, payer, id, secondary)`.
    pub fn db_idx128_store(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        secondary: u128,
    ) -> Result<i32, StateError> {
        let code = self.receiver;
        let deltas = self
            .state
            .idx128_store(code, scope, table, payer, id, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx128.cache_table((code, scope, table));
        Ok(self.caches.idx128.add((code, scope, table, id)))
    }

    /// `db_idx128_update(iterator, payer, secondary)`.
    pub fn db_idx128_update(
        &mut self,
        iterator: i32,
        payer: u64,
        secondary: u128,
    ) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx128.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self
            .state
            .idx128_update(code, scope, table, pk, payer, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_idx128_remove(iterator)`.
    pub fn db_idx128_remove(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx128.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self.state.idx128_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.idx128.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_idx128_find_primary(code, scope, table, primary)` -> `(itr, Option<secondary>)`.
    pub fn db_idx128_find_primary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary: u64,
    ) -> Result<(i32, Option<u128>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx128.cache_table((code, scope, table));
        let Some(rec) = self
            .state
            .idx128_find_primary(code, scope, table, primary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx128.add((code, scope, table, primary)),
            Some(rec.secondary_key),
        ))
    }

    /// `db_idx128_find_secondary(code, scope, table, secondary)` -> `(itr, Option<primary>)`.
    pub fn db_idx128_find_secondary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
    ) -> Result<(i32, Option<u64>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx128.cache_table((code, scope, table));
        let Some((pk, _)) = self
            .state
            .idx128_find_secondary(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((self.caches.idx128.add((code, scope, table, pk)), Some(pk)))
    }

    /// `db_idx128_lowerbound(code, scope, table, secondary)`.
    pub fn db_idx128_lowerbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
    ) -> Result<(i32, Option<(u64, u128)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx128.cache_table((code, scope, table));
        let Some((pk, sec)) = self
            .state
            .idx128_lowerbound(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx128.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx128_upperbound(code, scope, table, secondary)`.
    pub fn db_idx128_upperbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: u128,
    ) -> Result<(i32, Option<(u64, u128)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx128.cache_table((code, scope, table));
        let Some((pk, sec)) = self
            .state
            .idx128_upperbound(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx128.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx128_end(code, scope, table)`.
    pub fn db_idx128_end(&mut self, code: u64, scope: u64, table: u64) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self.caches.idx128.cache_table((code, scope, table)))
    }

    /// `db_idx128_next(iterator)`.
    pub fn db_idx128_next(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.idx128.get(iterator)?;
        let cur = self
            .state
            .idx128_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx128 row missing".to_owned()))?;
        let Some((next_pk, _)) =
            self.state
                .idx128_next(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((
                self.caches.idx128.end_iterator_for((code, scope, table))?,
                None,
            ));
        };
        Ok((
            self.caches.idx128.add((code, scope, table, next_pk)),
            Some(next_pk),
        ))
    }

    /// `db_idx128_previous(iterator)`.
    pub fn db_idx128_previous(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.idx128.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some((pk, _)) = self.state.idx128_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            return Ok((self.caches.idx128.add((tab.0, tab.1, tab.2, pk)), Some(pk)));
        }
        let (code, scope, table, pk) = self.caches.idx128.get(iterator)?;
        let cur = self
            .state
            .idx128_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx128 row missing".to_owned()))?;
        let Some((prev_pk, _)) =
            self.state
                .idx128_previous(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((-1, None));
        };
        Ok((
            self.caches.idx128.add((code, scope, table, prev_pk)),
            Some(prev_pk),
        ))
    }

    // ========================================================================
    // Secondary index: db_idx256_* (10 ops)
    // ========================================================================

    /// `db_idx256_store(scope, table, payer, id, secondary)`.
    pub fn db_idx256_store(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        secondary: Key256,
    ) -> Result<i32, StateError> {
        let code = self.receiver;
        let deltas = self
            .state
            .idx256_store(code, scope, table, payer, id, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx256.cache_table((code, scope, table));
        Ok(self.caches.idx256.add((code, scope, table, id)))
    }

    /// `db_idx256_update(iterator, payer, secondary)`.
    pub fn db_idx256_update(
        &mut self,
        iterator: i32,
        payer: u64,
        secondary: Key256,
    ) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx256.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self
            .state
            .idx256_update(code, scope, table, pk, payer, secondary)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_idx256_remove(iterator)`.
    pub fn db_idx256_remove(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx256.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self.state.idx256_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.idx256.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_idx256_find_primary(code, scope, table, primary)`.
    pub fn db_idx256_find_primary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary: u64,
    ) -> Result<(i32, Option<Key256>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx256.cache_table((code, scope, table));
        let Some(rec) = self
            .state
            .idx256_find_primary(code, scope, table, primary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx256.add((code, scope, table, primary)),
            Some(rec.secondary_key),
        ))
    }

    /// `db_idx256_find_secondary(code, scope, table, secondary)`.
    pub fn db_idx256_find_secondary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
    ) -> Result<(i32, Option<u64>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx256.cache_table((code, scope, table));
        let Some((pk, _)) = self
            .state
            .idx256_find_secondary(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((self.caches.idx256.add((code, scope, table, pk)), Some(pk)))
    }

    /// `db_idx256_lowerbound(code, scope, table, secondary)`.
    pub fn db_idx256_lowerbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
    ) -> Result<(i32, Option<(u64, Key256)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx256.cache_table((code, scope, table));
        let Some((pk, sec)) = self
            .state
            .idx256_lowerbound(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx256.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx256_upperbound(code, scope, table, secondary)`.
    pub fn db_idx256_upperbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary: Key256,
    ) -> Result<(i32, Option<(u64, Key256)>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx256.cache_table((code, scope, table));
        let Some((pk, sec)) = self
            .state
            .idx256_upperbound(code, scope, table, secondary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx256.add((code, scope, table, pk)),
            Some((pk, sec)),
        ))
    }

    /// `db_idx256_end(code, scope, table)`.
    pub fn db_idx256_end(&mut self, code: u64, scope: u64, table: u64) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self.caches.idx256.cache_table((code, scope, table)))
    }

    /// `db_idx256_next(iterator)`.
    pub fn db_idx256_next(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.idx256.get(iterator)?;
        let cur = self
            .state
            .idx256_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx256 row missing".to_owned()))?;
        let Some((next_pk, _)) =
            self.state
                .idx256_next(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((
                self.caches.idx256.end_iterator_for((code, scope, table))?,
                None,
            ));
        };
        Ok((
            self.caches.idx256.add((code, scope, table, next_pk)),
            Some(next_pk),
        ))
    }

    /// `db_idx256_previous(iterator)`.
    pub fn db_idx256_previous(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.idx256.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some((pk, _)) = self.state.idx256_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            return Ok((self.caches.idx256.add((tab.0, tab.1, tab.2, pk)), Some(pk)));
        }
        let (code, scope, table, pk) = self.caches.idx256.get(iterator)?;
        let cur = self
            .state
            .idx256_find_primary(code, scope, table, pk)?
            .ok_or_else(|| StateError::InvalidIterator("cached idx256 row missing".to_owned()))?;
        let Some((prev_pk, _)) =
            self.state
                .idx256_previous(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((-1, None));
        };
        Ok((
            self.caches.idx256.add((code, scope, table, prev_pk)),
            Some(prev_pk),
        ))
    }

    // ========================================================================
    // Secondary index: db_idx_double_* (10 ops, NaN rejected, -0.0 == +0.0)
    // ========================================================================

    /// `db_idx_double_store(scope, table, payer, id, secondary_bits)`.
    pub fn db_idx_double_store(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        secondary_bits: u64,
    ) -> Result<i32, StateError> {
        let sec = Float64Key::from_bits(secondary_bits)?;
        let code = self.receiver;
        let deltas = self
            .state
            .idx_double_store(code, scope, table, payer, id, sec)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx_double.cache_table((code, scope, table));
        Ok(self.caches.idx_double.add((code, scope, table, id)))
    }

    /// `db_idx_double_update(iterator, payer, secondary_bits)`.
    pub fn db_idx_double_update(
        &mut self,
        iterator: i32,
        payer: u64,
        secondary_bits: u64,
    ) -> Result<(), StateError> {
        let sec = Float64Key::from_bits(secondary_bits)?;
        let (code, scope, table, pk) = self.caches.idx_double.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self
            .state
            .idx_double_update(code, scope, table, pk, payer, sec)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_idx_double_remove(iterator)`.
    pub fn db_idx_double_remove(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx_double.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self.state.idx_double_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.idx_double.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_idx_double_find_primary(code, scope, table, primary)` -> `(itr, Option<raw_f64_bits>)`.
    pub fn db_idx_double_find_primary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary: u64,
    ) -> Result<(i32, Option<u64>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx_double.cache_table((code, scope, table));
        let Some(rec) = self
            .state
            .idx_double_find_primary(code, scope, table, primary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, primary)),
            Some(rec.secondary_key.to_bits()),
        ))
    }

    /// `db_idx_double_find_secondary(code, scope, table, secondary_bits)` -> `(itr, Option<primary>)`.
    pub fn db_idx_double_find_secondary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bits: u64,
    ) -> Result<(i32, Option<u64>), StateError> {
        let sec = Float64Key::from_bits(secondary_bits)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx_double.cache_table((code, scope, table));
        let Some((pk, _)) = self
            .state
            .idx_double_find_secondary(code, scope, table, sec)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, pk)),
            Some(pk),
        ))
    }

    /// `db_idx_double_lowerbound(code, scope, table, secondary_bits)` -> `(itr, Option<(pk, raw_bits)>)`.
    pub fn db_idx_double_lowerbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bits: u64,
    ) -> Result<(i32, Option<(u64, u64)>), StateError> {
        let sec = Float64Key::from_bits(secondary_bits)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx_double.cache_table((code, scope, table));
        let Some((pk, found)) = self.state.idx_double_lowerbound(code, scope, table, sec)? else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, pk)),
            Some((pk, found.to_bits())),
        ))
    }

    /// `db_idx_double_upperbound(code, scope, table, secondary_bits)` -> `(itr, Option<(pk, raw_bits)>)`.
    pub fn db_idx_double_upperbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bits: u64,
    ) -> Result<(i32, Option<(u64, u64)>), StateError> {
        let sec = Float64Key::from_bits(secondary_bits)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self.caches.idx_double.cache_table((code, scope, table));
        let Some((pk, found)) = self.state.idx_double_upperbound(code, scope, table, sec)? else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, pk)),
            Some((pk, found.to_bits())),
        ))
    }

    /// `db_idx_double_end(code, scope, table)`.
    pub fn db_idx_double_end(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self.caches.idx_double.cache_table((code, scope, table)))
    }

    /// `db_idx_double_next(iterator)`.
    pub fn db_idx_double_next(&mut self, iterator: i32) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.idx_double.get(iterator)?;
        let cur = self
            .state
            .idx_double_find_primary(code, scope, table, pk)?
            .ok_or_else(|| {
                StateError::InvalidIterator("cached idx_double row missing".to_owned())
            })?;
        let Some((next_pk, _)) =
            self.state
                .idx_double_next(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((
                self.caches
                    .idx_double
                    .end_iterator_for((code, scope, table))?,
                None,
            ));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, next_pk)),
            Some(next_pk),
        ))
    }

    /// `db_idx_double_previous(iterator)`.
    pub fn db_idx_double_previous(
        &mut self,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.idx_double.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some((pk, _)) = self.state.idx_double_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            return Ok((
                self.caches.idx_double.add((tab.0, tab.1, tab.2, pk)),
                Some(pk),
            ));
        }
        let (code, scope, table, pk) = self.caches.idx_double.get(iterator)?;
        let cur = self
            .state
            .idx_double_find_primary(code, scope, table, pk)?
            .ok_or_else(|| {
                StateError::InvalidIterator("cached idx_double row missing".to_owned())
            })?;
        let Some((prev_pk, _)) =
            self.state
                .idx_double_previous(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((-1, None));
        };
        Ok((
            self.caches.idx_double.add((code, scope, table, prev_pk)),
            Some(prev_pk),
        ))
    }

    // ========================================================================
    // Secondary index: db_idx_long_double_* (10 ops, NaN rejected, f128_lt)
    // ========================================================================

    /// `db_idx_long_double_store(scope, table, payer, id, secondary_bytes)`.
    pub fn db_idx_long_double_store(
        &mut self,
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        secondary_bytes: [u8; 16],
    ) -> Result<i32, StateError> {
        let sec = Float128Key::from_bytes(secondary_bytes)?;
        let code = self.receiver;
        let deltas = self
            .state
            .idx_long_double_store(code, scope, table, payer, id, sec)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches
            .idx_long_double
            .cache_table((code, scope, table));
        Ok(self.caches.idx_long_double.add((code, scope, table, id)))
    }

    /// `db_idx_long_double_update(iterator, payer, secondary_bytes)`.
    pub fn db_idx_long_double_update(
        &mut self,
        iterator: i32,
        payer: u64,
        secondary_bytes: [u8; 16],
    ) -> Result<(), StateError> {
        let sec = Float128Key::from_bytes(secondary_bytes)?;
        let (code, scope, table, pk) = self.caches.idx_long_double.get(iterator)?;
        self.check_owner(code)?;
        let deltas = self
            .state
            .idx_long_double_update(code, scope, table, pk, payer, sec)?;
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    /// `db_idx_long_double_remove(iterator)`.
    pub fn db_idx_long_double_remove(&mut self, iterator: i32) -> Result<(), StateError> {
        let (code, scope, table, pk) = self.caches.idx_long_double.get(iterator)?;
        self.check_owner(code)?;
        let (deltas, remaining_tab) = self
            .state
            .idx_long_double_remove_fast(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas.to_delta_list());
        self.caches.idx_long_double.remove(iterator)?;
        if remaining_tab.is_none() {
            self.caches.retire_table((code, scope, table));
        }
        Ok(())
    }

    /// `db_idx_long_double_find_primary(code, scope, table, primary)` -> `(itr, Option<raw_f128_bytes>)`.
    pub fn db_idx_long_double_find_primary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        primary: u64,
    ) -> Result<(i32, Option<[u8; 16]>), StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self
            .caches
            .idx_long_double
            .cache_table((code, scope, table));
        let Some(rec) = self
            .state
            .idx_long_double_find_primary(code, scope, table, primary)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches
                .idx_long_double
                .add((code, scope, table, primary)),
            Some(rec.secondary_key.to_bytes()),
        ))
    }

    /// `db_idx_long_double_find_secondary(code, scope, table, secondary_bytes)`.
    pub fn db_idx_long_double_find_secondary(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bytes: [u8; 16],
    ) -> Result<(i32, Option<u64>), StateError> {
        let sec = Float128Key::from_bytes(secondary_bytes)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self
            .caches
            .idx_long_double
            .cache_table((code, scope, table));
        let Some((pk, _)) = self
            .state
            .idx_long_double_find_secondary(code, scope, table, sec)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_long_double.add((code, scope, table, pk)),
            Some(pk),
        ))
    }

    /// `db_idx_long_double_lowerbound(code, scope, table, secondary_bytes)`.
    pub fn db_idx_long_double_lowerbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bytes: [u8; 16],
    ) -> SecondaryBoundResult<[u8; 16]> {
        let sec = Float128Key::from_bytes(secondary_bytes)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self
            .caches
            .idx_long_double
            .cache_table((code, scope, table));
        let Some((pk, found)) = self
            .state
            .idx_long_double_lowerbound(code, scope, table, sec)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_long_double.add((code, scope, table, pk)),
            Some((pk, found.to_bytes())),
        ))
    }

    /// `db_idx_long_double_upperbound(code, scope, table, secondary_bytes)`.
    pub fn db_idx_long_double_upperbound(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
        secondary_bytes: [u8; 16],
    ) -> SecondaryBoundResult<[u8; 16]> {
        let sec = Float128Key::from_bytes(secondary_bytes)?;
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok((-1, None));
        }
        let end_itr = self
            .caches
            .idx_long_double
            .cache_table((code, scope, table));
        let Some((pk, found)) = self
            .state
            .idx_long_double_upperbound(code, scope, table, sec)?
        else {
            return Ok((end_itr, None));
        };
        Ok((
            self.caches.idx_long_double.add((code, scope, table, pk)),
            Some((pk, found.to_bytes())),
        ))
    }

    /// `db_idx_long_double_end(code, scope, table)`.
    pub fn db_idx_long_double_end(
        &mut self,
        code: u64,
        scope: u64,
        table: u64,
    ) -> Result<i32, StateError> {
        if self.state.get_table_id(code, scope, table)?.is_none() {
            return Ok(-1);
        }
        Ok(self
            .caches
            .idx_long_double
            .cache_table((code, scope, table)))
    }

    /// `db_idx_long_double_next(iterator)`.
    pub fn db_idx_long_double_next(
        &mut self,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            return Ok((-1, None));
        }
        let (code, scope, table, pk) = self.caches.idx_long_double.get(iterator)?;
        let cur = self
            .state
            .idx_long_double_find_primary(code, scope, table, pk)?
            .ok_or_else(|| {
                StateError::InvalidIterator("cached idx_long_double row missing".to_owned())
            })?;
        let Some((next_pk, _)) =
            self.state
                .idx_long_double_next(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((
                self.caches
                    .idx_long_double
                    .end_iterator_for((code, scope, table))?,
                None,
            ));
        };
        Ok((
            self.caches
                .idx_long_double
                .add((code, scope, table, next_pk)),
            Some(next_pk),
        ))
    }

    /// `db_idx_long_double_previous(iterator)`.
    pub fn db_idx_long_double_previous(
        &mut self,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), StateError> {
        if iterator < -1 {
            let tab = match self.caches.idx_long_double.resolve_end_iterator(iterator)? {
                Some(EndIteratorTarget::Active(tab)) => tab,
                Some(EndIteratorTarget::Retired) => return Ok((-1, None)),
                None => {
                    return Err(StateError::InvalidIterator(
                        "not a valid end iterator".to_owned(),
                    ));
                }
            };
            let Some((pk, _)) = self.state.idx_long_double_last(tab.0, tab.1, tab.2)? else {
                return Ok((-1, None));
            };
            return Ok((
                self.caches.idx_long_double.add((tab.0, tab.1, tab.2, pk)),
                Some(pk),
            ));
        }
        let (code, scope, table, pk) = self.caches.idx_long_double.get(iterator)?;
        let cur = self
            .state
            .idx_long_double_find_primary(code, scope, table, pk)?
            .ok_or_else(|| {
                StateError::InvalidIterator("cached idx_long_double row missing".to_owned())
            })?;
        let Some((prev_pk, _)) =
            self.state
                .idx_long_double_previous(code, scope, table, cur.secondary_key, pk)?
        else {
            return Ok((-1, None));
        };
        Ok((
            self.caches
                .idx_long_double
                .add((code, scope, table, prev_pk)),
            Some(prev_pk),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::store::ReversibleLimits;

    fn mod_inv_u64(k: u64) -> u64 {
        debug_assert!(k & 1 == 1);
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(k.wrapping_mul(inv)));
        }
        debug_assert_eq!(k.wrapping_mul(inv), 1);
        inv
    }

    fn fxhash_row_tuple(row: RowTuple) -> u64 {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = 0u64;
        for word in [row.0, row.1, row.2, row.3] {
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        h
    }

    #[test]
    fn prr004_retire_table_allocates_fresh_end_iterator_across_all_6_families() {
        let code = 100u64;
        let scope = 200u64;
        let payer = 100u64;

        // 1. Primary KV: store -> remove last row -> re-store must allocate -3, and
        //    db_previous_i64(-2) on retired end iterator returns (-1, None) without trapping.
        {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut caches = ActionIteratorCaches::new();
            let mut ctx = ActionDbContext::new(&mut state, &mut caches, code);
            let tbl = 1u64;

            let itr1 = ctx.db_store_i64(scope, tbl, payer, 10, b"v1").unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -2);
            ctx.db_remove_i64(itr1).unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -1);

            let itr2 = ctx.db_store_i64(scope, tbl, payer, 20, b"v2").unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -3);
            assert_eq!(ctx.db_find_i64(code, scope, tbl, 999).unwrap(), -3);
            assert_eq!(ctx.db_next_i64(itr2).unwrap(), (-3, None));

            // Retired end iterator (-2) behaves like Spring's empty old table_id_object: (-1, None).
            assert_eq!(ctx.db_previous_i64(-2).unwrap(), (-1, None));
            // Active end iterator (-3) resolves to the recreated table's row (pk = 20).
            assert_eq!(ctx.db_previous_i64(-3).unwrap(), (itr2, Some(20)));
            // Unallocated end iterator (-99) still traps as invalid.
            assert!(matches!(
                ctx.db_previous_i64(-99),
                Err(StateError::InvalidIterator(_))
            ));
        }

        // 2. All 5 secondary index families: store -> remove last row -> re-store gives -3,
        //    previous(-2) returns (-1, None), previous(-3) returns recreated pk, previous(-99) errs.
        {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut caches = ActionIteratorCaches::new();
            let mut ctx = ActionDbContext::new(&mut state, &mut caches, code);

            // idx64
            let t64 = 10u64;
            let i1 = ctx.db_idx64_store(scope, t64, payer, 1, 100).unwrap();
            assert_eq!(ctx.db_idx64_end(code, scope, t64).unwrap(), -2);
            ctx.db_idx64_remove(i1).unwrap();
            let i2 = ctx.db_idx64_store(scope, t64, payer, 2, 200).unwrap();
            assert_eq!(ctx.db_idx64_end(code, scope, t64).unwrap(), -3);
            assert_eq!(ctx.db_idx64_previous(-2).unwrap(), (-1, None));
            assert_eq!(ctx.db_idx64_previous(-3).unwrap(), (i2, Some(2)));
            assert!(matches!(
                ctx.db_idx64_previous(-99),
                Err(StateError::InvalidIterator(_))
            ));

            // idx128
            let t128 = 11u64;
            let i1 = ctx.db_idx128_store(scope, t128, payer, 1, 1000).unwrap();
            assert_eq!(ctx.db_idx128_end(code, scope, t128).unwrap(), -2);
            ctx.db_idx128_remove(i1).unwrap();
            let i2 = ctx.db_idx128_store(scope, t128, payer, 2, 2000).unwrap();
            assert_eq!(ctx.db_idx128_end(code, scope, t128).unwrap(), -3);
            assert_eq!(ctx.db_idx128_previous(-2).unwrap(), (-1, None));
            assert_eq!(ctx.db_idx128_previous(-3).unwrap(), (i2, Some(2)));
            assert!(matches!(
                ctx.db_idx128_previous(-99),
                Err(StateError::InvalidIterator(_))
            ));

            // idx256
            let t256 = 12u64;
            let i1 = ctx
                .db_idx256_store(scope, t256, payer, 1, Key256([1, 2]))
                .unwrap();
            assert_eq!(ctx.db_idx256_end(code, scope, t256).unwrap(), -2);
            ctx.db_idx256_remove(i1).unwrap();
            let i2 = ctx
                .db_idx256_store(scope, t256, payer, 2, Key256([3, 4]))
                .unwrap();
            assert_eq!(ctx.db_idx256_end(code, scope, t256).unwrap(), -3);
            assert_eq!(ctx.db_idx256_previous(-2).unwrap(), (-1, None));
            assert_eq!(ctx.db_idx256_previous(-3).unwrap(), (i2, Some(2)));
            assert!(matches!(
                ctx.db_idx256_previous(-99),
                Err(StateError::InvalidIterator(_))
            ));

            // idx_double
            let tdbl = 13u64;
            let i1 = ctx
                .db_idx_double_store(scope, tdbl, payer, 1, 1.5f64.to_bits())
                .unwrap();
            assert_eq!(ctx.db_idx_double_end(code, scope, tdbl).unwrap(), -2);
            ctx.db_idx_double_remove(i1).unwrap();
            let i2 = ctx
                .db_idx_double_store(scope, tdbl, payer, 2, 2.5f64.to_bits())
                .unwrap();
            assert_eq!(ctx.db_idx_double_end(code, scope, tdbl).unwrap(), -3);
            assert_eq!(ctx.db_idx_double_previous(-2).unwrap(), (-1, None));
            assert_eq!(ctx.db_idx_double_previous(-3).unwrap(), (i2, Some(2)));
            assert!(matches!(
                ctx.db_idx_double_previous(-99),
                Err(StateError::InvalidIterator(_))
            ));

            // idx_long_double
            let tld = 14u64;
            let f1 = [0u8; 16];
            let mut f2 = [0u8; 16];
            f2[15] = 0x3f;
            f2[14] = 0xff; // +1.0f128
            let i1 = ctx
                .db_idx_long_double_store(scope, tld, payer, 1, f1)
                .unwrap();
            assert_eq!(ctx.db_idx_long_double_end(code, scope, tld).unwrap(), -2);
            ctx.db_idx_long_double_remove(i1).unwrap();
            let i2 = ctx
                .db_idx_long_double_store(scope, tld, payer, 2, f2)
                .unwrap();
            assert_eq!(ctx.db_idx_long_double_end(code, scope, tld).unwrap(), -3);
            assert_eq!(ctx.db_idx_long_double_previous(-2).unwrap(), (-1, None));
            assert_eq!(ctx.db_idx_long_double_previous(-3).unwrap(), (i2, Some(2)));
            assert!(matches!(
                ctx.db_idx_long_double_previous(-99),
                Err(StateError::InvalidIterator(_))
            ));
        }

        // 3. Shared table_id_object across KV + idx64: only retires when count reaches 0,
        //    then retires across ALL 6 caches together.
        {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut caches = ActionIteratorCaches::new();
            let mut ctx = ActionDbContext::new(&mut state, &mut caches, code);
            let tbl = 42u64;

            let kv_itr = ctx.db_store_i64(scope, tbl, payer, 1, b"a").unwrap();
            let idx_itr = ctx.db_idx64_store(scope, tbl, payer, 1, 77).unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -2);
            assert_eq!(ctx.db_idx64_end(code, scope, tbl).unwrap(), -2);

            // Removing only KV leaves count == 1 (idx64 row remains) -> NOT retired.
            ctx.db_remove_i64(kv_itr).unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -2);
            assert_eq!(ctx.db_idx64_end(code, scope, tbl).unwrap(), -2);

            // Removing the last idx64 row drops count -> 0 -> BOTH kv & idx64 retire -2!
            ctx.db_idx64_remove(idx_itr).unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -1);
            assert_eq!(ctx.db_idx64_end(code, scope, tbl).unwrap(), -1);

            ctx.db_store_i64(scope, tbl, payer, 2, b"b").unwrap();
            ctx.db_idx64_store(scope, tbl, payer, 2, 88).unwrap();
            assert_eq!(ctx.db_end_i64(code, scope, tbl).unwrap(), -3);
            assert_eq!(ctx.db_idx64_end(code, scope, tbl).unwrap(), -3);
        }

        // 4. HashMap path (> LINEAR_SCAN_THRESHOLD tables): retiring an earlier table does not
        //    shift other tables' end iterators, and re-caching allocates a fresh end iterator.
        {
            let mut cache = TableIteratorCache::new();
            for t in 0..12u64 {
                assert_eq!(cache.cache_table((code, scope, t)), -((t as i32) + 2));
            }
            assert!(cache.table_map_active);
            cache.retire_table((code, scope, 3));
            assert_eq!(
                cache.resolve_end_iterator(-5).unwrap(),
                Some(EndIteratorTarget::Retired)
            );
            assert_eq!(cache.find_table_by_end_iterator(-5).unwrap(), None);
            // Neighboring active tables keep their exact end iterators.
            assert_eq!(cache.end_iterator_for((code, scope, 2)).unwrap(), -4);
            assert_eq!(cache.end_iterator_for((code, scope, 4)).unwrap(), -6);
            // Re-caching table 3 allocates a brand-new end iterator (-14).
            assert_eq!(cache.cache_table((code, scope, 3)), -14);
            assert_eq!(
                cache.find_table_by_end_iterator(-14).unwrap(),
                Some((code, scope, 3))
            );
            assert_eq!(cache.find_table_by_end_iterator(-5).unwrap(), None);
        }
    }

    #[test]
    fn prr036_iterator_cache_resists_20k_fxhash_colliding_keys() {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        const N: usize = 20_000;
        let k_inv = mod_inv_u64(K);
        let (code, scope, table) = (100u64, 200u64, 300u64);

        // Compute prefix hash after (code, scope, table) under unseeded FxHash.
        let mut h3 = 0u64;
        for w in [code, scope, table] {
            h3 = (h3.rotate_left(5) ^ w).wrapping_mul(K);
        }
        let h3_rot = h3.rotate_left(5);

        // Construct 20,000 primary keys that ALL share the exact same low 20 bucket bits AND
        // top 7 SwissTable tag bits under unseeded FxHash (forcing 100% bucket+tag collisions).
        let base_target = 0xAA00_0000_0001_2345u64;
        let mask = 0xFE00_0000_000F_FFFFu64;
        let mut pks = Vec::with_capacity(N);
        for j in 0..N {
            let target_h = base_target | ((j as u64) << 20);
            let pk = target_h.wrapping_mul(k_inv) ^ h3_rot;
            assert_eq!(
                fxhash_row_tuple((code, scope, table, pk)) & mask,
                base_target & mask
            );
            pks.push(pk);
        }

        let mut cache = TableIteratorCache::new();
        let t0 = Instant::now();
        for (idx, &pk) in pks.iter().enumerate() {
            let itr = cache.add((code, scope, table, pk));
            assert_eq!(itr, idx as i32);
        }
        // Lookup pass: every existing key deduplicates cleanly in O(1) expected time.
        for (idx, &pk) in pks.iter().enumerate() {
            let itr = cache.add((code, scope, table, pk));
            assert_eq!(itr, idx as i32);
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "20k FxHash-colliding keys took {:.3}s (expected linear sub-second with RandomState)",
            elapsed.as_secs_f64()
        );
    }
}
