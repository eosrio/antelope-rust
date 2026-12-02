//! Exact Spring contract-table iterator caches ([`ActionIteratorCaches`]) and per-action
//! database execution view ([`ActionDbContext`]) implementing all 60 `db_*` contract table
//! intrinsics (`db_*_i64`, `db_idx64_*`, `db_idx128_*`, `db_idx256_*`, `db_idx_double_*`,
//! `db_idx_long_double_*`) with exact negative end-iterator semantics (`apply_context.hpp:23-103`,
//! `apply_context.cpp:783-1035`).

use std::collections::HashMap;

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

/// Mirrors Spring's `apply_context::iterator_cache<T>` (`apply_context.hpp:23-103`).
///
/// Invariants:
/// - `-1` is the invalid / non-existent table iterator.
/// - `-2, -3, -4, ...` (`-(idx + 2)`) are deterministic per-table end iterators.
/// - `0, 1, 2, ...` are deterministic row iterators deduplicated by `(code, scope, table, pk)`.
#[derive(Debug, Default, Clone)]
pub struct TableIteratorCache {
    table_to_end: HashMap<TableTuple, i32>,
    end_to_table: Vec<TableTuple>,
    itr_to_row: Vec<Option<RowTuple>>,
    row_to_itr: HashMap<RowTuple, i32>,
}

impl TableIteratorCache {
    /// Creates an empty iterator cache for a single action execution.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Caches `table` and returns its stable negative end iterator (`-2, -3, ...`).
    pub fn cache_table(&mut self, table: TableTuple) -> i32 {
        if let Some(&ei) = self.table_to_end.get(&table) {
            return ei;
        }
        let idx = self.end_to_table.len();
        let ei = -((idx as i32) + 2);
        self.end_to_table.push(table);
        self.table_to_end.insert(table, ei);
        ei
    }

    /// Returns the cached negative end iterator for `table`, erroring if not yet cached.
    pub fn end_iterator_for(&self, table: TableTuple) -> Result<i32, StateError> {
        self.table_to_end
            .get(&table)
            .copied()
            .ok_or_else(|| StateError::InvalidIterator("table not in iterator cache".to_owned()))
    }

    /// Resolves a negative end iterator (`ei < -1`) back to its `(code, scope, table)`.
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
        Ok(self.end_to_table.get(idx).copied())
    }

    /// Adds or deduplicates `row = (code, scope, table, primary_key)` and returns its `i32` iterator `>= 0`.
    pub fn add(&mut self, row: RowTuple) -> i32 {
        if let Some(&itr) = self.row_to_itr.get(&row) {
            return itr;
        }
        let itr = self.itr_to_row.len() as i32;
        self.itr_to_row.push(Some(row));
        self.row_to_itr.insert(row, itr);
        itr
    }

    /// Resolves a valid row iterator (`>= 0`) to `(code, scope, table, primary_key)`.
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
        if let Some(row) = slot.take() {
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
}

impl ActionIteratorCaches {
    /// Creates fresh iterator caches for one action execution.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
        let deltas = self.state.kv_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.kv.remove(iterator)?;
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
            let tab = self
                .caches
                .kv
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
        let deltas = self.state.idx64_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx64.remove(iterator)?;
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
            let tab = self
                .caches
                .idx64
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
        let deltas = self.state.idx128_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx128.remove(iterator)?;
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
            let tab = self
                .caches
                .idx128
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
        let deltas = self.state.idx256_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx256.remove(iterator)?;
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
            let tab = self
                .caches
                .idx256
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
        let deltas = self.state.idx_double_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx_double.remove(iterator)?;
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
            let tab = self
                .caches
                .idx_double
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
        let deltas = self.state.idx_long_double_remove(code, scope, table, pk)?;
        self.ram_deltas.extend_from(&deltas);
        self.caches.idx_long_double.remove(iterator)?;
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
            let tab = self
                .caches
                .idx_long_double
                .find_table_by_end_iterator(iterator)?
                .ok_or_else(|| {
                    StateError::InvalidIterator("not a valid end iterator".to_owned())
                })?;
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
