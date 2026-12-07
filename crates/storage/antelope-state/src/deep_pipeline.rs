//! Composable Layer-2 state-delta and commitment pipeline built on top of the frozen
//! [`DeltaSink`] and [`StateCommitmentHook`] traits:
//! - [`DeltaFilter`]: zero-JSON canonical-key filter over chainbase tables, contract `code`
//!   accounts, and `(code, table)` pairs.
//! - [`FanoutDeltaSink`]: multi-subscriber [`DeltaSink`] dispatcher applying per-subscriber
//!   [`DeltaFilter`]s (with optional empty-batch elision).
//! - [`RollingSha256CommitmentHook`]: deterministic incremental SHA-256 chain state commitment
//!   over finalized [`BlockWriteSet`]s.

use std::fmt;

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::keys::decode_table_key;
use crate::store::{BlockWriteSet, DeltaSink, StateCommitmentHook, StateError, TableMutation};
use crate::tables::{ChainbaseTable, StorageSlot};

/// Domain separation prefix hashed at the start of every [`RollingSha256CommitmentHook`] step.
pub const STATE_COMMITMENT_DOMAIN_V1: &[u8] = b"ANTELOPE_STATE_COMMIT_V1";

const MUTATION_TAG_DELETE: u8 = 0;
const MUTATION_TAG_UPSERT: u8 = 1;

/// Returns `true` if `table` is a contract-scoped chainbase table whose canonical key starts
/// with the 24-byte big-endian `(code, scope, table)` triple (`TableId`, `KeyValue`, and all
/// 5 secondary index tables).
#[inline]
#[must_use]
pub const fn is_contract_table(table: ChainbaseTable) -> bool {
    matches!(
        table,
        ChainbaseTable::TableId
            | ChainbaseTable::KeyValue
            | ChainbaseTable::Index64
            | ChainbaseTable::Index128
            | ChainbaseTable::Index256
            | ChainbaseTable::IndexDouble
            | ChainbaseTable::IndexLongDouble
    )
}

#[inline]
fn mutation_table_and_key(m: &TableMutation) -> (ChainbaseTable, &[u8]) {
    match m {
        TableMutation::Upsert { table, key, .. } | TableMutation::Delete { table, key } => {
            (*table, key.as_slice())
        }
    }
}

/// Decodes `(code, scope, table)` directly from a contract-table [`TableMutation`]'s canonical
/// key bytes without any value or JSON decoding.
///
/// Returns `None` for non-contract ("system") tables or keys shorter than 24 bytes.
#[inline]
#[must_use]
pub fn decode_contract_mutation_key(mutation: &TableMutation) -> Option<(u64, u64, u64)> {
    let (table, key) = mutation_table_and_key(mutation);
    if !is_contract_table(table) {
        return None;
    }
    decode_table_key(key)
}

/// Generic Antelope state-delta filter operating directly on canonical [`TableMutation`] bytes
/// with zero value or JSON decoding.
///
/// Evaluation rules (conjunctive across configured predicates):
/// 1. If `tables` is `Some(allowed)`, `m`'s table must appear in `allowed`.
/// 2. For non-contract ("system") tables (`!is_contract_table(table)`), `m` matches iff
///    `include_system_tables` is `true`.
/// 3. For contract tables (`TableId`, `KeyValue`, `Index64`, `Index128`, `Index256`,
///    `IndexDouble`, `IndexLongDouble`):
///    - If both `contract_codes` and `contract_tables` are `None`, `m` matches.
///    - Otherwise `(code, _scope, tbl)` is decoded directly from the first 24 bytes of `m`'s
///      canonical key (`decode_table_key`); if `contract_codes` is `Some(codes)`, `code` must be
///      in `codes`; if `contract_tables` is `Some(pairs)`, `(code, tbl)` must be in `pairs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaFilter {
    /// Optional chainbase table allowlist (`None` = all tables allowed).
    pub tables: Option<Vec<ChainbaseTable>>,
    /// Optional contract `code` account allowlist (`u64` Antelope names) for contract tables.
    pub contract_codes: Option<Vec<u64>>,
    /// Optional `(code, table)` allowlist (`(u64, u64)` Antelope names) for contract tables.
    pub contract_tables: Option<Vec<(u64, u64)>>,
    /// Whether non-contract system tables are permitted through this filter.
    pub include_system_tables: bool,
}

impl Default for DeltaFilter {
    fn default() -> Self {
        Self::allow_all()
    }
}

impl DeltaFilter {
    /// Constructs a pass-through filter accepting all system and contract table mutations.
    #[must_use]
    pub const fn allow_all() -> Self {
        Self {
            tables: None,
            contract_codes: None,
            contract_tables: None,
            include_system_tables: true,
        }
    }

    /// Constructs a filter restricting mutations to the specified chainbase `tables`
    /// (retaining any system tables explicitly listed in `tables`).
    #[must_use]
    pub fn for_tables(tables: impl IntoIterator<Item = ChainbaseTable>) -> Self {
        Self {
            tables: Some(tables.into_iter().collect()),
            contract_codes: None,
            contract_tables: None,
            include_system_tables: true,
        }
    }

    /// Constructs a filter selecting only contract-table mutations owned by `codes`
    /// (`include_system_tables = false`).
    #[must_use]
    pub fn for_contract_codes(codes: impl IntoIterator<Item = u64>) -> Self {
        Self {
            tables: None,
            contract_codes: Some(codes.into_iter().collect()),
            contract_tables: None,
            include_system_tables: false,
        }
    }

    /// Constructs a filter selecting only contract-table mutations matching `(code, table)` pairs
    /// (`include_system_tables = false`).
    #[must_use]
    pub fn for_contract_tables(pairs: impl IntoIterator<Item = (u64, u64)>) -> Self {
        Self {
            tables: None,
            contract_codes: None,
            contract_tables: Some(pairs.into_iter().collect()),
            include_system_tables: false,
        }
    }

    /// Restricts this filter to mutations on `tables`.
    #[must_use]
    pub fn with_tables(mut self, tables: impl IntoIterator<Item = ChainbaseTable>) -> Self {
        self.tables = Some(tables.into_iter().collect());
        self
    }

    /// Restricts contract-table mutations to the specified contract `code` accounts.
    #[must_use]
    pub fn with_contract_codes(mut self, codes: impl IntoIterator<Item = u64>) -> Self {
        self.contract_codes = Some(codes.into_iter().collect());
        self
    }

    /// Restricts contract-table mutations to the specified `(code, table)` pairs.
    #[must_use]
    pub fn with_contract_tables(mut self, pairs: impl IntoIterator<Item = (u64, u64)>) -> Self {
        self.contract_tables = Some(pairs.into_iter().collect());
        self
    }

    /// Controls whether non-contract system tables pass through this filter.
    #[must_use]
    pub const fn with_system_tables(mut self, include: bool) -> Self {
        self.include_system_tables = include;
        self
    }

    /// Returns `true` iff this filter unconditionally matches every [`TableMutation`].
    #[inline]
    #[must_use]
    pub const fn is_pass_through(&self) -> bool {
        self.tables.is_none()
            && self.contract_codes.is_none()
            && self.contract_tables.is_none()
            && self.include_system_tables
    }

    /// Evaluates whether a single [`TableMutation`] passes this filter.
    #[must_use]
    pub fn matches_mutation(&self, m: &TableMutation) -> bool {
        let (table, key) = mutation_table_and_key(m);

        if let Some(ref allowed_tables) = self.tables
            && !allowed_tables.contains(&table)
        {
            return false;
        }

        if !is_contract_table(table) {
            return self.include_system_tables;
        }

        if self.contract_codes.is_none() && self.contract_tables.is_none() {
            return true;
        }

        let Some((code, _scope, contract_table)) = decode_table_key(key) else {
            return false;
        };

        if let Some(ref codes) = self.contract_codes
            && !codes.contains(&code)
        {
            return false;
        }

        if let Some(ref pairs) = self.contract_tables
            && !pairs.contains(&(code, contract_table))
        {
            return false;
        }

        true
    }

    /// Returns a new [`BlockWriteSet`] preserving `block_num`, `block_id`, and exact mutation
    /// ordering while retaining only mutations accepted by [`Self::matches_mutation`].
    #[must_use]
    pub fn filter_write_set(&self, ws: &BlockWriteSet) -> BlockWriteSet {
        let mutations = ws
            .mutations
            .iter()
            .filter(|m| self.matches_mutation(m))
            .cloned()
            .collect();
        BlockWriteSet {
            block_num: ws.block_num,
            block_id: ws.block_id,
            mutations,
        }
    }
}

/// Multi-subscriber [`DeltaSink`] dispatcher forwarding each committed [`BlockWriteSet`]
/// through per-subscriber [`DeltaFilter`]s in registration order.
pub struct FanoutDeltaSink {
    subscribers: Vec<(DeltaFilter, Box<dyn DeltaSink>)>,
    skip_empty: bool,
}

impl Default for FanoutDeltaSink {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for FanoutDeltaSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let filters: Vec<&DeltaFilter> = self.subscribers.iter().map(|(flt, _)| flt).collect();
        f.debug_struct("FanoutDeltaSink")
            .field("subscriber_count", &self.subscribers.len())
            .field("skip_empty", &self.skip_empty)
            .field("filters", &filters)
            .finish()
    }
}

impl FanoutDeltaSink {
    /// Creates an empty [`FanoutDeltaSink`] (`skip_empty = false` by default).
    #[must_use]
    pub fn new() -> Self {
        Self {
            subscribers: Vec::new(),
            skip_empty: false,
        }
    }

    /// Creates a [`FanoutDeltaSink`] from an explicit subscriber list (`skip_empty = false`).
    #[must_use]
    pub fn from_subscribers(subscribers: Vec<(DeltaFilter, Box<dyn DeltaSink>)>) -> Self {
        Self {
            subscribers,
            skip_empty: false,
        }
    }

    /// Configures whether subscribers are skipped when their filtered [`BlockWriteSet`] has zero
    /// mutations (builder form).
    #[must_use]
    pub const fn with_skip_empty(mut self, skip_empty: bool) -> Self {
        self.skip_empty = skip_empty;
        self
    }

    /// Updates whether empty filtered batches are skipped.
    pub fn set_skip_empty(&mut self, skip_empty: bool) {
        self.skip_empty = skip_empty;
    }

    /// Returns `true` when empty filtered batches are skipped rather than dispatched.
    #[must_use]
    pub const fn skip_empty(&self) -> bool {
        self.skip_empty
    }

    /// Registers an additional filtered subscriber (mutable form).
    pub fn add_subscriber(&mut self, filter: DeltaFilter, sink: Box<dyn DeltaSink>) {
        self.subscribers.push((filter, sink));
    }

    /// Registers an additional filtered subscriber (builder form).
    #[must_use]
    pub fn with_subscriber(mut self, filter: DeltaFilter, sink: Box<dyn DeltaSink>) -> Self {
        self.subscribers.push((filter, sink));
        self
    }

    /// Returns the number of registered subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Returns `true` if no subscribers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subscribers.is_empty()
    }
}

impl DeltaSink for FanoutDeltaSink {
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError> {
        for (filter, sink) in &mut self.subscribers {
            if filter.is_pass_through() {
                if self.skip_empty && write_set.mutations.is_empty() {
                    continue;
                }
                sink.on_block_deltas(write_set)?;
                continue;
            }
            let filtered = filter.filter_write_set(write_set);
            if self.skip_empty && filtered.mutations.is_empty() {
                continue;
            }
            sink.on_block_deltas(&filtered)?;
        }
        Ok(())
    }
}

/// Deterministic incremental SHA-256 chain state commitment hook implementing
/// [`StateCommitmentHook`].
///
/// For each finalized [`BlockWriteSet`], computes:
/// ```text
/// H_n = SHA256(
///     "ANTELOPE_STATE_COMMIT_V1"
///     || H_{n-1}                                 // 32 bytes (all-zero before first block)
///     || block_num_le                            // 4 bytes (u32 LE)
///     || block_id                                // 32 bytes
///     || mutation_count_le                       // 8 bytes (u64 LE)
///     || for each mutation:
///          tag                                   // 1 byte (0 = Delete, 1 = Upsert)
///          || table_id                           // 1 byte (StorageSlot::from_chainbase_table as u8)
///          || key_len_le || key                  // 8 bytes (u64 LE) + key bytes
///          || [Upsert only: val_len_le || val]   // 8 bytes (u64 LE) + value bytes
/// )
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RollingSha256CommitmentHook {
    latest: Option<(u32, Checksum256)>,
    blocks_committed: u64,
}

impl RollingSha256CommitmentHook {
    /// Creates a fresh rolling commitment hook starting from `H_0 = Checksum256::ZERO`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            latest: None,
            blocks_committed: 0,
        }
    }

    /// Resumes a rolling commitment hook from a previously persisted commitment checkpoint.
    #[must_use]
    pub const fn from_checkpoint(
        block_num: u32,
        commitment: Checksum256,
        blocks_committed: u64,
    ) -> Self {
        Self {
            latest: Some((block_num, commitment)),
            blocks_committed,
        }
    }

    /// Returns the most recently committed `(block_num, commitment)` pair, or `None` if no
    /// finalized block has been observed yet.
    #[must_use]
    pub const fn latest(&self) -> Option<(u32, Checksum256)> {
        self.latest
    }

    /// Returns the total number of finalized blocks committed through this hook.
    #[must_use]
    pub const fn blocks_committed(&self) -> u64 {
        self.blocks_committed
    }

    /// Pure deterministic step function computing `H_n` from `prev_commitment` (`H_{n-1}`) and
    /// `write_set`.
    #[must_use]
    pub fn compute_next(prev_commitment: Checksum256, write_set: &BlockWriteSet) -> Checksum256 {
        let mut hasher = Sha256::new();
        hasher.update(STATE_COMMITMENT_DOMAIN_V1);
        hasher.update(prev_commitment.as_bytes());
        hasher.update(write_set.block_num.to_le_bytes());
        hasher.update(write_set.block_id.as_bytes());
        hasher.update((write_set.mutations.len() as u64).to_le_bytes());

        for mutation in &write_set.mutations {
            match mutation {
                TableMutation::Upsert { table, key, value } => {
                    let table_id = StorageSlot::from_chainbase_table(*table) as u8;
                    hasher.update([MUTATION_TAG_UPSERT, table_id]);
                    hasher.update((key.len() as u64).to_le_bytes());
                    hasher.update(key.as_slice());
                    hasher.update((value.len() as u64).to_le_bytes());
                    hasher.update(value.as_slice());
                }
                TableMutation::Delete { table, key } => {
                    let table_id = StorageSlot::from_chainbase_table(*table) as u8;
                    hasher.update([MUTATION_TAG_DELETE, table_id]);
                    hasher.update((key.len() as u64).to_le_bytes());
                    hasher.update(key.as_slice());
                }
            }
        }

        let digest: [u8; 32] = hasher.finalize().into();
        Checksum256::from_bytes(digest)
    }
}

impl StateCommitmentHook for RollingSha256CommitmentHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        let prev = self.latest.map_or(Checksum256::ZERO, |(_, h)| h);
        let next = Self::compute_next(prev, write_set);
        self.latest = Some((write_set.block_num, next));
        self.blocks_committed = self.blocks_committed.saturating_add(1);
        Ok(Some(next))
    }
}
