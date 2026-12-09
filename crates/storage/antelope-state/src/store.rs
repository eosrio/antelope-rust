//! Frozen core storage traits: `StateStore`, `UndoSession`, `ReversibleLimits`,
//! `DeltaSink`, and Q4's `StateCommitmentHook`.

use std::path::PathBuf;

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keys::SecondaryKeyError;
use crate::tables::ChainbaseTable;

/// Error returned by storage, undo-session, table, snapshot, or commitment operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    /// Attempted to undo or squash when no undo session is open.
    #[error("no active undo session")]
    NoActiveUndoSession,
    /// Reversible overlay exceeded configured memory and WAL bounds.
    #[error("reversible state limit exceeded: {detail}")]
    ReversibleLimitExceeded {
        /// Diagnostic limit detail.
        detail: String,
    },
    /// Key or object lookup failed.
    #[error("object not found in table {table:?}")]
    NotFound {
        /// Table queried.
        table: ChainbaseTable,
    },
    /// Backend persistence or I/O failure.
    #[error("storage backend error: {0}")]
    Backend(String),
    /// Attempted to insert a duplicate primary key into a contract or chainbase table.
    #[error("duplicate key in table {table:?}")]
    DuplicateKey {
        /// Target table.
        table: ChainbaseTable,
    },
    /// Contract attempted to mutate a table belonging to another code account.
    #[error("db access violation: table code {table_code} != receiver {receiver}")]
    TableAccessViolation {
        /// Owner code account of the table.
        table_code: u64,
        /// Executing contract receiver account.
        receiver: u64,
    },
    /// Attempted to store a new contract row with empty (`0`) payer.
    #[error("must specify a valid account to pay for new record")]
    InvalidPayer,
    /// Invalid, out-of-range, end, or deleted contract table iterator.
    #[error("invalid table iterator: {0}")]
    InvalidIterator(String),
    /// Invalid secondary index key (e.g., NaN float64 or float128).
    #[error(transparent)]
    SecondaryKey(#[from] SecondaryKeyError),
    /// Portable snapshot load/export validation or framing error.
    #[error("snapshot error: {0}")]
    Snapshot(String),
    /// Invalid state machine operation (e.g. committing with open undo sessions or decoding corrupt bytes).
    #[error("invalid state operation: {0}")]
    InvalidOperation(String),
}

/// Identifies the 3 consensus undo nesting levels in Spring:
/// 1. Block-level (`controller.cpp:840,3245`)
/// 2. Scheduled-transaction outer session (`controller.cpp:2820-2822`)
/// 3. Per-transaction / inline-action rollback session (`transaction_context.cpp:72-74`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UndoLevel {
    /// Outer block undo session (reverted on `abort_block` or fork switch).
    Block,
    /// Outer scheduled-tx session (preserves GTO deletion & RAM refund on soft/hard fail).
    ScheduledTx,
    /// Inner per-transaction session (reverted on failed tx/inline action or retry).
    Transaction,
}

/// Default in-memory reversible block capacity before WAL spillover, matching Spring's
/// `config::default_max_reversible_blocks = 3600` (30 minutes at 0.5 s blocks, PRR-052).
pub const DEFAULT_MAX_REVERSIBLE_BLOCKS: u32 = 3_600;

/// Default resident RAM ceiling for unfinalized reversible state before WAL spillover (2 GiB, PRR-052).
pub const DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Bounded-RAM reversible state configuration preventing fleet-wide OOM during
/// prolonged Savanna finality stalls.
///
/// Spring's `default_max_reversible_blocks = 3600` only pauses block production,
/// not block ingestion; setting `max_in_memory_blocks = 0` and `max_resident_bytes = 0`
/// disables local rejection caps for validation nodes, while configuring `wal_spill_dir`
/// spills older reversible blocks to a checksummed disk WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReversibleLimits {
    /// Maximum resident memory in bytes for the in-memory reversible overlay before
    /// spilling older reversible blocks to disk WAL (`0` = unlimited).
    pub max_resident_bytes: u64,
    /// Maximum number of reversible blocks kept hot in RAM before WAL spillover (`0` = unlimited).
    pub max_in_memory_blocks: u32,
    /// Optional disk directory for reversible WAL spillover (configured via CLI/env).
    pub wal_spill_dir: Option<PathBuf>,
    /// Enforce structurally shared `O(N)` `finality_core.refs` representation.
    pub shared_finality_refs: bool,
}

impl ReversibleLimits {
    /// Attaches a disk directory for reversible WAL spillover (`PRR-052`).
    #[must_use]
    pub fn with_wal_spill_dir(mut self, dir: PathBuf) -> Self {
        self.wal_spill_dir = Some(dir);
        self
    }

    /// Returns a validation-only configuration that never rejects consensus-valid blocks
    /// due to local reversible block/RAM caps (`PRR-052`).
    ///
    /// When `wal_spill_dir` is `Some`, hot rollback blocks still spill to disk WAL once
    /// `DEFAULT_MAX_REVERSIBLE_BLOCKS` (3,600) is reached, while `max_resident_bytes = 0`
    /// disables the `4x` live-overlay hard error so prolonged finality stalls never halt
    /// block validation.
    #[must_use]
    pub fn unlimited_validation(wal_spill_dir: Option<PathBuf>) -> Self {
        let max_in_memory_blocks = if wal_spill_dir.is_some() {
            DEFAULT_MAX_REVERSIBLE_BLOCKS
        } else {
            0
        };
        Self {
            max_resident_bytes: 0,
            max_in_memory_blocks,
            wal_spill_dir,
            shared_finality_refs: true,
        }
    }
}

impl Default for ReversibleLimits {
    fn default() -> Self {
        Self {
            max_resident_bytes: DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES,
            max_in_memory_blocks: DEFAULT_MAX_REVERSIBLE_BLOCKS,
            wal_spill_dir: None,
            shared_finality_refs: true,
        }
    }
}

/// Single deterministic state mutation recorded for delta emission or Q4 state commitment hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableMutation {
    /// Row inserted or updated in `table`.
    Upsert {
        /// Target chainbase table.
        table: ChainbaseTable,
        /// Canonical primary/domain key bytes.
        key: Vec<u8>,
        /// Canonical serialized row bytes.
        value: Vec<u8>,
    },
    /// Row deleted from `table`.
    Delete {
        /// Target chainbase table.
        table: ChainbaseTable,
        /// Canonical primary/domain key bytes.
        key: Vec<u8>,
    },
}

/// Deterministic batch of mutations produced by committing a block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlockWriteSet {
    /// Block number producing this write set.
    pub block_num: u32,
    /// Block ID of the committed block.
    pub block_id: Checksum256,
    /// Ordered mutations applied by the block.
    pub mutations: Vec<TableMutation>,
}

/// Sink receiving per-block state deltas (used by SHiP output and Layer 4 replay oracle).
pub trait DeltaSink: Send {
    /// Emits a committed block's write set.
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError>;
}

/// Post-commit hook enabling optional out-of-band / future FIP-standardized
/// authenticated state commitments (Q4) without penalizing 200ms/500ms block execution.
pub trait StateCommitmentHook: Send {
    /// Observes a finalized block write set and optionally returns a state commitment digest.
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError>;
}

/// Zero-overhead default Q4 hook (no inline Merkle/Verkle state trie in v1).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCommitmentHook;

impl StateCommitmentHook for NoopCommitmentHook {
    fn on_irreversible_write_set(
        &mut self,
        _write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        Ok(None)
    }
}

/// Nested rollback handle mirroring Spring `chainbase::database::session` (`undo_index.hpp`).
pub trait UndoSession {
    /// Returns the undo nesting level represented by this session.
    fn level(&self) -> UndoLevel;

    /// Returns the current nesting depth (`1` for outer block session, `3` for tx inside scheduled).
    fn depth(&self) -> usize;

    /// Merges this session's changes into its parent undo session (or base state at depth 1).
    fn squash(self) -> Result<(), StateError>;

    /// Discards all inserts, updates, deletes, and `_next_id` advances from this session.
    fn undo(self) -> Result<(), StateError>;
}

/// Key-value byte pair returned by ordered range queries (`lower_bound`).
pub type KeyValuePair = (Vec<u8>, Vec<u8>);

/// Core frozen state-store trait separating consensus execution from concrete
/// reversible overlay + persistent finalized backends (MDBX / `redb` / in-memory).
pub trait StateStore {
    /// Concrete nested undo-session handle type.
    type Session<'a>: UndoSession
    where
        Self: 'a;

    /// Opens a nested undo session at `level`.
    fn begin_undo_session(&mut self, level: UndoLevel) -> Result<Self::Session<'_>, StateError>;

    /// Returns the active reversible overlay limits.
    fn reversible_limits(&self) -> &ReversibleLimits;

    /// Reads a row by `(table, key)`.
    fn get(&self, table: ChainbaseTable, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;

    /// Inserts or updates a row in the active reversible session.
    fn put(&mut self, table: ChainbaseTable, key: &[u8], value: &[u8]) -> Result<(), StateError>;

    /// Removes a row from the active reversible session.
    fn delete(&mut self, table: ChainbaseTable, key: &[u8]) -> Result<bool, StateError>;

    /// Returns the first `(key, value)` pair with `key >= target` in `table`.
    fn lower_bound(
        &self,
        table: ChainbaseTable,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError>;

    /// Persists finalized blocks through `lib_block_num` into the finalized store and
    /// discards now-irreversible undo history.
    fn commit_irreversible(&mut self, lib_block_num: u32) -> Result<(), StateError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_commitment_hook_and_default_limits() {
        let mut hook = NoopCommitmentHook;
        let ws = BlockWriteSet::default();
        assert_eq!(hook.on_irreversible_write_set(&ws), Ok(None));

        let limits = ReversibleLimits::default();
        assert!(limits.shared_finality_refs);
        assert!(limits.max_resident_bytes > 0);
        assert!(limits.wal_spill_dir.is_none());
    }
}
