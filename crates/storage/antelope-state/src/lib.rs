//! Chainbase-compatible 25-table Antelope state store, 3-level nested RAII undo sessions,
//! bounded-RAM reversible overlay with WAL spillover, exact Spring RAM billing, secondary
//! key ordering (`u64`, `u128`, `Key256`, `Float64Key`, `Float128Key`), embedded `redb 5.0`
//! and in-memory backends, and streaming Spring v8 portable snapshot load & export.

pub mod backend;
pub(crate) mod bulk_sort;
pub mod deep_pipeline;
pub mod iterators;
pub mod keys;
pub mod kv;
pub mod mdbx_backend;
pub mod ram;
pub mod reversible;
pub mod snapshot_io;
pub mod state;
pub mod store;
pub mod tables;

/// Typed Spring v8 chainbase row structs (re-exported from `hyperion-snapshot` so downstream
/// crates such as `antelope-chain` and `antelope-host` consume one unified state schema).
pub mod types {
    pub use hyperion_snapshot::types::{
        AccountMetadataRow, AccountRamCorrectionRow, AccountRow, ActivatedProtocolFeature,
        Authority, BlockHeader, BlockHeaderStateLegacyV3, BlockRef, BlockSigningAuthority,
        BlockStateDataV8, BlockStateV8, BlockSummaryRow, ChainConfig, ChainSnapshotHeader, CodeRow,
        DynamicGlobalPropertyRow, ElasticLimitParameters, Extension, FinalityCore,
        FinalizerAuthority, FinalizerPolicy, GeneratedTransactionRow, GlobalPropertyRow,
        IncrementalMerkleTree, Index64Row, Index128Row, Index256Row, IndexDoubleRow,
        IndexLongDoubleRow, KeyValueRow, KeyWeight, PermissionLevel, PermissionLevelWeight,
        PermissionLinkRow, PermissionRow, PermissionUsageRow, ProducerAuthority,
        ProducerAuthoritySchedule, ProducerKey, ProducerSchedule, ProposerPolicy, ProtocolStateRow,
        PublicKey, QcLink, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, Signature, TableIdRow, TransactionRow,
        UsageAccumulator, ValidState, WaitWeight, WasmConfig,
    };
}

pub use backend::{
    BulkLoadWriter, DurabilityMode, FinalizedBackend, MemBackend, MvccScanPage, MvccWatermark,
    RedbBackend, SlotVisitor, StorageWriteOp, get_finalized_account_abi,
    scan_contract_kv_at_watermark, scan_contract_kv_at_watermark_bounded,
};
pub use deep_pipeline::{
    DeltaFilter, FanoutDeltaSink, RollingSha256CommitmentHook, STATE_COMMITMENT_DOMAIN_V1,
    decode_contract_mutation_key, is_contract_table,
};
pub use iterators::{
    ActionDbContext, ActionIteratorCaches, EndIteratorTarget, SecondaryBoundResult,
    TableIteratorCache,
};
pub use keys::{
    Float64Key, Float128Key, INLINE_KEY_MAX_LEN, Key256, SINGLETON_KEY, SecondaryKeyError,
    StackKey, decode_primary_row_key, decode_table_key, decode_u64_key, encode_block_summary_key,
    encode_code_key, encode_gen_tx_sender_key, encode_idx_double_secondary_key,
    encode_idx_double_secondary_key_with_prefix, encode_idx_long_double_secondary_key,
    encode_idx_long_double_secondary_key_with_prefix, encode_idx64_secondary_key,
    encode_idx64_secondary_key_with_prefix, encode_idx128_secondary_key,
    encode_idx128_secondary_key_with_prefix, encode_idx256_secondary_key,
    encode_idx256_secondary_key_with_prefix, encode_permission_key, encode_permission_link_key,
    encode_primary_row_key, encode_primary_row_key_with_prefix, encode_table_key,
    encode_tid_idx_double_key, encode_tid_idx_long_double_key, encode_tid_idx64_key,
    encode_tid_idx128_key, encode_tid_idx256_key, encode_tid_primary_key, encode_tx_expiration_key,
    encode_u64_key,
};
pub use kv::{
    KV_DEFAULT_MAX_ITERATORS, KV_DEFAULT_MAX_KEY_SIZE, KV_DEFAULT_MAX_SECONDARY_KEY_SIZE,
    KV_DEFAULT_MAX_VALUE_SIZE, KV_HANDLE_RESERVED_MASK, KV_HANDLE_SLOT_INDEX_MASK,
    KV_HARD_MAX_ITERATORS, KV_HARD_MAX_KEY_SIZE, KV_HARD_MAX_SECONDARY_KEY_SIZE,
    KV_HARD_MAX_VALUE_SIZE, KV_MAX_TABLE_ID, KV_SECONDARY_HANDLE_TAG, KvEraseResult, KvError,
    KvIteratorContext, KvIteratorStatus, KvLimits, KvReadSliceResult, KvSetResult,
    WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES, WireKvIndexRow, WireKvRow, byte_successor,
    checked_table_id, decode_wire_kv_index_key, decode_wire_kv_key, decode_wire_kv_value,
    encode_wire_kv_index_key, encode_wire_kv_index_sec_prefix, encode_wire_kv_key,
    encode_wire_kv_value,
};
pub use mdbx_backend::{MdbxBackend, MdbxOptions, MdbxRoPoolStats, WIRE_MDBX_PAGE_SIZE_BYTES};
pub use ram::{
    BILLABLE_ALIGNMENT, BILLABLE_SIZE_GENERATED_TRANSACTION, BILLABLE_SIZE_INDEX_DOUBLE,
    BILLABLE_SIZE_INDEX_LONG_DOUBLE, BILLABLE_SIZE_INDEX64, BILLABLE_SIZE_INDEX128,
    BILLABLE_SIZE_INDEX256, BILLABLE_SIZE_KEY_VALUE, BILLABLE_SIZE_KEY_WEIGHT,
    BILLABLE_SIZE_PERMISSION, BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT, BILLABLE_SIZE_PERMISSION_LINK,
    BILLABLE_SIZE_SHARED_AUTHORITY, BILLABLE_SIZE_TABLE_ID, BILLABLE_SIZE_WAIT_WEIGHT,
    BILLABLE_SIZE_WIRE_KV_INDEX_OBJECT, BILLABLE_SIZE_WIRE_KV_OBJECT,
    FIXED_OVERHEAD_SHARED_VECTOR_RAM_BYTES, OVERHEAD_PER_ACCOUNT_RAM_BYTES,
    OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES, RamDelta, RamDeltaList, SETCODE_RAM_BYTES_MULTIPLIER,
    SecondaryIndexKind, align_billable_size, authority_billable_size, generated_trx_billable_size,
    kv_remove_deltas, kv_store_deltas, kv_update_deltas, newaccount_ram_delta,
    permission_billable_size, public_key_pack_size, secondary_remove_deltas,
    secondary_store_deltas, secondary_update_deltas, setabi_ram_delta, setcode_ram_delta,
    shared_public_key_billable_size, wire_kv_index_object_ram, wire_kv_object_ram,
};
pub use reversible::{
    BlockReverseOp, OverlayEntry, ReversibleBlock, ReversibleOverlay, SpilloverStats,
};
pub use snapshot_io::{
    DEFAULT_SNAPSHOT_SORT_MEMORY_BYTES, SnapshotExportSummary, SnapshotInput, SnapshotLoadOptions,
    SnapshotLoadSummary, decode_ultra_global_property_row, encode_ultra_global_property_row,
};
pub use state::{
    BlockSession, ChainState, ContractKvRecord, FinalizedCheckpoint, FinalizedCheckpointV2,
    KvProbeResult, KvScanMatch, META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY,
    META_PROTOCOL_PROFILE_KEY, META_SNAPSHOT_LOADING_KEY, META_ULTRA_TX_RANKING_ALGORITHM_KEY,
    META_ULTRA_VETO_ENABLED_KEY, META_WIRE_KV_LIMITS_KEY, OrderedTableDiff, SecondaryIndexRecord,
    StackRamDeltas, StateUndoSession,
};
pub use store::{
    BlockWriteSet, DEFAULT_MAX_REVERSIBLE_BLOCKS, DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES, DeltaSink,
    KeyValuePair, NoopCommitmentHook, ReversibleLimits, StateCommitmentHook, StateError,
    StateStore, TableMutation, UndoLevel, UndoSession,
};
pub use tables::{ChainbaseTable, IndexSet, NUM_STORAGE_SLOTS, ShipCoverage, StorageSlot};
