//! Chainbase-compatible 25-table Antelope state store, 3-level nested RAII undo sessions,
//! bounded-RAM reversible overlay with WAL spillover, exact Spring RAM billing, secondary
//! key ordering (`u64`, `u128`, `Key256`, `Float64Key`, `Float128Key`), embedded `redb 5.0`
//! and in-memory backends, and streaming Spring v8 portable snapshot load & export.

pub mod backend;
pub(crate) mod bulk_sort;
pub mod deep_pipeline;
pub mod iterators;
pub mod keys;
pub mod l1_cache;
pub mod mdbx_backend;
pub mod ram;
pub mod reversible;
pub mod slot_map;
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

pub use antelope_primitives::{
    MAX_PERSISTED_IDENTITY_ENCODED_BYTES, MAX_PERSISTED_IDENTITY_STRING_LEN,
    PERSISTED_IDENTITY_FORMAT_VERSION, PERSISTED_IDENTITY_MAGIC, PROFILE_INTERFACE_VERSION,
    PersistedIdentity, PersistedIdentityError, SPRING_MODULE_NAME, SPRING_MODULE_VERSION,
    SPRING_PROFILE_ID, SPRING_STORAGE_SCHEMA_VERSION,
};
pub use backend::{
    BulkLoadWriter, DurabilityMode, FinalizedBackend, IDENTITY_META_KEY, IDENTITY_META_TABLE_NAME,
    MemBackend, MvccScanPage, MvccWatermark, RESERVED_WIRE_KV_LIMITS_META_KEY,
    RESERVED_WIRE_SLOT_TABLE_NAMES, RedbBackend, SlotVisitor, StorageWriteOp,
    get_finalized_account_abi, scan_contract_kv_at_watermark,
    scan_contract_kv_at_watermark_bounded,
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
pub use l1_cache::{
    CACHEABLE_SLOTS, CachedFinalizedBackend, DEFAULT_L1_MAX_ENTRY_BYTES, DEFAULT_L1_NEGATIVE_PCT,
    L1_NUM_SHARDS, L1_WARM_CONTRACTS_CAP, L1_WARM_SKETCH_SAMPLE_STRIDE, L1CacheConfig,
    L1CacheStats, L1CacheStatsHandle, MAX_L1_NEGATIVE_PCT, NUM_CACHEABLE_SLOTS,
    ReaderFinalizedHandle, WarmContractEntry, WriterFinalizedHandle, cacheable_slot_index,
    is_resolved_slot_cacheable, is_slot_cacheable,
};
pub use mdbx_backend::{
    DEFAULT_MDBX_MAX_TABLES, MIN_MDBX_MAX_TABLES, MdbxBackend, MdbxGeometry, MdbxOptions,
    MdbxRoPoolStats, release_allocator_arenas,
};
pub use ram::{
    BILLABLE_ALIGNMENT, BILLABLE_SIZE_GENERATED_TRANSACTION, BILLABLE_SIZE_INDEX_DOUBLE,
    BILLABLE_SIZE_INDEX_LONG_DOUBLE, BILLABLE_SIZE_INDEX64, BILLABLE_SIZE_INDEX128,
    BILLABLE_SIZE_INDEX256, BILLABLE_SIZE_KEY_VALUE, BILLABLE_SIZE_KEY_WEIGHT,
    BILLABLE_SIZE_PERMISSION, BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT, BILLABLE_SIZE_PERMISSION_LINK,
    BILLABLE_SIZE_SHARED_AUTHORITY, BILLABLE_SIZE_TABLE_ID, BILLABLE_SIZE_WAIT_WEIGHT,
    FIXED_OVERHEAD_SHARED_VECTOR_RAM_BYTES, OVERHEAD_PER_ACCOUNT_RAM_BYTES,
    OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES, RamDelta, RamDeltaList, SETCODE_RAM_BYTES_MULTIPLIER,
    SecondaryIndexKind, align_billable_size, authority_billable_size, generated_trx_billable_size,
    kv_remove_deltas, kv_store_deltas, kv_update_deltas, newaccount_ram_delta,
    permission_billable_size, public_key_pack_size, secondary_remove_deltas,
    secondary_store_deltas, secondary_update_deltas, setabi_ram_delta, setcode_ram_delta,
    shared_public_key_billable_size,
};
pub use reversible::{
    BlockReverseOp, OverlayEntry, ReversibleBlock, ReversibleOverlay, SpilloverStats,
    decode_wal_frame_with_slot_map, encode_wal_frame,
};
pub use slot_map::{
    CORE_MDBX_TABLE_OVERHEAD, CORE_SLOT_ID_LIMIT, FIRST_MODULE_SLOT_ID, MAX_MDBX_PAGE_SIZE_BYTES,
    MAX_MODULE_SLOTS, MAX_MODULE_TABLE_NAME_LEN, MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES,
    MIN_CORE_MDBX_MAX_TABLES, MIN_MDBX_PAGE_SIZE_BYTES, ModuleSlotEntry, ModuleTableCachePolicy,
    ModuleTableDeclaration, PERSISTED_SLOT_MAP_FORMAT_VERSION, PERSISTED_SLOT_MAP_MAGIC,
    ProfileStorageOptions, ProfileStorageSchema, RETIRED_SLOT_IDS, ResolvedSlot, SLOT_MAP_META_KEY,
    SlotMap, SlotMapError, SlotResolveError, is_retired_slot_id, validate_module_table_name,
};
pub use snapshot_io::{
    CORE_IDENTITY_META_KEYS, CORE_SNAPSHOT_META_KEY_PREFIXES, CORE_SNAPSHOT_META_KEYS,
    CoreSectionDescriptor, DEFAULT_SNAPSHOT_SORT_MEMORY_BYTES, MAX_MODULE_META_KEY_SUFFIX_LEN,
    MAX_MODULE_META_KEYS, MAX_MODULE_ROW_KEY_LEN, MAX_MODULE_ROW_VALUE_LEN,
    MAX_MODULE_SECTION_PAYLOAD_BYTES, MAX_MODULE_SNAPSHOT_SECTIONS, MAX_SNAPSHOT_SECTION_NAME_LEN,
    MODULE_META_KEY_PREFIX, MODULE_ROW_BUDGET_OVERHEAD_BYTES, MODULE_TABLE_ROW_META_PREFIX,
    ModuleMetaKey, ModuleSectionOutput, ModuleSectionReadFn, ModuleSectionWriteFn,
    ModuleSnapshotError, ModuleSnapshotSection, ModuleSnapshotSectionInput,
    ModuleSnapshotTableReader, ModuleSnapshotTableWriter, ProfileSnapshotSchema,
    SNAPSHOT_HEADER_SECTION, SPRING_CORE_SECTIONS, SnapshotExportSummary, SnapshotInput,
    SnapshotLoadOptions, SnapshotLoadSummary, SnapshotRegistryError, SnapshotSectionRegistry,
    decode_legacy_sort_tagged_key, normalize_section_name, validate_meta_key_suffix,
};
pub use state::{
    BlockSession, ChainState, ContractKvRecord, FinalizedCheckpoint, FinalizedCheckpointV2,
    IdentityAndSlotMapCheckOutcome, IdentityAndSlotMapOutcome, IdentityCheckOutcome,
    IdentityVerificationOutcome, KvProbeResult, KvScanMatch, META_CHECKPOINT_KEY,
    META_CHECKPOINT_V2_KEY, META_SNAPSHOT_LOADING_KEY, OrderedModuleSlotDiff, OrderedTableDiff,
    SecondaryIndexRecord, StackRamDeltas, StateUndoSession,
};
pub use store::{
    BlockWriteSet, DEFAULT_MAX_REVERSIBLE_BLOCKS, DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES, DeltaSink,
    KeyValuePair, NoopCommitmentHook, ReversibleLimits, StateCommitmentHook, StateError,
    StateStore, TableMutation, UndoLevel, UndoSession,
};
pub use tables::{ChainbaseTable, IndexSet, NUM_STORAGE_SLOTS, ShipCoverage, StorageSlot};
