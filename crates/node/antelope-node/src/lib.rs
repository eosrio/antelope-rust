//! Layer 5 library modules for `antelope-node` (Antelope P2P `net_plugin` client & server,
//! crash-safe block log & fork-DB store, streaming Spring v8 snapshot bootstrap, off-thread
//! HTTP/1.1 `chain_api_plugin` server, RFC 6455 SHiP v1 WebSocket server, single-writer full
//! node runtime, auxiliary HTTP RPC block client, Savanna light-client, replay CLI, and live
//! tip shadowing harness).

mod abi_codec;
pub mod account_query_index;
pub mod account_system_rows;
pub mod api_queue;
mod block_gate;
pub mod block_log;
pub mod block_log_spring;
pub mod bootstrap;
pub mod bp_peering;
pub mod cli;
pub mod config;
pub mod deep_api;
pub mod disk_guard;
pub mod durability;
pub mod exec_stack;
mod finalizer_worker;
pub mod genesis;
mod genesis_replay;
pub use genesis_replay::{
    ShipBackfillOptions, backfill_ship, backfill_ship_with_prober, backfill_ship_with_profile,
    backfill_ship_with_profile_and_progress,
};
pub mod ha_mesh;
pub mod http_api;
pub mod http_routes;
pub mod light_client;
pub mod light_stream;
pub mod light_webtransport;
pub mod logging;
pub mod manifest;
pub mod monitor;
pub mod node_runtime;
pub mod p2p;
pub mod p2p_admission;
pub mod p2p_server;
pub mod page_cache;
pub mod pq_tls;
pub mod priority_lane;
pub mod producer;
pub mod profile_registry;
pub mod progress;
pub mod read_view;
pub mod repack;
mod repack_resume;
pub mod replay;
pub mod reversible_wal;
pub mod rpc;
pub mod segment_catalog;
pub mod shadow;
pub mod ship_diff;
pub mod ship_initial_state;
pub mod ship_registry;
pub mod ship_server;
pub mod ship_store;
pub mod ship_store_spring;
pub mod ship_traces;
pub mod snapshot_import_marker;
mod snapshot_staging;
pub mod store_identity;
pub mod tail_recovery;
pub mod topology;
pub mod trx_retry;
pub mod trx_time_limits;
mod vote_processor;
pub mod wormwire;
pub mod zstd_segment;

pub use antelope_chain::{
    ActionAdmissionContext, ActionAdmissionError, ActionAdmissionHook, ActionAdmissionRefusal,
    ActionAdmissionRegistry, ActionAdmissionRegistryError, ActionEntryKind,
    ActionReceiptExtensionContext, ActionReceiptExtensionError, ActionReceiptExtensionHook,
    CORE_NATIVE_ACTIONS, CoreNativeAction, CoreNativeActionSpec, CoreNativeAuthRule,
    DeclaredNativeActionOverride, MAX_SHIP_ROW_BYTES, ModuleShipEncodeError, ModuleShipRowEncoder,
    ModuleShipTable, ModuleTableReadView, NativeActionContext, NativeActionHandler,
    NativeActionOutput, NativeActionOverride, NativeActionRegistry, NativeActionRegistryBuilder,
    NativeActionRegistryError, NativeActionState, ProfileActionHooks, ProfileNativeActionOverrides,
    ProfileShipTables, ShipAbiField, ShipAbiStruct, ShipRegistryError, ShipSlotDiff,
    ShipTableRegistry,
};
pub use antelope_state::{
    CORE_IDENTITY_META_KEYS, CORE_SNAPSHOT_META_KEY_PREFIXES, CORE_SNAPSHOT_META_KEYS,
    CoreSectionDescriptor, MODULE_META_KEY_PREFIX, ModuleMetaKey, ModuleSectionOutput,
    ModuleSectionReadFn, ModuleSectionWriteFn, ModuleSlotEntry, ModuleSnapshotError,
    ModuleSnapshotSection, ModuleSnapshotSectionInput, ModuleSnapshotTableReader,
    ModuleSnapshotTableWriter, ModuleTableCachePolicy, ModuleTableDeclaration,
    ProfileSnapshotSchema, ProfileStorageOptions, ProfileStorageSchema, ResolvedSlot,
    SNAPSHOT_HEADER_SECTION, SPRING_CORE_SECTIONS, SlotMap, SlotMapError, SlotResolveError,
    SnapshotRegistryError, SnapshotSectionRegistry, normalize_section_name,
    validate_meta_key_suffix,
};
pub use cli::{Cli, Commands, run, run_with_registry};
pub use profile_registry::{
    NodeProfileConfigView, ProfileModule, ProfileModuleDescriptor, ProfileRegistry,
    ProfileRegistryError, ProfileValidationError, ResolvedProfile, SPRING_MODULE_DESCRIPTOR,
    log_native_action_overrides, reject_unclaimed_extension_keys,
};
pub use ship_registry::ShipRegistry;
