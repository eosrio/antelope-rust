//! Antelope chain controller trait, Spring's 23 builtin protocol features, and
//! Savanna-aware block application outcomes.
//!
//! Layer 4 crate sitting above Layer 1 (`antelope-primitives`, `antelope-crypto`),
//! Layer 2 (`antelope-state`, `antelope-snapshot`), and Layer 4 peer (`antelope-finality`).

pub mod access_log;
pub mod action_admission;
pub mod authority;
pub mod controller;
pub mod deep_hooks;
pub mod exec;
pub mod features;
pub mod filter_lists;
pub mod host_adapter;
pub mod legacy_dpos;
pub mod native;
pub mod prerecover;
pub mod priority_lane;
pub mod query;
pub mod ship;
pub mod ship_registry;
pub mod state_adapter;
pub mod subjective_billing;
pub mod trx;

pub use access_log::{TxAccessCollector, TxAccessRecord, transaction_status_str};
pub use action_admission::{
    ActionAdmissionContext, ActionAdmissionError, ActionAdmissionHook, ActionAdmissionRefusal,
    ActionAdmissionRegistry, ActionAdmissionRegistryError, ActionEntryKind,
    ActionReceiptExtensionContext, ActionReceiptExtensionError, ActionReceiptExtensionHook,
    ModuleTableReadView, ModuleTableRowVisitor, ProfileActionHooks, ScopedModuleTableView,
};
pub use antelope_wasm_wasmtime::{CodeCacheBinding, CodeCacheBindingError};
pub use authority::{
    AuthCheckConfig, Authority, AuthorityChecker, DeferredTxLookupRecord, EOSIO_ACCOUNT,
    MAX_PQ_SIG_VERIFICATIONS_PER_TX, PermissionLevelWeight, PermissionLookup, PermissionRecord,
    SystemAccounts, WaitWeight, check_actions_authorization, check_actions_authorization_dry_run,
    check_actions_authorization_dry_run_for_system, check_actions_authorization_for_host,
    check_actions_authorization_for_host_for_system, check_actions_authorization_for_system,
    check_permission_authorization, collect_candidate_pq_keys, format_invalid_permission_error,
    format_unsatisfied_authorization_error, lookup_linked_permission, lookup_minimum_permission,
    lookup_minimum_permission_for_system, permission_satisfies, pq_key_hint,
    recover_transaction_keys, recover_transaction_keys_for_spec, resolve_transaction_keys_for_spec,
    validate_authority_key_types_for_spec, well_known_name,
};
pub use controller::{
    ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE, BlockApplyOutcome, ChainController, ChainError,
    HeadState,
};
pub use deep_hooks::{
    DeepActionEvent, DeepBlockEvent, DeepEventSink, action_trace_to_deep_event,
    extract_block_deep_actions, extract_deep_actions,
};
pub use exec::{
    BlockExecutionProfile, BlockExhaustedThresholds, BlockExhaustedThresholdsError,
    DEFAULT_EXECUTION_THREAD_STACK_BYTES, DEFAULT_READ_ONLY_TRX_TIME_US,
    DEFAULT_SPECULATIVE_TRX_TIME_US, DetailedBlockOutcome, ExecutionTier,
    MAX_NATIVE_WASM_STACK_BYTES, ProduceBlockRequest, ProducedBlockOutcome,
    RejectedMempoolTransaction, SavannaChainController, SpeculativeExecError,
    SpeculativePendingBlockState, SpeculativeTrxOptions, SpeculativeTrxPolicy, WasmCacheStats,
    current_thread_stack_remaining_bytes, required_execution_thread_stack_bytes,
    verify_block_body_integrity,
};
pub use features::{
    ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE, ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX,
    ALCOR_MLDSA_VERIFY_FEATURE_ID, CustomFeaturePolicy, FeatureActivationEffect,
    FeatureActivationState, FeatureError, FeatureOwner, FeatureRecognitionStatus,
    FeatureRegistryError, FeatureSet, MAX_PROFILE_PROTOCOL_FEATURES,
    MODERN_CRYPTO_V2_CUSTOM_FEATURE, ProtocolFeature, ProtocolFeatureRegistration,
    ProtocolFeatureRegistry, ProtocolFeatureRegistryBuilder, RESERVED_PRIVATE_FORK_FEATURE_ID,
    RegisteredFeature, RuleFlagToken, RuleFlags, alcor_mldsa_verify_feature_digest,
};
pub use filter_lists::{
    DEFAULT_GREYLIST_LIMIT, FilterListError, FilterListViolation, MAX_GREYLIST_LIMIT,
    MIN_GREYLIST_LIMIT, ResourceGreylist, TransactionFilterLists, WhitelistBlacklistUpdate,
    parse_action_blacklist_entry, parse_filter_name, parse_filter_public_key,
    validate_greylist_limit,
};
pub use host_adapter::{
    ApplyActionParams, ApplyHostBackend, ApplyHostOutputs, FrameOutcome, FrameOutputs,
    MAX_FINALIZER_DESCRIPTION_SIZE, MAX_FINALIZERS, ScheduledHostEvent,
    state_wasm_config_to_frontend,
};
pub use native::{
    CORE_NATIVE_ACTIONS, CoreNativeAction, CoreNativeActionSpec, CoreNativeAuthRule,
    DeclaredNativeActionOverride, MAX_NATIVE_OVERRIDE_RAM_DELTAS, NATIVE_ACTION_CANCELDELAY,
    NATIVE_ACTION_DELETEAUTH, NATIVE_ACTION_LINKAUTH, NATIVE_ACTION_NEWACCOUNT,
    NATIVE_ACTION_SETABI, NATIVE_ACTION_SETCODE, NATIVE_ACTION_UNLINKAUTH,
    NATIVE_ACTION_UPDATEAUTH, NativeActionContext, NativeActionCtx, NativeActionHandler,
    NativeActionOutput, NativeActionOverride, NativeActionRegistry, NativeActionRegistryBuilder,
    NativeActionRegistryError, NativeActionState, NativeDispatchOutcome,
    ProfileNativeActionOverrides, WasmValidatorFn, dispatch_native_action,
    dispatch_native_action_for_spec, dispatch_native_action_with_registry, validate_authority,
};
pub use prerecover::{
    DEFAULT_MAX_PRE_RECOVERY_WORKERS, MAX_PRE_RECOVERY_WORKERS, PreRecoveredBlock, PreRecoveredTx,
    PreRecoveryPool, packed_transaction_sha256, speculative_advance_header_state,
};
pub use priority_lane::{
    MAX_PRIORITY_LANE_SHARE_PCT, MIN_PRIORITY_LANE_TRX_CPU_US, PriorityLane, PriorityLaneLimits,
    PriorityLaneLimitsError, PriorityLaneOutcome,
};
pub use query::{
    AccountPermissionInfo, AccountQueryInfo, AccountResourceLimit, AccountsByAuthorizersCursor,
    AccountsByAuthorizersRequest, AccountsByAuthorizersResult, Asset, AuthorizedAccountEntry,
    AuthorizerAccountFilter, AuthorizerKind, ChainInfoSnapshot, CurrencyBalanceBudgetedResult,
    CurrencyStats, CurrencyStatsBudgetedResult, DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    DEFAULT_TABLE_ROWS_LIMIT, FixedSizeRows, MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    MAX_PRODUCERS_LIMIT, MAX_TABLE_ROWS_LIMIT, ProducersQueryRequest, ProducersQueryResult,
    QueryBudget, RawCodeAndAbi, RawTableRow, TableBoundKey, TableIndexKind, TableRowsRawResult,
    TableRowsRequest, format_spring_f64, get_abi_bytes, get_account_any_linked_actions,
    get_account_eosio_any_linked_actions, get_account_info, get_accounts_by_authorizers,
    get_accounts_by_authorizers_budgeted, get_code_hash, get_currency_balance,
    get_currency_balance_budgeted, get_currency_stats, get_currency_stats_budgeted,
    get_producers_raw, get_producers_raw_budgeted, get_producers_raw_budgeted_for_system,
    get_raw_code_and_abi, get_required_keys, get_required_keys_for_system, get_table_rows_raw,
    get_table_rows_raw_budgeted, parse_index_position, symbol_code_to_u64,
};
pub use ship::{
    BlockFinalityData, CoreShipTable, SHIP_TABLE_ORDER, SPRING_SHIP_CORE_TABLE_COUNT,
    SPRING_SHIP_OMITTED_TABLES, ShipBlockDeltas, ShipFullStateSummary, ShipRowDelta,
    ShipTableDelta, ShipTraceExtras, UncommittedTableDiff, build_ship_block_deltas,
    build_ship_block_deltas_ordered, core_ship_table_for, encode_ship_row_bytes,
    write_ship_full_state_deltas,
};
pub use ship_registry::{
    MAX_MODULE_SHIP_TABLES, MAX_SHIP_ABI_FIELDS, MAX_SHIP_IDENTIFIER_LEN, MAX_SHIP_ROW_BYTES,
    ModuleShipEncodeError, ModuleShipRowEncoder, ModuleShipTable, ProfileShipTables, ShipAbiField,
    ShipAbiStruct, ShipRegistryError, ShipSlotDiff, ShipSlotEncoder, ShipTableRegistry,
    validate_ship_identifier,
};
pub use state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, ChainPermissionRow, RATE_LIMITING_PRECISION, StatePermissionLookup,
    add_pending_ram_usage, add_transaction_resource_usage, apply_blockchain_parameters_v0,
    apply_protocol_feature_activations, apply_protocol_feature_activations_checked,
    chain_authority_billable_size, chain_authority_to_state, chain_newaccount_ram_delta,
    chain_permission_billable_size, check_transaction_expiration_not_too_far,
    check_transaction_not_expired, compute_account_cpu_limit, compute_account_net_limit,
    encode_blockchain_parameters_v0, eos_percent, get_chain_permission, is_account_privileged,
    process_account_limit_updates, process_block_resource_usage, put_chain_permission,
    record_input_transaction, shared_public_key_billable_len, state_authority_to_chain,
    state_pubkey_to_wire, sync_resource_limits_block_parameters, try_wire_pubkey_to_state,
    update_elastic_limit, update_producers_authority, update_producers_authority_for,
    usage_accumulator_add, usage_accumulator_average, validate_chain_config_v0,
    validate_chain_config_v1, validate_referenced_accounts, validate_transaction_cpu_net_limits,
    validate_transaction_expiration, validate_transaction_tapos, verify_account_ram_usage,
    verify_account_ram_usage_with_pending, wire_pubkey_to_state,
};
pub use subjective_billing::{
    DEFAULT_DISABLE_SUBJECTIVE_API_BILLING, DEFAULT_DISABLE_SUBJECTIVE_BILLING,
    DEFAULT_DISABLE_SUBJECTIVE_P2P_BILLING, DEFAULT_SUBJECTIVE_ACCOUNT_DECAY_TIME_MINUTES,
    DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES, DEFAULT_SUBJECTIVE_ACCOUNT_MAX_FAILURES_WINDOW_SIZE,
    DEFAULT_SUBJECTIVE_CPU_LEEWAY_US, MAX_SUBJECTIVE_BILLING_ACCOUNTS,
    MAX_SUBJECTIVE_DECAY_TIME_MINUTES, MAX_SUBJECTIVE_FAILURES_WINDOW_SIZE,
    MAX_SUBJECTIVE_PENDING_TRXS, SubjectiveAccountStatus, SubjectiveBillingConfig,
    SubjectiveBillingEngine, SubjectiveBillingError, SubjectiveBillingLane,
    SubjectiveBillingSnapshot, SubjectiveBillingUpdate, validate_subjective_cpu_leeway_us,
    validate_subjective_decay_time_minutes, validate_subjective_failures_window_size,
};
pub use trx::{
    ActionTrace, NetBillingConfig, TRANSACTION_ID_NET_USAGE, TransactionTrace,
    build_onblock_transaction, build_onblock_transaction_for, bytes_to_net_usage_words,
    calculate_initial_net_usage, compute_block_action_mroot, decode_snapshot_v8_valid_state,
    verify_block_transaction_mroot, verify_savanna_finality_mroot_claim,
};
