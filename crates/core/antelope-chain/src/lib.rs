//! Antelope chain controller trait, Spring's 23 builtin protocol features, and
//! Savanna-aware block application outcomes.
//!
//! Layer 4 crate sitting above Layer 1 (`antelope-primitives`, `antelope-crypto`),
//! Layer 2 (`antelope-state`, `antelope-snapshot`), and Layer 4 peer (`antelope-finality`).

pub mod authority;
pub mod controller;
pub mod deep_hooks;
pub mod exec;
pub mod features;
pub mod host_adapter;
pub mod legacy_dpos;
pub mod native;
pub mod prerecover;
pub mod query;
pub mod ship;
pub mod state_adapter;
pub mod trx;

pub use authority::{
    AuthCheckConfig, Authority, AuthorityChecker, DeferredTxLookupRecord, EOSIO_ACCOUNT,
    MAX_PQ_SIG_VERIFICATIONS_PER_TX, PermissionLevelWeight, PermissionLookup, PermissionRecord,
    WaitWeight, check_actions_authorization, check_actions_authorization_dry_run,
    check_actions_authorization_for_host, check_permission_authorization,
    collect_candidate_pq_keys, lookup_linked_permission, lookup_minimum_permission,
    permission_satisfies, pq_key_hint, recover_transaction_keys, recover_transaction_keys_for_spec,
    resolve_transaction_keys_for_spec, validate_authority_key_types_for_spec, well_known_name,
};
pub use controller::{BlockApplyOutcome, ChainController, ChainError, HeadState};
pub use deep_hooks::{
    DeepActionEvent, DeepBlockEvent, DeepEventSink, action_trace_to_deep_event,
    extract_block_deep_actions, extract_deep_actions,
};
pub use exec::{
    BlockExecutionProfile, DEFAULT_EXECUTION_THREAD_STACK_BYTES, DEFAULT_READ_ONLY_TRX_TIME_US,
    DEFAULT_SPECULATIVE_TRX_TIME_US, DetailedBlockOutcome, ExecutionTier,
    MAX_NATIVE_WASM_STACK_BYTES, ProduceBlockRequest, ProducedBlockOutcome,
    RejectedMempoolTransaction, SavannaChainController, SpeculativeTrxOptions, WasmCacheStats,
    current_thread_stack_remaining_bytes, required_execution_thread_stack_bytes,
    verify_block_body_integrity,
};
pub use features::{
    ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE, ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX,
    ALCOR_MLDSA_VERIFY_FEATURE_ID, FeatureError, FeatureRecognitionStatus, FeatureSet,
    MODERN_CRYPTO_V2_CUSTOM_FEATURE, ProtocolFeature, RESERVED_PRIVATE_FORK_FEATURE_ID,
    alcor_mldsa_verify_feature_digest,
};
pub use host_adapter::{
    ApplyActionParams, ApplyHostBackend, ApplyHostOutputs, MAX_FINALIZER_DESCRIPTION_SIZE,
    MAX_FINALIZERS, ScheduledHostEvent, state_wasm_config_to_frontend,
};
pub use native::{
    NativeActionCtx, NativeDispatchOutcome, WasmValidatorFn, dispatch_native_action,
    dispatch_native_action_for_spec, validate_authority,
};
pub use prerecover::{
    DEFAULT_MAX_PRE_RECOVERY_WORKERS, MAX_PRE_RECOVERY_WORKERS, PreRecoveredBlock, PreRecoveredTx,
    PreRecoveryPool, packed_transaction_sha256, speculative_advance_header_state,
};
pub use query::{
    AccountPermissionInfo, AccountQueryInfo, AccountResourceLimit, AccountsByAuthorizersCursor,
    AccountsByAuthorizersRequest, AccountsByAuthorizersResult, Asset, AuthorizedAccountEntry,
    AuthorizerAccountFilter, AuthorizerKind, ChainInfoSnapshot, CurrencyBalanceBudgetedResult,
    CurrencyStats, CurrencyStatsBudgetedResult, DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    DEFAULT_TABLE_ROWS_LIMIT, MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT, MAX_PRODUCERS_LIMIT,
    MAX_TABLE_ROWS_LIMIT, ProducersQueryRequest, ProducersQueryResult, QueryBudget, RawCodeAndAbi,
    RawTableRow, TableBoundKey, TableIndexKind, TableRowsRawResult, TableRowsRequest,
    get_abi_bytes, get_account_eosio_any_linked_actions, get_account_info,
    get_accounts_by_authorizers, get_accounts_by_authorizers_budgeted, get_code_hash,
    get_currency_balance, get_currency_balance_budgeted, get_currency_stats,
    get_currency_stats_budgeted, get_producers_raw, get_producers_raw_budgeted,
    get_raw_code_and_abi, get_required_keys, get_table_rows_raw, get_table_rows_raw_budgeted,
    parse_index_position, symbol_code_to_u64,
};
pub use ship::{
    BlockFinalityData, SHIP_TABLE_ORDER, ShipBlockDeltas, ShipFullStateSummary, ShipRowDelta,
    ShipTableDelta, ShipTraceExtras, UncommittedTableDiff, build_ship_block_deltas,
    build_ship_block_deltas_ordered, encode_ship_row_bytes, write_ship_full_state_deltas,
};
pub use state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, ChainPermissionRow, RATE_LIMITING_PRECISION, StatePermissionLookup,
    add_pending_ram_usage, add_transaction_resource_usage, apply_blockchain_parameters_v0,
    apply_protocol_feature_activations, apply_protocol_feature_activations_checked,
    chain_authority_billable_size, chain_authority_to_state, chain_newaccount_ram_delta,
    chain_permission_billable_size, compute_account_cpu_limit, compute_account_net_limit,
    encode_blockchain_parameters_v0, eos_percent, get_chain_permission, is_account_privileged,
    process_account_limit_updates, process_block_resource_usage, put_chain_permission,
    record_input_transaction, state_authority_to_chain, state_pubkey_to_wire,
    sync_resource_limits_block_parameters, try_wire_pubkey_to_state, update_elastic_limit,
    update_producers_authority, usage_accumulator_add, usage_accumulator_average,
    validate_chain_config_v0, validate_chain_config_v1, validate_referenced_accounts,
    validate_transaction_cpu_net_limits, validate_transaction_expiration,
    validate_transaction_tapos, verify_account_ram_usage, verify_account_ram_usage_with_pending,
    wire_pubkey_to_state,
};
pub use trx::{
    ActionTrace, NetBillingConfig, TRANSACTION_ID_NET_USAGE, TransactionTrace,
    build_onblock_transaction, bytes_to_net_usage_words, calculate_initial_net_usage,
    compute_block_action_mroot, decode_snapshot_v8_valid_state, verify_block_transaction_mroot,
    verify_savanna_finality_mroot_claim,
};
