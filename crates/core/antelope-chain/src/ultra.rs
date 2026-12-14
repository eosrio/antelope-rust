//! Ultra (`ProtocolProfile::UltraV1`) consensus helpers: exception code catalog, genesis
//! intrinsic whitelisting, 69-byte `chain_config_v0` wire codec (`ultra_veto_enabled`),
//! proportional block resource adjustment/validation, and account power usage computation.
//!
//! Strictly isolated behind `ProtocolProfile::UltraV1` — never executed on `Spring` or
//! `WireSysioV1` chains.

use antelope_host::HostError;
use antelope_primitives::{FcDecode, FcEncode, FcReader, FcWriter, Name};
use antelope_state::backend::FinalizedBackend;
use antelope_state::state::ChainState;
use antelope_state::types::ChainConfig;
use antelope_wasm_frontend::{
    FEAT_GENESIS, ULTRA_GENESIS_INTRINSIC_NAMES, whitelisted_intrinsics_for_mask,
};

use crate::controller::ChainError;
use crate::state_adapter::RATE_LIMITING_PRECISION;

// ============================================================================
// Ultra Exception Code Catalog (§13)
// ============================================================================

/// `restricted_error_code_exception` (`eosio_assert_code` / `eosio_assert_code_name_what_message` with code >= 10^19).
pub const RESTRICTED_ERROR_CODE_EXCEPTION: u32 = 3_050_011;
/// `eosio_assert_code_name_what_message_exception`.
pub const EOSIO_ASSERT_CODE_NAME_WHAT_MESSAGE_EXCEPTION: u32 = 3_050_015;
/// `ultra_predicate_system_exception` (base).
pub const ULTRA_PREDICATE_SYSTEM_EXCEPTION: u32 = 4_000_000;
/// `ultra_predicate_system_predicate_action_not_allowed_exception`.
pub const ULTRA_PREDICATE_ACTION_NOT_ALLOWED_EXCEPTION: u32 = 4_000_002;
/// `ultra_predicate_system_maximum_power_usage_exceeded`.
pub const ULTRA_PREDICATE_MAX_POWER_EXCEEDED_EXCEPTION: u32 = 4_000_003;
/// `ultra_tx_queue_ranking_exception` (`set_tx_ranking_algorithm` called with `algo >= 2`).
pub const ULTRA_TX_QUEUE_RANKING_EXCEPTION: u32 = 4_010_000;
/// `ultra_negative_account_rate_limited_arrival`.
pub const ULTRA_NEGATIVE_ACCOUNT_RATE_LIMITED_ARRIVAL: u32 = 4_010_001;
/// `ultra_negative_account_rate_limited_execution`.
pub const ULTRA_NEGATIVE_ACCOUNT_RATE_LIMITED_EXECUTION: u32 = 4_010_002;
/// `ultra_blacklist_greylist_exception` (base).
pub const ULTRA_BLACKLIST_GREYLIST_EXCEPTION: u32 = 4_030_000;
/// `ultra_blacklist_exception` (`level == 2`).
pub const ULTRA_BLACKLIST_EXCEPTION: u32 = 4_030_001;
/// `ultra_greylist_exception` (`level == 1` and `used > max`).
pub const ULTRA_GREYLIST_EXCEPTION: u32 = 4_030_002;
/// `ultra_disallowed_deferred_transaction_intrinsic` (`send_deferred` / `cancel_deferred` when `DISABLE_DEFERRED` active).
pub const ULTRA_DISALLOWED_DEFERRED_TRANSACTION_INTRINSIC: u32 = 4_050_000;
/// `ultra_disable_deferred_transactions_exception` (`delay_sec != 0` in input trx or `init_for_deferred_trx` when `DISABLE_DEFERRED` active).
pub const ULTRA_DISABLE_DEFERRED_TRANSACTIONS_EXCEPTION: u32 = 4_050_001;
/// `ultra_disallowed_transaction_delay` (`exec()` with `delay != 0` when `DISABLE_DEFERRED` active).
pub const ULTRA_DISALLOWED_TRANSACTION_DELAY: u32 = 4_050_002;
/// `apply_block_transaction_soft_failure` (replay sentinel for `SoftFail` receipts under `BILL_FAILED_TRANSACTIONS`).
pub const APPLY_BLOCK_TRANSACTION_SOFT_FAILURE: u32 = 4_060_000;

/// Exact FC packed size of Ultra `chain_config_v0` (68B Spring + 1B `ultra_veto_enabled`).
pub const ULTRA_CHAIN_CONFIG_V0_BYTES: usize = 69;

/// Exact FC packed size of Ultra `chain_config_v1` (72B Spring + 1B `ultra_veto_enabled`).
pub const ULTRA_CHAIN_CONFIG_V1_BYTES: usize = 73;

/// Maximum permitted `|cpu_ratio - net_ratio|` difference in Ultra `chain_config_v0::validate()`.
pub const ULTRA_MAX_RESOURCE_RATIO_DIFF: f64 = 0.01;

// ============================================================================
// Genesis Whitelisted Intrinsics & Idempotent Insertion (§2.3 / §2.4)
// ============================================================================

/// Inserts `intrinsic` into `whitelisted` idempotently (`ignore_if_exists = true`), returning
/// `true` if newly inserted or `false` if already present (logging a warning per §2.3).
pub fn add_whitelisted_intrinsic_idempotent(
    whitelisted: &mut Vec<String>,
    intrinsic: &str,
) -> bool {
    if whitelisted.iter().any(|existing| existing == intrinsic) {
        return false;
    }
    whitelisted.push(intrinsic.to_owned());
    whitelisted.sort_unstable();
    true
}

/// Adds all 5 Ultra genesis intrinsics to `whitelisted` idempotently (`ignore_if_exists = true`).
pub fn add_ultra_genesis_whitelisted_intrinsics(whitelisted: &mut Vec<String>) {
    for intrinsic in ULTRA_GENESIS_INTRINSIC_NAMES {
        let _ = add_whitelisted_intrinsic_idempotent(whitelisted, intrinsic);
    }
}

/// Builds the complete Ultra genesis `whitelisted_intrinsics` list: the 168 Spring genesis
/// intrinsics plus all 5 Ultra genesis intrinsics (`173` total, sorted).
#[must_use]
pub fn ultra_genesis_whitelisted_intrinsics() -> Vec<String> {
    let mut list: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_GENESIS)
        .into_iter()
        .map(str::to_owned)
        .collect();
    add_ultra_genesis_whitelisted_intrinsics(&mut list);
    list
}

// ============================================================================
// Proportional Block Resources & Validation (§4.4)
// ============================================================================

/// Adjusts `max_transaction_net_usage` or `max_transaction_cpu_usage` so that the transaction-to-
/// block ratios match in IEEE-754 `f64`, rejecting zero divisors and out-of-`u32` scaled values
/// cleanly without panicking or producing `NaN`/`inf`.
pub fn make_proportional_block_resources(
    cfg: &mut ChainConfig,
    block_num: u32,
) -> Result<(), ChainError> {
    if cfg.max_block_cpu_usage == 0 || cfg.max_block_net_usage == 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "block CPU/NET limits must be > 0".to_owned(),
        });
    }
    let cpu_ratio = (cfg.max_transaction_cpu_usage as f64) / (cfg.max_block_cpu_usage as f64);
    let net_ratio = (cfg.max_transaction_net_usage as f64) / (cfg.max_block_net_usage as f64);
    if cpu_ratio > net_ratio {
        let scaled = (cfg.max_block_net_usage as f64) * cpu_ratio;
        if !scaled.is_finite() || scaled < 0.0 || scaled > (u32::MAX as f64) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "scaled max_transaction_net_usage overflows u32".to_owned(),
            });
        }
        cfg.max_transaction_net_usage = scaled as u32;
    } else if net_ratio > cpu_ratio {
        let scaled = (cfg.max_block_cpu_usage as f64) * net_ratio;
        if !scaled.is_finite() || scaled < 0.0 || scaled > (u32::MAX as f64) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "scaled max_transaction_cpu_usage overflows u32".to_owned(),
            });
        }
        cfg.max_transaction_cpu_usage = scaled as u32;
    }
    Ok(())
}

/// Enforces Ultra's `chain_config_v0::validate()` proportional CPU/NET ratio invariant:
/// `|max_tx_cpu / max_block_cpu - max_tx_net / max_block_net| < 0.01`, with explicit zero-divisor
/// guards before division.
pub fn validate_ultra_proportional_ratios(
    cfg: &ChainConfig,
    block_num: u32,
) -> Result<(), ChainError> {
    if cfg.max_block_cpu_usage == 0 || cfg.max_block_net_usage == 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "block CPU/NET limits must be > 0".to_owned(),
        });
    }
    let cpu_ratio = (cfg.max_transaction_cpu_usage as f64) / (cfg.max_block_cpu_usage as f64);
    let net_ratio = (cfg.max_transaction_net_usage as f64) / (cfg.max_block_net_usage as f64);
    let diff = (cpu_ratio - net_ratio).abs();
    if !diff.is_finite() || diff >= ULTRA_MAX_RESOURCE_RATIO_DIFF {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "The ratio of maximum transaction resource usage to maximum block resource usage must be equal for CPU and NET".to_owned(),
        });
    }
    Ok(())
}

// ============================================================================
// Ultra 69-byte `chain_config_v0` Wire Codec (§4.1)
// ============================================================================

/// Encodes Ultra's 69-byte `chain_config_v0` (`ultra_veto_enabled: u8` at byte offset 48,
/// immediately after `min_transaction_cpu_usage` and before `max_transaction_lifetime`).
pub fn encode_ultra_blockchain_parameters_v0(
    cfg: &ChainConfig,
    ultra_veto_enabled: u8,
) -> Result<Vec<u8>, ChainError> {
    let mut w = FcWriter::with_capacity(ULTRA_CHAIN_CONFIG_V0_BYTES);
    let map_err = |e: antelope_primitives::CodecError| ChainError::Spec(e.to_string());
    cfg.max_block_net_usage.fc_encode(&mut w).map_err(map_err)?;
    cfg.target_block_net_usage_pct
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_transaction_net_usage
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.base_per_transaction_net_usage
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.net_usage_leeway.fc_encode(&mut w).map_err(map_err)?;
    cfg.context_free_discount_net_usage_num
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.context_free_discount_net_usage_den
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_block_cpu_usage.fc_encode(&mut w).map_err(map_err)?;
    cfg.target_block_cpu_usage_pct
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_transaction_cpu_usage
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.min_transaction_cpu_usage
        .fc_encode(&mut w)
        .map_err(map_err)?;
    ultra_veto_enabled.fc_encode(&mut w).map_err(map_err)?;
    cfg.max_transaction_lifetime
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.deferred_trx_expiration_window
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_transaction_delay
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_inline_action_size
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_inline_action_depth
        .fc_encode(&mut w)
        .map_err(map_err)?;
    cfg.max_authority_depth.fc_encode(&mut w).map_err(map_err)?;
    let bytes = w.into_bytes();
    debug_assert_eq!(bytes.len(), ULTRA_CHAIN_CONFIG_V0_BYTES);
    Ok(bytes)
}

/// Decodes Ultra's exact 69-byte `chain_config_v0` into `(cfg, ultra_veto_enabled)` without
/// mutating `cfg.max_action_return_value_size`.
pub fn apply_ultra_blockchain_parameters_v0(
    cfg: &mut ChainConfig,
    ultra_veto_enabled: &mut u8,
    packed: &[u8],
    block_num: u32,
) -> Result<(), ChainError> {
    let mut r = FcReader::new(packed);
    let err = |e: antelope_primitives::CodecError| ChainError::ValidationFailed {
        block_num,
        reason: format!("unpack ultra chain_config_v0: {e}"),
    };
    let max_block_net_usage = u64::fc_decode(&mut r).map_err(err)?;
    let target_block_net_usage_pct = u32::fc_decode(&mut r).map_err(err)?;
    let max_transaction_net_usage = u32::fc_decode(&mut r).map_err(err)?;
    let base_per_transaction_net_usage = u32::fc_decode(&mut r).map_err(err)?;
    let net_usage_leeway = u32::fc_decode(&mut r).map_err(err)?;
    let context_free_discount_net_usage_num = u32::fc_decode(&mut r).map_err(err)?;
    let context_free_discount_net_usage_den = u32::fc_decode(&mut r).map_err(err)?;
    let max_block_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    let target_block_cpu_usage_pct = u32::fc_decode(&mut r).map_err(err)?;
    let max_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    let min_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    let veto = u8::fc_decode(&mut r).map_err(err)?;
    let max_transaction_lifetime = u32::fc_decode(&mut r).map_err(err)?;
    let deferred_trx_expiration_window = u32::fc_decode(&mut r).map_err(err)?;
    let max_transaction_delay = u32::fc_decode(&mut r).map_err(err)?;
    let max_inline_action_size = u32::fc_decode(&mut r).map_err(err)?;
    let max_inline_action_depth = u16::fc_decode(&mut r).map_err(err)?;
    let max_authority_depth = u16::fc_decode(&mut r).map_err(err)?;
    if r.remaining() != 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "unpack ultra chain_config_v0: {} trailing bytes",
                r.remaining()
            ),
        });
    }

    cfg.max_block_net_usage = max_block_net_usage;
    cfg.target_block_net_usage_pct = target_block_net_usage_pct;
    cfg.max_transaction_net_usage = max_transaction_net_usage;
    cfg.base_per_transaction_net_usage = base_per_transaction_net_usage;
    cfg.net_usage_leeway = net_usage_leeway;
    cfg.context_free_discount_net_usage_num = context_free_discount_net_usage_num;
    cfg.context_free_discount_net_usage_den = context_free_discount_net_usage_den;
    cfg.max_block_cpu_usage = max_block_cpu_usage;
    cfg.target_block_cpu_usage_pct = target_block_cpu_usage_pct;
    cfg.max_transaction_cpu_usage = max_transaction_cpu_usage;
    cfg.min_transaction_cpu_usage = min_transaction_cpu_usage;
    *ultra_veto_enabled = veto;
    cfg.max_transaction_lifetime = max_transaction_lifetime;
    cfg.deferred_trx_expiration_window = deferred_trx_expiration_window;
    cfg.max_transaction_delay = max_transaction_delay;
    cfg.max_inline_action_size = max_inline_action_size;
    cfg.max_inline_action_depth = max_inline_action_depth;
    cfg.max_authority_depth = max_authority_depth;
    Ok(())
}

/// Compares Ultra `chain_config_v0` equality including `ultra_veto_enabled` (ignoring the v1
/// `max_action_return_value_size` field).
#[must_use]
pub const fn ultra_chain_config_v0_eq(
    lhs_cfg: &ChainConfig,
    lhs_veto: u8,
    rhs_cfg: &ChainConfig,
    rhs_veto: u8,
) -> bool {
    lhs_cfg.max_block_net_usage == rhs_cfg.max_block_net_usage
        && lhs_cfg.target_block_net_usage_pct == rhs_cfg.target_block_net_usage_pct
        && lhs_cfg.max_transaction_net_usage == rhs_cfg.max_transaction_net_usage
        && lhs_cfg.base_per_transaction_net_usage == rhs_cfg.base_per_transaction_net_usage
        && lhs_cfg.net_usage_leeway == rhs_cfg.net_usage_leeway
        && lhs_cfg.context_free_discount_net_usage_num
            == rhs_cfg.context_free_discount_net_usage_num
        && lhs_cfg.context_free_discount_net_usage_den
            == rhs_cfg.context_free_discount_net_usage_den
        && lhs_cfg.max_block_cpu_usage == rhs_cfg.max_block_cpu_usage
        && lhs_cfg.target_block_cpu_usage_pct == rhs_cfg.target_block_cpu_usage_pct
        && lhs_cfg.max_transaction_cpu_usage == rhs_cfg.max_transaction_cpu_usage
        && lhs_cfg.min_transaction_cpu_usage == rhs_cfg.min_transaction_cpu_usage
        && lhs_veto == rhs_veto
        && lhs_cfg.max_transaction_lifetime == rhs_cfg.max_transaction_lifetime
        && lhs_cfg.deferred_trx_expiration_window == rhs_cfg.deferred_trx_expiration_window
        && lhs_cfg.max_transaction_delay == rhs_cfg.max_transaction_delay
        && lhs_cfg.max_inline_action_size == rhs_cfg.max_inline_action_size
        && lhs_cfg.max_inline_action_depth == rhs_cfg.max_inline_action_depth
        && lhs_cfg.max_authority_depth == rhs_cfg.max_authority_depth
}

// ============================================================================
// Ultra Account Power Usage (`env.get_account_power_usage`, §3.3)
// ============================================================================

/// Computes `used` for `env.get_account_power_usage(account, ptr)`:
/// - Looks up `resource_limits_state_object`, `resource_limits_config_object`,
///   `resource_usage_object`, and `resource_limits_object` for `account`. Missing row fails.
/// - If `cpu_weight < 0 || state.total_cpu_weight == 0`, returns `-1`.
/// - Otherwise returns `ceil(u128(usage.cpu_usage.value_ex) * u128(window_size) / 1_000_000)`
///   checked into `i64`.
pub fn compute_ultra_account_power_usage<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<i64, HostError> {
    let owner = account.as_u64();
    let rl_state = state
        .get_resource_limits_state()
        .map_err(|e| HostError::Database {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Database {
            reason: "resource_limits_state_object missing".to_owned(),
        })?;
    let rl_cfg = state
        .get_resource_limits_config()
        .map_err(|e| HostError::Database {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Database {
            reason: "resource_limits_config_object missing".to_owned(),
        })?;
    let usage = state
        .get_resource_usage(owner)
        .map_err(|e| HostError::Database {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Database {
            reason: format!("resource_usage_object not found for {account}"),
        })?;
    let limits = state
        .get_resource_limits(owner)
        .map_err(|e| HostError::Database {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Database {
            reason: format!("resource_limits_object not found for {account}"),
        })?;

    if limits.cpu_weight < 0 || rl_state.total_cpu_weight == 0 {
        return Ok(-1);
    }

    let window_size = u128::from(rl_cfg.account_cpu_usage_average_window);
    let value_ex = u128::from(usage.cpu_usage.value_ex);
    let numerator = value_ex
        .checked_mul(window_size)
        .ok_or_else(|| HostError::Execution {
            reason: "rate_limiting_state_inconsistent: power usage overflow".to_owned(),
        })?;
    let used = numerator.div_ceil(u128::from(RATE_LIMITING_PRECISION));
    i64::try_from(used).map_err(|_| HostError::Execution {
        reason: "rate_limiting_state_inconsistent: power usage exceeds i64::MAX".to_owned(),
    })
}
