//! Verbatim WebAssembly type signatures for all 197 Antelope `env.*` host
//! intrinsics (168 genesis + 29 protocol-feature gated) and all 58
//! `eosio_injection.*` SoftFloat host functions.
//!
//! Verified 1:1 against `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/webassembly/runtimes/eos-vm.cpp:350-656`
//! - `libraries/chain/include/eosio/chain/webassembly/interface.hpp`
//! - `libraries/chain/genesis_intrinsics.cpp:5-174`
//! - `libraries/chain/controller.cpp:6304-6435`

use antelope_softfloat::INJECTED_MODULE_NAME;

/// WebAssembly 1.0 MVP numeric value type.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
pub enum WasmValType {
    /// `i32` (`0x7F`).
    I32 = 0x7F,
    /// `i64` (`0x7E`).
    I64 = 0x7E,
    /// `f32` (`0x7D`).
    F32 = 0x7D,
    /// `f64` (`0x7C`).
    F64 = 0x7C,
}

impl WasmValType {
    /// Decodes a canonical MVP value type byte (`0x7F..=0x7C`).
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x7F => Some(Self::I32),
            0x7E => Some(Self::I64),
            0x7D => Some(Self::F32),
            0x7C => Some(Self::F64),
            _ => None,
        }
    }

    /// Storage size in bytes used by `eos-vm` `get_size_for_type` for
    /// `max_mutable_global_bytes` and `max_func_local_bytes`.
    pub const fn byte_size(self) -> u32 {
        match self {
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }
}

/// Protocol-feature bitmask constants matching Spring `controller.cpp:6304-6435`
/// and `antelope-compat-cpp` `WasmValidateV1`.
pub const FEAT_GENESIS: u32 = 0;
pub const FEAT_PREACTIVATE: u32 = 1 << 0;
pub const FEAT_GET_SENDER: u32 = 1 << 1;
pub const FEAT_WTMSIG_BLOCK_SIGNATURES: u32 = 1 << 2;
pub const FEAT_ACTION_RETURN_VALUE: u32 = 1 << 3;
pub const FEAT_CONFIGURABLE_WASM_LIMITS: u32 = 1 << 4;
pub const FEAT_BLOCKCHAIN_PARAMETERS: u32 = 1 << 5;
pub const FEAT_GET_CODE_HASH: u32 = 1 << 6;
pub const FEAT_GET_BLOCK_NUM: u32 = 1 << 7;
pub const FEAT_CRYPTO_PRIMITIVES: u32 = 1 << 8;
pub const FEAT_BLS_PRIMITIVES: u32 = 1 << 9;
pub const FEAT_SAVANNA: u32 = 1 << 10;
/// Bitmask enabling all 11 Spring legacy `(0, 0)` intrinsic-adding protocol features
/// (all 197 legacy `env.*` intrinsics).
///
/// Explicitly excludes Modern Execution Profile `(0, 1)` feature gates such as
/// [`FEAT_MODERN_CRYPTO_V1`] so legacy `(0, 0)` chains remain 100% untouched.
pub const FEAT_ALL: u32 = FEAT_PREACTIVATE
    | FEAT_GET_SENDER
    | FEAT_WTMSIG_BLOCK_SIGNATURES
    | FEAT_ACTION_RETURN_VALUE
    | FEAT_CONFIGURABLE_WASM_LIMITS
    | FEAT_BLOCKCHAIN_PARAMETERS
    | FEAT_GET_CODE_HASH
    | FEAT_GET_BLOCK_NUM
    | FEAT_CRYPTO_PRIMITIVES
    | FEAT_BLS_PRIMITIVES
    | FEAT_SAVANNA;
/// Modern Execution Profile `(0, 1)` cross-chain cryptographic verification feature gate
/// (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
///
/// Explicitly excluded from [`FEAT_ALL`] and from Legacy Profile `(0, 0)`.
pub const FEAT_MODERN_CRYPTO_V1: u32 = 1 << 16;
/// Opt-in curve operations, batch verification and BIP-340 alias. Neither a Spring
/// feature nor implied by Modern Crypto V1 or the Modern execution profile.
pub const FEAT_MODERN_CRYPTO_V2: u32 = 1 << 17;

/// Static WebAssembly signature entry for a registered host function.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct HostFnSignature {
    /// Import module name (`"env"` or `"eosio_injection"`).
    pub module: &'static str,
    /// Import function symbol name.
    pub name: &'static str,
    /// Parameter types.
    pub params: &'static [WasmValType],
    /// Return types (0 or 1 element under WebAssembly 1.0 MVP).
    pub results: &'static [WasmValType],
    /// Required protocol feature bit (`0` = genesis).
    pub feature_bit: u32,
}

const fn env_sig(
    name: &'static str,
    params: &'static [WasmValType],
    results: &'static [WasmValType],
    feature_bit: u32,
) -> HostFnSignature {
    HostFnSignature {
        module: "env",
        name,
        params,
        results,
        feature_bit,
    }
}

const fn inj_sig(
    name: &'static str,
    params: &'static [WasmValType],
    results: &'static [WasmValType],
) -> HostFnSignature {
    HostFnSignature {
        module: INJECTED_MODULE_NAME,
        name,
        params,
        results,
        feature_bit: FEAT_GENESIS,
    }
}

use WasmValType::{F32, F64, I32, I64};

/// Exact signature table of all **197** Spring `env.*` contract-callable host intrinsics.
pub const ENV_HOST_SIGNATURES: [HostFnSignature; 197] = [
    // ---- 1. Context-free API (1) ----
    env_sig(
        "get_context_free_data",
        &[I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    // ---- 2. Privileged API (16) ----
    env_sig("is_feature_active", &[I64], &[I32], FEAT_GENESIS),
    env_sig("activate_feature", &[I64], &[], FEAT_GENESIS),
    env_sig("preactivate_feature", &[I32], &[], FEAT_PREACTIVATE),
    env_sig(
        "set_resource_limits",
        &[I64, I64, I64, I64],
        &[],
        FEAT_GENESIS,
    ),
    env_sig(
        "get_resource_limits",
        &[I64, I32, I32, I32],
        &[],
        FEAT_GENESIS,
    ),
    env_sig(
        "get_wasm_parameters_packed",
        &[I32, I32, I32],
        &[I32],
        FEAT_CONFIGURABLE_WASM_LIMITS,
    ),
    env_sig(
        "set_wasm_parameters_packed",
        &[I32, I32],
        &[],
        FEAT_CONFIGURABLE_WASM_LIMITS,
    ),
    env_sig("set_proposed_producers", &[I32, I32], &[I64], FEAT_GENESIS),
    env_sig(
        "set_proposed_producers_ex",
        &[I64, I32, I32],
        &[I64],
        FEAT_WTMSIG_BLOCK_SIGNATURES,
    ),
    env_sig("set_finalizers", &[I64, I32, I32], &[], FEAT_SAVANNA),
    env_sig(
        "get_blockchain_parameters_packed",
        &[I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "set_blockchain_parameters_packed",
        &[I32, I32],
        &[],
        FEAT_GENESIS,
    ),
    env_sig(
        "get_parameters_packed",
        &[I32, I32, I32, I32],
        &[I32],
        FEAT_BLOCKCHAIN_PARAMETERS,
    ),
    env_sig(
        "set_parameters_packed",
        &[I32, I32],
        &[],
        FEAT_BLOCKCHAIN_PARAMETERS,
    ),
    env_sig("is_privileged", &[I64], &[I32], FEAT_GENESIS),
    env_sig("set_privileged", &[I64, I32], &[], FEAT_GENESIS),
    // ---- 3. Producer API (1) ----
    env_sig("get_active_producers", &[I32, I32], &[I32], FEAT_GENESIS),
    // ---- 4. Crypto API (10) ----
    env_sig(
        "assert_recover_key",
        &[I32, I32, I32, I32, I32],
        &[],
        FEAT_GENESIS,
    ),
    env_sig(
        "recover_key",
        &[I32, I32, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("assert_sha256", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("assert_sha1", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("assert_sha512", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("assert_ripemd160", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("sha256", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("sha1", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("sha512", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("ripemd160", &[I32, I32, I32], &[], FEAT_GENESIS),
    // ---- 5. Permission API (4) ----
    env_sig(
        "check_transaction_authorization",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "check_permission_authorization",
        &[I64, I64, I32, I32, I32, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "get_permission_last_used",
        &[I64, I64],
        &[I64],
        FEAT_GENESIS,
    ),
    env_sig("get_account_creation_time", &[I64], &[I64], FEAT_GENESIS),
    // ---- 6. Authorization API (6) ----
    env_sig("require_auth", &[I64], &[], FEAT_GENESIS),
    env_sig("require_auth2", &[I64, I64], &[], FEAT_GENESIS),
    env_sig("has_auth", &[I64], &[I32], FEAT_GENESIS),
    env_sig("require_recipient", &[I64], &[], FEAT_GENESIS),
    env_sig("is_account", &[I64], &[I32], FEAT_GENESIS),
    env_sig(
        "get_code_hash",
        &[I64, I32, I32, I32],
        &[I32],
        FEAT_GET_CODE_HASH,
    ),
    // ---- 7. System API (5) ----
    env_sig("current_time", &[], &[I64], FEAT_GENESIS),
    env_sig("get_block_num", &[], &[I32], FEAT_GET_BLOCK_NUM),
    env_sig("publication_time", &[], &[I64], FEAT_GENESIS),
    env_sig("is_feature_activated", &[I32], &[I32], FEAT_PREACTIVATE),
    env_sig("get_sender", &[], &[I64], FEAT_GET_SENDER),
    // ---- 8. Context-free System API (5) ----
    env_sig("abort", &[], &[], FEAT_GENESIS),
    env_sig("eosio_assert", &[I32, I32], &[], FEAT_GENESIS),
    env_sig("eosio_assert_message", &[I32, I32, I32], &[], FEAT_GENESIS),
    env_sig("eosio_assert_code", &[I32, I64], &[], FEAT_GENESIS),
    env_sig("eosio_exit", &[I32], &[], FEAT_GENESIS),
    // ---- 9. Action API (4) ----
    env_sig("read_action_data", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("action_data_size", &[], &[I32], FEAT_GENESIS),
    env_sig("current_receiver", &[], &[I64], FEAT_GENESIS),
    env_sig(
        "set_action_return_value",
        &[I32, I32],
        &[],
        FEAT_ACTION_RETURN_VALUE,
    ),
    // ---- 10. Console API (11) ----
    env_sig("prints", &[I32], &[], FEAT_GENESIS),
    env_sig("prints_l", &[I32, I32], &[], FEAT_GENESIS),
    env_sig("printi", &[I64], &[], FEAT_GENESIS),
    env_sig("printui", &[I64], &[], FEAT_GENESIS),
    env_sig("printi128", &[I32], &[], FEAT_GENESIS),
    env_sig("printui128", &[I32], &[], FEAT_GENESIS),
    env_sig("printsf", &[F32], &[], FEAT_GENESIS),
    env_sig("printdf", &[F64], &[], FEAT_GENESIS),
    env_sig("printqf", &[I32], &[], FEAT_GENESIS),
    env_sig("printn", &[I64], &[], FEAT_GENESIS),
    env_sig("printhex", &[I32, I32], &[], FEAT_GENESIS),
    // ---- 11. Database Primary i64 API (10) ----
    env_sig(
        "db_store_i64",
        &[I64, I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_update_i64", &[I32, I64, I32, I32], &[], FEAT_GENESIS),
    env_sig("db_remove_i64", &[I32], &[], FEAT_GENESIS),
    env_sig("db_get_i64", &[I32, I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_next_i64", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_previous_i64", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_find_i64", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig(
        "db_lowerbound_i64",
        &[I64, I64, I64, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_upperbound_i64",
        &[I64, I64, I64, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_end_i64", &[I64, I64, I64], &[I32], FEAT_GENESIS),
    // ---- 12. Database Secondary idx64 API (10) ----
    env_sig(
        "db_idx64_store",
        &[I64, I64, I64, I64, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx64_update", &[I32, I64, I32], &[], FEAT_GENESIS),
    env_sig("db_idx64_remove", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "db_idx64_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx64_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx64_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx64_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx64_end", &[I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("db_idx64_next", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_idx64_previous", &[I32, I32], &[I32], FEAT_GENESIS),
    // ---- 13. Database Secondary idx128 API (10) ----
    env_sig(
        "db_idx128_store",
        &[I64, I64, I64, I64, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx128_update", &[I32, I64, I32], &[], FEAT_GENESIS),
    env_sig("db_idx128_remove", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "db_idx128_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx128_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx128_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx128_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx128_end", &[I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("db_idx128_next", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_idx128_previous", &[I32, I32], &[I32], FEAT_GENESIS),
    // ---- 14. Database Secondary idx256 API (10, span-keyed) ----
    env_sig(
        "db_idx256_store",
        &[I64, I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx256_update", &[I32, I64, I32, I32], &[], FEAT_GENESIS),
    env_sig("db_idx256_remove", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "db_idx256_find_secondary",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx256_find_primary",
        &[I64, I64, I64, I32, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx256_lowerbound",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx256_upperbound",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx256_end", &[I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("db_idx256_next", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_idx256_previous", &[I32, I32], &[I32], FEAT_GENESIS),
    // ---- 15. Database Secondary idx_double API (10) ----
    env_sig(
        "db_idx_double_store",
        &[I64, I64, I64, I64, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx_double_update", &[I32, I64, I32], &[], FEAT_GENESIS),
    env_sig("db_idx_double_remove", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "db_idx_double_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_double_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_double_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_double_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx_double_end", &[I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("db_idx_double_next", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("db_idx_double_previous", &[I32, I32], &[I32], FEAT_GENESIS),
    // ---- 16. Database Secondary idx_long_double API (10) ----
    env_sig(
        "db_idx_long_double_store",
        &[I64, I64, I64, I64, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_long_double_update",
        &[I32, I64, I32],
        &[],
        FEAT_GENESIS,
    ),
    env_sig("db_idx_long_double_remove", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "db_idx_long_double_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_long_double_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_long_double_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_long_double_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "db_idx_long_double_end",
        &[I64, I64, I64],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig("db_idx_long_double_next", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig(
        "db_idx_long_double_previous",
        &[I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    // ---- 17. Memory API (4) ----
    env_sig("memcpy", &[I32, I32, I32], &[I32], FEAT_GENESIS),
    env_sig("memmove", &[I32, I32, I32], &[I32], FEAT_GENESIS),
    env_sig("memcmp", &[I32, I32, I32], &[I32], FEAT_GENESIS),
    env_sig("memset", &[I32, I32, I32], &[I32], FEAT_GENESIS),
    // ---- 18. Transaction API (4) ----
    env_sig("send_inline", &[I32, I32], &[], FEAT_GENESIS),
    env_sig("send_context_free_inline", &[I32, I32], &[], FEAT_GENESIS),
    env_sig(
        "send_deferred",
        &[I32, I64, I32, I32, I32],
        &[],
        FEAT_GENESIS,
    ),
    env_sig("cancel_deferred", &[I32], &[I32], FEAT_GENESIS),
    // ---- 19. Context-free Transaction API (6) ----
    env_sig("read_transaction", &[I32, I32], &[I32], FEAT_GENESIS),
    env_sig("transaction_size", &[], &[I32], FEAT_GENESIS),
    env_sig("expiration", &[], &[I32], FEAT_GENESIS),
    env_sig("tapos_block_num", &[], &[I32], FEAT_GENESIS),
    env_sig("tapos_block_prefix", &[], &[I32], FEAT_GENESIS),
    env_sig("get_action", &[I32, I32, I32, I32], &[I32], FEAT_GENESIS),
    // ---- 20. Crypto Primitives Protocol Feature (7) ----
    env_sig(
        "alt_bn128_add",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "alt_bn128_mul",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "alt_bn128_pair",
        &[I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "mod_exp",
        &[I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "blake2_f",
        &[I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "sha3",
        &[I32, I32, I32, I32, I32],
        &[],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    env_sig(
        "k1_recover",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_CRYPTO_PRIMITIVES,
    ),
    // ---- 21. BLS Primitives Protocol Feature (10) ----
    env_sig(
        "bls_g1_add",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_g2_add",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_g1_weighted_sum",
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_g2_weighted_sum",
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_pairing",
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_g1_map",
        &[I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_g2_map",
        &[I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_fp_mod",
        &[I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_fp_mul",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    env_sig(
        "bls_fp_exp",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_BLS_PRIMITIVES,
    ),
    // ---- 22. Compiler Builtins API (43: 9 i128 integer + 34 float/f128) ----
    env_sig("__ashlti3", &[I32, I64, I64, I32], &[], FEAT_GENESIS),
    env_sig("__ashrti3", &[I32, I64, I64, I32], &[], FEAT_GENESIS),
    env_sig("__lshlti3", &[I32, I64, I64, I32], &[], FEAT_GENESIS),
    env_sig("__lshrti3", &[I32, I64, I64, I32], &[], FEAT_GENESIS),
    env_sig("__divti3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__udivti3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__multi3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__modti3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__umodti3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__addtf3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__subtf3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__multf3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__divtf3", &[I32, I64, I64, I64, I64], &[], FEAT_GENESIS),
    env_sig("__negtf2", &[I32, I64, I64], &[], FEAT_GENESIS),
    env_sig("__extendsftf2", &[I32, F32], &[], FEAT_GENESIS),
    env_sig("__extenddftf2", &[I32, F64], &[], FEAT_GENESIS),
    env_sig("__trunctfdf2", &[I64, I64], &[F64], FEAT_GENESIS),
    env_sig("__trunctfsf2", &[I64, I64], &[F32], FEAT_GENESIS),
    env_sig("__fixtfsi", &[I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__fixtfdi", &[I64, I64], &[I64], FEAT_GENESIS),
    env_sig("__fixtfti", &[I32, I64, I64], &[], FEAT_GENESIS),
    env_sig("__fixunstfsi", &[I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__fixunstfdi", &[I64, I64], &[I64], FEAT_GENESIS),
    env_sig("__fixunstfti", &[I32, I64, I64], &[], FEAT_GENESIS),
    env_sig("__fixsfti", &[I32, F32], &[], FEAT_GENESIS),
    env_sig("__fixdfti", &[I32, F64], &[], FEAT_GENESIS),
    env_sig("__fixunssfti", &[I32, F32], &[], FEAT_GENESIS),
    env_sig("__fixunsdfti", &[I32, F64], &[], FEAT_GENESIS),
    env_sig("__floatsidf", &[I32], &[F64], FEAT_GENESIS),
    env_sig("__floatsitf", &[I32, I32], &[], FEAT_GENESIS),
    env_sig("__floatditf", &[I32, I64], &[], FEAT_GENESIS),
    env_sig("__floatunsitf", &[I32, I32], &[], FEAT_GENESIS),
    env_sig("__floatunditf", &[I32, I64], &[], FEAT_GENESIS),
    env_sig("__floattidf", &[I64, I64], &[F64], FEAT_GENESIS),
    env_sig("__floatuntidf", &[I64, I64], &[F64], FEAT_GENESIS),
    env_sig("__cmptf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__eqtf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__netf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__getf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__gttf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__letf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__lttf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
    env_sig("__unordtf2", &[I64, I64, I64, I64], &[I32], FEAT_GENESIS),
];

/// Exact signature table of all **58** `eosio_injection.*` SoftFloat host functions.
pub const INJECTED_HOST_SIGNATURES: [HostFnSignature; 58] = [
    // 20 f32 ops
    inj_sig("_eosio_f32_add", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_sub", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_div", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_mul", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_min", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_max", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_copysign", &[F32, F32], &[F32]),
    inj_sig("_eosio_f32_abs", &[F32], &[F32]),
    inj_sig("_eosio_f32_neg", &[F32], &[F32]),
    inj_sig("_eosio_f32_sqrt", &[F32], &[F32]),
    inj_sig("_eosio_f32_ceil", &[F32], &[F32]),
    inj_sig("_eosio_f32_floor", &[F32], &[F32]),
    inj_sig("_eosio_f32_trunc", &[F32], &[F32]),
    inj_sig("_eosio_f32_nearest", &[F32], &[F32]),
    inj_sig("_eosio_f32_eq", &[F32, F32], &[I32]),
    inj_sig("_eosio_f32_ne", &[F32, F32], &[I32]),
    inj_sig("_eosio_f32_lt", &[F32, F32], &[I32]),
    inj_sig("_eosio_f32_le", &[F32, F32], &[I32]),
    inj_sig("_eosio_f32_gt", &[F32, F32], &[I32]),
    inj_sig("_eosio_f32_ge", &[F32, F32], &[I32]),
    // 20 f64 ops
    inj_sig("_eosio_f64_add", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_sub", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_div", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_mul", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_min", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_max", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_copysign", &[F64, F64], &[F64]),
    inj_sig("_eosio_f64_abs", &[F64], &[F64]),
    inj_sig("_eosio_f64_neg", &[F64], &[F64]),
    inj_sig("_eosio_f64_sqrt", &[F64], &[F64]),
    inj_sig("_eosio_f64_ceil", &[F64], &[F64]),
    inj_sig("_eosio_f64_floor", &[F64], &[F64]),
    inj_sig("_eosio_f64_trunc", &[F64], &[F64]),
    inj_sig("_eosio_f64_nearest", &[F64], &[F64]),
    inj_sig("_eosio_f64_eq", &[F64, F64], &[I32]),
    inj_sig("_eosio_f64_ne", &[F64, F64], &[I32]),
    inj_sig("_eosio_f64_lt", &[F64, F64], &[I32]),
    inj_sig("_eosio_f64_le", &[F64, F64], &[I32]),
    inj_sig("_eosio_f64_gt", &[F64, F64], &[I32]),
    inj_sig("_eosio_f64_ge", &[F64, F64], &[I32]),
    // 18 conversion ops
    inj_sig("_eosio_f32_promote", &[F32], &[F64]),
    inj_sig("_eosio_f64_demote", &[F64], &[F32]),
    inj_sig("_eosio_f32_trunc_i32s", &[F32], &[I32]),
    inj_sig("_eosio_f64_trunc_i32s", &[F64], &[I32]),
    inj_sig("_eosio_f32_trunc_i32u", &[F32], &[I32]),
    inj_sig("_eosio_f64_trunc_i32u", &[F64], &[I32]),
    inj_sig("_eosio_f32_trunc_i64s", &[F32], &[I64]),
    inj_sig("_eosio_f64_trunc_i64s", &[F64], &[I64]),
    inj_sig("_eosio_f32_trunc_i64u", &[F32], &[I64]),
    inj_sig("_eosio_f64_trunc_i64u", &[F64], &[I64]),
    inj_sig("_eosio_i32_to_f32", &[I32], &[F32]),
    inj_sig("_eosio_i64_to_f32", &[I64], &[F32]),
    inj_sig("_eosio_ui32_to_f32", &[I32], &[F32]),
    inj_sig("_eosio_ui64_to_f32", &[I64], &[F32]),
    inj_sig("_eosio_i32_to_f64", &[I32], &[F64]),
    inj_sig("_eosio_i64_to_f64", &[I64], &[F64]),
    inj_sig("_eosio_ui32_to_f64", &[I32], &[F64]),
    inj_sig("_eosio_ui64_to_f64", &[I64], &[F64]),
];

/// Exact WebAssembly MVP type signatures for the **3** Modern Profile `(0, 1)` cross-chain
/// cryptographic verification `env.*` host intrinsics gated by [`FEAT_MODERN_CRYPTO_V1`]:
/// - `ed25519_verify(msg_ptr, msg_len, sig_ptr, sig_len, pub_ptr, pub_len) -> i32`
/// - `schnorr_bip340_verify(msg_ptr, msg_len, sig_ptr, sig_len, pub_ptr, pub_len) -> i32`
/// - `p256_verify(digest_ptr, digest_len, sig_ptr, sig_len, pub_ptr, pub_len) -> i32`
///
/// Never included in [`ENV_HOST_SIGNATURES`] (exact 197 Spring legacy intrinsics) or
/// [`whitelisted_intrinsics_for_mask`] for Legacy Profile `(0, 0)`.
pub const MODERN_CRYPTO_ENV_HOST_SIGNATURES: [HostFnSignature; 3] = [
    env_sig(
        "ed25519_verify",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_MODERN_CRYPTO_V1,
    ),
    env_sig(
        "schnorr_bip340_verify",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_MODERN_CRYPTO_V1,
    ),
    env_sig(
        "p256_verify",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
        FEAT_MODERN_CRYPTO_V1,
    ),
];

/// Four pointer/length pairs (message, hex signature, hex exponent, hex modulus).
/// This genesis extension requires its own explicit `custom_intrinsics` entry.
/// It belongs to neither the Spring table nor the modern profile defaults.
pub const RSA_SHA256_VERIFY_HOST_SIGNATURE: HostFnSignature =
    env_sig("verify_rsa_sha256_sig", &[I32; 8], &[I32], FEAT_GENESIS);

/// Host signatures enabled by explicit chain policy on either execution profile.
/// The point operations write through their final pointer/length pair.
pub const MODERN_CRYPTO_V2_HOST_SIGNATURES: [HostFnSignature; 7] = [
    env_sig(
        "ed25519_point_add",
        &[I32; 6],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig(
        "ed25519_scalar_mult_base",
        &[I32; 4],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig(
        "ed25519_weighted_sum",
        &[I32; 6],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig(
        "ed25519_verify_batch",
        &[I32; 8],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig(
        "secp256k1_point_add",
        &[I32; 6],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig(
        "secp256k1_weighted_sum",
        &[I32; 6],
        &[I32],
        FEAT_MODERN_CRYPTO_V2,
    ),
    env_sig("bip340_verify", &[I32; 6], &[I32], FEAT_MODERN_CRYPTO_V2),
];

/// Resolve a V2 signature without implying that the chain has activated it.
#[must_use]
pub fn lookup_modern_crypto_v2_host_signature(
    module: &str,
    name: &str,
) -> Option<&'static HostFnSignature> {
    MODERN_CRYPTO_V2_HOST_SIGNATURES
        .iter()
        .find(|s| s.module == module && s.name == name)
}

/// Exact WebAssembly MVP type signatures for Ultra (`ProtocolProfile::UltraV1`) `env.*`
/// host intrinsics.
///
/// Strictly excluded from [`ENV_HOST_SIGNATURES`] (exact 197 Spring intrinsics) and
/// [`lookup_host_signature`] so [`crate::LegacyProfile`] `(0, 0)` stays untouched.
pub const ULTRA_ENV_HOST_SIGNATURES: [HostFnSignature; 5] = [
    env_sig("get_account_ram_usage", &[I64, I32], &[], FEAT_GENESIS),
    env_sig("get_account_power_usage", &[I64, I32], &[], FEAT_GENESIS),
    env_sig("set_tx_ranking_algorithm", &[I32], &[], FEAT_GENESIS),
    env_sig(
        "string_to_public_key",
        &[I32, I32, I32, I32],
        &[I32],
        FEAT_GENESIS,
    ),
    env_sig(
        "eosio_assert_code_name_what_message",
        &[I32, I64, I32, I32, I32],
        &[],
        FEAT_GENESIS,
    ),
];

/// Exact names of the 5 Ultra host intrinsics whitelisted at Ultra genesis.
pub const ULTRA_GENESIS_INTRINSIC_NAMES: [&str; 5] = [
    "get_account_ram_usage",
    "get_account_power_usage",
    "set_tx_ranking_algorithm",
    "string_to_public_key",
    "eosio_assert_code_name_what_message",
];

/// Looks up one of the 5 Ultra (`ProtocolProfile::UltraV1`) host function signatures.
#[must_use]
pub fn lookup_ultra_host_signature(module: &str, name: &str) -> Option<&'static HostFnSignature> {
    if module != "env" {
        return None;
    }
    ULTRA_ENV_HOST_SIGNATURES.iter().find(|s| s.name == name)
}

/// Returns `true` iff `name` is one of the 5 Ultra-only host intrinsics.
#[must_use]
pub fn is_ultra_intrinsic(name: &str) -> bool {
    ULTRA_ENV_HOST_SIGNATURES.iter().any(|s| s.name == name)
}

/// Looks up a registered Spring legacy `(0, 0)` host function signature by `(module, name)`.
///
/// Strictly excludes Modern Profile `(0, 1)` extension intrinsics so Legacy Profile `(0, 0)`
/// validation behavior remains 100% untouched.
pub fn lookup_host_signature(module: &str, name: &str) -> Option<&'static HostFnSignature> {
    if module == "env" {
        ENV_HOST_SIGNATURES.iter().find(|s| s.name == name)
    } else if module == INJECTED_MODULE_NAME {
        INJECTED_HOST_SIGNATURES.iter().find(|s| s.name == name)
    } else {
        None
    }
}

/// Looks up a Modern Profile `(0, 1)` cross-chain cryptographic verification host signature
/// (`env.ed25519_verify`, `env.schnorr_bip340_verify`, `env.p256_verify`).
#[must_use]
pub fn lookup_modern_crypto_host_signature(
    module: &str,
    name: &str,
) -> Option<&'static HostFnSignature> {
    if module != "env" {
        return None;
    }
    MODERN_CRYPTO_ENV_HOST_SIGNATURES
        .iter()
        .find(|s| s.name == name)
}

/// Returns `true` iff `name` is one of the 3 Modern Profile `(0, 1)` cross-chain verification
/// intrinsics (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
#[must_use]
pub fn is_modern_crypto_intrinsic(name: &str) -> bool {
    MODERN_CRYPTO_ENV_HOST_SIGNATURES
        .iter()
        .any(|s| s.name == name)
}

/// Returns the list of whitelisted legacy `(0, 0)` `env.*` intrinsic names active under
/// `feature_mask`.
///
/// Pass `FEAT_GENESIS` (`0`) for the 168 genesis intrinsics only, or `FEAT_ALL` for all 197
/// Spring legacy intrinsics. Never includes Modern Profile `(0, 1)` intrinsics even if
/// [`FEAT_MODERN_CRYPTO_V1`] is set in `feature_mask`.
pub fn whitelisted_intrinsics_for_mask(feature_mask: u32) -> Vec<&'static str> {
    ENV_HOST_SIGNATURES
        .iter()
        .filter(|s| s.feature_bit == FEAT_GENESIS || (feature_mask & s.feature_bit) != 0)
        .map(|s| s.name)
        .collect()
}

/// Returns the list of whitelisted `env.*` intrinsic names active for Modern Profile `(0, 1)`
/// under `feature_mask`, appending only the requested crypto tables. V2 still
/// requires explicit chain policy during validation and dispatch.
pub fn whitelisted_intrinsics_for_modern_mask(feature_mask: u32) -> Vec<&'static str> {
    let mut out = whitelisted_intrinsics_for_mask(feature_mask);
    for sig in MODERN_CRYPTO_ENV_HOST_SIGNATURES
        .iter()
        .chain(&MODERN_CRYPTO_V2_HOST_SIGNATURES)
    {
        if (feature_mask & sig.feature_bit) != 0 {
            out.push(sig.name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn signature_tables_have_exact_197_env_and_58_injected_unique_entries() {
        assert_eq!(ENV_HOST_SIGNATURES.len(), 197);
        assert_eq!(INJECTED_HOST_SIGNATURES.len(), 58);

        let mut env_names = HashSet::new();
        let mut genesis_count = 0usize;
        for sig in &ENV_HOST_SIGNATURES {
            assert_eq!(sig.module, "env");
            assert!(env_names.insert(sig.name), "duplicate env fn {}", sig.name);
            if sig.feature_bit == FEAT_GENESIS {
                genesis_count += 1;
            }
        }
        assert_eq!(genesis_count, 168);
        assert_eq!(whitelisted_intrinsics_for_mask(FEAT_GENESIS).len(), 168);
        assert_eq!(whitelisted_intrinsics_for_mask(FEAT_ALL).len(), 197);

        let mut inj_names = HashSet::new();
        for sig in &INJECTED_HOST_SIGNATURES {
            assert_eq!(sig.module, INJECTED_MODULE_NAME);
            assert!(
                inj_names.insert(sig.name),
                "duplicate injected fn {}",
                sig.name
            );
        }
    }

    #[test]
    fn modern_crypto_v1_gate_is_excluded_from_legacy_feat_all_and_197_tables() {
        assert_eq!(FEAT_ALL & FEAT_MODERN_CRYPTO_V1, 0);
        assert_eq!(MODERN_CRYPTO_ENV_HOST_SIGNATURES.len(), 3);

        // Legacy mask lookup never includes modern crypto intrinsics even if bit is set.
        assert_eq!(whitelisted_intrinsics_for_mask(FEAT_ALL).len(), 197);
        assert_eq!(
            whitelisted_intrinsics_for_mask(FEAT_ALL | FEAT_MODERN_CRYPTO_V1).len(),
            197
        );
        assert_eq!(whitelisted_intrinsics_for_mask(u32::MAX).len(), 197);

        // Modern mask includes the 3 cross-chain intrinsics ONLY when FEAT_MODERN_CRYPTO_V1 is set.
        assert_eq!(whitelisted_intrinsics_for_modern_mask(FEAT_ALL).len(), 197);
        let modern_wl = whitelisted_intrinsics_for_modern_mask(FEAT_ALL | FEAT_MODERN_CRYPTO_V1);
        assert_eq!(modern_wl.len(), 200);
        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            assert!(modern_wl.contains(&name));
            assert!(is_modern_crypto_intrinsic(name));
            assert!(lookup_host_signature("env", name).is_none());
            let sig = lookup_modern_crypto_host_signature("env", name)
                .expect("modern crypto signature registered");
            assert_eq!(sig.params, &[I32, I32, I32, I32, I32, I32]);
            assert_eq!(sig.results, &[I32]);
            assert_eq!(sig.feature_bit, FEAT_MODERN_CRYPTO_V1);
            assert!(lookup_modern_crypto_host_signature("other", name).is_none());
        }
        assert!(!is_modern_crypto_intrinsic("k1_recover"));
    }
}
