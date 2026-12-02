//! Canonical Antelope Spring `env.*` host intrinsic registry (197 functions)
//! and 128-bit / float compiler builtin set (34 functions).
//!
//! Extracted verbatim from Spring `libraries/chain/webassembly/runtimes/eos-vm.cpp:351-652`
//! (`168` genesis intrinsics + `29` protocol-feature additions = `197` standard `env.*`
//! host functions; excluding the `58` injected `eosio_injection._eosio_*` SoftFloat ops).

use std::collections::BTreeSet;
use std::sync::LazyLock;

/// All 197 contract-callable `env.*` host functions registered in Antelope Spring.
pub const SPRING_STANDARD_ENV_INTRINSICS: &[&str] = &[
    // Context-free API (1)
    "get_context_free_data",
    // Privileged API (16)
    "is_feature_active",
    "activate_feature",
    "preactivate_feature",
    "set_resource_limits",
    "get_resource_limits",
    "get_parameters_packed",
    "set_parameters_packed",
    "get_wasm_parameters_packed",
    "set_wasm_parameters_packed",
    "set_proposed_producers",
    "set_proposed_producers_ex",
    "get_blockchain_parameters_packed",
    "set_blockchain_parameters_packed",
    "is_privileged",
    "set_privileged",
    "set_finalizers",
    // Producer API (1)
    "get_active_producers",
    // Crypto API (10)
    "assert_recover_key",
    "recover_key",
    "assert_sha256",
    "assert_sha1",
    "assert_sha512",
    "assert_ripemd160",
    "sha256",
    "sha1",
    "sha512",
    "ripemd160",
    // Permission API (4)
    "check_transaction_authorization",
    "check_permission_authorization",
    "get_permission_last_used",
    "get_account_creation_time",
    // Authorization API (6)
    "require_auth",
    "require_auth2",
    "has_auth",
    "require_recipient",
    "is_account",
    "get_code_hash",
    // System API (4)
    "current_time",
    "publication_time",
    "is_feature_activated",
    "get_sender",
    // Context-free system API (5)
    "abort",
    "eosio_assert",
    "eosio_assert_message",
    "eosio_assert_code",
    "eosio_exit",
    // Action API (4)
    "read_action_data",
    "action_data_size",
    "current_receiver",
    "set_action_return_value",
    // Console API (11)
    "prints",
    "prints_l",
    "printi",
    "printui",
    "printi128",
    "printui128",
    "printsf",
    "printdf",
    "printqf",
    "printn",
    "printhex",
    // Database primary index API (10)
    "db_store_i64",
    "db_update_i64",
    "db_remove_i64",
    "db_get_i64",
    "db_next_i64",
    "db_previous_i64",
    "db_find_i64",
    "db_lowerbound_i64",
    "db_upperbound_i64",
    "db_end_i64",
    // Database uint64 secondary index API (10)
    "db_idx64_store",
    "db_idx64_update",
    "db_idx64_remove",
    "db_idx64_find_secondary",
    "db_idx64_find_primary",
    "db_idx64_lowerbound",
    "db_idx64_upperbound",
    "db_idx64_end",
    "db_idx64_next",
    "db_idx64_previous",
    // Database uint128 secondary index API (10)
    "db_idx128_store",
    "db_idx128_update",
    "db_idx128_remove",
    "db_idx128_find_secondary",
    "db_idx128_find_primary",
    "db_idx128_lowerbound",
    "db_idx128_upperbound",
    "db_idx128_end",
    "db_idx128_next",
    "db_idx128_previous",
    // Database 256-bit secondary index API (10)
    "db_idx256_store",
    "db_idx256_update",
    "db_idx256_remove",
    "db_idx256_find_secondary",
    "db_idx256_find_primary",
    "db_idx256_lowerbound",
    "db_idx256_upperbound",
    "db_idx256_end",
    "db_idx256_next",
    "db_idx256_previous",
    // Database double secondary index API (10)
    "db_idx_double_store",
    "db_idx_double_update",
    "db_idx_double_remove",
    "db_idx_double_find_secondary",
    "db_idx_double_find_primary",
    "db_idx_double_lowerbound",
    "db_idx_double_upperbound",
    "db_idx_double_end",
    "db_idx_double_next",
    "db_idx_double_previous",
    // Database long double secondary index API (10)
    "db_idx_long_double_store",
    "db_idx_long_double_update",
    "db_idx_long_double_remove",
    "db_idx_long_double_find_secondary",
    "db_idx_long_double_find_primary",
    "db_idx_long_double_lowerbound",
    "db_idx_long_double_upperbound",
    "db_idx_long_double_end",
    "db_idx_long_double_next",
    "db_idx_long_double_previous",
    // Memory API (4)
    "memcpy",
    "memmove",
    "memcmp",
    "memset",
    // Transaction API (4)
    "send_inline",
    "send_context_free_inline",
    "send_deferred",
    "cancel_deferred",
    // Context-free transaction API (6)
    "read_transaction",
    "transaction_size",
    "expiration",
    "tapos_block_num",
    "tapos_block_prefix",
    "get_action",
    // Compiler builtins: 128-bit integer ops (9)
    "__ashlti3",
    "__ashrti3",
    "__lshlti3",
    "__lshrti3",
    "__divti3",
    "__udivti3",
    "__multi3",
    "__modti3",
    "__umodti3",
    // Compiler builtins: 128-bit SoftFloat / float-i128 conversions (34)
    "__addtf3",
    "__subtf3",
    "__multf3",
    "__divtf3",
    "__negtf2",
    "__extendsftf2",
    "__extenddftf2",
    "__trunctfdf2",
    "__trunctfsf2",
    "__fixtfsi",
    "__fixtfdi",
    "__fixtfti",
    "__fixunstfsi",
    "__fixunstfdi",
    "__fixunstfti",
    "__fixsfti",
    "__fixdfti",
    "__fixunssfti",
    "__fixunsdfti",
    "__floatsidf",
    "__floatsitf",
    "__floatditf",
    "__floatunsitf",
    "__floatunditf",
    "__floattidf",
    "__floatuntidf",
    "__cmptf2",
    "__eqtf2",
    "__netf2",
    "__getf2",
    "__gttf2",
    "__letf2",
    "__lttf2",
    "__unordtf2",
    // GET_BLOCK_NUM protocol feature (1)
    "get_block_num",
    // CRYPTO_PRIMITIVES protocol feature (7)
    "alt_bn128_add",
    "alt_bn128_mul",
    "alt_bn128_pair",
    "mod_exp",
    "blake2_f",
    "sha3",
    "k1_recover",
    // BLS_PRIMITIVES2 protocol feature (10)
    "bls_g1_add",
    "bls_g2_add",
    "bls_g1_weighted_sum",
    "bls_g2_weighted_sum",
    "bls_pairing",
    "bls_g1_map",
    "bls_g2_map",
    "bls_fp_mod",
    "bls_fp_mul",
    "bls_fp_exp",
];

/// All 34 float / 128-bit SoftFloat (`f128` / `tf` / `i128<->float`) compiler builtins.
pub const SOFTFLOAT_128_BUILTINS: &[&str] = &[
    "__addtf3",
    "__subtf3",
    "__multf3",
    "__divtf3",
    "__negtf2",
    "__extendsftf2",
    "__extenddftf2",
    "__trunctfdf2",
    "__trunctfsf2",
    "__fixtfsi",
    "__fixtfdi",
    "__fixtfti",
    "__fixunstfsi",
    "__fixunstfdi",
    "__fixunstfti",
    "__fixsfti",
    "__fixdfti",
    "__fixunssfti",
    "__fixunsdfti",
    "__floatsidf",
    "__floatsitf",
    "__floatditf",
    "__floatunsitf",
    "__floatunditf",
    "__floattidf",
    "__floatuntidf",
    "__cmptf2",
    "__eqtf2",
    "__netf2",
    "__getf2",
    "__gttf2",
    "__letf2",
    "__lttf2",
    "__unordtf2",
];

static STANDARD_SET: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    SPRING_STANDARD_ENV_INTRINSICS
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
});

static SOFTFLOAT_128_SET: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    SOFTFLOAT_128_BUILTINS
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
});

/// Returns `true` if `module == "env"` and `name` is one of Spring's 197 standard intrinsics.
#[must_use]
pub fn is_spring_standard_intrinsic(module: &str, name: &str) -> bool {
    module == "env" && STANDARD_SET.contains(name)
}

/// Returns `true` if `module == "env"` and `name` is one of the 34 float/128-bit SoftFloat builtins.
#[must_use]
pub fn is_softfloat_128_builtin(module: &str, name: &str) -> bool {
    module == "env" && SOFTFLOAT_128_SET.contains(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_standard_intrinsic_count_is_exact_197() {
        assert_eq!(SPRING_STANDARD_ENV_INTRINSICS.len(), 197);
        assert_eq!(STANDARD_SET.len(), 197, "duplicate intrinsic name in list");
    }

    #[test]
    fn softfloat_128_builtin_count_is_exact_34_and_subset_of_standard() {
        assert_eq!(SOFTFLOAT_128_BUILTINS.len(), 34);
        assert_eq!(SOFTFLOAT_128_SET.len(), 34);
        for &name in SOFTFLOAT_128_BUILTINS {
            assert!(
                is_spring_standard_intrinsic("env", name),
                "{name} must be in SPRING_STANDARD_ENV_INTRINSICS"
            );
        }
    }
}
