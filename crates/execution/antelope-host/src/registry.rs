//! Complete registry of all 197 contract-callable `env.*` Antelope host intrinsics:
//! **168** genesis intrinsics + **29** protocol-feature-gated intrinsics across **11**
//! builtin protocol features.
//!
//! Verified 1:1 against `AntelopeIO/spring` (`libraries/chain/genesis_intrinsics.cpp:5-174`,
//! `libraries/chain/controller.cpp:6304-6435`, and
//! `libraries/chain/webassembly/runtimes/eos-vm.cpp:351-652`).

/// Number of `env.*` host functions whitelisted at genesis (`genesis_intrinsics.cpp`).
pub const GENESIS_INTRINSIC_COUNT: usize = 168;

/// Number of `env.*` host functions activated across 11 builtin protocol features (`controller.cpp`).
pub const FEATURE_INTRINSIC_COUNT: usize = 29;

/// Total contract-callable `env.*` host functions registered in Spring (`168 + 29 = 197`).
pub const TOTAL_INTRINSIC_COUNT: usize = GENESIS_INTRINSIC_COUNT + FEATURE_INTRINSIC_COUNT;

/// Protocol feature gate controlling when an `env.*` intrinsic enters
/// `protocol_state_object.whitelisted_intrinsics`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum ActivationGate {
    /// Available from chain genesis (`genesis_intrinsics.cpp`).
    Genesis,
    /// `PREACTIVATE_FEATURE` (+2: `preactivate_feature`, `is_feature_activated`).
    PreactivateFeature,
    /// `GET_SENDER` (+1: `get_sender`).
    GetSender,
    /// `WTMSIG_BLOCK_SIGNATURES` (+1: `set_proposed_producers_ex`).
    WtmsigBlockSignatures,
    /// `ACTION_RETURN_VALUE` (+1: `set_action_return_value`).
    ActionReturnValue,
    /// `CONFIGURABLE_WASM_LIMITS2` (+2: `set_wasm_parameters_packed`, `get_wasm_parameters_packed`).
    ConfigurableWasmLimits,
    /// `BLOCKCHAIN_PARAMETERS` (+2: `get_parameters_packed`, `set_parameters_packed`).
    BlockchainParameters,
    /// `GET_CODE_HASH` (+1: `get_code_hash`).
    GetCodeHash,
    /// `GET_BLOCK_NUM` (+1: `get_block_num`).
    GetBlockNum,
    /// `CRYPTO_PRIMITIVES` (+7: `alt_bn128_*`, `mod_exp`, `blake2_f`, `sha3`, `k1_recover`).
    CryptoPrimitives,
    /// `BLS_PRIMITIVES2` (+10: `bls_*`).
    BlsPrimitives,
    /// `SAVANNA` (+1: `set_finalizers`).
    Savanna,
    /// `PQ_SIGNATURES` (+3 post-quantum verification intrinsics: `mldsa_verify`, `lms_verify`, `fndsa_verify`).
    /// Never included in Legacy Profile `(0, 0)` or the 197-entry Spring table.
    PqSignatures,
    /// `MODERN_CRYPTO_V1` (+3 Modern Profile `(0, 1)` cross-chain verification intrinsics:
    /// `ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
    /// Never included in Legacy Profile `(0, 0)` or the 197-entry Spring table.
    ModernCryptoV1,
    /// Explicit per-chain curve operations, Ed25519 batch verification and BIP-340 alias.
    ModernCryptoV2,
    /// Legacy RSA PKCS#1 v1.5 extension enabled by ChainSpec custom_intrinsics.
    RsaSha256Verify,
    /// Wire `sysio` v1 runtime profile (`Wire-Network/wire-sysio@6508c9e8`).
    /// Never included in Spring's 197-entry table [`HOST_INTRINSICS`].
    WireSysioV1,
    /// Ultra (`ProtocolProfile::UltraV1`) runtime profile.
    /// Never included in Spring's 197-entry table [`HOST_INTRINSICS`].
    UltraV1,
}

impl ActivationGate {
    /// All 11 non-genesis protocol features that add intrinsics to the whitelist.
    pub const ALL_FEATURE_GATES: [Self; 11] = [
        Self::PreactivateFeature,
        Self::GetSender,
        Self::WtmsigBlockSignatures,
        Self::ActionReturnValue,
        Self::ConfigurableWasmLimits,
        Self::BlockchainParameters,
        Self::GetCodeHash,
        Self::GetBlockNum,
        Self::CryptoPrimitives,
        Self::BlsPrimitives,
        Self::Savanna,
    ];
}

/// Functional API group matching the section layout of `eos-vm.cpp`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum IntrinsicCategory {
    ContextFreeData,
    Privileged,
    Producer,
    Crypto,
    Permission,
    Authorization,
    System,
    ContextFreeSystem,
    Action,
    Console,
    Database,
    Memory,
    Transaction,
    ContextFreeTransaction,
    CompilerBuiltin,
    BlockNum,
    CryptoPrimitives,
    BlsPrimitives,
    PostQuantumCrypto,
    ModernCrypto,
    /// Wire `sysio` KV database API (`kv_*` and `kv_idx_*`).
    KvDatabase,
}

/// Metadata entry for a single contract-callable `env.*` host function.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct HostIntrinsic {
    /// Exact exported symbol name in module `"env"`.
    pub name: &'static str,
    /// Genesis or protocol feature gate that whitelists this intrinsic.
    pub gate: ActivationGate,
    /// Functional API category.
    pub category: IntrinsicCategory,
    /// `true` if callable inside context-free actions (`REGISTER_CF_*` / `REGISTER_LEGACY_CF_*`).
    pub context_free_allowed: bool,
    /// `true` if callable ONLY inside context-free actions (`REGISTER_LEGACY_CF_ONLY_*`).
    pub context_free_only: bool,
    /// `true` if guarded by `privileged_check`.
    pub privileged_only: bool,
}

const fn entry(
    name: &'static str,
    gate: ActivationGate,
    category: IntrinsicCategory,
    context_free_allowed: bool,
    privileged_only: bool,
) -> HostIntrinsic {
    HostIntrinsic {
        name,
        gate,
        category,
        context_free_allowed,
        context_free_only: false,
        privileged_only,
    }
}

const fn cf_only_entry(
    name: &'static str,
    gate: ActivationGate,
    category: IntrinsicCategory,
) -> HostIntrinsic {
    HostIntrinsic {
        name,
        gate,
        category,
        context_free_allowed: true,
        context_free_only: true,
        privileged_only: false,
    }
}

/// Complete static registry of all **197** Spring `env.*` host functions
/// (168 genesis + 29 across 11 protocol features).
pub const HOST_INTRINSICS: [HostIntrinsic; TOTAL_INTRINSIC_COUNT] = [
    // =========================================================================
    // GENESIS INTRINSICS (168 entries — genesis_intrinsics.cpp:5-174)
    // =========================================================================

    // 43 compiler builtins (9 i128 integer + 34 float/f128/i128-float)
    entry(
        "__ashrti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__lshlti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__lshrti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__ashlti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__divti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__udivti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__modti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__umodti3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__multi3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__addtf3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__subtf3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__multf3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__divtf3",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__eqtf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__netf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__getf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__gttf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__lttf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__letf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__cmptf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__unordtf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__negtf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatsitf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatunsitf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatditf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatunditf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floattidf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatuntidf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__floatsidf",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__extendsftf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__extenddftf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixtfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixtfdi",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixtfsi",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixunstfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixunstfdi",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixunstfsi",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixsfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixdfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixunssfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__fixunsdfti",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__trunctfdf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    entry(
        "__trunctfsf2",
        ActivationGate::Genesis,
        IntrinsicCategory::CompilerBuiltin,
        true,
        false,
    ),
    // 9 genesis privileged functions
    entry(
        "is_feature_active",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "activate_feature",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "get_resource_limits",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "set_resource_limits",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "set_proposed_producers",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "get_blockchain_parameters_packed",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "set_blockchain_parameters_packed",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "is_privileged",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "set_privileged",
        ActivationGate::Genesis,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    // 1 producer function
    entry(
        "get_active_producers",
        ActivationGate::Genesis,
        IntrinsicCategory::Producer,
        false,
        false,
    ),
    // 60 database functions (50 secondary + 10 primary)
    entry(
        "db_idx64_store",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_remove",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_update",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_find_primary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_find_secondary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_lowerbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_upperbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_end",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_next",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx64_previous",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_store",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_remove",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_update",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_find_primary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_find_secondary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_lowerbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_upperbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_end",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_next",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx128_previous",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_store",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_remove",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_update",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_find_primary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_find_secondary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_lowerbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_upperbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_end",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_next",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx256_previous",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_store",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_remove",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_update",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_find_primary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_find_secondary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_lowerbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_upperbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_end",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_next",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_double_previous",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_store",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_remove",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_update",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_find_primary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_find_secondary",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_lowerbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_upperbound",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_end",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_next",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_idx_long_double_previous",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_store_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_update_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_remove_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_get_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_next_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_previous_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_find_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_lowerbound_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_upperbound_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    entry(
        "db_end_i64",
        ActivationGate::Genesis,
        IntrinsicCategory::Database,
        false,
        false,
    ),
    // 10 genesis crypto functions
    entry(
        "assert_recover_key",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "recover_key",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "assert_sha256",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "assert_sha1",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "assert_sha512",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "assert_ripemd160",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "sha1",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "sha256",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "sha512",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    entry(
        "ripemd160",
        ActivationGate::Genesis,
        IntrinsicCategory::Crypto,
        true,
        false,
    ),
    // 4 permission functions
    entry(
        "check_transaction_authorization",
        ActivationGate::Genesis,
        IntrinsicCategory::Permission,
        false,
        false,
    ),
    entry(
        "check_permission_authorization",
        ActivationGate::Genesis,
        IntrinsicCategory::Permission,
        false,
        false,
    ),
    entry(
        "get_permission_last_used",
        ActivationGate::Genesis,
        IntrinsicCategory::Permission,
        false,
        false,
    ),
    entry(
        "get_account_creation_time",
        ActivationGate::Genesis,
        IntrinsicCategory::Permission,
        false,
        false,
    ),
    // 2 genesis system functions
    entry(
        "current_time",
        ActivationGate::Genesis,
        IntrinsicCategory::System,
        false,
        false,
    ),
    entry(
        "publication_time",
        ActivationGate::Genesis,
        IntrinsicCategory::System,
        false,
        false,
    ),
    // 5 context-free system functions
    entry(
        "abort",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    entry(
        "eosio_assert",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    entry(
        "eosio_assert_message",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    entry(
        "eosio_assert_code",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    entry(
        "eosio_exit",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    // 3 genesis action functions
    entry(
        "read_action_data",
        ActivationGate::Genesis,
        IntrinsicCategory::Action,
        true,
        false,
    ),
    entry(
        "action_data_size",
        ActivationGate::Genesis,
        IntrinsicCategory::Action,
        true,
        false,
    ),
    entry(
        "current_receiver",
        ActivationGate::Genesis,
        IntrinsicCategory::Action,
        true,
        false,
    ),
    // 5 genesis authorization functions
    entry(
        "require_recipient",
        ActivationGate::Genesis,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    entry(
        "require_auth",
        ActivationGate::Genesis,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    entry(
        "require_auth2",
        ActivationGate::Genesis,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    entry(
        "has_auth",
        ActivationGate::Genesis,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    entry(
        "is_account",
        ActivationGate::Genesis,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    // 11 console functions
    entry(
        "prints",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "prints_l",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printi",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printui",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printi128",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printui128",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printsf",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printdf",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printqf",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printn",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    entry(
        "printhex",
        ActivationGate::Genesis,
        IntrinsicCategory::Console,
        true,
        false,
    ),
    // 6 context-free transaction functions
    entry(
        "read_transaction",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    entry(
        "transaction_size",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    entry(
        "expiration",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    entry(
        "tapos_block_prefix",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    entry(
        "tapos_block_num",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    entry(
        "get_action",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
    ),
    // 4 transaction functions
    entry(
        "send_inline",
        ActivationGate::Genesis,
        IntrinsicCategory::Transaction,
        false,
        false,
    ),
    entry(
        "send_context_free_inline",
        ActivationGate::Genesis,
        IntrinsicCategory::Transaction,
        false,
        false,
    ),
    entry(
        "send_deferred",
        ActivationGate::Genesis,
        IntrinsicCategory::Transaction,
        false,
        false,
    ),
    entry(
        "cancel_deferred",
        ActivationGate::Genesis,
        IntrinsicCategory::Transaction,
        false,
        false,
    ),
    // 1 context-free data function (`REGISTER_LEGACY_CF_ONLY_HOST_FUNCTION` in Spring)
    cf_only_entry(
        "get_context_free_data",
        ActivationGate::Genesis,
        IntrinsicCategory::ContextFreeData,
    ),
    // 4 memory functions
    entry(
        "memcpy",
        ActivationGate::Genesis,
        IntrinsicCategory::Memory,
        true,
        false,
    ),
    entry(
        "memmove",
        ActivationGate::Genesis,
        IntrinsicCategory::Memory,
        true,
        false,
    ),
    entry(
        "memcmp",
        ActivationGate::Genesis,
        IntrinsicCategory::Memory,
        true,
        false,
    ),
    entry(
        "memset",
        ActivationGate::Genesis,
        IntrinsicCategory::Memory,
        true,
        false,
    ),
    // =========================================================================
    // PROTOCOL-FEATURE-GATED INTRINSICS (29 entries across 11 features — controller.cpp:6304-6435)
    // =========================================================================

    // 1. PREACTIVATE_FEATURE (+2)
    entry(
        "preactivate_feature",
        ActivationGate::PreactivateFeature,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "is_feature_activated",
        ActivationGate::PreactivateFeature,
        IntrinsicCategory::System,
        false,
        false,
    ),
    // 2. GET_SENDER (+1)
    entry(
        "get_sender",
        ActivationGate::GetSender,
        IntrinsicCategory::System,
        false,
        false,
    ),
    // 3. WTMSIG_BLOCK_SIGNATURES (+1)
    entry(
        "set_proposed_producers_ex",
        ActivationGate::WtmsigBlockSignatures,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    // 4. ACTION_RETURN_VALUE (+1)
    entry(
        "set_action_return_value",
        ActivationGate::ActionReturnValue,
        IntrinsicCategory::Action,
        false,
        false,
    ),
    // 5. CONFIGURABLE_WASM_LIMITS2 (+2)
    entry(
        "set_wasm_parameters_packed",
        ActivationGate::ConfigurableWasmLimits,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "get_wasm_parameters_packed",
        ActivationGate::ConfigurableWasmLimits,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    // 6. BLOCKCHAIN_PARAMETERS (+2)
    entry(
        "get_parameters_packed",
        ActivationGate::BlockchainParameters,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    entry(
        "set_parameters_packed",
        ActivationGate::BlockchainParameters,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
    // 7. GET_CODE_HASH (+1)
    entry(
        "get_code_hash",
        ActivationGate::GetCodeHash,
        IntrinsicCategory::Authorization,
        false,
        false,
    ),
    // 8. GET_BLOCK_NUM (+1)
    entry(
        "get_block_num",
        ActivationGate::GetBlockNum,
        IntrinsicCategory::BlockNum,
        true,
        false,
    ),
    // 9. CRYPTO_PRIMITIVES (+7)
    entry(
        "alt_bn128_add",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "alt_bn128_mul",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "alt_bn128_pair",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "mod_exp",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "blake2_f",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "sha3",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    entry(
        "k1_recover",
        ActivationGate::CryptoPrimitives,
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    // 10. BLS_PRIMITIVES2 (+10)
    entry(
        "bls_g1_add",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_g2_add",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_g1_weighted_sum",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_g2_weighted_sum",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_pairing",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_g1_map",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_g2_map",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_fp_mod",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_fp_mul",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    entry(
        "bls_fp_exp",
        ActivationGate::BlsPrimitives,
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
    ),
    // 11. SAVANNA (+1)
    entry(
        "set_finalizers",
        ActivationGate::Savanna,
        IntrinsicCategory::Privileged,
        false,
        true,
    ),
];

/// Number of post-quantum verification `env.*` host intrinsics gated by
/// [`ActivationGate::PqSignatures`] (`mldsa_verify`, `lms_verify`, `fndsa_verify`).
pub const PQ_INTRINSIC_COUNT: usize = 3;

/// Static registry of post-quantum `env.*` host intrinsics gated strictly behind
/// [`ActivationGate::PqSignatures`] (excluded from Legacy Profile `(0, 0)` and the
/// exact 197-entry Spring table [`HOST_INTRINSICS`]).
pub const PQ_HOST_INTRINSICS: [HostIntrinsic; PQ_INTRINSIC_COUNT] = [
    entry(
        "mldsa_verify",
        ActivationGate::PqSignatures,
        IntrinsicCategory::PostQuantumCrypto,
        true,
        false,
    ),
    entry(
        "lms_verify",
        ActivationGate::PqSignatures,
        IntrinsicCategory::PostQuantumCrypto,
        true,
        false,
    ),
    entry(
        "fndsa_verify",
        ActivationGate::PqSignatures,
        IntrinsicCategory::PostQuantumCrypto,
        true,
        false,
    ),
];

/// Number of Modern Execution Profile `(0, 1)` cross-chain cryptographic verification
/// `env.*` host intrinsics gated by [`ActivationGate::ModernCryptoV1`]
/// (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
pub const MODERN_CRYPTO_INTRINSIC_COUNT: usize = 3;

/// Static registry of Modern Profile `(0, 1)` cross-chain verification `env.*` host intrinsics
/// gated strictly behind [`ActivationGate::ModernCryptoV1`] (excluded from Legacy Profile `(0, 0)`
/// and the exact 197-entry Spring table [`HOST_INTRINSICS`]).
pub const MODERN_CRYPTO_HOST_INTRINSICS: [HostIntrinsic; MODERN_CRYPTO_INTRINSIC_COUNT] = [
    entry(
        "ed25519_verify",
        ActivationGate::ModernCryptoV1,
        IntrinsicCategory::ModernCrypto,
        true,
        false,
    ),
    entry(
        "schnorr_bip340_verify",
        ActivationGate::ModernCryptoV1,
        IntrinsicCategory::ModernCrypto,
        true,
        false,
    ),
    entry(
        "p256_verify",
        ActivationGate::ModernCryptoV1,
        IntrinsicCategory::ModernCrypto,
        true,
        false,
    ),
];

/// Independent of the Spring and ModernCryptoV1 registries.
pub const MODERN_CRYPTO_V2_HOST_INTRINSICS: [HostIntrinsic; 7] = [
    modern_v2("ed25519_point_add"),
    modern_v2("ed25519_scalar_mult_base"),
    modern_v2("ed25519_weighted_sum"),
    modern_v2("ed25519_verify_batch"),
    modern_v2("secp256k1_point_add"),
    modern_v2("secp256k1_weighted_sum"),
    modern_v2("bip340_verify"),
];

const fn modern_v2(name: &'static str) -> HostIntrinsic {
    entry(
        name,
        ActivationGate::ModernCryptoV2,
        IntrinsicCategory::ModernCrypto,
        true,
        false,
    )
}

/// Look up only those names gated by ModernCryptoV2.
pub fn lookup_modern_crypto_v2_intrinsic(name: &str) -> Option<&'static HostIntrinsic> {
    MODERN_CRYPTO_V2_HOST_INTRINSICS
        .iter()
        .find(|meta| meta.name == name)
}

/// Separate from the fixed Spring table and the two modern crypto profiles.
pub const RSA_SHA256_VERIFY_INTRINSIC: HostIntrinsic = entry(
    "verify_rsa_sha256_sig",
    ActivationGate::RsaSha256Verify,
    IntrinsicCategory::Crypto,
    true,
    false,
);

pub use antelope_wasm_engine::{
    ALL_INTRINSIC_IDS, INTRINSIC_ID_COUNT, IntrinsicId, UNKNOWN_INTRINSIC_ID, lookup_intrinsic_id,
};

const fn build_all_host_intrinsics() -> [HostIntrinsic; TOTAL_INTRINSIC_COUNT + PQ_INTRINSIC_COUNT]
{
    let mut all = [HOST_INTRINSICS[0]; TOTAL_INTRINSIC_COUNT + PQ_INTRINSIC_COUNT];
    let mut i = 0;
    while i < TOTAL_INTRINSIC_COUNT {
        all[i] = HOST_INTRINSICS[i];
        i += 1;
    }
    let mut j = 0;
    while j < PQ_INTRINSIC_COUNT {
        all[TOTAL_INTRINSIC_COUNT + j] = PQ_HOST_INTRINSICS[j];
        j += 1;
    }
    all
}

const ALL_HOST_INTRINSICS: [HostIntrinsic; TOTAL_INTRINSIC_COUNT + PQ_INTRINSIC_COUNT] =
    build_all_host_intrinsics();

const fn const_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Compile-time lockstep guarantee: `IntrinsicId` discriminants `0..199` map 1:1 to
// `HOST_INTRINSICS[0..197]` followed by `PQ_HOST_INTRINSICS[0..2]`.
const _: () = {
    assert!(INTRINSIC_ID_COUNT == TOTAL_INTRINSIC_COUNT + PQ_INTRINSIC_COUNT);
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        assert!(const_str_eq(
            ALL_HOST_INTRINSICS[i].name,
            ALL_INTRINSIC_IDS[i].name()
        ));
        i += 1;
    }
};

/// Bitflag indicating an intrinsic is callable inside a context-free action.
pub(crate) const FLAG_CF_ALLOWED: u8 = 1 << 0;
/// Bitflag indicating an intrinsic requires a privileged receiver account.
pub(crate) const FLAG_PRIVILEGED: u8 = 1 << 1;
/// Bitflag indicating an intrinsic is callable ONLY inside a context-free action
/// (`REGISTER_LEGACY_CF_ONLY_HOST_FUNCTION` / `context_free_check` in Spring).
pub(crate) const FLAG_CF_ONLY: u8 = 1 << 2;

const fn build_intrinsic_flags() -> [u8; INTRINSIC_ID_COUNT] {
    let mut flags = [0u8; INTRINSIC_ID_COUNT];
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        let item = &ALL_HOST_INTRINSICS[i];
        let mut f = 0u8;
        if item.context_free_allowed {
            f |= FLAG_CF_ALLOWED;
        }
        if item.privileged_only {
            f |= FLAG_PRIVILEGED;
        }
        if item.context_free_only {
            f |= FLAG_CF_ONLY;
        }
        flags[i] = f;
        i += 1;
    }
    flags
}

/// Compact 199-byte L1-resident precondition flag table indexed by [`IntrinsicId::as_usize`].
pub(crate) const INTRINSIC_FLAGS: [u8; INTRINSIC_ID_COUNT] = build_intrinsic_flags();

/// Returns static metadata for an `env.*` host intrinsic in O(1) via direct array indexing.
#[inline(always)]
pub const fn lookup_intrinsic_by_id(id: IntrinsicId) -> &'static HostIntrinsic {
    &ALL_HOST_INTRINSICS[id.as_usize()]
}

/// Looks up a Modern Profile `(0, 1)` cross-chain verification `env.*` intrinsic in
/// [`MODERN_CRYPTO_HOST_INTRINSICS`].
#[inline]
pub fn lookup_modern_crypto_intrinsic(name: &str) -> Option<&'static HostIntrinsic> {
    MODERN_CRYPTO_HOST_INTRINSICS
        .iter()
        .find(|item| item.name == name)
}

/// Looks up an `env.*` host intrinsic by exact symbol name across the 197 Spring intrinsics,
/// the post-quantum registry, and the runtime-selected crypto extensions.
#[inline]
pub fn lookup_intrinsic(name: &str) -> Option<&'static HostIntrinsic> {
    lookup_intrinsic_id(name)
        .map(lookup_intrinsic_by_id)
        .or_else(|| lookup_crypto_extension(name))
}

/// Lookup for extensions with no link-time Spring intrinsic ID.
pub(crate) fn lookup_crypto_extension(name: &str) -> Option<&'static HostIntrinsic> {
    lookup_modern_crypto_intrinsic(name)
        .or_else(|| lookup_modern_crypto_v2_intrinsic(name))
        .or_else(|| {
            (name == RSA_SHA256_VERIFY_INTRINSIC.name).then_some(&RSA_SHA256_VERIFY_INTRINSIC)
        })
}

/// Iterates over all `env.*` intrinsics activated by `gate`.
pub fn intrinsics_for_gate(gate: ActivationGate) -> impl Iterator<Item = &'static HostIntrinsic> {
    HOST_INTRINSICS
        .iter()
        .chain(PQ_HOST_INTRINSICS.iter())
        .chain(MODERN_CRYPTO_HOST_INTRINSICS.iter())
        .chain(MODERN_CRYPTO_V2_HOST_INTRINSICS.iter())
        .chain(std::iter::once(&RSA_SHA256_VERIFY_INTRINSIC))
        .filter(move |item| item.gate == gate)
}

/// Iterates over all 168 genesis `env.*` intrinsics.
pub fn genesis_intrinsics() -> impl Iterator<Item = &'static HostIntrinsic> {
    intrinsics_for_gate(ActivationGate::Genesis)
}

/// Iterates over all 29 Spring protocol-feature-gated `env.*` intrinsics.
pub fn feature_gated_intrinsics() -> impl Iterator<Item = &'static HostIntrinsic> {
    HOST_INTRINSICS
        .iter()
        .filter(|item| item.gate != ActivationGate::Genesis)
}

/// Iterates over all CNSA 2.0 post-quantum `env.*` intrinsics (`ActivationGate::PqSignatures`).
pub fn pq_intrinsics() -> impl Iterator<Item = &'static HostIntrinsic> {
    PQ_HOST_INTRINSICS.iter()
}

/// Iterates over all Modern Profile `(0, 1)` cross-chain verification `env.*` intrinsics
/// (`ActivationGate::ModernCryptoV1`).
pub fn modern_crypto_intrinsics() -> impl Iterator<Item = &'static HostIntrinsic> {
    MODERN_CRYPTO_HOST_INTRINSICS.iter()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn host_intrinsic_counts_match_spring_exact_197() {
        assert_eq!(HOST_INTRINSICS.len(), 197);
        assert_eq!(genesis_intrinsics().count(), 168);
        assert_eq!(feature_gated_intrinsics().count(), 29);

        let expected_per_feature = [
            (ActivationGate::PreactivateFeature, 2),
            (ActivationGate::GetSender, 1),
            (ActivationGate::WtmsigBlockSignatures, 1),
            (ActivationGate::ActionReturnValue, 1),
            (ActivationGate::ConfigurableWasmLimits, 2),
            (ActivationGate::BlockchainParameters, 2),
            (ActivationGate::GetCodeHash, 1),
            (ActivationGate::GetBlockNum, 1),
            (ActivationGate::CryptoPrimitives, 7),
            (ActivationGate::BlsPrimitives, 10),
            (ActivationGate::Savanna, 1),
        ];

        assert_eq!(expected_per_feature.len(), 11);
        assert_eq!(ActivationGate::ALL_FEATURE_GATES.len(), 11);

        let mut feature_total = 0;
        for (gate, expected_count) in expected_per_feature {
            let actual = intrinsics_for_gate(gate).count();
            assert_eq!(actual, expected_count, "mismatch for gate {gate:?}");
            feature_total += actual;
        }
        assert_eq!(feature_total, 29);
    }

    #[test]
    fn all_197_intrinsic_names_are_unique_and_lookup_works() {
        let mut seen = HashSet::with_capacity(TOTAL_INTRINSIC_COUNT);
        for item in &HOST_INTRINSICS {
            assert!(
                seen.insert(item.name),
                "duplicate host intrinsic registered: {}",
                item.name
            );
            assert_eq!(lookup_intrinsic(item.name), Some(item));
        }
        assert_eq!(seen.len(), 197);
        assert_eq!(lookup_intrinsic("nonexistent_host_fn"), None);
    }

    #[test]
    fn pq_intrinsics_are_registered_under_pq_signatures_gate_without_perturbing_spring_197() {
        assert_eq!(PQ_HOST_INTRINSICS.len(), 3);
        assert_eq!(intrinsics_for_gate(ActivationGate::PqSignatures).count(), 3);
        assert_eq!(pq_intrinsics().count(), 3);

        for name in ["mldsa_verify", "lms_verify", "fndsa_verify"] {
            let meta = lookup_intrinsic(name).expect("pq intrinsic registered");
            assert_eq!(meta.gate, ActivationGate::PqSignatures);
            assert_eq!(meta.category, IntrinsicCategory::PostQuantumCrypto);
            assert!(meta.context_free_allowed);
            assert!(!meta.privileged_only);
        }

        // Spring legacy tables stay exact 197 (168 genesis + 29 feature-gated).
        assert_eq!(HOST_INTRINSICS.len(), 197);
        assert_eq!(feature_gated_intrinsics().count(), 29);
    }

    #[test]
    fn intrinsic_id_table_and_flags_match_all_199_entries_exact() {
        assert_eq!(
            ALL_INTRINSIC_IDS.len(),
            TOTAL_INTRINSIC_COUNT + PQ_INTRINSIC_COUNT
        );
        for (idx, item) in HOST_INTRINSICS
            .iter()
            .chain(PQ_HOST_INTRINSICS.iter())
            .enumerate()
        {
            let id = lookup_intrinsic_id(item.name).expect("registered intrinsic id");
            assert_eq!(id.as_usize(), idx);
            assert_eq!(IntrinsicId::from_u16(id.as_u16()), Some(id));
            assert_eq!(id.name(), item.name);
            assert_eq!(lookup_intrinsic_by_id(id), item);
            assert_eq!(lookup_intrinsic(item.name), Some(item));

            let flags = INTRINSIC_FLAGS[idx];
            assert_eq!((flags & FLAG_CF_ALLOWED) != 0, item.context_free_allowed);
            assert_eq!((flags & FLAG_PRIVILEGED) != 0, item.privileged_only);
            assert_eq!((flags & FLAG_CF_ONLY) != 0, item.context_free_only);
            assert_eq!(item.context_free_only, item.name == "get_context_free_data");
        }
        assert_eq!(IntrinsicId::from_u16(UNKNOWN_INTRINSIC_ID), None);
        assert_eq!(lookup_intrinsic_id("nonexistent_host_fn"), None);
    }

    #[test]
    fn modern_crypto_v1_intrinsics_are_isolated_from_spring_197() {
        assert_eq!(MODERN_CRYPTO_HOST_INTRINSICS.len(), 3);
        assert_eq!(
            intrinsics_for_gate(ActivationGate::ModernCryptoV1).count(),
            3
        );
        assert_eq!(modern_crypto_intrinsics().count(), 3);

        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            let meta = lookup_intrinsic(name).expect("modern crypto intrinsic registered");
            assert_eq!(lookup_modern_crypto_intrinsic(name), Some(meta));
            assert_eq!(meta.gate, ActivationGate::ModernCryptoV1);
            assert_eq!(meta.category, IntrinsicCategory::ModernCrypto);
            assert!(meta.context_free_allowed);
            assert!(!meta.privileged_only);
            // Must NOT appear in legacy 197 table.
            assert!(HOST_INTRINSICS.iter().all(|h| h.name != name));
        }

        // Exact 197 Spring legacy counts remain 100% untouched.
        assert_eq!(TOTAL_INTRINSIC_COUNT, 197);
        assert_eq!(HOST_INTRINSICS.len(), 197);
        assert_eq!(genesis_intrinsics().count(), 168);
        assert_eq!(feature_gated_intrinsics().count(), 29);
        assert_eq!(ActivationGate::ALL_FEATURE_GATES.len(), 11);
    }
}
