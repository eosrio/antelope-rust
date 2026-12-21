//! Unified host-function registry, deterministic numeric IDs for all registered
//! intrinsics (core, built-in extensions, and profile modules), core-ownership
//! fail-closed validation, and canonical SHA-256 registry fingerprinting.
//!
//! ## ID Ordering Invariant
//!
//! 1. Core intrinsics (`0..200`, [`IntrinsicId`]): 197 Spring intrinsics (`0..=196`)
//!    followed by 3 Post-Quantum verification intrinsics (`197..=199`), strictly
//!    preserving every numeric ID unchanged.
//! 2. All remaining registered host functions (`200..N`, i.e. the 11 built-in
//!    extension intrinsics plus any profile-module host functions): sorted strictly
//!    by UTF-8 symbol name (`str::cmp`) and assigned dense consecutive IDs `200..N`
//!    with zero hash-map iteration order or pointer-address dependence.
//!
//! ## Core Ownership & Registered != Callable
//!
//! - Modules cannot register a core-owned name (`0..200`), reuse a core numeric ID
//!   (`0..200`), alter a core function's WASM signature or activation gate, or shadow
//!   a built-in extension name. Violations fail closed at registry construction time.
//! - Registration in [`HostFunctionRegistry`] assigns a canonical numeric ID and
//!   signature, but does **not** make a function linkable or callable: inactive
//!   protocol features and disabled extensions remain unlinkable at both `setcode`
//!   validation and `apply` linking/instantiation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::ValidationMode;
use crate::profile::{PQ_ENV_HOST_SIGNATURES, ProfileId};
use crate::signatures::{
    ENV_HOST_SIGNATURES, FEAT_ACTION_RETURN_VALUE, FEAT_BLOCKCHAIN_PARAMETERS, FEAT_BLS_PRIMITIVES,
    FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GENESIS, FEAT_GET_BLOCK_NUM,
    FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_MODERN_CRYPTO_V1, FEAT_MODERN_CRYPTO_V2,
    FEAT_PREACTIVATE, FEAT_SAVANNA, FEAT_WTMSIG_BLOCK_SIGNATURES, HostFnSignature,
    MODERN_CRYPTO_ENV_HOST_SIGNATURES, MODERN_CRYPTO_V2_HOST_SIGNATURES,
    RSA_SHA256_VERIFY_HOST_SIGNATURE, WasmValType,
};

/// Domain separator prefixed to every canonical host-function registry fingerprint hash.
const REGISTRY_FINGERPRINT_DOMAIN: &[u8] = b"ANTELOPE_HOST_REGISTRY_V1\0";

/// Sentinel numeric host-function ID passed when an `env.*` symbol is outside the
/// registered table.
pub const UNKNOWN_INTRINSIC_ID: u16 = u16::MAX;

/// Number of core Spring `env.*` host intrinsics (`0..=196`).
pub const SPRING_INTRINSIC_ID_COUNT: usize = 197;

/// Total number of core `env.*` intrinsics (`197` Spring + `3` PQ = `200`).
pub const INTRINSIC_ID_COUNT: usize = 200;

/// Total number of built-in extension `env.*` intrinsics (`3` Modern Crypto V1 +
/// `7` Modern Crypto V2 + `1` RSA-SHA256 = `11`).
pub const BUILTIN_EXTENSION_ID_COUNT: usize = 11;

/// Total number of built-in `env.*` host functions (`200` core + `11` built-in extensions).
pub const BUILTIN_HOST_FUNCTION_COUNT: usize = INTRINSIC_ID_COUNT + BUILTIN_EXTENSION_ID_COUNT;

/// ModernCryptoV1 symbols a Legacy-profile chain can enable one by one through its spec's
/// `custom_intrinsics`. `schnorr_bip340_verify` is left out: ModernCryptoV2 `bip340_verify`
/// replaces it.
const MODERN_CRYPTO_V1_CUSTOM_OPT_IN: [&str; 2] = ["ed25519_verify", "p256_verify"];

/// Compact `#[repr(u16)]` identifier for every core contract-callable `env.*` host intrinsic.
///
/// Discriminants `0..197` match `antelope_host::HOST_INTRINSICS` 1:1 in exact order,
/// and `197..200` match `antelope_host::PQ_HOST_INTRINSICS` 1:1 in exact order.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum IntrinsicId {
    // 43 compiler builtins (0..=42)
    Ashrti3 = 0,
    Lshlti3 = 1,
    Lshrti3 = 2,
    Ashlti3 = 3,
    Divti3 = 4,
    Udivti3 = 5,
    Modti3 = 6,
    Umodti3 = 7,
    Multi3 = 8,
    Addtf3 = 9,
    Subtf3 = 10,
    Multf3 = 11,
    Divtf3 = 12,
    Eqtf2 = 13,
    Netf2 = 14,
    Getf2 = 15,
    Gttf2 = 16,
    Lttf2 = 17,
    Letf2 = 18,
    Cmptf2 = 19,
    Unordtf2 = 20,
    Negtf2 = 21,
    Floatsitf = 22,
    Floatunsitf = 23,
    Floatditf = 24,
    Floatunditf = 25,
    Floattidf = 26,
    Floatuntidf = 27,
    Floatsidf = 28,
    Extendsftf2 = 29,
    Extenddftf2 = 30,
    Fixtfti = 31,
    Fixtfdi = 32,
    Fixtfsi = 33,
    Fixunstfti = 34,
    Fixunstfdi = 35,
    Fixunstfsi = 36,
    Fixsfti = 37,
    Fixdfti = 38,
    Fixunssfti = 39,
    Fixunsdfti = 40,
    Trunctfdf2 = 41,
    Trunctfsf2 = 42,

    // 9 genesis privileged functions (43..=51)
    IsFeatureActive = 43,
    ActivateFeature = 44,
    GetResourceLimits = 45,
    SetResourceLimits = 46,
    SetProposedProducers = 47,
    GetBlockchainParametersPacked = 48,
    SetBlockchainParametersPacked = 49,
    IsPrivileged = 50,
    SetPrivileged = 51,

    // 1 producer function (52)
    GetActiveProducers = 52,

    // 50 database secondary index functions (53..=102)
    DbIdx64Store = 53,
    DbIdx64Remove = 54,
    DbIdx64Update = 55,
    DbIdx64FindPrimary = 56,
    DbIdx64FindSecondary = 57,
    DbIdx64Lowerbound = 58,
    DbIdx64Upperbound = 59,
    DbIdx64End = 60,
    DbIdx64Next = 61,
    DbIdx64Previous = 62,

    DbIdx128Store = 63,
    DbIdx128Remove = 64,
    DbIdx128Update = 65,
    DbIdx128FindPrimary = 66,
    DbIdx128FindSecondary = 67,
    DbIdx128Lowerbound = 68,
    DbIdx128Upperbound = 69,
    DbIdx128End = 70,
    DbIdx128Next = 71,
    DbIdx128Previous = 72,

    DbIdx256Store = 73,
    DbIdx256Remove = 74,
    DbIdx256Update = 75,
    DbIdx256FindPrimary = 76,
    DbIdx256FindSecondary = 77,
    DbIdx256Lowerbound = 78,
    DbIdx256Upperbound = 79,
    DbIdx256End = 80,
    DbIdx256Next = 81,
    DbIdx256Previous = 82,

    DbIdxDoubleStore = 83,
    DbIdxDoubleRemove = 84,
    DbIdxDoubleUpdate = 85,
    DbIdxDoubleFindPrimary = 86,
    DbIdxDoubleFindSecondary = 87,
    DbIdxDoubleLowerbound = 88,
    DbIdxDoubleUpperbound = 89,
    DbIdxDoubleEnd = 90,
    DbIdxDoubleNext = 91,
    DbIdxDoublePrevious = 92,

    DbIdxLongDoubleStore = 93,
    DbIdxLongDoubleRemove = 94,
    DbIdxLongDoubleUpdate = 95,
    DbIdxLongDoubleFindPrimary = 96,
    DbIdxLongDoubleFindSecondary = 97,
    DbIdxLongDoubleLowerbound = 98,
    DbIdxLongDoubleUpperbound = 99,
    DbIdxLongDoubleEnd = 100,
    DbIdxLongDoubleNext = 101,
    DbIdxLongDoublePrevious = 102,

    // 10 database primary i64 functions (103..=112)
    DbStoreI64 = 103,
    DbUpdateI64 = 104,
    DbRemoveI64 = 105,
    DbGetI64 = 106,
    DbNextI64 = 107,
    DbPreviousI64 = 108,
    DbFindI64 = 109,
    DbLowerboundI64 = 110,
    DbUpperboundI64 = 111,
    DbEndI64 = 112,

    // 10 genesis crypto functions (113..=122)
    AssertRecoverKey = 113,
    RecoverKey = 114,
    AssertSha256 = 115,
    AssertSha1 = 116,
    AssertSha512 = 117,
    AssertRipemd160 = 118,
    Sha1 = 119,
    Sha256 = 120,
    Sha512 = 121,
    Ripemd160 = 122,

    // 4 permission functions (123..=126)
    CheckTransactionAuthorization = 123,
    CheckPermissionAuthorization = 124,
    GetPermissionLastUsed = 125,
    GetAccountCreationTime = 126,

    // 2 genesis system functions (127..=128)
    CurrentTime = 127,
    PublicationTime = 128,

    // 5 context-free system functions (129..=133)
    Abort = 129,
    EosioAssert = 130,
    EosioAssertMessage = 131,
    EosioAssertCode = 132,
    EosioExit = 133,

    // 3 genesis action functions (134..=136)
    ReadActionData = 134,
    ActionDataSize = 135,
    CurrentReceiver = 136,

    // 5 genesis authorization functions (137..=141)
    RequireRecipient = 137,
    RequireAuth = 138,
    RequireAuth2 = 139,
    HasAuth = 140,
    IsAccount = 141,

    // 11 console functions (142..=152)
    Prints = 142,
    PrintsL = 143,
    Printi = 144,
    Printui = 145,
    Printi128 = 146,
    Printui128 = 147,
    Printsf = 148,
    Printdf = 149,
    Printqf = 150,
    Printn = 151,
    Printhex = 152,

    // 6 context-free transaction functions (153..=158)
    ReadTransaction = 153,
    TransactionSize = 154,
    Expiration = 155,
    TaposBlockPrefix = 156,
    TaposBlockNum = 157,
    GetAction = 158,

    // 4 transaction functions (159..=162)
    SendInline = 159,
    SendContextFreeInline = 160,
    SendDeferred = 161,
    CancelDeferred = 162,

    // 1 context-free data function (163)
    GetContextFreeData = 163,

    // 4 memory functions (164..=167)
    Memcpy = 164,
    Memmove = 165,
    Memcmp = 166,
    Memset = 167,

    // 29 protocol-feature-gated Spring intrinsics (168..=196)
    PreactivateFeature = 168,
    IsFeatureActivated = 169,
    GetSender = 170,
    SetProposedProducersEx = 171,
    SetActionReturnValue = 172,
    SetWasmParametersPacked = 173,
    GetWasmParametersPacked = 174,
    GetParametersPacked = 175,
    SetParametersPacked = 176,
    GetCodeHash = 177,
    GetBlockNum = 178,
    AltBn128Add = 179,
    AltBn128Mul = 180,
    AltBn128Pair = 181,
    ModExp = 182,
    Blake2F = 183,
    Sha3 = 184,
    K1Recover = 185,
    BlsG1Add = 186,
    BlsG2Add = 187,
    BlsG1WeightedSum = 188,
    BlsG2WeightedSum = 189,
    BlsPairing = 190,
    BlsG1Map = 191,
    BlsG2Map = 192,
    BlsFpMod = 193,
    BlsFpMul = 194,
    BlsFpExp = 195,
    SetFinalizers = 196,

    // 3 Post-Quantum intrinsics (197..=199)
    MldsaVerify = 197,
    LmsVerify = 198,
    FndsaVerify = 199,
}

/// Dense ordered table of all [`INTRINSIC_ID_COUNT`] core variants, indexed directly by discriminant.
pub const ALL_INTRINSIC_IDS: [IntrinsicId; INTRINSIC_ID_COUNT] = [
    IntrinsicId::Ashrti3,
    IntrinsicId::Lshlti3,
    IntrinsicId::Lshrti3,
    IntrinsicId::Ashlti3,
    IntrinsicId::Divti3,
    IntrinsicId::Udivti3,
    IntrinsicId::Modti3,
    IntrinsicId::Umodti3,
    IntrinsicId::Multi3,
    IntrinsicId::Addtf3,
    IntrinsicId::Subtf3,
    IntrinsicId::Multf3,
    IntrinsicId::Divtf3,
    IntrinsicId::Eqtf2,
    IntrinsicId::Netf2,
    IntrinsicId::Getf2,
    IntrinsicId::Gttf2,
    IntrinsicId::Lttf2,
    IntrinsicId::Letf2,
    IntrinsicId::Cmptf2,
    IntrinsicId::Unordtf2,
    IntrinsicId::Negtf2,
    IntrinsicId::Floatsitf,
    IntrinsicId::Floatunsitf,
    IntrinsicId::Floatditf,
    IntrinsicId::Floatunditf,
    IntrinsicId::Floattidf,
    IntrinsicId::Floatuntidf,
    IntrinsicId::Floatsidf,
    IntrinsicId::Extendsftf2,
    IntrinsicId::Extenddftf2,
    IntrinsicId::Fixtfti,
    IntrinsicId::Fixtfdi,
    IntrinsicId::Fixtfsi,
    IntrinsicId::Fixunstfti,
    IntrinsicId::Fixunstfdi,
    IntrinsicId::Fixunstfsi,
    IntrinsicId::Fixsfti,
    IntrinsicId::Fixdfti,
    IntrinsicId::Fixunssfti,
    IntrinsicId::Fixunsdfti,
    IntrinsicId::Trunctfdf2,
    IntrinsicId::Trunctfsf2,
    IntrinsicId::IsFeatureActive,
    IntrinsicId::ActivateFeature,
    IntrinsicId::GetResourceLimits,
    IntrinsicId::SetResourceLimits,
    IntrinsicId::SetProposedProducers,
    IntrinsicId::GetBlockchainParametersPacked,
    IntrinsicId::SetBlockchainParametersPacked,
    IntrinsicId::IsPrivileged,
    IntrinsicId::SetPrivileged,
    IntrinsicId::GetActiveProducers,
    IntrinsicId::DbIdx64Store,
    IntrinsicId::DbIdx64Remove,
    IntrinsicId::DbIdx64Update,
    IntrinsicId::DbIdx64FindPrimary,
    IntrinsicId::DbIdx64FindSecondary,
    IntrinsicId::DbIdx64Lowerbound,
    IntrinsicId::DbIdx64Upperbound,
    IntrinsicId::DbIdx64End,
    IntrinsicId::DbIdx64Next,
    IntrinsicId::DbIdx64Previous,
    IntrinsicId::DbIdx128Store,
    IntrinsicId::DbIdx128Remove,
    IntrinsicId::DbIdx128Update,
    IntrinsicId::DbIdx128FindPrimary,
    IntrinsicId::DbIdx128FindSecondary,
    IntrinsicId::DbIdx128Lowerbound,
    IntrinsicId::DbIdx128Upperbound,
    IntrinsicId::DbIdx128End,
    IntrinsicId::DbIdx128Next,
    IntrinsicId::DbIdx128Previous,
    IntrinsicId::DbIdx256Store,
    IntrinsicId::DbIdx256Remove,
    IntrinsicId::DbIdx256Update,
    IntrinsicId::DbIdx256FindPrimary,
    IntrinsicId::DbIdx256FindSecondary,
    IntrinsicId::DbIdx256Lowerbound,
    IntrinsicId::DbIdx256Upperbound,
    IntrinsicId::DbIdx256End,
    IntrinsicId::DbIdx256Next,
    IntrinsicId::DbIdx256Previous,
    IntrinsicId::DbIdxDoubleStore,
    IntrinsicId::DbIdxDoubleRemove,
    IntrinsicId::DbIdxDoubleUpdate,
    IntrinsicId::DbIdxDoubleFindPrimary,
    IntrinsicId::DbIdxDoubleFindSecondary,
    IntrinsicId::DbIdxDoubleLowerbound,
    IntrinsicId::DbIdxDoubleUpperbound,
    IntrinsicId::DbIdxDoubleEnd,
    IntrinsicId::DbIdxDoubleNext,
    IntrinsicId::DbIdxDoublePrevious,
    IntrinsicId::DbIdxLongDoubleStore,
    IntrinsicId::DbIdxLongDoubleRemove,
    IntrinsicId::DbIdxLongDoubleUpdate,
    IntrinsicId::DbIdxLongDoubleFindPrimary,
    IntrinsicId::DbIdxLongDoubleFindSecondary,
    IntrinsicId::DbIdxLongDoubleLowerbound,
    IntrinsicId::DbIdxLongDoubleUpperbound,
    IntrinsicId::DbIdxLongDoubleEnd,
    IntrinsicId::DbIdxLongDoubleNext,
    IntrinsicId::DbIdxLongDoublePrevious,
    IntrinsicId::DbStoreI64,
    IntrinsicId::DbUpdateI64,
    IntrinsicId::DbRemoveI64,
    IntrinsicId::DbGetI64,
    IntrinsicId::DbNextI64,
    IntrinsicId::DbPreviousI64,
    IntrinsicId::DbFindI64,
    IntrinsicId::DbLowerboundI64,
    IntrinsicId::DbUpperboundI64,
    IntrinsicId::DbEndI64,
    IntrinsicId::AssertRecoverKey,
    IntrinsicId::RecoverKey,
    IntrinsicId::AssertSha256,
    IntrinsicId::AssertSha1,
    IntrinsicId::AssertSha512,
    IntrinsicId::AssertRipemd160,
    IntrinsicId::Sha1,
    IntrinsicId::Sha256,
    IntrinsicId::Sha512,
    IntrinsicId::Ripemd160,
    IntrinsicId::CheckTransactionAuthorization,
    IntrinsicId::CheckPermissionAuthorization,
    IntrinsicId::GetPermissionLastUsed,
    IntrinsicId::GetAccountCreationTime,
    IntrinsicId::CurrentTime,
    IntrinsicId::PublicationTime,
    IntrinsicId::Abort,
    IntrinsicId::EosioAssert,
    IntrinsicId::EosioAssertMessage,
    IntrinsicId::EosioAssertCode,
    IntrinsicId::EosioExit,
    IntrinsicId::ReadActionData,
    IntrinsicId::ActionDataSize,
    IntrinsicId::CurrentReceiver,
    IntrinsicId::RequireRecipient,
    IntrinsicId::RequireAuth,
    IntrinsicId::RequireAuth2,
    IntrinsicId::HasAuth,
    IntrinsicId::IsAccount,
    IntrinsicId::Prints,
    IntrinsicId::PrintsL,
    IntrinsicId::Printi,
    IntrinsicId::Printui,
    IntrinsicId::Printi128,
    IntrinsicId::Printui128,
    IntrinsicId::Printsf,
    IntrinsicId::Printdf,
    IntrinsicId::Printqf,
    IntrinsicId::Printn,
    IntrinsicId::Printhex,
    IntrinsicId::ReadTransaction,
    IntrinsicId::TransactionSize,
    IntrinsicId::Expiration,
    IntrinsicId::TaposBlockPrefix,
    IntrinsicId::TaposBlockNum,
    IntrinsicId::GetAction,
    IntrinsicId::SendInline,
    IntrinsicId::SendContextFreeInline,
    IntrinsicId::SendDeferred,
    IntrinsicId::CancelDeferred,
    IntrinsicId::GetContextFreeData,
    IntrinsicId::Memcpy,
    IntrinsicId::Memmove,
    IntrinsicId::Memcmp,
    IntrinsicId::Memset,
    IntrinsicId::PreactivateFeature,
    IntrinsicId::IsFeatureActivated,
    IntrinsicId::GetSender,
    IntrinsicId::SetProposedProducersEx,
    IntrinsicId::SetActionReturnValue,
    IntrinsicId::SetWasmParametersPacked,
    IntrinsicId::GetWasmParametersPacked,
    IntrinsicId::GetParametersPacked,
    IntrinsicId::SetParametersPacked,
    IntrinsicId::GetCodeHash,
    IntrinsicId::GetBlockNum,
    IntrinsicId::AltBn128Add,
    IntrinsicId::AltBn128Mul,
    IntrinsicId::AltBn128Pair,
    IntrinsicId::ModExp,
    IntrinsicId::Blake2F,
    IntrinsicId::Sha3,
    IntrinsicId::K1Recover,
    IntrinsicId::BlsG1Add,
    IntrinsicId::BlsG2Add,
    IntrinsicId::BlsG1WeightedSum,
    IntrinsicId::BlsG2WeightedSum,
    IntrinsicId::BlsPairing,
    IntrinsicId::BlsG1Map,
    IntrinsicId::BlsG2Map,
    IntrinsicId::BlsFpMod,
    IntrinsicId::BlsFpMul,
    IntrinsicId::BlsFpExp,
    IntrinsicId::SetFinalizers,
    IntrinsicId::MldsaVerify,
    IntrinsicId::LmsVerify,
    IntrinsicId::FndsaVerify,
];

const INTRINSIC_NAMES: [&str; INTRINSIC_ID_COUNT] = [
    "__ashrti3",
    "__lshlti3",
    "__lshrti3",
    "__ashlti3",
    "__divti3",
    "__udivti3",
    "__modti3",
    "__umodti3",
    "__multi3",
    "__addtf3",
    "__subtf3",
    "__multf3",
    "__divtf3",
    "__eqtf2",
    "__netf2",
    "__getf2",
    "__gttf2",
    "__lttf2",
    "__letf2",
    "__cmptf2",
    "__unordtf2",
    "__negtf2",
    "__floatsitf",
    "__floatunsitf",
    "__floatditf",
    "__floatunditf",
    "__floattidf",
    "__floatuntidf",
    "__floatsidf",
    "__extendsftf2",
    "__extenddftf2",
    "__fixtfti",
    "__fixtfdi",
    "__fixtfsi",
    "__fixunstfti",
    "__fixunstfdi",
    "__fixunstfsi",
    "__fixsfti",
    "__fixdfti",
    "__fixunssfti",
    "__fixunsdfti",
    "__trunctfdf2",
    "__trunctfsf2",
    "is_feature_active",
    "activate_feature",
    "get_resource_limits",
    "set_resource_limits",
    "set_proposed_producers",
    "get_blockchain_parameters_packed",
    "set_blockchain_parameters_packed",
    "is_privileged",
    "set_privileged",
    "get_active_producers",
    "db_idx64_store",
    "db_idx64_remove",
    "db_idx64_update",
    "db_idx64_find_primary",
    "db_idx64_find_secondary",
    "db_idx64_lowerbound",
    "db_idx64_upperbound",
    "db_idx64_end",
    "db_idx64_next",
    "db_idx64_previous",
    "db_idx128_store",
    "db_idx128_remove",
    "db_idx128_update",
    "db_idx128_find_primary",
    "db_idx128_find_secondary",
    "db_idx128_lowerbound",
    "db_idx128_upperbound",
    "db_idx128_end",
    "db_idx128_next",
    "db_idx128_previous",
    "db_idx256_store",
    "db_idx256_remove",
    "db_idx256_update",
    "db_idx256_find_primary",
    "db_idx256_find_secondary",
    "db_idx256_lowerbound",
    "db_idx256_upperbound",
    "db_idx256_end",
    "db_idx256_next",
    "db_idx256_previous",
    "db_idx_double_store",
    "db_idx_double_remove",
    "db_idx_double_update",
    "db_idx_double_find_primary",
    "db_idx_double_find_secondary",
    "db_idx_double_lowerbound",
    "db_idx_double_upperbound",
    "db_idx_double_end",
    "db_idx_double_next",
    "db_idx_double_previous",
    "db_idx_long_double_store",
    "db_idx_long_double_remove",
    "db_idx_long_double_update",
    "db_idx_long_double_find_primary",
    "db_idx_long_double_find_secondary",
    "db_idx_long_double_lowerbound",
    "db_idx_long_double_upperbound",
    "db_idx_long_double_end",
    "db_idx_long_double_next",
    "db_idx_long_double_previous",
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
    "assert_recover_key",
    "recover_key",
    "assert_sha256",
    "assert_sha1",
    "assert_sha512",
    "assert_ripemd160",
    "sha1",
    "sha256",
    "sha512",
    "ripemd160",
    "check_transaction_authorization",
    "check_permission_authorization",
    "get_permission_last_used",
    "get_account_creation_time",
    "current_time",
    "publication_time",
    "abort",
    "eosio_assert",
    "eosio_assert_message",
    "eosio_assert_code",
    "eosio_exit",
    "read_action_data",
    "action_data_size",
    "current_receiver",
    "require_recipient",
    "require_auth",
    "require_auth2",
    "has_auth",
    "is_account",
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
    "read_transaction",
    "transaction_size",
    "expiration",
    "tapos_block_prefix",
    "tapos_block_num",
    "get_action",
    "send_inline",
    "send_context_free_inline",
    "send_deferred",
    "cancel_deferred",
    "get_context_free_data",
    "memcpy",
    "memmove",
    "memcmp",
    "memset",
    "preactivate_feature",
    "is_feature_activated",
    "get_sender",
    "set_proposed_producers_ex",
    "set_action_return_value",
    "set_wasm_parameters_packed",
    "get_wasm_parameters_packed",
    "get_parameters_packed",
    "set_parameters_packed",
    "get_code_hash",
    "get_block_num",
    "alt_bn128_add",
    "alt_bn128_mul",
    "alt_bn128_pair",
    "mod_exp",
    "blake2_f",
    "sha3",
    "k1_recover",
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
    "set_finalizers",
    "mldsa_verify",
    "lms_verify",
    "fndsa_verify",
];

/// Compact identifier for every built-in extension `env.*` host function, ordered strictly
/// alphabetically by symbol name.
///
/// In the built-in registry ([`HostFunctionRegistry::builtin`]), these occupy numeric IDs
/// `200..211` (`INTRINSIC_ID_COUNT + ext as usize`). When profile-module host functions are
/// also registered, all non-core functions are sorted together by name into dense IDs `200..N`.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum BuiltinExtensionId {
    Bip340Verify = 0,
    Ed25519PointAdd = 1,
    Ed25519ScalarMultBase = 2,
    Ed25519Verify = 3,
    Ed25519VerifyBatch = 4,
    Ed25519WeightedSum = 5,
    P256Verify = 6,
    SchnorrBip340Verify = 7,
    Secp256k1PointAdd = 8,
    Secp256k1WeightedSum = 9,
    VerifyRsaSha256Sig = 10,
}

/// Dense ordered table of all [`BUILTIN_EXTENSION_ID_COUNT`] built-in extension variants,
/// strictly sorted by symbol name.
pub const ALL_BUILTIN_EXTENSION_IDS: [BuiltinExtensionId; BUILTIN_EXTENSION_ID_COUNT] = [
    BuiltinExtensionId::Bip340Verify,
    BuiltinExtensionId::Ed25519PointAdd,
    BuiltinExtensionId::Ed25519ScalarMultBase,
    BuiltinExtensionId::Ed25519Verify,
    BuiltinExtensionId::Ed25519VerifyBatch,
    BuiltinExtensionId::Ed25519WeightedSum,
    BuiltinExtensionId::P256Verify,
    BuiltinExtensionId::SchnorrBip340Verify,
    BuiltinExtensionId::Secp256k1PointAdd,
    BuiltinExtensionId::Secp256k1WeightedSum,
    BuiltinExtensionId::VerifyRsaSha256Sig,
];

const BUILTIN_EXTENSION_NAMES: [&str; BUILTIN_EXTENSION_ID_COUNT] = [
    "bip340_verify",
    "ed25519_point_add",
    "ed25519_scalar_mult_base",
    "ed25519_verify",
    "ed25519_verify_batch",
    "ed25519_weighted_sum",
    "p256_verify",
    "schnorr_bip340_verify",
    "secp256k1_point_add",
    "secp256k1_weighted_sum",
    "verify_rsa_sha256_sig",
];

const fn const_bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

// Compile-time guarantees:
// 1. `ALL_INTRINSIC_IDS[i] as usize == i` for every core entry `0..200`.
// 2. `ALL_BUILTIN_EXTENSION_IDS[i] as usize == i` and `BUILTIN_EXTENSION_NAMES` is
//    strictly sorted in ascending UTF-8 byte order.
const _: () = {
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        assert!(ALL_INTRINSIC_IDS[i] as usize == i);
        i += 1;
    }
    let mut j = 0;
    while j < BUILTIN_EXTENSION_ID_COUNT {
        assert!(ALL_BUILTIN_EXTENSION_IDS[j] as usize == j);
        if j > 0 {
            assert!(const_bytes_lt(
                BUILTIN_EXTENSION_NAMES[j - 1].as_bytes(),
                BUILTIN_EXTENSION_NAMES[j].as_bytes(),
            ));
        }
        j += 1;
    }
};

impl IntrinsicId {
    /// Converts this intrinsic identifier to its compact `u16` discriminant (`0..INTRINSIC_ID_COUNT`).
    #[inline(always)]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Converts this intrinsic identifier to a dense array index (`0..INTRINSIC_ID_COUNT`).
    #[inline(always)]
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    /// Converts this core intrinsic into its unified [`HostFunctionId`].
    #[inline(always)]
    pub const fn host_id(self) -> HostFunctionId {
        HostFunctionId(self as u16)
    }

    /// Converts a raw `u16` discriminant back into an [`IntrinsicId`], returning `None`
    /// for [`UNKNOWN_INTRINSIC_ID`] (`u16::MAX`) or any non-core value (`>= 200`).
    #[inline(always)]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        let idx = raw as usize;
        if idx < INTRINSIC_ID_COUNT {
            Some(ALL_INTRINSIC_IDS[idx])
        } else {
            None
        }
    }

    /// Returns the exact `"env"` import symbol name for this intrinsic.
    #[inline(always)]
    pub const fn name(self) -> &'static str {
        INTRINSIC_NAMES[self as usize]
    }
}

impl BuiltinExtensionId {
    /// Dense zero-based index (`0..BUILTIN_EXTENSION_ID_COUNT`).
    #[inline(always)]
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    /// Numeric [`HostFunctionId`] occupied by this extension in [`HostFunctionRegistry::builtin`].
    #[inline(always)]
    pub const fn builtin_host_id(self) -> HostFunctionId {
        HostFunctionId((INTRINSIC_ID_COUNT + self as usize) as u16)
    }

    /// Converts a raw [`HostFunctionRegistry::builtin`] numeric ID (`200..211`) back into
    /// a [`BuiltinExtensionId`].
    #[inline(always)]
    pub const fn from_builtin_host_id(raw: u16) -> Option<Self> {
        let idx = raw as usize;
        if idx >= INTRINSIC_ID_COUNT && idx < BUILTIN_HOST_FUNCTION_COUNT {
            Some(ALL_BUILTIN_EXTENSION_IDS[idx - INTRINSIC_ID_COUNT])
        } else {
            None
        }
    }

    /// Returns the exact `"env"` import symbol name for this built-in extension.
    #[inline(always)]
    pub const fn name(self) -> &'static str {
        BUILTIN_EXTENSION_NAMES[self as usize]
    }
}

/// Compact numeric identifier assigned to every host function in a [`HostFunctionRegistry`].
///
/// - `0..200`: core intrinsics ([`IntrinsicId`]), fixed and immutable across all profiles.
/// - `200..N`: built-in extensions and profile-module host functions sorted strictly by name.
/// - `u16::MAX` ([`HostFunctionId::UNKNOWN`]): sentinel for an unresolved symbol.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(transparent)]
pub struct HostFunctionId(u16);

impl HostFunctionId {
    /// Sentinel value representing an unregistered or unknown host symbol (`u16::MAX`).
    pub const UNKNOWN: Self = Self(UNKNOWN_INTRINSIC_ID);

    /// Wraps a raw `u16` numeric ID.
    #[inline(always)]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw `u16` numeric ID.
    #[inline(always)]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the numeric ID as a `usize` array index.
    #[inline(always)]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    /// Returns `true` iff this ID belongs to the immutable core intrinsic range (`0..200`).
    #[inline(always)]
    pub const fn is_core(self) -> bool {
        (self.0 as usize) < INTRINSIC_ID_COUNT
    }

    /// Returns `true` iff this ID is [`Self::UNKNOWN`].
    #[inline(always)]
    pub const fn is_unknown(self) -> bool {
        self.0 == UNKNOWN_INTRINSIC_ID
    }

    /// Returns the core [`IntrinsicId`] if `self` is in `0..200`.
    #[inline(always)]
    pub const fn as_core_intrinsic(self) -> Option<IntrinsicId> {
        IntrinsicId::from_u16(self.0)
    }

    /// Returns the [`BuiltinExtensionId`] if `self` is in the built-in extension range
    /// `200..211` of [`HostFunctionRegistry::builtin`].
    #[inline(always)]
    pub const fn as_builtin_extension(self) -> Option<BuiltinExtensionId> {
        BuiltinExtensionId::from_builtin_host_id(self.0)
    }
}

impl From<IntrinsicId> for HostFunctionId {
    #[inline(always)]
    fn from(id: IntrinsicId) -> Self {
        id.host_id()
    }
}

// 1024 slots (~21% load for 211 built-ins) keeps linear-probe clusters short: every built-in
// resolves in at most 4 probes (average ~1.10), versus clusters of up to 8 at 512 slots.
const BUILTIN_HASH_SLOTS: usize = 1024;
const BUILTIN_HASH_MASK: usize = BUILTIN_HASH_SLOTS - 1;
/// Empty slot marker in [`BUILTIN_HOST_ID_HASH_TABLE`] (id = `UNKNOWN_INTRINSIC_ID`).
const BUILTIN_HASH_EMPTY: u32 = UNKNOWN_INTRINSIC_ID as u32;

/// Packs a raw built-in ID with a 16-bit hash tag so probes skip string compares on
/// tag mismatch.
#[inline(always)]
const fn builtin_hash_entry(raw: u16, hash: usize) -> u32 {
    (raw as u32) | (((hash >> 48) as u32 & 0xFFFF) << 16)
}

#[inline]
const fn fnv1a_bytes(bytes: &[u8]) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h as usize
}

const fn build_builtin_host_names() -> [&'static str; BUILTIN_HOST_FUNCTION_COUNT] {
    let mut names = [""; BUILTIN_HOST_FUNCTION_COUNT];
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        names[i] = INTRINSIC_NAMES[i];
        i += 1;
    }
    let mut j = 0;
    while j < BUILTIN_EXTENSION_ID_COUNT {
        names[INTRINSIC_ID_COUNT + j] = BUILTIN_EXTENSION_NAMES[j];
        j += 1;
    }
    names
}

static BUILTIN_HOST_NAMES: [&str; BUILTIN_HOST_FUNCTION_COUNT] = build_builtin_host_names();

const fn build_builtin_host_id_table() -> [u32; BUILTIN_HASH_SLOTS] {
    let names = build_builtin_host_names();
    let mut tbl = [BUILTIN_HASH_EMPTY; BUILTIN_HASH_SLOTS];
    let mut i = 0;
    while i < BUILTIN_HOST_FUNCTION_COUNT {
        let hash = fnv1a_bytes(names[i].as_bytes());
        let mut slot = hash & BUILTIN_HASH_MASK;
        while tbl[slot] != BUILTIN_HASH_EMPTY {
            slot = (slot + 1) & BUILTIN_HASH_MASK;
        }
        tbl[slot] = builtin_hash_entry(i as u16, hash);
        i += 1;
    }
    tbl
}

static BUILTIN_HOST_ID_HASH_TABLE: [u32; BUILTIN_HASH_SLOTS] = build_builtin_host_id_table();

/// Looks up any built-in `env.*` host function (`0..200` core intrinsics and `200..211`
/// built-in extensions) in O(1) time using a single compile-time open-addressed FNV-1a table.
#[inline]
pub fn lookup_builtin_host_function_id(symbol: &str) -> Option<HostFunctionId> {
    let hash = fnv1a_bytes(symbol.as_bytes());
    let tag = builtin_hash_entry(0, hash);
    let mut slot = hash & BUILTIN_HASH_MASK;
    loop {
        let entry = BUILTIN_HOST_ID_HASH_TABLE[slot];
        if entry == BUILTIN_HASH_EMPTY {
            return None;
        }
        if (entry & 0xFFFF_0000) == tag {
            let raw = (entry & 0xFFFF) as u16;
            if BUILTIN_HOST_NAMES[raw as usize] == symbol {
                return Some(HostFunctionId(raw));
            }
        }
        slot = (slot + 1) & BUILTIN_HASH_MASK;
    }
}

/// Looks up a core `env.*` host intrinsic's compact [`IntrinsicId`] (`0..200`) by exact
/// symbol name in O(1) time across all 197 Spring intrinsics and 3 post-quantum intrinsics.
///
/// Built-in extensions (`200..211`) return `None` from this function; use
/// [`lookup_builtin_host_function_id`] or [`HostFunctionRegistry::lookup_id`] for the
/// unified numeric ID space.
#[inline]
pub fn lookup_intrinsic_id(symbol: &str) -> Option<IntrinsicId> {
    lookup_builtin_host_function_id(symbol).and_then(HostFunctionId::as_core_intrinsic)
}

/// Activation gate controlling when a registered `env.*` host function becomes linkable
/// and callable.
///
/// Each variant carries a fixed canonical byte tag hashed into the deterministic
/// [`HostFunctionRegistry`] SHA-256 fingerprint.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum HostActivation {
    /// Available from chain genesis in Spring (`genesis_intrinsics.cpp`).
    SpringGenesis,
    /// Spring `PREACTIVATE_FEATURE`.
    SpringPreactivateFeature,
    /// Spring `GET_SENDER`.
    SpringGetSender,
    /// Spring `WTMSIG_BLOCK_SIGNATURES`.
    SpringWtmsigBlockSignatures,
    /// Spring `ACTION_RETURN_VALUE`.
    SpringActionReturnValue,
    /// Spring `CONFIGURABLE_WASM_LIMITS2`.
    SpringConfigurableWasmLimits,
    /// Spring `BLOCKCHAIN_PARAMETERS`.
    SpringBlockchainParameters,
    /// Spring `GET_CODE_HASH`.
    SpringGetCodeHash,
    /// Spring `GET_BLOCK_NUM`.
    SpringGetBlockNum,
    /// Spring `CRYPTO_PRIMITIVES`.
    SpringCryptoPrimitives,
    /// Spring `BLS_PRIMITIVES2`.
    SpringBlsPrimitives,
    /// Spring `SAVANNA`.
    SpringSavanna,
    /// Post-quantum signature verification (`mldsa_verify`, `lms_verify`, `fndsa_verify`).
    PqSignatures,
    /// Modern Crypto V1 (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
    ModernCryptoV1,
    /// Modern Crypto V2 explicit opt-in curve/batch operations.
    ModernCryptoV2,
    /// Legacy RSA-SHA256 verification explicit opt-in extension.
    RsaSha256Verify,
    /// Active at genesis for the non-Spring profile that registers this module host function.
    ProfileGenesis,
    /// Active ONLY when the protocol feature with this exact SHA-256 digest is activated.
    /// When inactive, the host function stays unlinkable at BOTH `setcode` and `apply`.
    ProtocolFeature(Checksum256),
}

impl HostActivation {
    const fn fingerprint_tag(self) -> u8 {
        match self {
            Self::SpringGenesis => 0x00,
            Self::SpringPreactivateFeature => 0x01,
            Self::SpringGetSender => 0x02,
            Self::SpringWtmsigBlockSignatures => 0x03,
            Self::SpringActionReturnValue => 0x04,
            Self::SpringConfigurableWasmLimits => 0x05,
            Self::SpringBlockchainParameters => 0x06,
            Self::SpringGetCodeHash => 0x07,
            Self::SpringGetBlockNum => 0x08,
            Self::SpringCryptoPrimitives => 0x09,
            Self::SpringBlsPrimitives => 0x0A,
            Self::SpringSavanna => 0x0B,
            Self::PqSignatures => 0x0C,
            Self::ModernCryptoV1 => 0x0D,
            Self::ModernCryptoV2 => 0x0E,
            Self::RsaSha256Verify => 0x0F,
            Self::ProfileGenesis => 0x10,
            Self::ProtocolFeature(_) => 0x11,
        }
    }

    fn from_spring_feature_bit(feature_bit: u32) -> Self {
        match feature_bit {
            FEAT_GENESIS => Self::SpringGenesis,
            FEAT_PREACTIVATE => Self::SpringPreactivateFeature,
            FEAT_GET_SENDER => Self::SpringGetSender,
            FEAT_WTMSIG_BLOCK_SIGNATURES => Self::SpringWtmsigBlockSignatures,
            FEAT_ACTION_RETURN_VALUE => Self::SpringActionReturnValue,
            FEAT_CONFIGURABLE_WASM_LIMITS => Self::SpringConfigurableWasmLimits,
            FEAT_BLOCKCHAIN_PARAMETERS => Self::SpringBlockchainParameters,
            FEAT_GET_CODE_HASH => Self::SpringGetCodeHash,
            FEAT_GET_BLOCK_NUM => Self::SpringGetBlockNum,
            FEAT_CRYPTO_PRIMITIVES => Self::SpringCryptoPrimitives,
            FEAT_BLS_PRIMITIVES => Self::SpringBlsPrimitives,
            FEAT_SAVANNA => Self::SpringSavanna,
            other => panic!("unexpected Spring feature bit 0x{other:08x}"),
        }
    }
}

/// Ownership classification of a registered host function.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum HostFunctionOwnership {
    /// Immutable core intrinsic (`0..200`); cannot be shadowed or mutated by any module.
    Core,
    /// Built-in optional extension intrinsic (`ed25519_verify`, RSA, Modern Crypto V1/V2).
    BuiltinExtension,
    /// Custom host function registered by a profile module (e.g., `test_v0`).
    ProfileModule,
}

/// Canonical metadata entry for one registered `env.*` host function.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct HostFunctionEntry {
    /// Deterministic numeric identifier assigned by [`HostFunctionRegistry`].
    pub id: HostFunctionId,
    /// Exact `"env"` import symbol name.
    pub name: String,
    /// WebAssembly 1.0 MVP parameter types.
    pub params: Vec<WasmValType>,
    /// WebAssembly 1.0 MVP result types (0 or 1 element).
    pub results: Vec<WasmValType>,
    /// Activation rule controlling linkability and runtime callability.
    pub activation: HostActivation,
    /// Ownership tier (`Core`, `BuiltinExtension`, or `ProfileModule`).
    pub ownership: HostFunctionOwnership,
    /// Built-in extension discriminator when `ownership == BuiltinExtension`.
    pub builtin_extension: Option<BuiltinExtensionId>,
    /// `true` if callable inside context-free actions.
    pub context_free_allowed: bool,
    /// `true` if callable ONLY inside context-free actions.
    pub context_free_only: bool,
    /// `true` if callable ONLY by privileged receiver accounts.
    pub privileged_only: bool,
}

/// Declarative specification for registering a profile-module `env.*` host function into a
/// [`HostFunctionRegistry`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ModuleHostFunctionSpec {
    /// Exact `"env"` import symbol name.
    pub name: String,
    /// Optional explicit numeric ID assertion. Leave `None` to let the registry assign the
    /// canonical sorted ID (`200..N`); supplying any core ID (`0..200`) or mismatched ID
    /// fails closed at registry construction time.
    pub requested_id: Option<u16>,
    /// WebAssembly 1.0 MVP parameter types.
    pub params: Vec<WasmValType>,
    /// WebAssembly 1.0 MVP result types (0 or 1 element).
    pub results: Vec<WasmValType>,
    /// Activation rule (`ProfileGenesis` or `ProtocolFeature(digest)`).
    pub activation: HostActivation,
    /// Whether callable inside context-free actions.
    pub context_free_allowed: bool,
    /// Whether callable ONLY inside context-free actions.
    pub context_free_only: bool,
    /// Whether callable ONLY by privileged accounts.
    pub privileged_only: bool,
}

impl ModuleHostFunctionSpec {
    /// Constructs a context-free-capable, non-privileged profile-module host function spec
    /// with deterministic automatic ID assignment (`requested_id: None`).
    pub fn new(
        name: impl Into<String>,
        params: Vec<WasmValType>,
        results: Vec<WasmValType>,
        activation: HostActivation,
    ) -> Self {
        Self {
            name: name.into(),
            requested_id: None,
            params,
            results,
            activation,
            context_free_allowed: true,
            context_free_only: false,
            privileged_only: false,
        }
    }

    /// Sets an explicit `requested_id` constraint checked at registry construction time.
    pub const fn with_requested_id(mut self, id: u16) -> Self {
        self.requested_id = Some(id);
        self
    }

    /// Sets context-free / privileged precondition flags.
    pub const fn with_preconditions(
        mut self,
        context_free_allowed: bool,
        context_free_only: bool,
        privileged_only: bool,
    ) -> Self {
        self.context_free_allowed = context_free_allowed;
        self.context_free_only = context_free_only;
        self.privileged_only = privileged_only;
        self
    }
}

/// Active per-chain / per-block host activation policy supplied to validation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct HostActivationPolicy<'a> {
    /// Explicit per-chain enabled built-in extension symbol names (e.g., from
    /// `ChainSpec::extensions.custom_intrinsics`).
    pub enabled_custom_intrinsics: &'a [&'a str],
    /// Currently activated protocol feature digests (governing
    /// [`HostActivation::ProtocolFeature`]).
    pub active_feature_digests: &'a [Checksum256],
}

impl<'a> HostActivationPolicy<'a> {
    /// Empty policy (no custom intrinsics enabled, no extra protocol feature digests active).
    pub const EMPTY: Self = Self {
        enabled_custom_intrinsics: &[],
        active_feature_digests: &[],
    };

    /// Policy with explicit `enabled_custom_intrinsics` and no extra feature digests.
    pub const fn with_custom_intrinsics(enabled_custom_intrinsics: &'a [&'a str]) -> Self {
        Self {
            enabled_custom_intrinsics,
            active_feature_digests: &[],
        }
    }

    /// Policy with explicit `active_feature_digests` and no custom built-in extensions.
    pub const fn with_active_features(active_feature_digests: &'a [Checksum256]) -> Self {
        Self {
            enabled_custom_intrinsics: &[],
            active_feature_digests,
        }
    }
}

/// Fail-closed validation errors returned during [`HostFunctionRegistry`] construction.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum HostRegistryError {
    /// Module attempted to register an empty symbol name.
    #[error("module host function name must not be empty")]
    EmptyFunctionName,
    /// Module declared more than one WebAssembly 1.0 MVP result type.
    #[error(
        "module host function `env.{name}` declares {count} results; WebAssembly 1.0 MVP allows at most 1"
    )]
    TooManyResults { name: String, count: usize },
    /// Module attempted to alter a core intrinsic's WebAssembly signature.
    #[error(
        "module cannot alter core intrinsic `env.{name}` (id {core_id}) signature: expected ({expected_params:?}) -> ({expected_results:?}), got ({actual_params:?}) -> ({actual_results:?})"
    )]
    CoreSignatureMutation {
        name: String,
        core_id: u16,
        expected_params: Box<[WasmValType]>,
        expected_results: Box<[WasmValType]>,
        actual_params: Box<[WasmValType]>,
        actual_results: Box<[WasmValType]>,
    },
    /// Module attempted to alter a core intrinsic's activation gate.
    #[error(
        "module cannot alter core intrinsic `env.{name}` (id {core_id}) activation gate: expected {expected:?}, got {actual:?}"
    )]
    CoreActivationMutation {
        name: String,
        core_id: u16,
        expected: HostActivation,
        actual: HostActivation,
    },
    /// Module attempted to register a core-owned symbol name.
    #[error("module cannot register core-owned host function `env.{name}` (core id {core_id})")]
    CoreNameOwned { name: String, core_id: u16 },
    /// Module attempted to reuse a reserved core numeric ID (`0..200`).
    #[error(
        "module host function `env.{name}` cannot reuse core-owned numeric ID {requested_id} (owned by `env.{core_name}`)"
    )]
    CoreIdReserved {
        name: String,
        requested_id: u16,
        core_name: &'static str,
    },
    /// Module requested the reserved sentinel ID (`u16::MAX`).
    #[error(
        "module host function `env.{name}` cannot request reserved sentinel ID {}",
        UNKNOWN_INTRINSIC_ID
    )]
    ReservedSentinelId { name: String },
    /// Module attempted to register a built-in extension symbol name.
    #[error("module cannot shadow built-in extension host function `env.{name}`")]
    BuiltinExtensionNameOwned { name: String },
    /// Module used a built-in Spring/core activation gate instead of `ProfileGenesis` or
    /// `ProtocolFeature(digest)`.
    #[error(
        "module host function `env.{name}` cannot use built-in activation gate {activation:?}; use ProfileGenesis or ProtocolFeature"
    )]
    InvalidModuleActivation {
        name: String,
        activation: HostActivation,
    },
    /// Module declared inconsistent precondition flags.
    #[error("module host function `env.{name}` has invalid preconditions: {reason}")]
    InvalidPreconditions { name: String, reason: &'static str },
    /// Two module specifications declared the same symbol name.
    #[error("duplicate module host function `env.{name}`")]
    DuplicateFunctionName { name: String },
    /// Explicit requested ID did not match the canonical sorted numeric ID assignment.
    #[error(
        "module host function `env.{name}` requested ID {requested_id}, but deterministic sorted order assigns ID {assigned_id}"
    )]
    ExplicitIdMismatch {
        name: String,
        requested_id: u16,
        assigned_id: u16,
    },
    /// Total registered host functions exceeded the `u16` ID space (`< u16::MAX`).
    #[error(
        "host function registry capacity exceeded ({count} functions; maximum is {})",
        UNKNOWN_INTRINSIC_ID
    )]
    CapacityExceeded { count: usize },
}

/// Unified, deterministic host-function registry shared across validation, module
/// rewriting, host dispatch, and all execution engines (`wasmi`, `winch`, `cranelift`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostFunctionRegistry {
    entries: Vec<HostFunctionEntry>,
    by_name: BTreeMap<String, HostFunctionId>,
    fingerprint: Checksum256,
    has_module_functions: bool,
}

const fn core_intrinsic_preconditions(id: IntrinsicId) -> (bool, bool, bool) {
    let raw = id.as_u16();
    let cf_only = raw == IntrinsicId::GetContextFreeData.as_u16();
    let cf_allowed = raw <= 42
        || (raw >= 113 && raw <= 122)
        || (raw >= 129 && raw <= 136)
        || (raw >= 142 && raw <= 158)
        || (raw >= 163 && raw <= 167)
        || (raw >= 178 && raw <= 195)
        || (raw >= 197 && raw <= 199);
    let priv_only = (raw >= 43 && raw <= 51)
        || raw == 168
        || raw == 171
        || (raw >= 173 && raw <= 176)
        || raw == 196;
    (cf_allowed, cf_only, priv_only)
}

fn find_spring_sig(name: &str) -> &'static HostFnSignature {
    ENV_HOST_SIGNATURES
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("missing Spring signature for core intrinsic `{name}`"))
}

fn find_pq_sig(name: &str) -> &'static HostFnSignature {
    PQ_ENV_HOST_SIGNATURES
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("missing PQ signature for core intrinsic `{name}`"))
}

fn find_builtin_extension_spec(
    ext: BuiltinExtensionId,
) -> (&'static HostFnSignature, HostActivation) {
    let name = ext.name();
    if let Some(sig) = MODERN_CRYPTO_ENV_HOST_SIGNATURES
        .iter()
        .find(|s| s.name == name)
    {
        debug_assert_eq!(sig.feature_bit, FEAT_MODERN_CRYPTO_V1);
        return (sig, HostActivation::ModernCryptoV1);
    }
    if let Some(sig) = MODERN_CRYPTO_V2_HOST_SIGNATURES
        .iter()
        .find(|s| s.name == name)
    {
        debug_assert_eq!(sig.feature_bit, FEAT_MODERN_CRYPTO_V2);
        return (sig, HostActivation::ModernCryptoV2);
    }
    if name == RSA_SHA256_VERIFY_HOST_SIGNATURE.name {
        return (
            &RSA_SHA256_VERIFY_HOST_SIGNATURE,
            HostActivation::RsaSha256Verify,
        );
    }
    panic!("missing signature for built-in extension `{name}`");
}

fn build_core_entries() -> Vec<HostFunctionEntry> {
    let mut entries = Vec::with_capacity(INTRINSIC_ID_COUNT);
    for &id in &ALL_INTRINSIC_IDS {
        let name = id.name();
        let (sig, activation) = if id.as_usize() < SPRING_INTRINSIC_ID_COUNT {
            let sig = find_spring_sig(name);
            (
                sig,
                HostActivation::from_spring_feature_bit(sig.feature_bit),
            )
        } else {
            (find_pq_sig(name), HostActivation::PqSignatures)
        };
        let (context_free_allowed, context_free_only, privileged_only) =
            core_intrinsic_preconditions(id);
        entries.push(HostFunctionEntry {
            id: id.host_id(),
            name: name.to_owned(),
            params: sig.params.to_vec(),
            results: sig.results.to_vec(),
            activation,
            ownership: HostFunctionOwnership::Core,
            builtin_extension: None,
            context_free_allowed,
            context_free_only,
            privileged_only,
        });
    }
    entries
}

fn build_builtin_extension_entries() -> Vec<HostFunctionEntry> {
    let mut entries = Vec::with_capacity(BUILTIN_EXTENSION_ID_COUNT);
    for &ext in &ALL_BUILTIN_EXTENSION_IDS {
        let (sig, activation) = find_builtin_extension_spec(ext);
        entries.push(HostFunctionEntry {
            id: ext.builtin_host_id(),
            name: ext.name().to_owned(),
            params: sig.params.to_vec(),
            results: sig.results.to_vec(),
            activation,
            ownership: HostFunctionOwnership::BuiltinExtension,
            builtin_extension: Some(ext),
            context_free_allowed: true,
            context_free_only: false,
            privileged_only: false,
        });
    }
    entries
}

static BUILTIN_REGISTRY: OnceLock<HostFunctionRegistry> = OnceLock::new();

impl HostFunctionRegistry {
    /// Returns the shared, process-global built-in host-function registry containing:
    /// - `0..200`: all 200 immutable core intrinsics (`197` Spring + `3` PQ),
    /// - `200..211`: all 11 built-in extension intrinsics sorted strictly by name.
    ///
    /// Contains zero profile-module host functions (such as `test_v0` extensions).
    pub fn builtin() -> &'static Self {
        BUILTIN_REGISTRY.get_or_init(|| {
            let mut entries = Vec::with_capacity(BUILTIN_HOST_FUNCTION_COUNT);
            entries.extend(build_core_entries());
            entries.extend(build_builtin_extension_entries());
            let mut by_name = BTreeMap::new();
            for entry in &entries {
                let prev = by_name.insert(entry.name.clone(), entry.id);
                assert!(prev.is_none(), "duplicate built-in host function");
            }
            let fingerprint = Self::compute_fingerprint_for_entries(&entries);
            Self {
                entries,
                by_name,
                fingerprint,
                has_module_functions: false,
            }
        })
    }

    /// Constructs a new [`HostFunctionRegistry`] extending the built-in registry with
    /// profile-module host functions.
    ///
    /// Core IDs (`0..200`) stay 100% immutable; all remaining host functions (the 11
    /// built-in extensions plus `module_specs`) are sorted strictly by UTF-8 symbol name
    /// and assigned dense consecutive numeric IDs `200..N`.
    ///
    /// Fails closed if any specification attempts to register a core-owned name, reuse a
    /// core ID, alter a core signature or activation gate, shadow a built-in extension,
    /// duplicate a name, or violate WebAssembly 1.0 MVP result arity.
    pub fn with_module_functions(
        module_specs: &[ModuleHostFunctionSpec],
    ) -> Result<Self, HostRegistryError> {
        let builtin = Self::builtin();
        if module_specs.is_empty() {
            return Ok(builtin.clone());
        }

        let mut seen_module_names = BTreeSet::new();
        let mut requested_ids: BTreeMap<String, u16> = BTreeMap::new();

        for spec in module_specs {
            if spec.name.is_empty() {
                return Err(HostRegistryError::EmptyFunctionName);
            }
            if spec.results.len() > 1 {
                return Err(HostRegistryError::TooManyResults {
                    name: spec.name.clone(),
                    count: spec.results.len(),
                });
            }

            // Core ownership & anti-mutation checks MUST run before any other check so
            // attempts to mutate core signature/activation report the exact violation.
            if let Some(core_id) = lookup_intrinsic_id(&spec.name) {
                let core = &builtin.entries[core_id.as_usize()];
                if spec.params != core.params || spec.results != core.results {
                    return Err(HostRegistryError::CoreSignatureMutation {
                        name: spec.name.clone(),
                        core_id: core_id.as_u16(),
                        expected_params: core.params.clone().into_boxed_slice(),
                        expected_results: core.results.clone().into_boxed_slice(),
                        actual_params: spec.params.clone().into_boxed_slice(),
                        actual_results: spec.results.clone().into_boxed_slice(),
                    });
                }
                if spec.activation != core.activation {
                    return Err(HostRegistryError::CoreActivationMutation {
                        name: spec.name.clone(),
                        core_id: core_id.as_u16(),
                        expected: core.activation,
                        actual: spec.activation,
                    });
                }
                return Err(HostRegistryError::CoreNameOwned {
                    name: spec.name.clone(),
                    core_id: core_id.as_u16(),
                });
            }

            if let Some(req_id) = spec.requested_id {
                if (req_id as usize) < INTRINSIC_ID_COUNT {
                    let owner = ALL_INTRINSIC_IDS[req_id as usize];
                    return Err(HostRegistryError::CoreIdReserved {
                        name: spec.name.clone(),
                        requested_id: req_id,
                        core_name: owner.name(),
                    });
                }
                if req_id == UNKNOWN_INTRINSIC_ID {
                    return Err(HostRegistryError::ReservedSentinelId {
                        name: spec.name.clone(),
                    });
                }
            }

            if lookup_builtin_host_function_id(&spec.name).is_some() {
                return Err(HostRegistryError::BuiltinExtensionNameOwned {
                    name: spec.name.clone(),
                });
            }

            if !matches!(
                spec.activation,
                HostActivation::ProfileGenesis | HostActivation::ProtocolFeature(_)
            ) {
                return Err(HostRegistryError::InvalidModuleActivation {
                    name: spec.name.clone(),
                    activation: spec.activation,
                });
            }

            if spec.context_free_only && !spec.context_free_allowed {
                return Err(HostRegistryError::InvalidPreconditions {
                    name: spec.name.clone(),
                    reason: "context_free_only requires context_free_allowed",
                });
            }

            if !seen_module_names.insert(spec.name.as_str()) {
                return Err(HostRegistryError::DuplicateFunctionName {
                    name: spec.name.clone(),
                });
            }

            if let Some(req_id) = spec.requested_id {
                requested_ids.insert(spec.name.clone(), req_id);
            }
        }

        let total_len = INTRINSIC_ID_COUNT + BUILTIN_EXTENSION_ID_COUNT + module_specs.len();
        if total_len > usize::from(UNKNOWN_INTRINSIC_ID) {
            return Err(HostRegistryError::CapacityExceeded { count: total_len });
        }

        // Core entries `0..200` stay byte-for-byte identical.
        let mut entries = Vec::with_capacity(total_len);
        entries.extend_from_slice(&builtin.entries[..INTRINSIC_ID_COUNT]);

        // Collect all remaining entries (built-in extensions + module functions) and sort
        // strictly by UTF-8 symbol name before assigning dense IDs `200..N`.
        let mut non_core = Vec::with_capacity(BUILTIN_EXTENSION_ID_COUNT + module_specs.len());
        non_core.extend_from_slice(&builtin.entries[INTRINSIC_ID_COUNT..]);
        for spec in module_specs {
            non_core.push(HostFunctionEntry {
                id: HostFunctionId::UNKNOWN,
                name: spec.name.clone(),
                params: spec.params.clone(),
                results: spec.results.clone(),
                activation: spec.activation,
                ownership: HostFunctionOwnership::ProfileModule,
                builtin_extension: None,
                context_free_allowed: spec.context_free_allowed,
                context_free_only: spec.context_free_only,
                privileged_only: spec.privileged_only,
            });
        }
        non_core.sort_by(|a, b| a.name.cmp(&b.name));

        for (offset, entry) in non_core.iter_mut().enumerate() {
            let assigned = (INTRINSIC_ID_COUNT + offset) as u16;
            if let Some(&req_id) = requested_ids.get(&entry.name)
                && req_id != assigned
            {
                return Err(HostRegistryError::ExplicitIdMismatch {
                    name: entry.name.clone(),
                    requested_id: req_id,
                    assigned_id: assigned,
                });
            }
            entry.id = HostFunctionId::from_raw(assigned);
        }
        entries.extend(non_core);

        let mut by_name = BTreeMap::new();
        for entry in &entries {
            let prev = by_name.insert(entry.name.clone(), entry.id);
            debug_assert!(prev.is_none());
        }

        let fingerprint = Self::compute_fingerprint_for_entries(&entries);
        Ok(Self {
            entries,
            by_name,
            fingerprint,
            has_module_functions: true,
        })
    }

    /// Computes the deterministic cross-platform SHA-256 registry fingerprint over an
    /// ordered slice of [`HostFunctionEntry`] records covering `(id, name, params, results,
    /// activation, precondition_flags)` in canonical order.
    pub fn compute_fingerprint_for_entries(entries: &[HostFunctionEntry]) -> Checksum256 {
        let mut hasher = Sha256::new();
        hasher.update(REGISTRY_FINGERPRINT_DOMAIN);
        let count = u32::try_from(entries.len()).expect("registry entry count fits in u32");
        hasher.update(count.to_le_bytes());

        for entry in entries {
            hasher.update(entry.id.as_u16().to_le_bytes());
            let name_len =
                u32::try_from(entry.name.len()).expect("host function name length fits in u32");
            hasher.update(name_len.to_le_bytes());
            hasher.update(entry.name.as_bytes());

            let param_len =
                u32::try_from(entry.params.len()).expect("host function param count fits in u32");
            hasher.update(param_len.to_le_bytes());
            for &p in &entry.params {
                hasher.update([p as u8]);
            }

            let result_len =
                u32::try_from(entry.results.len()).expect("host function result count fits in u32");
            hasher.update(result_len.to_le_bytes());
            for &r in &entry.results {
                hasher.update([r as u8]);
            }

            hasher.update([entry.activation.fingerprint_tag()]);
            if let HostActivation::ProtocolFeature(digest) = entry.activation {
                hasher.update(digest.as_bytes());
            }

            let precondition_flags = u8::from(entry.context_free_allowed)
                | (u8::from(entry.context_free_only) << 1)
                | (u8::from(entry.privileged_only) << 2);
            hasher.update([precondition_flags]);
        }

        let digest: [u8; 32] = hasher.finalize().into();
        Checksum256::from_bytes(digest)
    }

    /// Deterministic SHA-256 fingerprint covering every registered `(name, signature, id,
    /// activation)` in canonical numeric-ID order.
    #[inline]
    pub const fn fingerprint(&self) -> Checksum256 {
        self.fingerprint
    }

    /// Returns `true` iff this registry contains any profile-module host functions beyond
    /// the 211 built-ins.
    #[inline]
    pub const fn has_module_functions(&self) -> bool {
        self.has_module_functions
    }

    /// Returns all registered host function entries in canonical ID order (`0..N`).
    #[inline]
    pub fn entries(&self) -> &[HostFunctionEntry] {
        &self.entries
    }

    /// Total number of registered host functions (`>= 211`).
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always `false` (every registry contains at least the 200 core intrinsics).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a registered host function entry by numeric [`HostFunctionId`] in O(1).
    #[inline]
    pub fn get(&self, id: HostFunctionId) -> Option<&HostFunctionEntry> {
        self.entries.get(id.as_usize())
    }

    /// Looks up the deterministic numeric [`HostFunctionId`] for an `"env"` import name.
    #[inline]
    pub fn lookup_id(&self, name: &str) -> Option<HostFunctionId> {
        if !self.has_module_functions {
            return lookup_builtin_host_function_id(name);
        }
        self.by_name.get(name).copied()
    }

    /// Looks up a registered host function entry by `"env"` import name.
    #[inline]
    pub fn lookup_by_name(&self, name: &str) -> Option<&HostFunctionEntry> {
        self.lookup_id(name).and_then(|id| self.get(id))
    }

    /// Evaluates whether a registered host function entry is currently linkable under
    /// `(profile_id, mode, whitelisted, policy)`.
    ///
    /// Enforces the **Registered != callable** invariant: inactive protocol features and
    /// unenabled extensions return `false` at both `Setcode` and `Apply`.
    pub fn is_import_linkable(
        &self,
        entry: &HostFunctionEntry,
        profile_id: ProfileId,
        mode: ValidationMode,
        whitelisted: &BTreeSet<&str>,
        policy: &HostActivationPolicy<'_>,
    ) -> bool {
        let is_setcode = mode == ValidationMode::Setcode;
        match entry.activation {
            HostActivation::SpringGenesis
            | HostActivation::SpringPreactivateFeature
            | HostActivation::SpringGetSender
            | HostActivation::SpringWtmsigBlockSignatures
            | HostActivation::SpringActionReturnValue
            | HostActivation::SpringConfigurableWasmLimits
            | HostActivation::SpringBlockchainParameters
            | HostActivation::SpringGetCodeHash
            | HostActivation::SpringGetBlockNum
            | HostActivation::SpringCryptoPrimitives
            | HostActivation::SpringBlsPrimitives
            | HostActivation::SpringSavanna => {
                !is_setcode || whitelisted.contains(entry.name.as_str())
            }
            HostActivation::PqSignatures => {
                let enabled = profile_id.is_modern()
                    || policy
                        .enabled_custom_intrinsics
                        .contains(&entry.name.as_str());
                enabled && (!is_setcode || whitelisted.contains(entry.name.as_str()))
            }
            HostActivation::ModernCryptoV1 => {
                let enabled = profile_id.is_modern()
                    || (MODERN_CRYPTO_V1_CUSTOM_OPT_IN.contains(&entry.name.as_str())
                        && policy
                            .enabled_custom_intrinsics
                            .contains(&entry.name.as_str()));
                enabled && (!is_setcode || whitelisted.contains(entry.name.as_str()))
            }
            HostActivation::ModernCryptoV2 | HostActivation::RsaSha256Verify => {
                let enabled = policy
                    .enabled_custom_intrinsics
                    .contains(&entry.name.as_str());
                enabled && (!is_setcode || whitelisted.contains(entry.name.as_str()))
            }
            HostActivation::ProfileGenesis => true,
            HostActivation::ProtocolFeature(digest) => {
                policy.active_feature_digests.contains(&digest)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_registry_has_exact_200_core_and_11_sorted_extensions() {
        let reg = HostFunctionRegistry::builtin();
        assert_eq!(reg.len(), BUILTIN_HOST_FUNCTION_COUNT);
        assert_eq!(reg.len(), 211);
        assert!(!reg.has_module_functions());

        for (idx, entry) in reg.entries().iter().enumerate() {
            assert_eq!(entry.id.as_usize(), idx);
            assert_eq!(reg.lookup_id(&entry.name), Some(entry.id));
            assert_eq!(lookup_builtin_host_function_id(&entry.name), Some(entry.id));
            if idx < INTRINSIC_ID_COUNT {
                assert_eq!(entry.ownership, HostFunctionOwnership::Core);
                assert_eq!(entry.builtin_extension, None);
                assert_eq!(
                    lookup_intrinsic_id(&entry.name),
                    Some(ALL_INTRINSIC_IDS[idx])
                );
            } else {
                assert_eq!(entry.ownership, HostFunctionOwnership::BuiltinExtension);
                assert_eq!(
                    entry.builtin_extension,
                    Some(ALL_BUILTIN_EXTENSION_IDS[idx - INTRINSIC_ID_COUNT])
                );
                assert_eq!(lookup_intrinsic_id(&entry.name), None);
                if idx > INTRINSIC_ID_COUNT {
                    assert!(reg.entries()[idx - 1].name < entry.name);
                }
            }
        }
    }

    #[test]
    fn module_functions_sort_deterministically_independent_of_registration_order() {
        let feat = Checksum256::from_bytes([0x42; 32]);
        let a = ModuleHostFunctionSpec::new(
            "aaa_module_fn",
            vec![WasmValType::I64],
            vec![WasmValType::I64],
            HostActivation::ProfileGenesis,
        );
        let z = ModuleHostFunctionSpec::new(
            "zzz_module_fn",
            vec![WasmValType::I32, WasmValType::I32],
            vec![WasmValType::I32],
            HostActivation::ProtocolFeature(feat),
        );
        let m = ModuleHostFunctionSpec::new(
            "mid_module_fn",
            vec![],
            vec![WasmValType::I32],
            HostActivation::ProfileGenesis,
        );

        let r1 = HostFunctionRegistry::with_module_functions(&[a.clone(), z.clone(), m.clone()])
            .expect("valid registration");
        let r2 = HostFunctionRegistry::with_module_functions(&[z, m, a])
            .expect("reversed registration order yields identical registry");

        assert_eq!(r1, r2);
        assert_eq!(r1.fingerprint(), r2.fingerprint());
        assert_ne!(
            r1.fingerprint(),
            HostFunctionRegistry::builtin().fingerprint()
        );

        // Core IDs 0..200 are strictly unchanged.
        for i in 0..INTRINSIC_ID_COUNT {
            assert_eq!(
                r1.entries()[i],
                HostFunctionRegistry::builtin().entries()[i]
            );
        }
        // Remaining entries 200..N are strictly sorted by name.
        for pair in r1.entries()[INTRINSIC_ID_COUNT..].windows(2) {
            assert!(pair[0].name < pair[1].name);
            assert_eq!(pair[0].id.as_u16() + 1, pair[1].id.as_u16());
        }
        // `aaa_module_fn` sorts before `bip340_verify`, taking ID 200.
        assert_eq!(
            r1.lookup_id("aaa_module_fn"),
            Some(HostFunctionId::from_raw(200))
        );
    }

    #[test]
    fn core_ownership_and_mutation_attempts_fail_closed() {
        // 1. Registering a core-owned name with exact matching signature/activation -> CoreNameOwned.
        let dup_core = ModuleHostFunctionSpec::new(
            "sha256",
            vec![WasmValType::I32, WasmValType::I32, WasmValType::I32],
            vec![],
            HostActivation::SpringGenesis,
        );
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[dup_core]),
            Err(HostRegistryError::CoreNameOwned { name, core_id })
                if name == "sha256" && core_id == IntrinsicId::Sha256.as_u16()
        ));

        // 2. Altering a core function's signature -> CoreSignatureMutation.
        let bad_sig = ModuleHostFunctionSpec::new(
            "sha256",
            vec![WasmValType::I64],
            vec![WasmValType::I32],
            HostActivation::SpringGenesis,
        );
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[bad_sig]),
            Err(HostRegistryError::CoreSignatureMutation { name, .. }) if name == "sha256"
        ));

        // 3. Altering a core function's activation gate -> CoreActivationMutation.
        let bad_act = ModuleHostFunctionSpec::new(
            "sha256",
            vec![WasmValType::I32, WasmValType::I32, WasmValType::I32],
            vec![],
            HostActivation::ProfileGenesis,
        );
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[bad_act]),
            Err(HostRegistryError::CoreActivationMutation { name, .. }) if name == "sha256"
        ));

        // 4. Reusing a core numeric ID (0..200) -> CoreIdReserved.
        let core_id_reuse = ModuleHostFunctionSpec::new(
            "custom_steal_id",
            vec![],
            vec![],
            HostActivation::ProfileGenesis,
        )
        .with_requested_id(IntrinsicId::CurrentTime.as_u16());
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[core_id_reuse]),
            Err(HostRegistryError::CoreIdReserved { requested_id, core_name, .. })
                if requested_id == IntrinsicId::CurrentTime.as_u16() && core_name == "current_time"
        ));

        // 5. Shadowing a built-in extension name -> BuiltinExtensionNameOwned.
        let shadow_ext = ModuleHostFunctionSpec::new(
            "ed25519_verify",
            vec![WasmValType::I32; 6],
            vec![WasmValType::I32],
            HostActivation::ProfileGenesis,
        );
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[shadow_ext]),
            Err(HostRegistryError::BuiltinExtensionNameOwned { name }) if name == "ed25519_verify"
        ));

        // 6. Using a Spring activation gate on a module function -> InvalidModuleActivation.
        let bad_module_act = ModuleHostFunctionSpec::new(
            "custom_spring_claim",
            vec![],
            vec![],
            HostActivation::SpringGenesis,
        );
        assert!(matches!(
            HostFunctionRegistry::with_module_functions(&[bad_module_act]),
            Err(HostRegistryError::InvalidModuleActivation { .. })
        ));
    }

    #[test]
    fn deterministic_fingerprint_changes_on_any_name_signature_id_or_activation_mutation() {
        let base_entries = HostFunctionRegistry::builtin().entries().to_vec();
        let base_fp = HostFunctionRegistry::compute_fingerprint_for_entries(&base_entries);
        assert_eq!(base_fp, HostFunctionRegistry::builtin().fingerprint());

        // Mutate name
        let mut by_name = base_entries.clone();
        by_name[200].name.push_str("_mut");
        assert_ne!(
            HostFunctionRegistry::compute_fingerprint_for_entries(&by_name),
            base_fp
        );

        // Mutate params
        let mut by_params = base_entries.clone();
        by_params[200].params.push(WasmValType::I64);
        assert_ne!(
            HostFunctionRegistry::compute_fingerprint_for_entries(&by_params),
            base_fp
        );

        // Mutate results
        let mut by_results = base_entries.clone();
        by_results[200].results = vec![WasmValType::I64];
        assert_ne!(
            HostFunctionRegistry::compute_fingerprint_for_entries(&by_results),
            base_fp
        );

        // Mutate numeric ID
        let mut by_id = base_entries.clone();
        by_id[200].id = HostFunctionId::from_raw(999);
        assert_ne!(
            HostFunctionRegistry::compute_fingerprint_for_entries(&by_id),
            base_fp
        );

        // Mutate activation
        let mut by_act = base_entries;
        by_act[200].activation =
            HostActivation::ProtocolFeature(Checksum256::from_bytes([0xAA; 32]));
        assert_ne!(
            HostFunctionRegistry::compute_fingerprint_for_entries(&by_act),
            base_fp
        );
    }
}
