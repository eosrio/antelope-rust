//! Compact numeric identifiers (`IntrinsicId`) for all 197 Spring + 2 CNSA 2.0 PQ
//! contract-callable `env.*` host intrinsics.
//!
//! Engines resolve import names via [`lookup_intrinsic_id`] once at module link time
//! and pass the resulting `u16` to [`crate::HostContext::call_host_id`], skipping
//! per-call string hashing and `&str` matching on hot host-call paths.

/// Sentinel `intrinsic_id` passed to [`crate::HostContext::call_host_id`] when an `env.*`
/// import symbol is outside the known intrinsic table.
pub const UNKNOWN_INTRINSIC_ID: u16 = u16::MAX;

/// Total number of known `env.*` intrinsics (`197` Spring + `3` PQ).
pub const INTRINSIC_ID_COUNT: usize = 200;

/// Compact `#[repr(u16)]` identifier for every contract-callable `env.*` host intrinsic.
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

/// Dense ordered table of all [`INTRINSIC_ID_COUNT`] variants, indexed directly by discriminant.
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

// Compile-time guarantee that `ALL_INTRINSIC_IDS[i] as usize == i` for every entry.
const _: () = {
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        assert!(ALL_INTRINSIC_IDS[i] as usize == i);
        i += 1;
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

    /// Converts a raw `u16` discriminant back into an [`IntrinsicId`], returning `None`
    /// for [`UNKNOWN_INTRINSIC_ID`] (`u16::MAX`) or any out-of-range value.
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

const INTRINSIC_HASH_SLOTS: usize = 512;
const INTRINSIC_HASH_MASK: usize = INTRINSIC_HASH_SLOTS - 1;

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

const fn build_intrinsic_id_table() -> [Option<IntrinsicId>; INTRINSIC_HASH_SLOTS] {
    let mut tbl: [Option<IntrinsicId>; INTRINSIC_HASH_SLOTS] = [None; INTRINSIC_HASH_SLOTS];
    let mut i = 0;
    while i < INTRINSIC_ID_COUNT {
        let mut slot = fnv1a_bytes(INTRINSIC_NAMES[i].as_bytes()) & INTRINSIC_HASH_MASK;
        while tbl[slot].is_some() {
            slot = (slot + 1) & INTRINSIC_HASH_MASK;
        }
        tbl[slot] = Some(ALL_INTRINSIC_IDS[i]);
        i += 1;
    }
    tbl
}

static INTRINSIC_ID_HASH_TABLE: [Option<IntrinsicId>; INTRINSIC_HASH_SLOTS] =
    build_intrinsic_id_table();

/// Looks up an `env.*` host intrinsic's compact [`IntrinsicId`] by exact symbol name in O(1)
/// time across all 197 Spring intrinsics and 2 CNSA 2.0 PQ intrinsics.
#[inline]
pub fn lookup_intrinsic_id(symbol: &str) -> Option<IntrinsicId> {
    let mut slot = fnv1a_bytes(symbol.as_bytes()) & INTRINSIC_HASH_MASK;
    while let Some(id) = INTRINSIC_ID_HASH_TABLE[slot] {
        if id.name() == symbol {
            return Some(id);
        }
        slot = (slot + 1) & INTRINSIC_HASH_MASK;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intrinsic_id_roundtrip_and_lookup_cover_all_199_entries() {
        assert_eq!(ALL_INTRINSIC_IDS.len(), INTRINSIC_ID_COUNT);
        assert_eq!(INTRINSIC_NAMES.len(), INTRINSIC_ID_COUNT);
        assert_eq!(core::mem::size_of::<IntrinsicId>(), 2);
        assert_eq!(core::mem::size_of::<Option<IntrinsicId>>(), 2);

        for (idx, &id) in ALL_INTRINSIC_IDS.iter().enumerate() {
            let raw = id.as_u16();
            assert_eq!(usize::from(raw), idx);
            assert_eq!(IntrinsicId::from_u16(raw), Some(id));
            assert_eq!(lookup_intrinsic_id(id.name()), Some(id));
        }

        assert_eq!(IntrinsicId::from_u16(INTRINSIC_ID_COUNT as u16), None);
        assert_eq!(IntrinsicId::from_u16(UNKNOWN_INTRINSIC_ID), None);
        assert_eq!(lookup_intrinsic_id("nonexistent_host_fn"), None);
        assert_eq!(lookup_intrinsic_id(""), None);
    }
}
