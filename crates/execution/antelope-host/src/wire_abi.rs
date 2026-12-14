//! Runtime-selected Wire `sysio` v1 Host ABI profile (`HostAbiProfile`), exact 115-entry
//! Wire genesis intrinsic allowlist & WASM signature table, `setcode` WASM import validator,
//! pure-Rust `blake2b_256` implementation, and guest-buffer bounds helpers.
//!
//! Reference provenance: `Wire-Network/wire-sysio` commit
//! `6508c9e8f4044df8d5acb082a7af3be6a80cd9a0`:
//! - `libraries/chain/genesis_intrinsics.cpp:5-121` (115 genesis intrinsics)
//! - `libraries/chain/webassembly/runtimes/sys-vm.cpp:67-108, 788-1191`
//! - `libraries/chain/include/sysio/chain/webassembly/intrinsic_signature_registry.hpp`
//! - `libraries/chain/webassembly/kv_database.cpp:6-122`
//! - `libraries/chain/webassembly/crypto.cpp:267-281` (`blake2b_256`)
//! - `libraries/chain/webassembly/system.cpp:28-30` (`get_ram_usage`)
//! - `libraries/chain/webassembly/permission.cpp:77-109` (`get_permission_lower_bound`)
//! - `libraries/chain/webassembly/cf_system.cpp:10-55` (`sysio_assert*`, `sysio_exit`)

use core::ops::Range;

use antelope_primitives::{ChainSpec, ProtocolProfile};
use thiserror::Error;

use crate::backend::{HostBackend, HostError};
use crate::builtins::{BLAKE2B_IV, BLAKE2B_SIGMA, blake2_g, check_no_aliasing};
use crate::memory::{GuardPageSemantics, LinearMemoryView};
use crate::registry::{
    ALL_INTRINSIC_IDS, ActivationGate, HOST_INTRINSICS, HostIntrinsic, INTRINSIC_ID_COUNT,
    IntrinsicCategory,
};
use crate::ultra_abi::{lookup_ultra_only_intrinsic, lookup_ultra_only_signature};

// ============================================================================
// Constants & Profile Selection
// ============================================================================

/// Exact count of Wire `sysio` v1 genesis `env.*` intrinsics (`genesis_intrinsics.cpp:5-121`).
pub const WIRE_GENESIS_INTRINSIC_COUNT: usize = 115;

/// Count of Wire genesis intrinsics shared verbatim with Spring's 197-entry table.
pub const WIRE_SHARED_INTRINSIC_COUNT: usize = 86;

/// Count of Wire-only `env.*` intrinsics absent from Spring's 197-entry table:
/// 22 `kv_*` + `sysio_assert`, `sysio_assert_message`, `sysio_assert_code`, `sysio_exit`,
/// `get_permission_lower_bound`, `get_ram_usage`, `blake2b_256`.
pub const WIRE_ONLY_INTRINSIC_COUNT: usize = 29;

/// Exact output digest length required by Wire `env.blake2b_256` (`crypto.cpp:270-272`).
pub const WIRE_BLAKE2B_256_DIGEST_LEN: usize = 32;

/// Wire `config::hashing_checktime_block_size` (`config.hpp:115`) = `10 KiB`.
const WIRE_HASH_CHECKTIME_CHUNK: usize = 10 * 1024;

/// Maximum legal Wire KV `table_id` (`u16::MAX = 65535`, `kv_database.cpp:6-12`).
pub const WIRE_KV_MAX_TABLE_ID: u32 = u16::MAX as u32;

/// Maximum WASM pre-allocation cap before iterating untrusted LEB128 counts.
const MAX_WASM_PREALLOC: usize = 4_096;
const MAX_WASM_FUNC_PARAMS: usize = 1_024;
const MAX_WASM_SYMBOL_BYTES: usize = 8_192;

/// Default Wire `max_section_elements` (`config.hpp:92`, `default_max_wasm_section_elements`).
pub const WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS: u32 = 8_192;

/// Runtime-selected Host ABI profile driven by [`ChainSpec::extensions`] (`ProtocolProfile`).
///
/// Spring and Wire `sysio` v1 are strictly separated: Spring-only imports (`eosio_assert`,
/// `db_store_i64`, `send_deferred`, compiler builtins, etc.) are rejected under
/// [`HostAbiProfile::WireSysioV1`], and Wire-only imports (`kv_*`, `sysio_assert*`,
/// `sysio_exit`, `get_permission_lower_bound`, `get_ram_usage`, `blake2b_256`) are rejected
/// under [`HostAbiProfile::Spring`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum HostAbiProfile {
    /// Spring and compatible Antelope forks (168 genesis + 29 feature-gated intrinsics).
    #[default]
    Spring,
    /// Wire `sysio` v1 (`Wire-Network/wire-sysio@6508c9e8`, exact 115 genesis intrinsics).
    WireSysioV1,
    /// Ultra (`ProtocolProfile::UltraV1`, 197 Spring intrinsics + 5 Ultra intrinsics).
    UltraV1,
}

impl HostAbiProfile {
    /// Resolves the [`HostAbiProfile`] directly from a validated [`ChainSpec`].
    #[inline]
    #[must_use]
    pub const fn from_chain_spec(spec: &ChainSpec) -> Self {
        Self::from_protocol_profile(spec.extensions.profile)
    }

    /// Resolves the [`HostAbiProfile`] from [`ProtocolProfile`].
    #[inline]
    #[must_use]
    pub const fn from_protocol_profile(profile: ProtocolProfile) -> Self {
        match profile {
            ProtocolProfile::Spring => Self::Spring,
            ProtocolProfile::WireSysioV1 => Self::WireSysioV1,
            ProtocolProfile::UltraV1 => Self::UltraV1,
        }
    }

    /// Returns a distinct single-byte namespace tag for compiled-module cache keys so
    /// identical WASM bytecode can never alias across Spring, Wire, and Ultra ABI profiles.
    #[inline]
    #[must_use]
    pub const fn cache_namespace_tag(self) -> u8 {
        match self {
            Self::Spring => 0,
            Self::WireSysioV1 => 1,
            Self::UltraV1 => 2,
        }
    }

    /// Returns `true` if this profile is [`HostAbiProfile::WireSysioV1`].
    #[inline]
    #[must_use]
    pub const fn is_wire_sysio_v1(self) -> bool {
        matches!(self, Self::WireSysioV1)
    }

    /// Returns `true` if this profile is [`HostAbiProfile::Spring`].
    #[inline]
    #[must_use]
    pub const fn is_spring(self) -> bool {
        matches!(self, Self::Spring)
    }

    /// Returns `true` if this profile is [`HostAbiProfile::UltraV1`].
    #[inline]
    #[must_use]
    pub const fn is_ultra_v1(self) -> bool {
        matches!(self, Self::UltraV1)
    }
}

impl From<ProtocolProfile> for HostAbiProfile {
    #[inline]
    fn from(profile: ProtocolProfile) -> Self {
        Self::from_protocol_profile(profile)
    }
}

// ============================================================================
// WebAssembly 1.0 MVP Value Types & Function Signatures
// ============================================================================

/// WebAssembly 1.0 MVP numeric value type for `env.*` host signature validation.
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
    /// Decodes a canonical WebAssembly 1.0 MVP value type byte (`0x7F..=0x7C`).
    #[inline]
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x7F => Some(Self::I32),
            0x7E => Some(Self::I64),
            0x7D => Some(Self::F32),
            0x7C => Some(Self::F64),
            _ => None,
        }
    }
}

/// Exact WebAssembly function signature for an `"env"` host import.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct HostFnSig {
    /// Exact `"env"` symbol name.
    pub name: &'static str,
    /// Parameter value types in ABI order.
    pub params: &'static [WasmValType],
    /// Return value types (0 or 1 element under WebAssembly 1.0 MVP).
    pub results: &'static [WasmValType],
}

/// Complete Wire `sysio` v1 intrinsic descriptor combining precondition metadata and exact
/// WebAssembly signature.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct WireIntrinsicSpec {
    /// Host precondition metadata (`context_free_allowed`, `context_free_only`, `privileged_only`).
    pub meta: HostIntrinsic,
    /// Exact WebAssembly import signature in `"env"`.
    pub sig: HostFnSig,
}

use WasmValType::{F32, F64, I32, I64};

const fn wire_only_meta(
    name: &'static str,
    category: IntrinsicCategory,
    context_free_allowed: bool,
    privileged_only: bool,
) -> HostIntrinsic {
    HostIntrinsic {
        name,
        gate: ActivationGate::WireSysioV1,
        category,
        context_free_allowed,
        context_free_only: false,
        privileged_only,
    }
}

const fn wire_spec(
    name: &'static str,
    category: IntrinsicCategory,
    context_free_allowed: bool,
    context_free_only: bool,
    privileged_only: bool,
    params: &'static [WasmValType],
    results: &'static [WasmValType],
) -> WireIntrinsicSpec {
    WireIntrinsicSpec {
        meta: HostIntrinsic {
            name,
            gate: ActivationGate::WireSysioV1,
            category,
            context_free_allowed,
            context_free_only,
            privileged_only,
        },
        sig: HostFnSig {
            name,
            params,
            results,
        },
    }
}

const fn sig(
    name: &'static str,
    params: &'static [WasmValType],
    results: &'static [WasmValType],
) -> HostFnSig {
    HostFnSig {
        name,
        params,
        results,
    }
}

// ============================================================================
// 29 Wire-Only Host Intrinsics (absent from Spring's 197-entry table)
// ============================================================================

/// Exact metadata for all **29** Wire-only `env.*` host intrinsics (`Wire-Network/wire-sysio@6508c9e8`).
pub const WIRE_ONLY_HOST_INTRINSICS: [HostIntrinsic; WIRE_ONLY_INTRINSIC_COUNT] = [
    // Permission & system state readers (2)
    wire_only_meta(
        "get_permission_lower_bound",
        IntrinsicCategory::Permission,
        false,
        false,
    ),
    wire_only_meta("get_ram_usage", IntrinsicCategory::System, false, false),
    // Context-free system assertions & exit (4)
    wire_only_meta(
        "sysio_assert",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    wire_only_meta(
        "sysio_assert_message",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    wire_only_meta(
        "sysio_assert_code",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    wire_only_meta(
        "sysio_exit",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
    ),
    // Crypto primitives (1)
    wire_only_meta(
        "blake2b_256",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
    ),
    // KV primary operations (4)
    wire_only_meta("kv_set", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_get", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_erase", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_contains", IntrinsicCategory::KvDatabase, false, false),
    // KV primary iterators (8)
    wire_only_meta("kv_it_create", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_it_destroy", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_it_status", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_it_next", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_it_prev", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta(
        "kv_it_lower_bound",
        IntrinsicCategory::KvDatabase,
        false,
        false,
    ),
    wire_only_meta("kv_it_key", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_it_value", IntrinsicCategory::KvDatabase, false, false),
    // KV secondary index operations (10)
    wire_only_meta("kv_idx_store", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_idx_remove", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_idx_update", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta(
        "kv_idx_find_secondary",
        IntrinsicCategory::KvDatabase,
        false,
        false,
    ),
    wire_only_meta(
        "kv_idx_lower_bound",
        IntrinsicCategory::KvDatabase,
        false,
        false,
    ),
    wire_only_meta("kv_idx_next", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_idx_prev", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta("kv_idx_key", IntrinsicCategory::KvDatabase, false, false),
    wire_only_meta(
        "kv_idx_primary_key",
        IntrinsicCategory::KvDatabase,
        false,
        false,
    ),
    wire_only_meta(
        "kv_idx_destroy",
        IntrinsicCategory::KvDatabase,
        false,
        false,
    ),
];

/// Exact WebAssembly MVP signatures for all **29** Wire-only `env.*` host intrinsics,
/// pinned 1:1 against `intrinsic_signature_registry.hpp`.
pub const WIRE_ONLY_SIGNATURES: [HostFnSig; WIRE_ONLY_INTRINSIC_COUNT] = [
    sig("get_permission_lower_bound", &[I64, I64, I32, I32], &[I32]),
    sig("get_ram_usage", &[I64], &[I64]),
    sig("sysio_assert", &[I32, I32], &[]),
    sig("sysio_assert_message", &[I32, I32, I32], &[]),
    sig("sysio_assert_code", &[I32, I64], &[]),
    sig("sysio_exit", &[I32], &[]),
    sig("blake2b_256", &[I32, I32, I32, I32], &[I32]),
    sig("kv_set", &[I32, I64, I32, I32, I32, I32], &[I64]),
    sig("kv_get", &[I32, I64, I32, I32, I32, I32], &[I32]),
    sig("kv_erase", &[I32, I32, I32], &[I64]),
    sig("kv_contains", &[I32, I64, I32, I32], &[I32]),
    sig("kv_it_create", &[I32, I64, I32, I32], &[I32]),
    sig("kv_it_destroy", &[I32], &[]),
    sig("kv_it_status", &[I32], &[I32]),
    sig("kv_it_next", &[I32], &[I32]),
    sig("kv_it_prev", &[I32], &[I32]),
    sig("kv_it_lower_bound", &[I32, I32, I32], &[I32]),
    sig("kv_it_key", &[I32, I32, I32, I32, I32], &[I32]),
    sig("kv_it_value", &[I32, I32, I32, I32, I32], &[I32]),
    sig("kv_idx_store", &[I64, I32, I32, I32, I32, I32], &[]),
    sig("kv_idx_remove", &[I32, I32, I32, I32, I32], &[]),
    sig(
        "kv_idx_update",
        &[I64, I32, I32, I32, I32, I32, I32, I32],
        &[],
    ),
    sig("kv_idx_find_secondary", &[I64, I32, I32, I32], &[I32]),
    sig("kv_idx_lower_bound", &[I64, I32, I32, I32], &[I32]),
    sig("kv_idx_next", &[I32], &[I32]),
    sig("kv_idx_prev", &[I32], &[I32]),
    sig("kv_idx_key", &[I32, I32, I32, I32, I32], &[I32]),
    sig("kv_idx_primary_key", &[I32, I32, I32, I32, I32], &[I32]),
    sig("kv_idx_destroy", &[I32], &[]),
];

// ============================================================================
// Complete 115-Entry Wire Genesis Intrinsic Registry (exact genesis_intrinsics.cpp order)
// ============================================================================

/// Exhaustive table of all **115** Wire `sysio` v1 genesis `env.*` intrinsics in exact
/// `Wire-Network/wire-sysio@6508c9e8` `libraries/chain/genesis_intrinsics.cpp:5-121` order,
/// with exact precondition flags from `sys-vm.cpp:788-1191` and exact WASM signatures from
/// `intrinsic_signature_registry.hpp`.
pub const WIRE_GENESIS_INTRINSICS: [WireIntrinsicSpec; WIRE_GENESIS_INTRINSIC_COUNT] = [
    // Privileged (1-9)
    wire_spec(
        "is_feature_active",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64],
        &[I32],
    ),
    wire_spec(
        "activate_feature",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64],
        &[],
    ),
    wire_spec(
        "get_resource_limits",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "set_resource_limits",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64, I64, I64, I64],
        &[],
    ),
    wire_spec(
        "set_proposed_producers",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32],
        &[I64],
    ),
    wire_spec(
        "get_blockchain_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32],
        &[I32],
    ),
    wire_spec(
        "set_blockchain_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "is_privileged",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64],
        &[I32],
    ),
    wire_spec(
        "set_privileged",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64, I32],
        &[],
    ),
    // Producers (10)
    wire_spec(
        "get_active_producers",
        IntrinsicCategory::Producer,
        false,
        false,
        false,
        &[I32, I32],
        &[I32],
    ),
    // Crypto (11-20)
    wire_spec(
        "assert_recover_key",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "recover_key",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "assert_sha256",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "assert_sha1",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "assert_sha512",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "assert_ripemd160",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "sha1",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "sha256",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "sha512",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "ripemd160",
        IntrinsicCategory::Crypto,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    // Permission (21-23)
    wire_spec(
        "check_transaction_authorization",
        IntrinsicCategory::Permission,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "check_permission_authorization",
        IntrinsicCategory::Permission,
        false,
        false,
        false,
        &[I64, I64, I32, I32, I32, I32, I64],
        &[I32],
    ),
    wire_spec(
        "get_permission_lower_bound",
        IntrinsicCategory::Permission,
        false,
        false,
        false,
        &[I64, I64, I32, I32],
        &[I32],
    ),
    // System & Context-Free System (24-30)
    wire_spec(
        "current_time",
        IntrinsicCategory::System,
        false,
        false,
        false,
        &[],
        &[I64],
    ),
    wire_spec(
        "publication_time",
        IntrinsicCategory::System,
        false,
        false,
        false,
        &[],
        &[I64],
    ),
    wire_spec(
        "abort",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
        false,
        &[],
        &[],
    ),
    wire_spec(
        "sysio_assert",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "sysio_assert_message",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[],
    ),
    wire_spec(
        "sysio_assert_code",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
        false,
        &[I32, I64],
        &[],
    ),
    wire_spec(
        "sysio_exit",
        IntrinsicCategory::ContextFreeSystem,
        true,
        false,
        false,
        &[I32],
        &[],
    ),
    // Action & Authorization (31-38)
    wire_spec(
        "read_action_data",
        IntrinsicCategory::Action,
        true,
        false,
        false,
        &[I32, I32],
        &[I32],
    ),
    wire_spec(
        "action_data_size",
        IntrinsicCategory::Action,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    wire_spec(
        "current_receiver",
        IntrinsicCategory::Action,
        true,
        false,
        false,
        &[],
        &[I64],
    ),
    wire_spec(
        "require_recipient",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64],
        &[],
    ),
    wire_spec(
        "require_auth",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64],
        &[],
    ),
    wire_spec(
        "require_auth2",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64, I64],
        &[],
    ),
    wire_spec(
        "has_auth",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64],
        &[I32],
    ),
    wire_spec(
        "is_account",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64],
        &[I32],
    ),
    // Console (39-49)
    wire_spec(
        "prints",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32],
        &[],
    ),
    wire_spec(
        "prints_l",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "printi",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I64],
        &[],
    ),
    wire_spec(
        "printui",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I64],
        &[],
    ),
    wire_spec(
        "printi128",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32],
        &[],
    ),
    wire_spec(
        "printui128",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32],
        &[],
    ),
    wire_spec(
        "printsf",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[F32],
        &[],
    ),
    wire_spec(
        "printdf",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[F64],
        &[],
    ),
    wire_spec(
        "printqf",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32],
        &[],
    ),
    wire_spec(
        "printn",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I64],
        &[],
    ),
    wire_spec(
        "printhex",
        IntrinsicCategory::Console,
        true,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    // Transaction & Context-Free Data (50-58)
    wire_spec(
        "read_transaction",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[I32, I32],
        &[I32],
    ),
    wire_spec(
        "transaction_size",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    wire_spec(
        "expiration",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    wire_spec(
        "tapos_block_prefix",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    wire_spec(
        "tapos_block_num",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    wire_spec(
        "get_action",
        IntrinsicCategory::ContextFreeTransaction,
        true,
        false,
        false,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "send_inline",
        IntrinsicCategory::Transaction,
        false,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "send_context_free_inline",
        IntrinsicCategory::Transaction,
        false,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "get_context_free_data",
        IntrinsicCategory::ContextFreeData,
        true,
        true,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    // Memory (59-62)
    wire_spec(
        "memcpy",
        IntrinsicCategory::Memory,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "memmove",
        IntrinsicCategory::Memory,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "memcmp",
        IntrinsicCategory::Memory,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "memset",
        IntrinsicCategory::Memory,
        true,
        false,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    // Former Spring feature-gated intrinsics active at Wire genesis (63-70)
    wire_spec(
        "get_sender",
        IntrinsicCategory::System,
        false,
        false,
        false,
        &[],
        &[I64],
    ),
    wire_spec(
        "set_proposed_producers_ex",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64, I32, I32],
        &[I64],
    ),
    wire_spec(
        "set_action_return_value",
        IntrinsicCategory::Action,
        false,
        false,
        false,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "get_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "set_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "get_code_hash",
        IntrinsicCategory::Authorization,
        false,
        false,
        false,
        &[I64, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "set_wasm_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32],
        &[],
    ),
    wire_spec(
        "get_wasm_parameters_packed",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32, I32, I32],
        &[I32],
    ),
    // Crypto primitives + blake2b_256 + get_block_num (71-79)
    wire_spec(
        "alt_bn128_add",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "alt_bn128_mul",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "alt_bn128_pair",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32],
        &[I32],
    ),
    wire_spec(
        "mod_exp",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "blake2_f",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "sha3",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "k1_recover",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "blake2b_256",
        IntrinsicCategory::CryptoPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "get_block_num",
        IntrinsicCategory::BlockNum,
        true,
        false,
        false,
        &[],
        &[I32],
    ),
    // BLS12-381 primitives (80-89)
    wire_spec(
        "bls_g1_add",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_g2_add",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_g1_weighted_sum",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_g2_weighted_sum",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_pairing",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_g1_map",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_g2_map",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_fp_mod",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_fp_mul",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "bls_fp_exp",
        IntrinsicCategory::BlsPrimitives,
        true,
        false,
        false,
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    // System / Protocol features / Savanna finalizers (90-93)
    wire_spec(
        "get_ram_usage",
        IntrinsicCategory::System,
        false,
        false,
        false,
        &[I64],
        &[I64],
    ),
    wire_spec(
        "preactivate_feature",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I32],
        &[],
    ),
    wire_spec(
        "is_feature_activated",
        IntrinsicCategory::System,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "set_finalizers",
        IntrinsicCategory::Privileged,
        false,
        false,
        true,
        &[I64, I32, I32],
        &[],
    ),
    // KV Database API — all 22 (94-115)
    wire_spec(
        "kv_set",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I64, I32, I32, I32, I32],
        &[I64],
    ),
    wire_spec(
        "kv_get",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I64, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_erase",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32],
        &[I64],
    ),
    wire_spec(
        "kv_contains",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I64, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_create",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I64, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_destroy",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[],
    ),
    wire_spec(
        "kv_it_status",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_next",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_prev",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_lower_bound",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_key",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_it_value",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_store",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I64, I32, I32, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "kv_idx_remove",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "kv_idx_update",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I64, I32, I32, I32, I32, I32, I32, I32],
        &[],
    ),
    wire_spec(
        "kv_idx_find_secondary",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I64, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_lower_bound",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I64, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_next",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_prev",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_key",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_primary_key",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32, I32, I32, I32, I32],
        &[I32],
    ),
    wire_spec(
        "kv_idx_destroy",
        IntrinsicCategory::KvDatabase,
        false,
        false,
        false,
        &[I32],
        &[],
    ),
];

/// Exact WebAssembly MVP signatures for all **197** Spring `env.*` host intrinsics so
/// [`HostAbiProfile::Spring`] validates Spring imports and rejects all 29 Wire-only imports.
pub const SPRING_HOST_SIGNATURES: [HostFnSig; 197] = [
    // Context-free (1)
    sig("get_context_free_data", &[I32, I32, I32], &[I32]),
    // Privileged (16)
    sig("is_feature_active", &[I64], &[I32]),
    sig("activate_feature", &[I64], &[]),
    sig("preactivate_feature", &[I32], &[]),
    sig("set_resource_limits", &[I64, I64, I64, I64], &[]),
    sig("get_resource_limits", &[I64, I32, I32, I32], &[]),
    sig("get_wasm_parameters_packed", &[I32, I32, I32], &[I32]),
    sig("set_wasm_parameters_packed", &[I32, I32], &[]),
    sig("set_proposed_producers", &[I32, I32], &[I64]),
    sig("set_proposed_producers_ex", &[I64, I32, I32], &[I64]),
    sig("set_finalizers", &[I64, I32, I32], &[]),
    sig("get_blockchain_parameters_packed", &[I32, I32], &[I32]),
    sig("set_blockchain_parameters_packed", &[I32, I32], &[]),
    sig("get_parameters_packed", &[I32, I32, I32, I32], &[I32]),
    sig("set_parameters_packed", &[I32, I32], &[]),
    sig("is_privileged", &[I64], &[I32]),
    sig("set_privileged", &[I64, I32], &[]),
    // Producers (1)
    sig("get_active_producers", &[I32, I32], &[I32]),
    // Crypto (10)
    sig("assert_recover_key", &[I32, I32, I32, I32, I32], &[]),
    sig("recover_key", &[I32, I32, I32, I32, I32], &[I32]),
    sig("assert_sha256", &[I32, I32, I32], &[]),
    sig("assert_sha1", &[I32, I32, I32], &[]),
    sig("assert_sha512", &[I32, I32, I32], &[]),
    sig("assert_ripemd160", &[I32, I32, I32], &[]),
    sig("sha256", &[I32, I32, I32], &[]),
    sig("sha1", &[I32, I32, I32], &[]),
    sig("sha512", &[I32, I32, I32], &[]),
    sig("ripemd160", &[I32, I32, I32], &[]),
    // Permission (4)
    sig(
        "check_transaction_authorization",
        &[I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    sig(
        "check_permission_authorization",
        &[I64, I64, I32, I32, I32, I32, I64],
        &[I32],
    ),
    sig("get_permission_last_used", &[I64, I64], &[I64]),
    sig("get_account_creation_time", &[I64], &[I64]),
    // Authorization (6)
    sig("require_auth", &[I64], &[]),
    sig("require_auth2", &[I64, I64], &[]),
    sig("has_auth", &[I64], &[I32]),
    sig("require_recipient", &[I64], &[]),
    sig("is_account", &[I64], &[I32]),
    sig("get_code_hash", &[I64, I32, I32, I32], &[I32]),
    // System (5)
    sig("current_time", &[], &[I64]),
    sig("get_block_num", &[], &[I32]),
    sig("publication_time", &[], &[I64]),
    sig("is_feature_activated", &[I32], &[I32]),
    sig("get_sender", &[], &[I64]),
    // Context-free System (5)
    sig("abort", &[], &[]),
    sig("eosio_assert", &[I32, I32], &[]),
    sig("eosio_assert_message", &[I32, I32, I32], &[]),
    sig("eosio_assert_code", &[I32, I64], &[]),
    sig("eosio_exit", &[I32], &[]),
    // Action (4)
    sig("read_action_data", &[I32, I32], &[I32]),
    sig("action_data_size", &[], &[I32]),
    sig("current_receiver", &[], &[I64]),
    sig("set_action_return_value", &[I32, I32], &[]),
    // Console (11)
    sig("prints", &[I32], &[]),
    sig("prints_l", &[I32, I32], &[]),
    sig("printi", &[I64], &[]),
    sig("printui", &[I64], &[]),
    sig("printi128", &[I32], &[]),
    sig("printui128", &[I32], &[]),
    sig("printsf", &[F32], &[]),
    sig("printdf", &[F64], &[]),
    sig("printqf", &[I32], &[]),
    sig("printn", &[I64], &[]),
    sig("printhex", &[I32, I32], &[]),
    // Database Primary i64 (10)
    sig("db_store_i64", &[I64, I64, I64, I64, I32, I32], &[I32]),
    sig("db_update_i64", &[I32, I64, I32, I32], &[]),
    sig("db_remove_i64", &[I32], &[]),
    sig("db_get_i64", &[I32, I32, I32], &[I32]),
    sig("db_next_i64", &[I32, I32], &[I32]),
    sig("db_previous_i64", &[I32, I32], &[I32]),
    sig("db_find_i64", &[I64, I64, I64, I64], &[I32]),
    sig("db_lowerbound_i64", &[I64, I64, I64, I64], &[I32]),
    sig("db_upperbound_i64", &[I64, I64, I64, I64], &[I32]),
    sig("db_end_i64", &[I64, I64, I64], &[I32]),
    // Database Secondary idx64 (10)
    sig("db_idx64_store", &[I64, I64, I64, I64, I32], &[I32]),
    sig("db_idx64_update", &[I32, I64, I32], &[]),
    sig("db_idx64_remove", &[I32], &[]),
    sig(
        "db_idx64_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig("db_idx64_find_primary", &[I64, I64, I64, I32, I64], &[I32]),
    sig("db_idx64_lowerbound", &[I64, I64, I64, I32, I32], &[I32]),
    sig("db_idx64_upperbound", &[I64, I64, I64, I32, I32], &[I32]),
    sig("db_idx64_end", &[I64, I64, I64], &[I32]),
    sig("db_idx64_next", &[I32, I32], &[I32]),
    sig("db_idx64_previous", &[I32, I32], &[I32]),
    // Database Secondary idx128 (10)
    sig("db_idx128_store", &[I64, I64, I64, I64, I32], &[I32]),
    sig("db_idx128_update", &[I32, I64, I32], &[]),
    sig("db_idx128_remove", &[I32], &[]),
    sig(
        "db_idx128_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig("db_idx128_find_primary", &[I64, I64, I64, I32, I64], &[I32]),
    sig("db_idx128_lowerbound", &[I64, I64, I64, I32, I32], &[I32]),
    sig("db_idx128_upperbound", &[I64, I64, I64, I32, I32], &[I32]),
    sig("db_idx128_end", &[I64, I64, I64], &[I32]),
    sig("db_idx128_next", &[I32, I32], &[I32]),
    sig("db_idx128_previous", &[I32, I32], &[I32]),
    // Database Secondary idx256 (10)
    sig("db_idx256_store", &[I64, I64, I64, I64, I32, I32], &[I32]),
    sig("db_idx256_update", &[I32, I64, I32, I32], &[]),
    sig("db_idx256_remove", &[I32], &[]),
    sig(
        "db_idx256_find_secondary",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx256_find_primary",
        &[I64, I64, I64, I32, I32, I64],
        &[I32],
    ),
    sig(
        "db_idx256_lowerbound",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx256_upperbound",
        &[I64, I64, I64, I32, I32, I32],
        &[I32],
    ),
    sig("db_idx256_end", &[I64, I64, I64], &[I32]),
    sig("db_idx256_next", &[I32, I32], &[I32]),
    sig("db_idx256_previous", &[I32, I32], &[I32]),
    // Database Secondary idx_double (10)
    sig("db_idx_double_store", &[I64, I64, I64, I64, I32], &[I32]),
    sig("db_idx_double_update", &[I32, I64, I32], &[]),
    sig("db_idx_double_remove", &[I32], &[]),
    sig(
        "db_idx_double_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx_double_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
    ),
    sig(
        "db_idx_double_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx_double_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig("db_idx_double_end", &[I64, I64, I64], &[I32]),
    sig("db_idx_double_next", &[I32, I32], &[I32]),
    sig("db_idx_double_previous", &[I32, I32], &[I32]),
    // Database Secondary idx_long_double (10)
    sig(
        "db_idx_long_double_store",
        &[I64, I64, I64, I64, I32],
        &[I32],
    ),
    sig("db_idx_long_double_update", &[I32, I64, I32], &[]),
    sig("db_idx_long_double_remove", &[I32], &[]),
    sig(
        "db_idx_long_double_find_secondary",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx_long_double_find_primary",
        &[I64, I64, I64, I32, I64],
        &[I32],
    ),
    sig(
        "db_idx_long_double_lowerbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig(
        "db_idx_long_double_upperbound",
        &[I64, I64, I64, I32, I32],
        &[I32],
    ),
    sig("db_idx_long_double_end", &[I64, I64, I64], &[I32]),
    sig("db_idx_long_double_next", &[I32, I32], &[I32]),
    sig("db_idx_long_double_previous", &[I32, I32], &[I32]),
    // Memory (4)
    sig("memcpy", &[I32, I32, I32], &[I32]),
    sig("memmove", &[I32, I32, I32], &[I32]),
    sig("memcmp", &[I32, I32, I32], &[I32]),
    sig("memset", &[I32, I32, I32], &[I32]),
    // Transaction (4)
    sig("send_inline", &[I32, I32], &[]),
    sig("send_context_free_inline", &[I32, I32], &[]),
    sig("send_deferred", &[I32, I64, I32, I32, I32], &[]),
    sig("cancel_deferred", &[I32], &[I32]),
    // Context-free Transaction (6)
    sig("read_transaction", &[I32, I32], &[I32]),
    sig("transaction_size", &[], &[I32]),
    sig("expiration", &[], &[I32]),
    sig("tapos_block_num", &[], &[I32]),
    sig("tapos_block_prefix", &[], &[I32]),
    sig("get_action", &[I32, I32, I32, I32], &[I32]),
    // Crypto Primitives (7)
    sig("alt_bn128_add", &[I32, I32, I32, I32, I32, I32], &[I32]),
    sig("alt_bn128_mul", &[I32, I32, I32, I32, I32, I32], &[I32]),
    sig("alt_bn128_pair", &[I32, I32], &[I32]),
    sig("mod_exp", &[I32, I32, I32, I32, I32, I32, I32, I32], &[I32]),
    sig(
        "blake2_f",
        &[I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    sig("sha3", &[I32, I32, I32, I32, I32], &[]),
    sig("k1_recover", &[I32, I32, I32, I32, I32, I32], &[I32]),
    // BLS Primitives (10)
    sig("bls_g1_add", &[I32, I32, I32, I32, I32, I32], &[I32]),
    sig("bls_g2_add", &[I32, I32, I32, I32, I32, I32], &[I32]),
    sig(
        "bls_g1_weighted_sum",
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    sig(
        "bls_g2_weighted_sum",
        &[I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    ),
    sig("bls_pairing", &[I32, I32, I32, I32, I32, I32, I32], &[I32]),
    sig("bls_g1_map", &[I32, I32, I32, I32], &[I32]),
    sig("bls_g2_map", &[I32, I32, I32, I32], &[I32]),
    sig("bls_fp_mod", &[I32, I32, I32, I32], &[I32]),
    sig("bls_fp_mul", &[I32, I32, I32, I32, I32, I32], &[I32]),
    sig("bls_fp_exp", &[I32, I32, I32, I32, I32, I32], &[I32]),
    // Compiler Builtins (43)
    sig("__ashlti3", &[I32, I64, I64, I32], &[]),
    sig("__ashrti3", &[I32, I64, I64, I32], &[]),
    sig("__lshlti3", &[I32, I64, I64, I32], &[]),
    sig("__lshrti3", &[I32, I64, I64, I32], &[]),
    sig("__divti3", &[I32, I64, I64, I64, I64], &[]),
    sig("__udivti3", &[I32, I64, I64, I64, I64], &[]),
    sig("__multi3", &[I32, I64, I64, I64, I64], &[]),
    sig("__modti3", &[I32, I64, I64, I64, I64], &[]),
    sig("__umodti3", &[I32, I64, I64, I64, I64], &[]),
    sig("__addtf3", &[I32, I64, I64, I64, I64], &[]),
    sig("__subtf3", &[I32, I64, I64, I64, I64], &[]),
    sig("__multf3", &[I32, I64, I64, I64, I64], &[]),
    sig("__divtf3", &[I32, I64, I64, I64, I64], &[]),
    sig("__negtf2", &[I32, I64, I64], &[]),
    sig("__extendsftf2", &[I32, F32], &[]),
    sig("__extenddftf2", &[I32, F64], &[]),
    sig("__trunctfdf2", &[I64, I64], &[F64]),
    sig("__trunctfsf2", &[I64, I64], &[F32]),
    sig("__fixtfsi", &[I64, I64], &[I32]),
    sig("__fixtfdi", &[I64, I64], &[I64]),
    sig("__fixtfti", &[I32, I64, I64], &[]),
    sig("__fixunstfsi", &[I64, I64], &[I32]),
    sig("__fixunstfdi", &[I64, I64], &[I64]),
    sig("__fixunstfti", &[I32, I64, I64], &[]),
    sig("__fixsfti", &[I32, F32], &[]),
    sig("__fixdfti", &[I32, F64], &[]),
    sig("__fixunssfti", &[I32, F32], &[]),
    sig("__fixunsdfti", &[I32, F64], &[]),
    sig("__floatsidf", &[I32], &[F64]),
    sig("__floatsitf", &[I32, I32], &[]),
    sig("__floatditf", &[I32, I64], &[]),
    sig("__floatunsitf", &[I32, I32], &[]),
    sig("__floatunditf", &[I32, I64], &[]),
    sig("__floattidf", &[I64, I64], &[F64]),
    sig("__floatuntidf", &[I64, I64], &[F64]),
    sig("__cmptf2", &[I64, I64, I64, I64], &[I32]),
    sig("__eqtf2", &[I64, I64, I64, I64], &[I32]),
    sig("__netf2", &[I64, I64, I64, I64], &[I32]),
    sig("__getf2", &[I64, I64, I64, I64], &[I32]),
    sig("__gttf2", &[I64, I64, I64, I64], &[I32]),
    sig("__letf2", &[I64, I64, I64, I64], &[I32]),
    sig("__lttf2", &[I64, I64, I64, I64], &[I32]),
    sig("__unordtf2", &[I64, I64, I64, I64], &[I32]),
];

// Compile-time invariants locking the 115 Wire / 86 shared / 29 Wire-only / 197 Spring split.
const fn str_eq(a: &str, b: &str) -> bool {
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

const fn val_slice_eq(a: &[WasmValType], b: &[WasmValType]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] as u8 != b[i] as u8 {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = {
    assert!(WIRE_GENESIS_INTRINSICS.len() == 115);
    assert!(WIRE_ONLY_HOST_INTRINSICS.len() == 29);
    assert!(WIRE_ONLY_SIGNATURES.len() == 29);
    assert!(SPRING_HOST_SIGNATURES.len() == 197);

    // 1. All 115 Wire names are unique.
    let mut i = 0;
    while i < WIRE_GENESIS_INTRINSICS.len() {
        assert!(str_eq(
            WIRE_GENESIS_INTRINSICS[i].meta.name,
            WIRE_GENESIS_INTRINSICS[i].sig.name
        ));
        let mut j = i + 1;
        while j < WIRE_GENESIS_INTRINSICS.len() {
            assert!(!str_eq(
                WIRE_GENESIS_INTRINSICS[i].sig.name,
                WIRE_GENESIS_INTRINSICS[j].sig.name
            ));
            j += 1;
        }
        i += 1;
    }

    // 2. WIRE_ONLY_HOST_INTRINSICS and WIRE_ONLY_SIGNATURES match 1:1.
    let mut w = 0;
    while w < WIRE_ONLY_INTRINSIC_COUNT {
        assert!(str_eq(
            WIRE_ONLY_HOST_INTRINSICS[w].name,
            WIRE_ONLY_SIGNATURES[w].name
        ));
        w += 1;
    }

    // 3. Exact 86 shared + 29 Wire-only = 115, with identical signatures on all 86 shared.
    let mut shared = 0usize;
    let mut wire_only = 0usize;
    let mut wi = 0;
    while wi < WIRE_GENESIS_INTRINSICS.len() {
        let wn = WIRE_GENESIS_INTRINSICS[wi].sig.name;
        let mut found_in_spring = false;
        let mut si = 0;
        while si < SPRING_HOST_SIGNATURES.len() {
            if str_eq(wn, SPRING_HOST_SIGNATURES[si].name) {
                found_in_spring = true;
                assert!(val_slice_eq(
                    WIRE_GENESIS_INTRINSICS[wi].sig.params,
                    SPRING_HOST_SIGNATURES[si].params
                ));
                assert!(val_slice_eq(
                    WIRE_GENESIS_INTRINSICS[wi].sig.results,
                    SPRING_HOST_SIGNATURES[si].results
                ));
                break;
            }
            si += 1;
        }
        if found_in_spring {
            shared += 1;
        } else {
            // Must match one of the 29 Wire-only entries identically.
            let mut found_wire_only = false;
            let mut k = 0;
            while k < WIRE_ONLY_SIGNATURES.len() {
                if str_eq(wn, WIRE_ONLY_SIGNATURES[k].name) {
                    found_wire_only = true;
                    assert!(val_slice_eq(
                        WIRE_GENESIS_INTRINSICS[wi].sig.params,
                        WIRE_ONLY_SIGNATURES[k].params
                    ));
                    assert!(val_slice_eq(
                        WIRE_GENESIS_INTRINSICS[wi].sig.results,
                        WIRE_ONLY_SIGNATURES[k].results
                    ));
                    break;
                }
                k += 1;
            }
            assert!(found_wire_only);
            wire_only += 1;
        }
        wi += 1;
    }
    assert!(shared == WIRE_SHARED_INTRINSIC_COUNT);
    assert!(wire_only == WIRE_ONLY_INTRINSIC_COUNT);
};

/// Compile-time O(1) lookup table indexed by [`crate::IntrinsicId::as_usize`], set to `true`
/// iff that Spring `IntrinsicId` is part of the 86 shared Wire `sysio` v1 genesis intrinsics.
pub const WIRE_ALLOWED_SPRING_IDS: [bool; INTRINSIC_ID_COUNT] = {
    let mut table = [false; INTRINSIC_ID_COUNT];
    let mut si = 0;
    while si < INTRINSIC_ID_COUNT {
        let sname = ALL_INTRINSIC_IDS[si].name();
        let mut wi = 0;
        while wi < WIRE_GENESIS_INTRINSICS.len() {
            if str_eq(sname, WIRE_GENESIS_INTRINSICS[wi].sig.name) {
                table[si] = true;
                break;
            }
            wi += 1;
        }
        si += 1;
    }
    table
};

// ============================================================================
// Profile-Driven Lookup & `setcode` Import / Signature Validation
// ============================================================================

/// Looks up a Wire `sysio` v1 genesis intrinsic specification by exact `"env"` name.
#[inline]
#[must_use]
pub fn lookup_wire_genesis_intrinsic(name: &str) -> Option<&'static WireIntrinsicSpec> {
    WIRE_GENESIS_INTRINSICS
        .iter()
        .find(|spec| spec.sig.name == name)
}

/// Looks up a Wire-only `env.*` intrinsic metadata entry (returns `None` for shared or Spring-only symbols).
#[inline]
#[must_use]
pub fn lookup_wire_only_intrinsic(name: &str) -> Option<&'static HostIntrinsic> {
    WIRE_ONLY_HOST_INTRINSICS
        .iter()
        .find(|meta| meta.name == name)
}

/// Looks up the exact WebAssembly signature for `name` under the selected [`HostAbiProfile`].
#[inline]
#[must_use]
pub fn lookup_profile_signature(profile: HostAbiProfile, name: &str) -> Option<&'static HostFnSig> {
    match profile {
        HostAbiProfile::Spring => SPRING_HOST_SIGNATURES
            .iter()
            .find(|entry| entry.name == name),
        HostAbiProfile::WireSysioV1 => lookup_wire_genesis_intrinsic(name).map(|spec| &spec.sig),
        HostAbiProfile::UltraV1 => SPRING_HOST_SIGNATURES
            .iter()
            .find(|entry| entry.name == name)
            .or_else(|| lookup_ultra_only_signature(name)),
    }
}

/// Returns `true` iff `name` is allowed as an `"env"` import under `profile`.
///
/// Under [`HostAbiProfile::Spring`], only genesis intrinsics and intrinsics whose
/// [`ActivationGate`] is explicitly listed in `active_spring_gates` are allowed (never
/// defaulting to all 197 gates). Wire-only and Ultra-only intrinsics are always rejected under
/// Spring, and Spring-only/Ultra-only intrinsics are always rejected under Wire.
#[must_use]
pub fn is_profile_intrinsic_allowed(
    profile: HostAbiProfile,
    name: &str,
    active_spring_gates: &[ActivationGate],
) -> bool {
    match profile {
        HostAbiProfile::WireSysioV1 => lookup_wire_genesis_intrinsic(name).is_some(),
        HostAbiProfile::Spring => {
            let Some(meta) = HOST_INTRINSICS.iter().find(|h| h.name == name) else {
                return false;
            };
            meta.gate == ActivationGate::Genesis || active_spring_gates.contains(&meta.gate)
        }
        HostAbiProfile::UltraV1 => {
            if lookup_ultra_only_intrinsic(name).is_some() {
                return true;
            }
            let Some(meta) = HOST_INTRINSICS.iter().find(|h| h.name == name) else {
                return false;
            };
            meta.gate == ActivationGate::Genesis || active_spring_gates.contains(&meta.gate)
        }
    }
}

/// Errors produced during profile-driven `setcode` import allowlist & signature validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AbiImportError {
    /// Malformed or truncated WebAssembly binary header/section.
    #[error("invalid WebAssembly binary: {0}")]
    InvalidWasm(String),
    /// Attempted to invoke the Wire-only WASM binary import validator with `HostAbiProfile::Spring`.
    #[error(
        "Spring WASM setcode validation must use antelope-wasm-frontend (supports custom_intrinsics and Spring feature gates)"
    )]
    SpringValidatorRequired,
    /// Import declared a module other than `"env"` (e.g., `"sysio_injection"` or `"eosio_injection"`).
    #[error("forbidden import module `{module}.{name}` (only `env` imports are allowed)")]
    NonEnvImportModule { module: String, name: String },
    /// Import declared a non-function kind (table, memory, or global).
    #[error("non-function import `{module}.{name}` is not permitted")]
    NonFunctionImport { module: String, name: String },
    /// Import symbol is not whitelisted under the active [`HostAbiProfile`].
    #[error("env.{name} is not allowed under {profile:?}")]
    ForbiddenImport {
        profile: HostAbiProfile,
        name: String,
    },
    /// Import symbol exists under `profile`, but its WebAssembly signature does not match.
    #[error(
        "env.{name} signature mismatch under {profile:?}: expected ({expected_params:?}) -> ({expected_results:?}), got ({actual_params:?}) -> ({actual_results:?})"
    )]
    SignatureMismatch {
        profile: HostAbiProfile,
        name: String,
        expected_params: &'static [WasmValType],
        expected_results: &'static [WasmValType],
        actual_params: Vec<WasmValType>,
        actual_results: Vec<WasmValType>,
    },
}

/// Validates a single `setcode` import `(module, name, params, results)` against `profile`.
///
/// - Enforces `module == "env"` (`sys-vm.cpp:83-90`).
/// - Under [`HostAbiProfile::WireSysioV1`], allows ONLY the exact 115 Wire genesis intrinsics
///   with exact WASM parameter and return types; rejects all 111 Spring-only imports.
/// - Under [`HostAbiProfile::Spring`], allows ONLY Spring's 197 intrinsics whose gate is
///   `Genesis` or explicitly present in `active_spring_gates` with exact WASM parameter and
///   return types; rejects all 29 Wire-only imports.
pub fn validate_env_import_signature(
    profile: HostAbiProfile,
    module: &str,
    name: &str,
    params: &[WasmValType],
    results: &[WasmValType],
    active_spring_gates: &[ActivationGate],
) -> Result<(), AbiImportError> {
    if module != "env" {
        return Err(AbiImportError::NonEnvImportModule {
            module: module.to_owned(),
            name: name.to_owned(),
        });
    }

    if !is_profile_intrinsic_allowed(profile, name, active_spring_gates) {
        return Err(AbiImportError::ForbiddenImport {
            profile,
            name: name.to_owned(),
        });
    }

    let Some(expected) = lookup_profile_signature(profile, name) else {
        return Err(AbiImportError::ForbiddenImport {
            profile,
            name: name.to_owned(),
        });
    };

    if expected.params != params || expected.results != results {
        return Err(AbiImportError::SignatureMismatch {
            profile,
            name: name.to_owned(),
            expected_params: expected.params,
            expected_results: expected.results,
            actual_params: params.to_vec(),
            actual_results: results.to_vec(),
        });
    }

    Ok(())
}

/// Bounded cursor for parsing WebAssembly 1.0 MVP `Type` (id 1) and `Import` (id 2) sections.
struct WasmCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WasmCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, AbiImportError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| AbiImportError::InvalidWasm("unexpected EOF".to_owned()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], AbiImportError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AbiImportError::InvalidWasm("length overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(AbiImportError::InvalidWasm("unexpected EOF".to_owned()));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_varuint32(&mut self) -> Result<u32, AbiImportError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            if shift == 28 && (byte & 0xF0) != 0 {
                return Err(AbiImportError::InvalidWasm("varuint32 overflow".to_owned()));
            }
            result |= u32::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(AbiImportError::InvalidWasm("overlong varuint32".to_owned()))
    }

    fn read_name(&mut self) -> Result<&'a str, AbiImportError> {
        let len = self.read_varuint32()? as usize;
        if len > MAX_WASM_SYMBOL_BYTES {
            return Err(AbiImportError::InvalidWasm(format!(
                "import symbol length {len} exceeds {MAX_WASM_SYMBOL_BYTES}"
            )));
        }
        let raw = self.read_bytes(len)?;
        core::str::from_utf8(raw)
            .map_err(|_| AbiImportError::InvalidWasm("non-UTF-8 import name".to_owned()))
    }
}

/// Fail-closed WebAssembly 1.0 MVP `setcode` import & signature validator for
/// [`HostAbiProfile::WireSysioV1`] (`sys-vm.cpp:67-108`).
///
/// Scans **every** section in `wasm` to EOF:
/// - Rejects invalid magic/version, unknown section IDs `> 11`, duplicate/out-of-order
///   non-custom sections (e.g., an Import section after a Function section), truncated
///   section payloads, and non-MVP function-type result counts (`> 1`, read as a single byte
///   matching `eos-vm` / `PRR-032`).
/// - Enforces that every import is a function in module `"env"` matching one of the exact
///   115 Wire genesis intrinsics and its exact WebAssembly signature.
///
/// Returns the ordered list of validated `"env"` imported symbol names.
///
/// Enforces the active dynamic `max_section_elements` cap (from `WasmConfig`) on the
/// Type and Import section counts while bounding vector pre-allocation to prevent OOM.
pub fn validate_wire_wasm_setcode_imports(
    wasm: &[u8],
    max_section_elements: u32,
) -> Result<Vec<String>, AbiImportError> {
    if wasm.len() < 8 || &wasm[0..4] != b"\0asm" || wasm[4..8] != [1, 0, 0, 0] {
        return Err(AbiImportError::InvalidWasm(
            "invalid WebAssembly magic or version".to_owned(),
        ));
    }

    let max_elements = max_section_elements as usize;
    let mut cursor = WasmCursor::new(&wasm[8..]);
    let mut types: Vec<(Vec<WasmValType>, Vec<WasmValType>)> = Vec::new();
    let mut imported_names: Vec<String> = Vec::new();
    let mut last_known_section_id: u8 = 0;

    while cursor.remaining() > 0 {
        let section_id = cursor.read_u8()?;
        if section_id > 11 {
            return Err(AbiImportError::InvalidWasm(format!(
                "unknown non-MVP WASM section id {section_id}"
            )));
        }
        let section_len = cursor.read_varuint32()? as usize;
        let payload = cursor.read_bytes(section_len)?;

        if section_id != 0 {
            if section_id <= last_known_section_id {
                return Err(AbiImportError::InvalidWasm(format!(
                    "out-of-order or duplicate WASM section id {section_id}"
                )));
            }
            last_known_section_id = section_id;
        }

        match section_id {
            // Section 1: Type
            1 => {
                let mut sc = WasmCursor::new(payload);
                let count = sc.read_varuint32()? as usize;
                if count > max_elements {
                    return Err(AbiImportError::InvalidWasm(format!(
                        "type section count {count} exceeds max_section_elements ({max_elements})"
                    )));
                }
                types.reserve(count.min(MAX_WASM_PREALLOC));
                for _ in 0..count {
                    let form = sc.read_u8()?;
                    if form != 0x60 {
                        return Err(AbiImportError::InvalidWasm(format!(
                            "unexpected type form 0x{form:02x} (expected 0x60)"
                        )));
                    }
                    let param_count = sc.read_varuint32()? as usize;
                    if param_count > MAX_WASM_FUNC_PARAMS {
                        return Err(AbiImportError::InvalidWasm(format!(
                            "function parameter count {param_count} exceeds {MAX_WASM_FUNC_PARAMS}"
                        )));
                    }
                    let mut params = Vec::with_capacity(param_count);
                    for _ in 0..param_count {
                        let b = sc.read_u8()?;
                        let vt = WasmValType::from_byte(b).ok_or_else(|| {
                            AbiImportError::InvalidWasm(format!("invalid param valtype 0x{b:02x}"))
                        })?;
                        params.push(vt);
                    }
                    // WebAssembly 1.0 MVP (`eos-vm` / PRR-032): result_count is a single byte (0 or 1).
                    let result_count = sc.read_u8()? as usize;
                    if result_count > 1 {
                        return Err(AbiImportError::InvalidWasm(format!(
                            "multi-value return count {result_count} not permitted in MVP"
                        )));
                    }
                    let mut results = Vec::with_capacity(result_count);
                    for _ in 0..result_count {
                        let b = sc.read_u8()?;
                        let vt = WasmValType::from_byte(b).ok_or_else(|| {
                            AbiImportError::InvalidWasm(format!("invalid result valtype 0x{b:02x}"))
                        })?;
                        results.push(vt);
                    }
                    types.push((params, results));
                }
                if sc.remaining() != 0 {
                    return Err(AbiImportError::InvalidWasm(
                        "trailing bytes in type section".to_owned(),
                    ));
                }
            }
            // Section 2: Import
            2 => {
                let mut sc = WasmCursor::new(payload);
                let count = sc.read_varuint32()? as usize;
                if count > max_elements {
                    return Err(AbiImportError::InvalidWasm(format!(
                        "import section count {count} exceeds max_section_elements ({max_elements})"
                    )));
                }
                imported_names.reserve(count.min(MAX_WASM_PREALLOC));
                for _ in 0..count {
                    let module = sc.read_name()?;
                    let name = sc.read_name()?;
                    let kind = sc.read_u8()?;
                    if kind != 0x00 {
                        return Err(AbiImportError::NonFunctionImport {
                            module: module.to_owned(),
                            name: name.to_owned(),
                        });
                    }
                    let type_idx = sc.read_varuint32()? as usize;
                    let Some((params, results)) = types.get(type_idx) else {
                        return Err(AbiImportError::InvalidWasm(format!(
                            "import `{module}.{name}` references out-of-bounds type index {type_idx}"
                        )));
                    };
                    validate_env_import_signature(
                        HostAbiProfile::WireSysioV1,
                        module,
                        name,
                        params,
                        results,
                        &[],
                    )?;
                    imported_names.push(name.to_owned());
                }
                if sc.remaining() != 0 {
                    return Err(AbiImportError::InvalidWasm(
                        "trailing bytes in import section".to_owned(),
                    ));
                }
            }
            // Custom (0) and remaining MVP sections (3..=11): framing and order already validated above.
            0 | 3..=11 => {}
            12.. => {
                return Err(AbiImportError::InvalidWasm(format!(
                    "unknown non-MVP WASM section id {section_id}"
                )));
            }
        }
    }

    Ok(imported_names)
}

/// Profile-gated entry point for Wire WASM binary import validation.
///
/// Explicitly rejects [`HostAbiProfile::Spring`] with [`AbiImportError::SpringValidatorRequired`]
/// so Spring contracts can never accidentally bypass `antelope-wasm-frontend`'s full validator
/// (which also enforces `custom_intrinsics` and dynamic Spring protocol feature gates).
pub fn validate_wasm_setcode_imports(
    profile: HostAbiProfile,
    wasm: &[u8],
    max_section_elements: u32,
) -> Result<Vec<String>, AbiImportError> {
    match profile {
        HostAbiProfile::WireSysioV1 => {
            validate_wire_wasm_setcode_imports(wasm, max_section_elements)
        }
        HostAbiProfile::Spring | HostAbiProfile::UltraV1 => {
            Err(AbiImportError::SpringValidatorRequired)
        }
    }
}

// ============================================================================
// Pure-Rust RFC 7693 BLAKE2b-256 Helper (`env.blake2b_256`, crypto.cpp:267-281)
// ============================================================================

#[inline]
fn blake2b_compress_12(h: &mut [u64; 8], block: &[u8; 128], t: u128, is_final: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let off = i * 8;
        *word = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if is_final {
        v[14] = !v[14];
    }

    for r in 0..12 {
        let s = &BLAKE2B_SIGMA[r % 10];
        blake2_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Pure-Rust unkeyed RFC 7693 BLAKE2b-256 (`digest_len = 32`, `key_len = 0`,
/// `fanout = 1`, `depth = 1`), matching Wire's OpenSSL `BLAKE2B256` (`crypto.cpp:267-281`).
#[must_use]
pub fn blake2b_256(data: &[u8]) -> [u8; WIRE_BLAKE2B_256_DIGEST_LEN] {
    let mut h = BLAKE2B_IV;
    // Parameter block word 0: digest_len = 32 (0x20), key_len = 0, fanout = 1, depth = 1.
    h[0] ^= 0x0101_0020;

    if data.is_empty() {
        let zero_block = [0u8; 128];
        blake2b_compress_12(&mut h, &zero_block, 0, true);
    } else {
        let mut t: u128 = 0;
        let mut offset = 0usize;
        while data.len() - offset > 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[offset..offset + 128]);
            t += 128;
            blake2b_compress_12(&mut h, &block, t, false);
            offset += 128;
        }
        let rem = &data[offset..];
        let mut last_block = [0u8; 128];
        last_block[..rem.len()].copy_from_slice(rem);
        t += rem.len() as u128;
        blake2b_compress_12(&mut h, &last_block, t, true);
    }

    let mut out = [0u8; WIRE_BLAKE2B_256_DIGEST_LEN];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

/// Wire `env.blake2b_256` checked helper matching `crypto.cpp:267-281`:
/// - Returns `Ok(-1)` (`return_code::failure`) without writing to `out` whenever
///   `out.len() != 32` (including `31` and `33`).
/// - Periodically checks `backend.check_deadline()` on large inputs.
/// - Writes the 32-byte BLAKE2b-256 digest and returns `Ok(0)` (`return_code::success`).
pub fn blake2b_256_checked<B: HostBackend>(
    data: &[u8],
    out: &mut [u8],
    backend: &B,
) -> Result<i32, HostError> {
    if out.len() != WIRE_BLAKE2B_256_DIGEST_LEN {
        return Ok(-1);
    }

    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0020;

    if data.is_empty() {
        let zero_block = [0u8; 128];
        blake2b_compress_12(&mut h, &zero_block, 0, true);
    } else {
        let mut t: u128 = 0;
        let mut offset = 0usize;
        let mut since_checktime = 0usize;
        while data.len() - offset > 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[offset..offset + 128]);
            t += 128;
            blake2b_compress_12(&mut h, &block, t, false);
            offset += 128;
            since_checktime += 128;
            if since_checktime >= WIRE_HASH_CHECKTIME_CHUNK {
                backend
                    .check_deadline()
                    .map_err(|_| HostError::DeadlineExceeded)?;
                since_checktime = 0;
            }
        }
        let rem = &data[offset..];
        let mut last_block = [0u8; 128];
        last_block[..rem.len()].copy_from_slice(rem);
        t += rem.len() as u128;
        blake2b_compress_12(&mut h, &last_block, t, true);
    }

    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_le_bytes());
    }
    Ok(0)
}

/// Guest-memory dispatcher for Wire `env.blake2b_256(data_ptr, data_len, result_ptr, result_len) -> i32`.
///
/// Validates argument arity and both spans via [`GuardPageSemantics::validate_span`], enforces
/// non-aliasing (`REGISTER_CF_HOST_FUNCTION` -> `core_precondition`), and rejects any
/// `result_len != 32` by returning `Ok(-1)` without mutating guest memory.
pub fn dispatch_wire_blake2b_256<B: HostBackend>(
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<i32, HostError> {
    if args.len() < 4 {
        return Err(HostError::Execution {
            reason: format!("blake2b_256 expects 4 arguments, got {}", args.len()),
        });
    }
    let data_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let out_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    check_no_aliasing(&[&data_r, &out_r])?;

    if out_r.len() != WIRE_BLAKE2B_256_DIGEST_LEN {
        return Ok(-1);
    }

    let data_slice = mem
        .get(data_r.clone())
        .ok_or_else(|| HostError::Execution {
            reason: "blake2b_256 data span exceeds linear memory buffer".to_owned(),
        })?;
    let mut digest = [0u8; WIRE_BLAKE2B_256_DIGEST_LEN];
    let rc = blake2b_256_checked(data_slice, &mut digest, backend)?;
    if rc == 0 {
        let out_slice = mem.get_mut(out_r).ok_or_else(|| HostError::Execution {
            reason: "blake2b_256 result span exceeds linear memory buffer".to_owned(),
        })?;
        out_slice.copy_from_slice(&digest);
    }
    Ok(rc)
}

// ============================================================================
// Guest-Buffer Bounds Validation Helpers for `antelope-chain` Wire Dispatch
// ============================================================================

/// Validates a raw 32-bit Wire KV `table_id` (`0..=65535`, `kv_database.cpp:6-12`).
#[inline]
pub fn validate_wire_table_id(table_id: u32) -> Result<u16, HostError> {
    if table_id > WIRE_KV_MAX_TABLE_ID {
        return Err(HostError::Database {
            reason: format!("table_id {table_id} exceeds maximum {WIRE_KV_MAX_TABLE_ID}"),
        });
    }
    Ok(table_id as u16)
}

/// Validates a guest byte span `(ptr, len)` using `sys-vm` / `eos-vm` guard-page bounds
/// (including `ptr + len` overflow checks and zero-length boundary rules).
#[inline]
pub fn validate_wire_byte_span(
    view: LinearMemoryView,
    ptr: u32,
    len: u32,
) -> Result<Range<usize>, HostError> {
    Ok(GuardPageSemantics::validate_span(view, ptr, len, 1)?)
}

/// Validates an `aligned_ptr<uint32_t>` guest out-pointer (e.g. `actual_size` in `kv_it_key`,
/// `kv_it_value`, `kv_idx_key`, `kv_idx_primary_key`).
///
/// Upstream provenance (`common.hpp:29-33,130-141`, `argument_proxy.hpp`):
/// `aligned_ptr<uint32_t>` is `argument_proxy<uint32_t*, alignof(uint32_t)>` (`LegacyAlign = 4`),
/// so `is_legacy()` is `true` and `ptr == 0` is explicitly rejected (`NullLegacyPointer`)
/// before validating the 4-byte `[ptr, ptr + 4)` range.
#[inline]
pub fn validate_wire_u32_out_ptr(
    view: LinearMemoryView,
    ptr: u32,
) -> Result<Range<usize>, HostError> {
    Ok(GuardPageSemantics::validate_legacy_ptr(view, ptr, 4)?)
}

/// Validates both guest output buffers `(dest_ptr, dest_len)` and `actual_size_ptr` before
/// executing a Wire KV iterator read (`kv_it_key`, `kv_it_value`, `kv_idx_key`, `kv_idx_primary_key`).
///
/// Upstream provenance (`sys-vm.cpp:1091-1112`): these intrinsics use
/// `REGISTER_ALIGNED_HOST_FUNCTION` (no `core_precondition` aliasing guard), so `dest` and
/// `actual_size` are validated independently without rejecting overlap; callers write `dest`
/// first and then `actual_size`, matching `kv_database.cpp:58-63,108-119`.
#[inline]
pub fn validate_wire_kv_read_buffers(
    view: LinearMemoryView,
    dest_ptr: u32,
    dest_len: u32,
    actual_size_ptr: u32,
) -> Result<(Range<usize>, Range<usize>), HostError> {
    let dest_range = validate_wire_byte_span(view, dest_ptr, dest_len)?;
    let actual_size_range = validate_wire_u32_out_ptr(view, actual_size_ptr)?;
    Ok((dest_range, actual_size_range))
}

/// Enforces non-aliasing across a set of guest linear-memory ranges (`core_precondition`).
#[inline]
pub fn validate_wire_non_aliasing(ranges: &[&Range<usize>]) -> Result<(), HostError> {
    check_no_aliasing(ranges)
}

/// Overflow-safe source sub-slice range for offset-based KV iterator reads (`kv_it_key`,
/// `kv_it_value`, `kv_idx_key`, `kv_idx_primary_key`), matching `offset < data.len()` ->
/// `min(dest_len, data.len() - offset)`.
#[inline]
#[must_use]
pub fn compute_wire_slice_copy_range(
    offset: u32,
    actual_len: usize,
    dest_len: usize,
) -> Range<usize> {
    let off = offset as usize;
    if dest_len == 0 || off >= actual_len {
        return 0..0;
    }
    let copy_len = dest_len.min(actual_len - off);
    off..(off + copy_len)
}

/// Writes a little-endian `u32` into a pre-validated 4-byte guest range (`actual_size`),
/// returning an explicit [`HostError`] instead of panicking if `range` is malformed or out of bounds.
#[inline]
pub fn write_wire_u32_le(mem: &mut [u8], range: Range<usize>, value: u32) -> Result<(), HostError> {
    if range.len() != 4 {
        return Err(HostError::Execution {
            reason: format!("expected 4-byte u32 out-pointer range, got {}", range.len()),
        });
    }
    let dst = mem.get_mut(range).ok_or_else(|| HostError::Execution {
        reason: "u32 out-pointer range exceeds linear memory buffer".to_owned(),
    })?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}
