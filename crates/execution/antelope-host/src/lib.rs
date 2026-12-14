//! Antelope WebAssembly host interface (`env.*` 197-intrinsic registry, decoupled
//! [`HostBackend`] trait, Golden Slice [`HostRuntime`] dispatcher, and `eos-vm`
//! guard-page linear-memory pointer validation).
//!
//! Reference provenance: `AntelopeIO/spring` (`libraries/chain/genesis_intrinsics.cpp`,
//! `libraries/chain/controller.cpp:6304-6435`,
//! `libraries/chain/webassembly/runtimes/eos-vm.cpp:351-652`,
//! `libraries/chain/include/eosio/chain/webassembly/common.hpp:68-109`,
//! `libraries/chain/webassembly/*.cpp`).

pub mod backend;
pub mod bls12_381_ops;
pub mod bn254_ops;
pub mod builtins;
pub mod dispatch;
pub mod memory;
mod modern_crypto_v2;
pub mod registry;
mod rsa_sha256;
pub mod ultra_abi;
pub mod wire_abi;

use antelope_crypto::CryptoBackend;
use antelope_primitives::Name;
use antelope_state::StateStore;
use antelope_wasm_engine::{HostContext, TrapKind};

pub use backend::{
    CodeHashInfo, DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST, DbSecondaryKey, DbSecondaryKind,
    HostBackend, HostError, InMemoryHostBackend,
};
pub use builtins::MAX_MODERN_CRYPTO_MESSAGE_LEN;
pub use dispatch::HostRuntime;
pub use memory::{GuardPageSemantics, LinearMemoryView, PointerError};
pub use registry::{
    ALL_INTRINSIC_IDS, ActivationGate, FEATURE_INTRINSIC_COUNT, GENESIS_INTRINSIC_COUNT,
    HOST_INTRINSICS, HostIntrinsic, INTRINSIC_ID_COUNT, IntrinsicCategory, IntrinsicId,
    MODERN_CRYPTO_HOST_INTRINSICS, MODERN_CRYPTO_INTRINSIC_COUNT, MODERN_CRYPTO_V2_HOST_INTRINSICS,
    PQ_HOST_INTRINSICS, PQ_INTRINSIC_COUNT, RSA_SHA256_VERIFY_INTRINSIC, TOTAL_INTRINSIC_COUNT,
    UNKNOWN_INTRINSIC_ID, feature_gated_intrinsics, genesis_intrinsics, intrinsics_for_gate,
    lookup_intrinsic, lookup_intrinsic_by_id, lookup_intrinsic_id, lookup_modern_crypto_intrinsic,
    lookup_modern_crypto_v2_intrinsic, modern_crypto_intrinsics, pq_intrinsics,
};
pub use ultra_abi::{
    MAX_PUBLIC_KEY_STRING_BYTES, MAX_ULTRA_ASSERT_MESSAGE_BYTES,
    ULTRA_CONTRACT_RESTRICTED_ERROR_CODE, ULTRA_ONLY_HOST_INTRINSICS, ULTRA_ONLY_INTRINSIC_COUNT,
    ULTRA_ONLY_SIGNATURES, ULTRA_SYSTEM_ERROR_CODE_MIN,
    dispatch_ultra_assert_code_name_what_message, dispatch_ultra_string_to_public_key,
    format_ultra_assert_what, lookup_ultra_only_intrinsic, lookup_ultra_only_signature,
};
pub use wire_abi::{
    AbiImportError, HostAbiProfile, HostFnSig, SPRING_HOST_SIGNATURES, WIRE_ALLOWED_SPRING_IDS,
    WIRE_BLAKE2B_256_DIGEST_LEN, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
    WIRE_GENESIS_INTRINSIC_COUNT, WIRE_GENESIS_INTRINSICS, WIRE_KV_MAX_TABLE_ID,
    WIRE_ONLY_HOST_INTRINSICS, WIRE_ONLY_INTRINSIC_COUNT, WIRE_ONLY_SIGNATURES,
    WIRE_SHARED_INTRINSIC_COUNT, WasmValType, WireIntrinsicSpec, blake2b_256, blake2b_256_checked,
    compute_wire_slice_copy_range, dispatch_wire_blake2b_256, is_profile_intrinsic_allowed,
    lookup_profile_signature, lookup_wire_genesis_intrinsic, lookup_wire_only_intrinsic,
    validate_env_import_signature, validate_wasm_setcode_imports, validate_wire_byte_span,
    validate_wire_kv_read_buffers, validate_wire_non_aliasing, validate_wire_table_id,
    validate_wire_u32_out_ptr, validate_wire_wasm_setcode_imports, write_wire_u32_le,
};

/// Legacy Phase 0 bridge exposing chain state and cryptography services to `env.*` host functions.
///
/// For Phase 2+ contract execution, prefer implementing [`HostBackend`] and wrapping it in
/// [`HostRuntime`].
pub trait HostServices {
    /// Concrete state store backend backing contract table intrinsics.
    type State: StateStore;
    /// Concrete cryptographic backend backing `recover_key`, `sha*`, `bls_*`, and `alt_bn128_*`.
    type Crypto: CryptoBackend;

    /// Returns the account currently receiving the action.
    fn receiver(&self) -> Name;

    /// Mutable access to the active state store / undo session.
    fn state_mut(&mut self) -> &mut Self::State;

    /// Immutable access to the cryptographic backend.
    fn crypto(&self) -> &Self::Crypto;
}

/// Adapter stub wrapping a [`HostServices`] provider as an engine-facing [`HostContext`].
pub struct HostDispatcher<S: HostServices> {
    services: S,
}

impl<S: HostServices> HostDispatcher<S> {
    /// Creates a new [`HostDispatcher`] around `services`.
    pub const fn new(services: S) -> Self {
        Self { services }
    }

    /// Returns a shared reference to the underlying [`HostServices`].
    pub const fn services(&self) -> &S {
        &self.services
    }

    /// Returns a mutable reference to the underlying [`HostServices`].
    pub fn services_mut(&mut self) -> &mut S {
        &mut self.services
    }
}

impl<S: HostServices> HostContext for HostDispatcher<S> {
    fn receiver(&self) -> Name {
        self.services.receiver()
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        Ok(())
    }

    fn call_host(
        &mut self,
        symbol: &str,
        _args: &[u64],
        _linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        let Some(meta) = lookup_intrinsic(symbol) else {
            return Err(TrapKind::from(HostError::UnknownIntrinsic {
                symbol: symbol.to_owned(),
            }));
        };
        Err(TrapKind::from(HostError::UnimplementedIntrinsic {
            name: meta.name,
        }))
    }
}
