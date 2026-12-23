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

use antelope_crypto::CryptoBackend;
use antelope_primitives::Name;
use antelope_state::StateStore;
use antelope_wasm_engine::{HostContext, TrapKind};

pub use backend::{
    CodeHashInfo, DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST, DbSecondaryKey, DbSecondaryKind,
    HostBackend, HostError, InMemoryHostBackend, ProtocolFeatureInactiveError,
};
pub use builtins::MAX_MODERN_CRYPTO_MESSAGE_LEN;
pub use dispatch::{
    CustomHostCallContext, CustomHostHandler, HostDispatchTable, HostDispatchTableBuilder,
    HostRuntime,
};
pub use memory::{GuardPageSemantics, LinearMemoryView, PointerError};
pub use registry::{
    ALL_BUILTIN_EXTENSION_IDS, ALL_INTRINSIC_IDS, ActivationGate, BUILTIN_EXTENSION_ID_COUNT,
    BUILTIN_EXTENSION_INTRINSICS, BUILTIN_HOST_FUNCTION_COUNT, BuiltinExtensionId,
    FEATURE_INTRINSIC_COUNT, GENESIS_INTRINSIC_COUNT, HOST_INTRINSICS, HostActivation,
    HostActivationPolicy, HostFunctionEntry, HostFunctionId, HostFunctionOwnership,
    HostFunctionRegistry, HostIntrinsic, HostRegistryError, INTRINSIC_ID_COUNT, IntrinsicCategory,
    IntrinsicId, MODERN_CRYPTO_HOST_INTRINSICS, MODERN_CRYPTO_INTRINSIC_COUNT,
    MODERN_CRYPTO_V2_HOST_INTRINSICS, ModuleHostFunctionSpec, PQ_HOST_INTRINSICS,
    PQ_INTRINSIC_COUNT, RSA_SHA256_VERIFY_INTRINSIC, TOTAL_INTRINSIC_COUNT, UNKNOWN_INTRINSIC_ID,
    feature_gated_intrinsics, genesis_intrinsics, intrinsics_for_gate,
    lookup_builtin_extension_by_id, lookup_builtin_host_function_id, lookup_intrinsic,
    lookup_intrinsic_by_id, lookup_intrinsic_id, lookup_modern_crypto_intrinsic,
    lookup_modern_crypto_v2_intrinsic, modern_crypto_intrinsics, pq_intrinsics,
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

    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        Some(HostFunctionRegistry::builtin())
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
