//! Antelope WebAssembly host interface (`env.*` intrinsic registry and consensus
//! linear-memory pointer validation).
//!
//! Reference provenance: `AntelopeIO/spring` (`libraries/chain/genesis_intrinsics.cpp`,
//! `libraries/chain/controller.cpp:6304-6435`,
//! `libraries/chain/webassembly/runtimes/eos-vm.cpp:351-652`,
//! `libraries/chain/include/eosio/chain/webassembly/common.hpp:68-109`,
//! `libraries/chain/webassembly/memory.cpp`).

pub mod memory;
pub mod registry;

use antelope_crypto::CryptoBackend;
use antelope_primitives::Name;
use antelope_state::StateStore;
use antelope_wasm_engine::{HostContext, TrapKind};

pub use memory::{GuardPageSemantics, LinearMemoryView, PointerError};
pub use registry::{
    ActivationGate, FEATURE_INTRINSIC_COUNT, GENESIS_INTRINSIC_COUNT, HOST_INTRINSICS,
    HostIntrinsic, IntrinsicCategory, TOTAL_INTRINSIC_COUNT, feature_gated_intrinsics,
    genesis_intrinsics, intrinsics_for_gate, lookup_intrinsic,
};

/// Frozen bridge exposing chain state and cryptography services to `env.*` host functions.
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
        if lookup_intrinsic(symbol).is_none() {
            return Err(TrapKind::HostAbort {
                message: format!("unknown env host intrinsic: {symbol}"),
            });
        }
        Err(TrapKind::HostAbort {
            message: format!(
                "host intrinsic `{symbol}` is not yet implemented in Phase 0 scaffold"
            ),
        })
    }
}
