//! Module rewriting interfaces for SoftFloat lowering and call-depth instrumentation.

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};

use crate::profile::{FrontendError, ProfileId, ValidatedModule};

/// Where rewritten SoftFloat helper functions live relative to the contract module.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SoftFloatPlacement {
    /// **Approach B (recommended):** inline the 6 bitwise sign ops (`abs`/`neg`/`copysign`)
    /// directly as integer WASM instructions and inject pure-WASM SoftFloat helpers compiled
    /// from `antelope-softfloat` inside the module. Eliminates host-call trampolines and
    /// allows optimizing compilers (Cranelift) to inline hot float operations.
    #[default]
    InModulePureWasm,
    /// **Approach A (diagnostic/benchmark baseline):** lower float opcodes to host-imported
    /// `eosio_injection.*` functions crossing the engine's WASM-to-host boundary on every op.
    HostCalls,
}

/// Consensus call-depth instrumentation rules (Reviewer Question Q7).
///
/// Verified against `AntelopeIO/spring` (`unittests/wasm_config_tests.cpp:1056-1076`):
/// - Every WebAssembly function entry (including `apply` as frame 1, direct calls,
///   indirect calls, and `start`) increments the frame depth counter.
/// - Every `env.*` host call counts as 1 frame against `max_call_depth`.
/// - Injected SoftFloat helper calls are **excluded** from frame counting.
/// - `max_call_depth` is read dynamically from chain state on every `apply()` and
///   must **never** be hardcoded into cached compiled code.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct CallDepthPolicy {
    /// Count every contract WASM function entry (with `apply` as frame 1).
    pub count_wasm_entries: bool,
    /// Count every `env.*` host function call against `max_call_depth`.
    pub count_env_host_calls: bool,
    /// Count injected SoftFloat helper calls (`false` in Antelope consensus).
    pub count_injected_softfloat_calls: bool,
    /// Supply `max_call_depth` dynamically on each `apply()` invocation rather than baking
    /// it into AOT artifacts.
    pub dynamic_limit_per_apply: bool,
}

impl CallDepthPolicy {
    /// Exact Antelope legacy `(0, 0)` call-depth policy (Q7).
    pub const LEGACY: Self = Self {
        count_wasm_entries: true,
        count_env_host_calls: true,
        count_injected_softfloat_calls: false,
        dynamic_limit_per_apply: true,
    };
}

impl Default for CallDepthPolicy {
    fn default() -> Self {
        Self::LEGACY
    }
}

/// Engine-ready MVP WebAssembly module emitted by a [`ModuleRewriter`].
///
/// Contains zero raw WebAssembly float instructions (under the legacy profile) and
/// carries explicit call-depth instrumentation parameterized by a runtime limit global.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewrittenModule {
    /// Execution profile that produced this module.
    pub profile: ProfileId,
    /// SHA-256 digest of the original contract bytecode (code cache key component).
    pub code_hash: Checksum256,
    /// Rewritten plain-MVP WebAssembly bytes ready for any conforming engine.
    pub wasm_bytes: Vec<u8>,
    /// SoftFloat lowering strategy embedded in `wasm_bytes`.
    pub softfloat_placement: SoftFloatPlacement,
    /// Call-depth accounting rules enforced by the instrumentation.
    pub call_depth_policy: CallDepthPolicy,
    /// Whether the original module contained `memory.grow` and therefore may attempt
    /// signed-negative memory shrinking at runtime.
    pub may_shrink_memory: bool,
}

/// Frozen front-end module rewriter trait.
///
/// Transforms a [`ValidatedModule`] into a float-free, depth-instrumented
/// [`RewrittenModule`] suitable for execution on any [`WasmEngine`](https://github.com/eosrio/antelope-rust).
pub trait ModuleRewriter: Send + Sync {
    /// Returns the SoftFloat lowering placement used by this rewriter.
    fn placement(&self) -> SoftFloatPlacement;

    /// Rewrites `module` into an engine-neutral MVP WebAssembly module.
    ///
    /// Implementations must:
    /// 1. Lower all 58 float opcodes according to [`Self::placement`].
    /// 2. Instrument WASM function entries AND `env.*` host calls for call depth
    ///    while excluding injected SoftFloat helpers.
    /// 3. Read `max_call_depth` dynamically per `apply()` via a mutable/imported
    ///    runtime parameter rather than hardcoding a constant.
    fn rewrite(&self, module: &ValidatedModule) -> Result<RewrittenModule, FrontendError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_call_depth_policy_encodes_q7_invariants() {
        let policy = CallDepthPolicy::LEGACY;
        assert!(policy.count_wasm_entries);
        assert!(policy.count_env_host_calls);
        assert!(!policy.count_injected_softfloat_calls);
        assert!(policy.dynamic_limit_per_apply);
    }

    #[test]
    fn default_softfloat_placement_is_in_module_pure_wasm() {
        assert_eq!(
            SoftFloatPlacement::default(),
            SoftFloatPlacement::InModulePureWasm
        );
    }
}
