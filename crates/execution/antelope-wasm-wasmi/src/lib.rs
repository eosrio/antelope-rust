//! Reference interpreter execution tier scaffold (`wasmi >= 2.0.4`).
//!
//! Enforces an MVP-only feature profile (all post-MVP proposals disabled except
//! Antelope's exported mutable globals) and a fuel-slice wall-clock deadline
//! contract because `wasmi` does not provide asynchronous epoch interruption.
//!
//! Minimum version policy: `wasmi` must be pinned to `>= 2.0.4` to exclude the
//! `v2.0.0`–`v2.0.3` new-core miscompilations, SIMD memory-safety fixes,
//! resumable-call UAF, and instantiation memory-blowup bugs.

use antelope_wasm_engine::{
    ApplyInvocation, EngineError, EngineKind, ExecutionOutcome, HostContext, MemoryShrinkStrategy,
    PreparedModule, WasmEngine,
};
use antelope_wasm_frontend::{ProfileId, RewrittenModule, WasmConfig};
use thiserror::Error;

/// Minimum upstream `wasmi` release permitted by Antelope's security/correctness policy.
pub const MIN_WASMI_VERSION: &str = "2.0.4";

/// Stable engine identifier used in code cache keys and diagnostics.
pub const WASMI_ENGINE_ID: &str = "wasmi-mvp-2.0.4+";

/// Configuration errors specific to [`WasmiEngineConfig`].
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum WasmiConfigError {
    /// A post-MVP WebAssembly proposal was enabled despite Antelope's MVP-only profile.
    #[error("post-MVP proposal `{proposal}` must remain disabled under Antelope legacy profile")]
    PostMvpFeatureEnabled { proposal: &'static str },
    /// Raw hardware floats were left enabled instead of rewritten SoftFloat calls.
    #[error("raw WASM float execution must be disabled; front end must lower floats to SoftFloat")]
    RawFloatsEnabled,
    /// Fuel slice size must be strictly positive to allow resumable deadline polling.
    #[error("fuel_per_slice must be greater than zero")]
    ZeroFuelSlice,
    /// Configured interpreter frame stack ceiling is too low for the active `wasm_config`.
    #[error("max_stack_frames ({configured}) is below minimum required ({required})")]
    InsufficientStackFrames { configured: u32, required: u32 },
    /// `wasmi >= 2.0.5` requires the `auto-dispatch` feature to stay enabled so debug builds
    /// use the portable dispatch loop instead of overflowing native stacks without tail-call TCO.
    #[error("wasmi auto_dispatch must remain enabled to prevent debug-build stack overflows")]
    AutoDispatchRequired,
}

/// Strict WebAssembly feature switches mirroring `wasmi::Config` for Antelope's
/// legacy `(0, 0)` execution profile.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct WasmiFeatureProfile {
    /// Allowed by Antelope (`forbid_export_mutable_globals = false` in `eos-vm`).
    pub mutable_global: bool,
    /// Must be `false` (post-MVP; also disables SIMD miscompilation surface).
    pub simd: bool,
    /// Must be `false` (post-MVP).
    pub multi_value: bool,
    /// Must be `false` (post-MVP).
    pub bulk_memory: bool,
    /// Must be `false` (post-MVP).
    pub reference_types: bool,
    /// Must be `false` (post-MVP).
    pub tail_call: bool,
    /// Must be `false` (post-MVP).
    pub extended_const: bool,
    /// Must be `false` (post-MVP).
    pub sign_extension: bool,
    /// Must be `false` (post-MVP).
    pub saturating_float_to_int: bool,
    /// Must be `false` (all floats are lowered to `antelope-softfloat` by the front end).
    pub raw_floats: bool,
}

impl WasmiFeatureProfile {
    /// Strict Antelope legacy `(0, 0)` MVP-only feature set.
    pub const ANTELOPE_MVP_ONLY: Self = Self {
        mutable_global: true,
        simd: false,
        multi_value: false,
        bulk_memory: false,
        reference_types: false,
        tail_call: false,
        extended_const: false,
        sign_extension: false,
        saturating_float_to_int: false,
        raw_floats: false,
    };

    /// Verifies that no forbidden post-MVP or raw-float features are enabled.
    pub const fn validate(&self) -> Result<(), WasmiConfigError> {
        if self.simd {
            return Err(WasmiConfigError::PostMvpFeatureEnabled { proposal: "simd" });
        }
        if self.multi_value {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "multi_value",
            });
        }
        if self.bulk_memory {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "bulk_memory",
            });
        }
        if self.reference_types {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "reference_types",
            });
        }
        if self.tail_call {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "tail_call",
            });
        }
        if self.extended_const {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "extended_const",
            });
        }
        if self.sign_extension {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "sign_extension",
            });
        }
        if self.saturating_float_to_int {
            return Err(WasmiConfigError::PostMvpFeatureEnabled {
                proposal: "saturating_float_to_int",
            });
        }
        if self.raw_floats {
            return Err(WasmiConfigError::RawFloatsEnabled);
        }
        Ok(())
    }
}

impl Default for WasmiFeatureProfile {
    fn default() -> Self {
        Self::ANTELOPE_MVP_ONLY
    }
}

/// Fuel-slice deadline interruption contract for `wasmi >= 2.0.4`.
///
/// Because `wasmi` lacks asynchronous epoch interruption, the executor executes
/// bounded fuel slices via `call_resumable` and checks the transaction clock
/// between refills.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct FuelSliceContract {
    /// Number of fuel units granted per execution slice before checking the wall-clock deadline.
    pub fuel_per_slice: u64,
    /// Whether `call_resumable` is used to poll the deadline between slices.
    pub resumable_deadline_polling: bool,
}

impl FuelSliceContract {
    /// Default balanced fuel slice (100,000 instructions per deadline check).
    pub const DEFAULT: Self = Self {
        fuel_per_slice: 100_000,
        resumable_deadline_polling: true,
    };
}

impl Default for FuelSliceContract {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Top-level configuration for [`WasmiEngine`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct WasmiEngineConfig {
    /// Strict MVP-only feature flags.
    pub features: WasmiFeatureProfile,
    /// Fuel-slice wall-clock deadline contract.
    pub fuel_slice: FuelSliceContract,
    /// Interpreter call-frame guard ceiling (must exceed `wasm_config.max_call_depth`
    /// plus injected SoftFloat helper depth).
    pub max_stack_frames: u32,
    /// Linear memory shrink handling strategy (defaults to `InterpreterFallback`).
    pub memory_shrink_strategy: MemoryShrinkStrategy,
    /// Must remain `true` (mirrors `wasmi`'s `auto-dispatch` Cargo feature, preventing
    /// tail-call stack overflows in unoptimized debug builds while preserving fast tail-call
    /// dispatch in release builds; Spike 3 empirical constraint).
    pub auto_dispatch: bool,
}

impl WasmiEngineConfig {
    /// Extra native interpreter frames reserved above `max_call_depth` for injected
    /// SoftFloat helpers (which do not count against consensus `max_call_depth`).
    pub const SOFTFLOAT_FRAME_HEADROOM: u32 = 32;

    /// Validates all MVP-only and fuel-slice invariants against `wasm_cfg`.
    pub const fn validate(&self, wasm_cfg: &WasmConfig) -> Result<(), WasmiConfigError> {
        if let Err(err) = self.features.validate() {
            return Err(err);
        }
        if self.fuel_slice.fuel_per_slice == 0 {
            return Err(WasmiConfigError::ZeroFuelSlice);
        }
        let required = wasm_cfg
            .max_call_depth
            .saturating_add(Self::SOFTFLOAT_FRAME_HEADROOM);
        if self.max_stack_frames < required {
            return Err(WasmiConfigError::InsufficientStackFrames {
                configured: self.max_stack_frames,
                required,
            });
        }
        if !self.auto_dispatch {
            return Err(WasmiConfigError::AutoDispatchRequired);
        }
        Ok(())
    }
}

impl Default for WasmiEngineConfig {
    fn default() -> Self {
        Self {
            features: WasmiFeatureProfile::ANTELOPE_MVP_ONLY,
            fuel_slice: FuelSliceContract::DEFAULT,
            max_stack_frames: WasmConfig::SPRING_DEFAULT
                .max_call_depth
                .saturating_add(Self::SOFTFLOAT_FRAME_HEADROOM),
            memory_shrink_strategy: MemoryShrinkStrategy::InterpreterFallback,
            auto_dispatch: true,
        }
    }
}

/// Prepared module handle held by [`WasmiEngine`].
#[derive(Clone, Debug)]
pub struct WasmiPreparedModule {
    code_hash: antelope_wasm_frontend::RewrittenModule,
}

impl PreparedModule for WasmiPreparedModule {
    fn code_hash(&self) -> antelope_wasm_engine::Checksum256 {
        self.code_hash.code_hash
    }

    fn profile_id(&self) -> ProfileId {
        self.code_hash.profile
    }

    fn engine_id(&self) -> &'static str {
        WASMI_ENGINE_ID
    }

    fn may_shrink_memory(&self) -> bool {
        self.code_hash.may_shrink_memory
    }
}

/// Reference interpreter [`WasmEngine`] scaffold backed by `wasmi >= 2.0.4`.
#[derive(Copy, Clone, Debug)]
pub struct WasmiEngine {
    config: WasmiEngineConfig,
}

impl WasmiEngine {
    /// Creates a new [`WasmiEngine`] after validating its configuration against `wasm_cfg`.
    pub fn new(config: WasmiEngineConfig, wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        config
            .validate(wasm_cfg)
            .map_err(|err| EngineError::InvalidConfig {
                reason: err.to_string(),
            })?;
        Ok(Self { config })
    }

    /// Returns the validated engine configuration.
    pub const fn config(&self) -> &WasmiEngineConfig {
        &self.config
    }
}

impl WasmEngine for WasmiEngine {
    type Module = WasmiPreparedModule;

    fn engine_id(&self) -> &'static str {
        WASMI_ENGINE_ID
    }

    fn kind(&self) -> EngineKind {
        EngineKind::Interpreter
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        self.config.memory_shrink_strategy
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        if module.wasm_bytes.is_empty() {
            return Err(EngineError::CompilationFailed {
                reason: "rewritten module bytes cannot be empty".to_owned(),
            });
        }
        Ok(WasmiPreparedModule {
            code_hash: module.clone(),
        })
    }

    fn execute(
        &self,
        _module: &Self::Module,
        _invocation: &ApplyInvocation,
        _host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        Err(EngineError::NotYetImplemented {
            engine: WASMI_ENGINE_ID,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_wasmi_config_enforces_mvp_only_profile() {
        let wasm_cfg = WasmConfig::default();
        let cfg = WasmiEngineConfig::default();
        assert!(cfg.auto_dispatch);
        assert_eq!(cfg.validate(&wasm_cfg), Ok(()));
        let engine = WasmiEngine::new(cfg, &wasm_cfg).expect("default config is valid");
        assert_eq!(engine.kind(), EngineKind::Interpreter);
        assert_eq!(engine.engine_id(), WASMI_ENGINE_ID);
        assert_eq!(
            engine.memory_shrink_strategy(),
            MemoryShrinkStrategy::InterpreterFallback
        );
    }

    #[test]
    fn enabling_post_mvp_proposals_or_zero_fuel_is_rejected() {
        let wasm_cfg = WasmConfig::default();

        let mut simd_cfg = WasmiEngineConfig::default();
        simd_cfg.features.simd = true;
        assert_eq!(
            simd_cfg.validate(&wasm_cfg),
            Err(WasmiConfigError::PostMvpFeatureEnabled { proposal: "simd" })
        );

        let mut raw_float_cfg = WasmiEngineConfig::default();
        raw_float_cfg.features.raw_floats = true;
        assert_eq!(
            raw_float_cfg.validate(&wasm_cfg),
            Err(WasmiConfigError::RawFloatsEnabled)
        );

        let mut zero_fuel_cfg = WasmiEngineConfig::default();
        zero_fuel_cfg.fuel_slice.fuel_per_slice = 0;
        assert_eq!(
            zero_fuel_cfg.validate(&wasm_cfg),
            Err(WasmiConfigError::ZeroFuelSlice)
        );

        let low_stack_cfg = WasmiEngineConfig {
            max_stack_frames: 100,
            ..WasmiEngineConfig::default()
        };
        assert!(matches!(
            low_stack_cfg.validate(&wasm_cfg),
            Err(WasmiConfigError::InsufficientStackFrames { .. })
        ));

        let no_auto_dispatch_cfg = WasmiEngineConfig {
            auto_dispatch: false,
            ..WasmiEngineConfig::default()
        };
        assert_eq!(
            no_auto_dispatch_cfg.validate(&wasm_cfg),
            Err(WasmiConfigError::AutoDispatchRequired)
        );
    }
}
