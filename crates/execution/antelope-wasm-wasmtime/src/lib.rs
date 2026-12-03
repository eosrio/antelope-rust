//! Wasmtime execution tier scaffold covering:
//! - **Winch** single-pass baseline compiler (default execution tier on x86-64 and aarch64),
//! - **Cranelift** optimizing compiler isolated in an out-of-process worker with
//!   automatic fallback to Winch on failure or compile timeout (mirroring `eos-vm-oc`).
//!
//! Key Wasmtime invariants enforced by [`WasmtimeEngineConfig`]:
//! 1. `signals_based_traps = true` and `table_lazy_init = true` (hard-required by Winch).
//! 2. `epoch_interruption = true` with **dedicated per-thread `Engine` / epoch isolation**
//!    so a transaction deadline timeout never interrupts unrelated read-only API threads,
//!    and dedicated execution threads never nest inside a work-stealing thread pool.
//! 3. `max_wasm_stack_bytes` sized conservatively above `max_call_depth * max_func_local_bytes`
//!    plus Winch native frame overhead so legal deep call chains never spuriously hit
//!    native stack exhaustion before Antelope's injected frame counter.
//! 4. Cranelift compilation always runs **out-of-process**, falls back to Winch on failure,
//!    and keys cached `.cwasm` artifacts by exact Wasmtime version + config fingerprint.

use antelope_wasm_engine::{
    ApplyInvocation, EngineError, EngineKind, ExecutionOutcome, HostContext, MemoryShrinkStrategy,
    PreparedModule, WasmEngine,
};
use antelope_wasm_frontend::{
    ActiveDataSegment, CallDepthPolicy, InternalExportNames, ProfileId, RewrittenModule,
    SoftFloatPlacement, WasmConfig,
};
use thiserror::Error;

/// Stable identifier for the Winch baseline tier.
pub const WINCH_ENGINE_ID: &str = "wasmtime-winch-51+";

/// Stable identifier for the out-of-process Cranelift optimizing tier.
pub const CRANELIFT_ENGINE_ID: &str = "wasmtime-cranelift-oop-51+";

/// Configuration errors raised when a [`WasmtimeEngineConfig`] violates a required
/// Wasmtime/Winch safety or determinism invariant.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum WasmtimeConfigError {
    /// Winch hard-requires `signals_based_traps = true`.
    #[error("Winch requires signals_based_traps = true")]
    SignalsBasedTrapsRequired,
    /// Winch hard-requires `table_lazy_init = true`.
    #[error("Winch requires table_lazy_init = true")]
    TableLazyInitRequired,
    /// Wall-clock deadline enforcement requires `epoch_interruption = true`.
    #[error("epoch_interruption must be enabled for transaction deadline enforcement")]
    EpochInterruptionRequired,
    /// Each execution/API worker thread must own an isolated `Engine` epoch counter.
    #[error("dedicated_engine_per_thread must be true to isolate epoch ticks across threads")]
    PerThreadEngineIsolationRequired,
    /// Native stack ceiling is smaller than the worst-case legal `wasm_config` call chain.
    #[error("max_wasm_stack_bytes ({configured}) is below minimum safe size ({minimum})")]
    StackTooSmall { configured: usize, minimum: usize },
    /// Wasmtime 51+ requires `async_stack_size >= max_wasm_stack` whenever `max_wasm_stack > 2 MiB`.
    #[error(
        "async_stack_size_bytes ({configured}) must be >= max_wasm_stack_bytes ({max_wasm_stack}) when max_wasm_stack_bytes exceeds 2 MiB"
    )]
    AsyncStackTooSmall {
        configured: usize,
        max_wasm_stack: usize,
    },
    /// Cranelift compilation must run in an isolated out-of-process compiler worker.
    #[error("Cranelift optimizing tier must run out-of-process (out_of_process_compiler = true)")]
    CraneliftMustBeOutOfProcess,
    /// Cranelift compile failures/timeouts must transparently fall back to Winch.
    #[error("Cranelift tier must enable fallback_to_winch_on_failure = true")]
    CraneliftFallbackRequired,
    /// AOT cache key must include exact Wasmtime version and config fingerprint.
    #[error("AOT cache key must include engine version and config fingerprint")]
    VersionedCacheKeyRequired,
    /// Out-of-process Cranelift compilation must have a non-zero timeout budget.
    #[error("Cranelift compile_timeout_ms must be greater than zero")]
    ZeroCompileTimeout,
}

/// Active Wasmtime compilation tier.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WasmtimeTier {
    /// Winch single-pass baseline compiler (near-linear compile time, default on consensus path).
    WinchBaseline,
    /// Out-of-process background Cranelift optimizing compiler with Winch fallback.
    CraneliftOptimizing,
}

/// Winch baseline compiler runtime configuration (`wasmtime >= 51.0.0`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct WinchConfig {
    /// Must be `true` (hard requirement in Wasmtime's Winch backend).
    pub signals_based_traps: bool,
    /// Must be `true` (hard requirement in Wasmtime's Winch backend).
    pub table_lazy_init: bool,
    /// Must be `true` for asynchronous timer-driven deadline interruption.
    pub epoch_interruption: bool,
    /// Must be `true`: isolate `Engine` + epoch counter per dedicated execution thread.
    pub dedicated_engine_per_thread: bool,
    /// Maximum native WASM stack size in bytes (sized to exceed worst-case
    /// `max_call_depth * max_func_local_bytes` + Winch frame prologue overhead).
    pub max_wasm_stack_bytes: usize,
    /// Wasmtime async stack size in bytes. Wasmtime 51+ rejects `max_wasm_stack > 2 MiB`
    /// unless `async_stack_size >= max_wasm_stack` (Spike 2 empirical constraint).
    pub async_stack_size_bytes: usize,
    /// Strategy for Antelope's signed-negative `memory.grow` shrinking semantics.
    pub memory_shrink_strategy: MemoryShrinkStrategy,
}

impl WinchConfig {
    /// Conservative per-frame native overhead allowance in bytes for Winch prologues,
    /// saved registers, and spill slots beyond `wasm_config.max_func_local_bytes`.
    pub const PER_FRAME_OVERHEAD_BYTES: usize = 1024;

    /// Wasmtime's default `async_stack_size` threshold (`2 MiB`) above which
    /// `async_stack_size_bytes` must be explicitly raised to at least `max_wasm_stack_bytes`.
    pub const WASMTIME_ASYNC_STACK_THRESHOLD_BYTES: usize = 2 * 1024 * 1024;

    /// Computes the minimum safe `max_wasm_stack_bytes` for the given `wasm_cfg`.
    pub const fn min_safe_stack_bytes(wasm_cfg: &WasmConfig) -> usize {
        let per_frame =
            (wasm_cfg.max_func_local_bytes as usize).saturating_add(Self::PER_FRAME_OVERHEAD_BYTES);
        (wasm_cfg.max_call_depth as usize).saturating_mul(per_frame)
    }

    /// Validates all Winch invariants against `wasm_cfg`.
    pub const fn validate(&self, wasm_cfg: &WasmConfig) -> Result<(), WasmtimeConfigError> {
        if !self.signals_based_traps {
            return Err(WasmtimeConfigError::SignalsBasedTrapsRequired);
        }
        if !self.table_lazy_init {
            return Err(WasmtimeConfigError::TableLazyInitRequired);
        }
        if !self.epoch_interruption {
            return Err(WasmtimeConfigError::EpochInterruptionRequired);
        }
        if !self.dedicated_engine_per_thread {
            return Err(WasmtimeConfigError::PerThreadEngineIsolationRequired);
        }
        let minimum = Self::min_safe_stack_bytes(wasm_cfg);
        if self.max_wasm_stack_bytes < minimum {
            return Err(WasmtimeConfigError::StackTooSmall {
                configured: self.max_wasm_stack_bytes,
                minimum,
            });
        }
        if self.max_wasm_stack_bytes > Self::WASMTIME_ASYNC_STACK_THRESHOLD_BYTES
            && self.async_stack_size_bytes < self.max_wasm_stack_bytes
        {
            return Err(WasmtimeConfigError::AsyncStackTooSmall {
                configured: self.async_stack_size_bytes,
                max_wasm_stack: self.max_wasm_stack_bytes,
            });
        }
        Ok(())
    }
}

impl Default for WinchConfig {
    fn default() -> Self {
        Self {
            signals_based_traps: true,
            table_lazy_init: true,
            epoch_interruption: true,
            dedicated_engine_per_thread: true,
            // 4 MiB exceeds default 251 * (8192 + 1024) = 2,313,216 B with generous headroom
            max_wasm_stack_bytes: 4 * 1024 * 1024,
            async_stack_size_bytes: 4 * 1024 * 1024,
            memory_shrink_strategy: MemoryShrinkStrategy::InterpreterFallback,
        }
    }
}

/// Out-of-process Cranelift optimizing compiler fallback policy (mirrors `eos-vm-oc`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct CraneliftFallbackConfig {
    /// Must be `true`: keeps Cranelift's quadratic compile-time DoS surface off the
    /// consensus thread and isolates compiler memory/CPU spikes.
    pub out_of_process_compiler: bool,
    /// Wall-clock budget per background compile job before aborting and keeping Winch.
    pub compile_timeout_ms: u64,
    /// Must be `true`: any compile timeout, crash, or resource limit falls back to Winch.
    pub fallback_to_winch_on_failure: bool,
    /// Must be `true`: `.cwasm` AOT cache entries are keyed by `(code_hash, wasmtime_version, config_hash)`.
    pub cache_key_includes_engine_version: bool,
    /// Enable Cranelift function inlining (`Inlining::Yes`) so Approach B pure-WASM
    /// SoftFloat helpers can be inlined directly into hot contract loops.
    pub allow_inlining_softfloat: bool,
}

impl CraneliftFallbackConfig {
    /// Validates all Cranelift isolation and cache-safety invariants.
    pub const fn validate(&self) -> Result<(), WasmtimeConfigError> {
        if !self.out_of_process_compiler {
            return Err(WasmtimeConfigError::CraneliftMustBeOutOfProcess);
        }
        if self.compile_timeout_ms == 0 {
            return Err(WasmtimeConfigError::ZeroCompileTimeout);
        }
        if !self.fallback_to_winch_on_failure {
            return Err(WasmtimeConfigError::CraneliftFallbackRequired);
        }
        if !self.cache_key_includes_engine_version {
            return Err(WasmtimeConfigError::VersionedCacheKeyRequired);
        }
        Ok(())
    }
}

impl Default for CraneliftFallbackConfig {
    fn default() -> Self {
        Self {
            out_of_process_compiler: true,
            compile_timeout_ms: 2_000,
            fallback_to_winch_on_failure: true,
            cache_key_includes_engine_version: true,
            allow_inlining_softfloat: true,
        }
    }
}

/// Combined configuration for [`WasmtimeEngine`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct WasmtimeEngineConfig {
    /// Active compilation tier (`WinchBaseline` or `CraneliftOptimizing`).
    pub tier: WasmtimeTier,
    /// Winch baseline runtime settings (also used as the fallback tier for Cranelift).
    pub winch: WinchConfig,
    /// Out-of-process Cranelift optimizing compiler settings.
    pub cranelift: CraneliftFallbackConfig,
}

impl WasmtimeEngineConfig {
    /// Default Winch baseline configuration.
    pub fn winch_default() -> Self {
        Self {
            tier: WasmtimeTier::WinchBaseline,
            winch: WinchConfig::default(),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Default out-of-process Cranelift optimizing configuration with Winch fallback.
    pub fn cranelift_default() -> Self {
        Self {
            tier: WasmtimeTier::CraneliftOptimizing,
            winch: WinchConfig::default(),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Validates all Winch and (when enabled) Cranelift invariants against `wasm_cfg`.
    pub const fn validate(&self, wasm_cfg: &WasmConfig) -> Result<(), WasmtimeConfigError> {
        if let Err(err) = self.winch.validate(wasm_cfg) {
            return Err(err);
        }
        if matches!(self.tier, WasmtimeTier::CraneliftOptimizing)
            && let Err(err) = self.cranelift.validate()
        {
            return Err(err);
        }
        Ok(())
    }
}

impl Default for WasmtimeEngineConfig {
    fn default() -> Self {
        Self::winch_default()
    }
}

/// Prepared module handle held by [`WasmtimeEngine`].
#[derive(Clone, Debug)]
pub struct WasmtimePreparedModule {
    module: RewrittenModule,
    engine_id: &'static str,
}

impl WasmtimePreparedModule {
    /// Returns the SoftFloat lowering strategy embedded in this prepared module.
    #[must_use]
    pub const fn softfloat_placement(&self) -> SoftFloatPlacement {
        self.module.softfloat_placement
    }

    /// Returns the Q7 call-depth instrumentation policy embedded in this prepared module.
    #[must_use]
    pub const fn call_depth_policy(&self) -> CallDepthPolicy {
        self.module.call_depth_policy
    }

    /// Returns the collision-free internal export names synthesized for this prepared module
    /// (including `reset_globals` for Phase 3 reusable Wasmtime `Store`/instance pools).
    #[must_use]
    pub const fn internal_exports(&self) -> &InternalExportNames {
        &self.module.internal_exports
    }

    /// Returns `true` if this module declares a WebAssembly `start` function (`section 8`).
    #[must_use]
    pub const fn has_start(&self) -> bool {
        self.module.has_start
    }

    /// Returns the active linear-memory data segments in original instantiation order.
    #[must_use]
    pub fn initial_data_segments(&self) -> &[ActiveDataSegment] {
        &self.module.initial_data_segments
    }
}

impl PreparedModule for WasmtimePreparedModule {
    fn code_hash(&self) -> antelope_wasm_engine::Checksum256 {
        self.module.code_hash
    }

    fn profile_id(&self) -> ProfileId {
        self.module.profile
    }

    fn engine_id(&self) -> &'static str {
        self.engine_id
    }

    fn may_shrink_memory(&self) -> bool {
        self.module.may_shrink_memory
    }
}

/// Wasmtime [`WasmEngine`] scaffold supporting Winch baseline and out-of-process Cranelift tiers.
#[derive(Copy, Clone, Debug)]
pub struct WasmtimeEngine {
    config: WasmtimeEngineConfig,
}

impl WasmtimeEngine {
    /// Creates a new [`WasmtimeEngine`] after validating all Winch/Cranelift invariants.
    pub fn new(config: WasmtimeEngineConfig, wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        config
            .validate(wasm_cfg)
            .map_err(|err| EngineError::InvalidConfig {
                reason: err.to_string(),
            })?;
        Ok(Self { config })
    }

    /// Returns the validated configuration.
    pub const fn config(&self) -> &WasmtimeEngineConfig {
        &self.config
    }
}

impl WasmEngine for WasmtimeEngine {
    type Module = WasmtimePreparedModule;

    fn engine_id(&self) -> &'static str {
        match self.config.tier {
            WasmtimeTier::WinchBaseline => WINCH_ENGINE_ID,
            WasmtimeTier::CraneliftOptimizing => CRANELIFT_ENGINE_ID,
        }
    }

    fn kind(&self) -> EngineKind {
        match self.config.tier {
            WasmtimeTier::WinchBaseline => EngineKind::BaselineCompiler,
            WasmtimeTier::CraneliftOptimizing => EngineKind::OptimizingCompiler,
        }
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        self.config.winch.memory_shrink_strategy
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        if module.wasm_bytes.is_empty() {
            return Err(EngineError::CompilationFailed {
                reason: "rewritten module bytes cannot be empty".to_owned(),
            });
        }
        Ok(WasmtimePreparedModule {
            module: module.clone(),
            engine_id: self.engine_id(),
        })
    }

    fn execute(
        &self,
        _module: &Self::Module,
        _invocation: &ApplyInvocation,
        _host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        Err(EngineError::NotYetImplemented {
            engine: self.engine_id(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_winch_and_cranelift_configs_validate() {
        let wasm_cfg = WasmConfig::default();

        let winch = WasmtimeEngine::new(WasmtimeEngineConfig::winch_default(), &wasm_cfg)
            .expect("default winch config is valid");
        assert_eq!(winch.kind(), EngineKind::BaselineCompiler);
        assert_eq!(winch.engine_id(), WINCH_ENGINE_ID);
        assert_eq!(
            winch.memory_shrink_strategy(),
            MemoryShrinkStrategy::InterpreterFallback
        );
        assert_eq!(winch.config().winch.async_stack_size_bytes, 4 * 1024 * 1024);

        let cranelift = WasmtimeEngine::new(WasmtimeEngineConfig::cranelift_default(), &wasm_cfg)
            .expect("default cranelift config is valid");
        assert_eq!(cranelift.kind(), EngineKind::OptimizingCompiler);
        assert_eq!(cranelift.engine_id(), CRANELIFT_ENGINE_ID);
    }

    #[test]
    fn rejects_invalid_winch_and_in_process_cranelift_settings() {
        let wasm_cfg = WasmConfig::default();

        let mut no_signals = WasmtimeEngineConfig::winch_default();
        no_signals.winch.signals_based_traps = false;
        assert_eq!(
            no_signals.validate(&wasm_cfg),
            Err(WasmtimeConfigError::SignalsBasedTrapsRequired)
        );

        let mut no_lazy_table = WasmtimeEngineConfig::winch_default();
        no_lazy_table.winch.table_lazy_init = false;
        assert_eq!(
            no_lazy_table.validate(&wasm_cfg),
            Err(WasmtimeConfigError::TableLazyInitRequired)
        );

        let mut shared_engine = WasmtimeEngineConfig::winch_default();
        shared_engine.winch.dedicated_engine_per_thread = false;
        assert_eq!(
            shared_engine.validate(&wasm_cfg),
            Err(WasmtimeConfigError::PerThreadEngineIsolationRequired)
        );

        let mut small_stack = WasmtimeEngineConfig::winch_default();
        small_stack.winch.max_wasm_stack_bytes = 512 * 1024;
        assert!(matches!(
            small_stack.validate(&wasm_cfg),
            Err(WasmtimeConfigError::StackTooSmall { .. })
        ));

        let mut small_async_stack = WasmtimeEngineConfig::winch_default();
        small_async_stack.winch.async_stack_size_bytes = 2 * 1024 * 1024;
        assert_eq!(
            small_async_stack.validate(&wasm_cfg),
            Err(WasmtimeConfigError::AsyncStackTooSmall {
                configured: 2 * 1024 * 1024,
                max_wasm_stack: 4 * 1024 * 1024,
            })
        );

        let mut in_proc_cranelift = WasmtimeEngineConfig::cranelift_default();
        in_proc_cranelift.cranelift.out_of_process_compiler = false;
        assert_eq!(
            in_proc_cranelift.validate(&wasm_cfg),
            Err(WasmtimeConfigError::CraneliftMustBeOutOfProcess)
        );
    }

    #[test]
    fn prepared_module_stays_synced_with_frontend_internal_exports_and_data() {
        use antelope_wasm_engine::Checksum256;
        use antelope_wasm_frontend::{
            FEAT_ALL, ValidationMode, WasmFrontend, whitelisted_intrinsics_for_mask,
        };

        // Minimal valid Antelope MVP module:
        // - 1 memory (initial=1, max=2)
        // - 1 mutable i32 global = 7
        // - 1 active data segment at offset 16: b"ABCD"
        // - exported `apply(i64, i64, i64) -> ()`
        #[rustfmt::skip]
        let wasm: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            // Type section: (i64, i64, i64) -> ()
            0x01, 0x07, 0x01, 0x60, 0x03, 0x7E, 0x7E, 0x7E, 0x00,
            // Function section: 1 func of type 0
            0x03, 0x02, 0x01, 0x00,
            // Memory section: 1 memory min=1 max=2
            0x05, 0x04, 0x01, 0x01, 0x01, 0x02,
            // Global section: 1 mutable i32 = 7
            0x06, 0x06, 0x01, 0x7F, 0x01, 0x41, 0x07, 0x0B,
            // Export section: "apply" -> func 0
            0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00,
            // Code section: empty body
            0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B,
            // Data section: mem 0, offset 16, b"ABCD"
            0x0B, 0x0A, 0x01, 0x00, 0x41, 0x10, 0x0B, 0x04, b'A', b'B', b'C', b'D',
        ];

        let cfg = WasmConfig::default();
        let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
        let rewritten = WasmFrontend::for_in_module_softfloat()
            .validate_and_rewrite(Checksum256::ZERO, &wasm, ValidationMode::Setcode, &cfg, &wl)
            .expect("validate and rewrite");

        let winch =
            WasmtimeEngine::new(WasmtimeEngineConfig::winch_default(), &cfg).expect("winch engine");
        let prepared = winch.prepare(&rewritten).expect("prepare");

        assert_eq!(
            prepared.softfloat_placement(),
            SoftFloatPlacement::InModulePureWasm
        );
        assert_eq!(prepared.call_depth_policy(), CallDepthPolicy::LEGACY);
        assert!(!prepared.has_start());
        assert!(prepared.internal_exports().memory.is_some());
        assert!(prepared.internal_exports().set_max_depth.is_some());
        assert!(prepared.internal_exports().reset_globals.is_some());
        assert_eq!(prepared.initial_data_segments().len(), 1);
        assert_eq!(prepared.initial_data_segments()[0].offset, 16);
        assert_eq!(prepared.initial_data_segments()[0].bytes, b"ABCD");
    }
}
