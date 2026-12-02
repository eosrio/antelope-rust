//! Reference MVP-only interpreter execution tier backed by `wasmi 2.0.5`.
//!
//! Enforces an MVP-only feature profile (all post-MVP proposals disabled except
//! Antelope's exported mutable globals) and a fuel-slice wall-clock deadline
//! contract via `TypedFunc::call_resumable` because `wasmi` does not provide
//! asynchronous epoch interruption.
//!
//! Minimum version policy: `wasmi` must be pinned to `>= 2.0.4` (workspace uses
//! `2.0.5` with `auto-dispatch`) to exclude the `v2.0.0`–`v2.0.3` new-core
//! miscompilations, SIMD memory-safety fixes, resumable-call UAF, and
//! instantiation memory-blowup bugs.

mod softfloat_host;

use std::sync::Arc;
use std::time::{Duration, Instant};

use antelope_softfloat::INJECTED_MODULE_NAME;
use antelope_wasm_engine::{
    ApplyInvocation, Checksum256, EngineError, EngineKind, ExecutionOutcome, HostContext,
    MemoryShrinkStrategy, PreparedModule, TrapKind, WasmEngine,
};
use antelope_wasm_frontend::{
    CallDepthPolicy, InternalExportNames, ProfileId, RewrittenModule, SoftFloatPlacement,
    WasmConfig,
};
use thiserror::Error;
use wasmi::{
    Caller, CompilationMode, Config, Engine, Error as WasmiError, Extern, ExternType, F32, F64,
    FuncType, Instance, Linker, Memory, Module, Store, TrapCode, TypedResumableCall, Val, ValType,
};

use crate::softfloat_host::{InjectedHostState, register_injected_import};

const WASM_PAGE_BYTES: usize = 65_536;
const SETUP_FUEL_BUDGET: u64 = 10_000;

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

#[derive(Clone, Debug)]
enum PreparedImport {
    Env { name: String, func_ty: FuncType },
    Injected { name: String },
}

/// Prepared, eagerly compiled `wasmi` module handle held by [`WasmiEngine`].
///
/// Cheap to clone (`Arc`-backed) and reusable across repeated `apply()` invocations
/// with different dynamic `max_pages` and `max_call_depth` parameters.
#[derive(Clone, Debug)]
pub struct WasmiPreparedModule {
    code_hash: Checksum256,
    profile: ProfileId,
    may_shrink_memory: bool,
    softfloat_placement: SoftFloatPlacement,
    call_depth_policy: CallDepthPolicy,
    internal_exports: Arc<InternalExportNames>,
    module: Arc<Module>,
    declared_initial_pages: Option<u32>,
    declared_max_pages: Option<u32>,
    imports: Arc<Vec<PreparedImport>>,
}

impl WasmiPreparedModule {
    /// Returns the SoftFloat lowering strategy embedded in this prepared module.
    #[must_use]
    pub const fn softfloat_placement(&self) -> SoftFloatPlacement {
        self.softfloat_placement
    }

    /// Returns the Q7 call-depth instrumentation policy embedded in this prepared module.
    #[must_use]
    pub const fn call_depth_policy(&self) -> CallDepthPolicy {
        self.call_depth_policy
    }

    /// Returns the collision-free internal export names synthesized for this prepared module.
    #[must_use]
    pub fn internal_exports(&self) -> &InternalExportNames {
        &self.internal_exports
    }
}

impl PreparedModule for WasmiPreparedModule {
    fn code_hash(&self) -> Checksum256 {
        self.code_hash
    }

    fn profile_id(&self) -> ProfileId {
        self.profile
    }

    fn engine_id(&self) -> &'static str {
        WASMI_ENGINE_ID
    }

    fn may_shrink_memory(&self) -> bool {
        self.may_shrink_memory
    }
}

struct StoreState<'a> {
    host: &'a mut dyn HostContext,
    max_pages: u32,
    declared_max_pages: Option<u32>,
    max_call_depth: u32,
    count_env_host_calls: bool,
    logical_pages: u32,
    internal_exports: Arc<InternalExportNames>,
    cached_memory: Option<Memory>,
    recorded_trap: Option<TrapKind>,
    exited_code: Option<i32>,
}

impl InjectedHostState for StoreState<'_> {
    fn record_trap(&mut self, trap: TrapKind) {
        if self.recorded_trap.is_none() {
            self.recorded_trap = Some(trap);
        }
    }

    fn max_pages(&self) -> u32 {
        self.max_pages
    }

    fn declared_max_pages(&self) -> Option<u32> {
        self.declared_max_pages
    }

    fn logical_pages(&self) -> u32 {
        self.logical_pages
    }

    fn set_logical_pages(&mut self, pages: u32) {
        self.logical_pages = pages;
    }

    fn cached_memory(&self) -> Option<Memory> {
        self.cached_memory
    }

    fn set_cached_memory(&mut self, mem: Memory) {
        self.cached_memory = Some(mem);
    }

    fn memory_export_name(&self) -> Option<&str> {
        self.internal_exports.memory.as_deref()
    }

    fn mem_bytes_global_name(&self) -> Option<&str> {
        self.internal_exports.mem_bytes_global.as_deref()
    }
}

/// Reference interpreter [`WasmEngine`] backed by `wasmi 2.0.5`.
#[derive(Clone, Debug)]
pub struct WasmiEngine {
    config: WasmiEngineConfig,
    engine: Engine,
}

impl WasmiEngine {
    /// Creates a new [`WasmiEngine`] after validating its configuration against `wasm_cfg`.
    pub fn new(config: WasmiEngineConfig, wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        config
            .validate(wasm_cfg)
            .map_err(|err| EngineError::InvalidConfig {
                reason: err.to_string(),
            })?;

        let mut cfg = Config::default();
        cfg.compilation_mode(CompilationMode::Eager);
        cfg.consume_fuel(true);
        cfg.set_max_recursion_depth(config.max_stack_frames as usize + 64);
        cfg.wasm_mutable_global(config.features.mutable_global);
        cfg.wasm_multi_value(config.features.multi_value);
        cfg.wasm_multi_memory(false);
        cfg.wasm_bulk_memory(config.features.bulk_memory);
        cfg.wasm_reference_types(config.features.reference_types);
        cfg.wasm_tail_call(config.features.tail_call);
        cfg.wasm_extended_const(config.features.extended_const);
        cfg.wasm_sign_extension(config.features.sign_extension);
        cfg.wasm_saturating_float_to_int(config.features.saturating_float_to_int);
        cfg.wasm_custom_page_sizes(false);
        cfg.wasm_wide_arithmetic(false);
        // Value types `f32`/`f64`, `f32/f64.const`, loads/stores, reinterprets, and
        // `eosio_injection.*` signatures remain present in rewritten modules even though
        // all 58 float arithmetic/conversion opcodes are lowered to `antelope-softfloat`.
        cfg.floats(true);

        Ok(Self {
            config,
            engine: Engine::new(&cfg),
        })
    }

    /// Returns the validated engine configuration.
    #[must_use]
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

        let compiled = Module::new(&self.engine, &module.wasm_bytes).map_err(|err| {
            EngineError::CompilationFailed {
                reason: format!("wasmi compilation failed: {err}"),
            }
        })?;

        let mut declared_initial_pages = None;
        let mut declared_max_pages = None;
        if let Some(ref mem_export) = module.internal_exports.memory {
            for export in compiled.exports() {
                if export.name() == mem_export
                    && let ExternType::Memory(mem_ty) = export.ty()
                {
                    declared_initial_pages = Some(mem_ty.minimum() as u32);
                    declared_max_pages = mem_ty.maximum().map(|m| m as u32);
                    break;
                }
            }
        }

        let mut imports = Vec::new();
        for import in compiled.imports() {
            let ExternType::Func(func_ty) = import.ty() else {
                return Err(EngineError::CompilationFailed {
                    reason: format!(
                        "unsupported non-function import `{}.{}`",
                        import.module(),
                        import.name()
                    ),
                });
            };
            match import.module() {
                "env" => imports.push(PreparedImport::Env {
                    name: import.name().to_owned(),
                    func_ty: func_ty.clone(),
                }),
                INJECTED_MODULE_NAME => imports.push(PreparedImport::Injected {
                    name: import.name().to_owned(),
                }),
                other => {
                    return Err(EngineError::CompilationFailed {
                        reason: format!(
                            "unsupported import module `{other}` (symbol `{}`)",
                            import.name()
                        ),
                    });
                }
            }
        }

        Ok(WasmiPreparedModule {
            code_hash: module.code_hash,
            profile: module.profile,
            may_shrink_memory: module.may_shrink_memory,
            softfloat_placement: module.softfloat_placement,
            call_depth_policy: module.call_depth_policy,
            internal_exports: Arc::new(module.internal_exports.clone()),
            module: Arc::new(compiled),
            declared_initial_pages,
            declared_max_pages,
            imports: Arc::new(imports),
        })
    }

    fn execute(
        &self,
        module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        if let Err(trap) = host.check_deadline() {
            return Ok(ExecutionOutcome::Trapped(trap));
        }

        if let Some(init_pages) = module.declared_initial_pages
            && init_pages > invocation.max_pages
        {
            return Ok(ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(invocation.max_pages) * (WASM_PAGE_BYTES as u64),
                len: u64::from(init_pages - invocation.max_pages) * (WASM_PAGE_BYTES as u64),
            }));
        }

        let start_time = Instant::now();
        let deadline = Duration::from_micros(invocation.deadline_us);

        let state = StoreState {
            host,
            max_pages: invocation.max_pages,
            declared_max_pages: module.declared_max_pages,
            max_call_depth: invocation.max_call_depth,
            count_env_host_calls: module.call_depth_policy.count_env_host_calls,
            logical_pages: module.declared_initial_pages.unwrap_or(0),
            internal_exports: Arc::clone(&module.internal_exports),
            cached_memory: None,
            recorded_trap: None,
            exited_code: None,
        };

        let mut store = Store::new(&self.engine, state);
        let mut linker: Linker<StoreState<'_>> = Linker::new(&self.engine);

        for imp in module.imports.iter() {
            match imp {
                PreparedImport::Env { name, func_ty } => {
                    register_env_import(&mut linker, name, func_ty)?;
                }
                PreparedImport::Injected { name } => {
                    register_injected_import(&mut linker, name)?;
                }
            }
        }

        // Fuel budget for instantiation (`start` function, if any).
        store
            .set_fuel(self.config.fuel_slice.fuel_per_slice)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to set initial fuel: {err}"),
            })?;

        let instance = match linker.instantiate_and_start(&mut store, &module.module) {
            Ok(inst) => inst,
            Err(err) => {
                if let Some(outcome) = classify_instantiation_trap(&mut store, &err, invocation) {
                    return Ok(outcome);
                }
                return Err(EngineError::InstantiationFailed {
                    reason: format!("wasmi instantiation failed: {err}"),
                });
            }
        };

        // Resolve linear memory strictly via the rewriter's collision-free internal export.
        let memory = module
            .internal_exports
            .memory
            .as_deref()
            .and_then(|name| instance.get_memory(&store, name));
        if let Some(mem) = memory {
            store.data_mut().cached_memory = Some(mem);
        }

        // Apply dynamic `max_call_depth` per invocation (Q7) without leaking setup fuel.
        if let Some(set_depth_name) = module.internal_exports.set_max_depth.as_deref()
            && let Ok(set_depth) = instance.get_typed_func::<i32, ()>(&store, set_depth_name)
        {
            store
                .set_fuel(SETUP_FUEL_BUDGET)
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to set setup fuel: {err}"),
                })?;
            set_depth
                .call(&mut store, invocation.max_call_depth as i32)
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to initialize dynamic max_call_depth: {err}"),
                })?;
        }

        let apply_fn = instance
            .get_typed_func::<(i64, i64, i64), ()>(&store, "apply")
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("missing or ill-typed `apply(i64, i64, i64) -> ()`: {err}"),
            })?;

        store
            .set_fuel(self.config.fuel_slice.fuel_per_slice)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to grant execution fuel slice: {err}"),
            })?;

        let params = (
            invocation.receiver.as_u64() as i64,
            invocation.code.as_u64() as i64,
            invocation.action.as_u64() as i64,
        );

        let mut call_result = apply_fn.call_resumable(&mut store, params);

        loop {
            match call_result {
                Ok(TypedResumableCall::Finished(())) => {
                    return Ok(ExecutionOutcome::Completed);
                }
                Ok(TypedResumableCall::OutOfFuel(handle)) => {
                    if !self.config.fuel_slice.resumable_deadline_polling {
                        return Ok(ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
                    }
                    if start_time.elapsed() >= deadline {
                        return Ok(ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
                    }
                    if let Err(trap) = store.data().host.check_deadline() {
                        return Ok(ExecutionOutcome::Trapped(trap));
                    }
                    store
                        .set_fuel(self.config.fuel_slice.fuel_per_slice)
                        .map_err(|err| EngineError::InstantiationFailed {
                            reason: format!("failed to refill fuel slice: {err}"),
                        })?;
                    call_result = handle.resume(&mut store);
                }
                Ok(TypedResumableCall::HostTrap(_)) => {
                    return Ok(classify_execution_trap(
                        &mut store,
                        &instance,
                        memory,
                        None,
                        invocation,
                        module.may_shrink_memory,
                    ));
                }
                Err(err) => {
                    return Ok(classify_execution_trap(
                        &mut store,
                        &instance,
                        memory,
                        Some(&err),
                        invocation,
                        module.may_shrink_memory,
                    ));
                }
            }
        }
    }
}

fn register_env_import(
    linker: &mut Linker<StoreState<'_>>,
    name: &str,
    func_ty: &FuncType,
) -> Result<(), EngineError> {
    let symbol = name.to_owned();
    let result_types: Vec<ValType> = func_ty.results().to_vec();

    linker
        .func_new(
            "env",
            name,
            func_ty.clone(),
            move |mut caller: Caller<'_, StoreState<'_>>,
                  params: &[Val],
                  results: &mut [Val]|
                  -> Result<(), WasmiError> {
                // Q7 call-depth check for `env.*` host calls (catches both direct calls and
                // `call_indirect` targeting an `env.*` import without double-counting).
                if caller.data().count_env_host_calls {
                    let cur_depth = caller
                        .data()
                        .internal_exports
                        .depth_cur_global
                        .clone()
                        .and_then(|glob_name| caller.get_export(&glob_name))
                        .and_then(Extern::into_global)
                        .and_then(|g| g.get(&caller).i32())
                        .map(|v| v as u32);
                    if let Some(cur) = cur_depth {
                        let limit = caller.data().max_call_depth;
                        if cur >= limit {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::CallDepthExceeded { limit });
                            return Err(WasmiError::from(TrapCode::UnreachableCodeReached));
                        }
                    }
                }

                let mut raw_args = Vec::with_capacity(params.len());
                for val in params {
                    raw_args.push(val_to_u64(val)?);
                }

                let mem = caller.data().cached_memory.or_else(|| {
                    let mem_name = caller.data().internal_exports.memory.clone()?;
                    let resolved = caller.get_export(&mem_name).and_then(Extern::into_memory);
                    if let Some(m) = resolved {
                        caller.data_mut().cached_memory = Some(m);
                    }
                    resolved
                });

                let outcome = if let Some(mem) = mem {
                    let (mem_bytes, state) = mem.data_and_store_mut(&mut caller);
                    let logical_len = (state.logical_pages as usize)
                        .saturating_mul(WASM_PAGE_BYTES)
                        .min(mem_bytes.len());
                    let visible = &mut mem_bytes[..logical_len];
                    state
                        .host
                        .call_host_with_memory(&symbol, &raw_args, Some(visible))
                } else {
                    caller
                        .data_mut()
                        .host
                        .call_host_with_memory(&symbol, &raw_args, None)
                };

                match outcome {
                    Ok(ret) => {
                        if let Some(res_ty) = result_types.first() {
                            let bits = ret.unwrap_or(0);
                            if let Some(slot) = results.first_mut() {
                                *slot = u64_to_val(bits, *res_ty)?;
                            }
                        }
                        Ok(())
                    }
                    Err(trap) => {
                        if let Some(code) = caller.data().host.exit_code() {
                            caller.data_mut().exited_code = Some(code);
                        } else {
                            caller.data_mut().record_trap(trap);
                        }
                        Err(WasmiError::from(TrapCode::UnreachableCodeReached))
                    }
                }
            },
        )
        .map_err(|err| EngineError::InstantiationFailed {
            reason: format!("failed to link `env.{name}`: {err}"),
        })?;
    Ok(())
}

fn val_to_u64(val: &Val) -> Result<u64, WasmiError> {
    match *val {
        Val::I32(v) => Ok(u64::from(v as u32)),
        Val::I64(v) => Ok(v as u64),
        Val::F32(v) => Ok(u64::from(v.to_bits())),
        Val::F64(v) => Ok(v.to_bits()),
        _ => Err(WasmiError::from(TrapCode::BadSignature)),
    }
}

fn u64_to_val(bits: u64, ty: ValType) -> Result<Val, WasmiError> {
    match ty {
        ValType::I32 => Ok(Val::I32(bits as i32)),
        ValType::I64 => Ok(Val::I64(bits as i64)),
        ValType::F32 => Ok(Val::F32(F32::from_bits(bits as u32))),
        ValType::F64 => Ok(Val::F64(F64::from_bits(bits))),
        _ => Err(WasmiError::from(TrapCode::BadSignature)),
    }
}

fn classify_instantiation_trap(
    store: &mut Store<StoreState<'_>>,
    err: &WasmiError,
    invocation: &ApplyInvocation,
) -> Option<ExecutionOutcome> {
    if let Some(code) = store
        .data()
        .exited_code
        .or_else(|| store.data().host.exit_code())
    {
        return Some(ExecutionOutcome::Exited { code });
    }
    if let Some(trap) = store.data_mut().recorded_trap.take() {
        return Some(ExecutionOutcome::Trapped(trap));
    }
    err.as_trap_code()
        .map(|code| ExecutionOutcome::Trapped(map_trap_code(code, invocation.max_call_depth)))
}

fn classify_execution_trap(
    store: &mut Store<StoreState<'_>>,
    instance: &Instance,
    memory: Option<Memory>,
    err: Option<&WasmiError>,
    invocation: &ApplyInvocation,
    may_shrink_memory: bool,
) -> ExecutionOutcome {
    // 1. Clean early exit via `env.eosio_exit(code)` takes highest precedence.
    if let Some(code) = store
        .data()
        .exited_code
        .or_else(|| store.data().host.exit_code())
    {
        return ExecutionOutcome::Exited { code };
    }

    // 2. Structured trap captured by a host callback or SoftFloat trunc helper.
    if let Some(trap) = store.data_mut().recorded_trap.take() {
        return ExecutionOutcome::Trapped(trap);
    }

    // 3. Q7 instrumented call-depth overflow (`$depth_cur > max_call_depth`).
    let get_depth_name = store.data().internal_exports.get_depth.clone();
    if let Some(ref name) = get_depth_name
        && let Ok(get_depth) = instance.get_typed_func::<(), i32>(&*store, name)
    {
        let _ = store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(depth) = get_depth.call(&mut *store, ())
            && (depth as u32) > invocation.max_call_depth
        {
            return ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded {
                limit: invocation.max_call_depth,
            });
        }
    }

    // 4. Shrunk-page vs never-allocated logical bounds trap from `memory.grow` rewriting.
    let get_page_name = store.data().internal_exports.get_shrunk_page.clone();
    if may_shrink_memory
        && let Some(ref name) = get_page_name
        && let Ok(get_page) = instance.get_typed_func::<(), i32>(&*store, name)
    {
        let _ = store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(page_i32) = get_page.call(&mut *store, ())
            && page_i32 >= 0
        {
            let page = page_i32 as u32;
            let logical_pages = store.data().logical_pages;
            let backing_pages = memory.map_or(logical_pages, |m| m.size(&*store) as u32);
            if page >= logical_pages && page < backing_pages {
                return ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page });
            }
            return ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(page) * (WASM_PAGE_BYTES as u64),
                len: 1,
            });
        }
    }

    // 5. Standard WebAssembly trap code mapping.
    if let Some(err) = err {
        if let Some(code) = err.as_trap_code() {
            return ExecutionOutcome::Trapped(map_trap_code(code, invocation.max_call_depth));
        }
        return ExecutionOutcome::Trapped(TrapKind::Other {
            detail: err.to_string(),
        });
    }

    ExecutionOutcome::Trapped(TrapKind::Other {
        detail: "host trap without recorded reason".to_owned(),
    })
}

fn map_trap_code(code: TrapCode, max_call_depth: u32) -> TrapKind {
    match code {
        TrapCode::UnreachableCodeReached => TrapKind::Unreachable,
        TrapCode::MemoryOutOfBounds => TrapKind::MemoryOutOfBounds { offset: 0, len: 0 },
        TrapCode::IntegerDivisionByZero => TrapKind::IntegerDivisionByZero,
        TrapCode::IntegerOverflow => TrapKind::IntegerOverflow,
        TrapCode::BadConversionToInteger => TrapKind::InvalidFloatToIntConversion,
        TrapCode::IndirectCallToNull | TrapCode::TableOutOfBounds => {
            TrapKind::UndefinedTableElement
        }
        TrapCode::BadSignature => TrapKind::IndirectCallTypeMismatch,
        TrapCode::OutOfFuel => TrapKind::DeadlineExceeded,
        TrapCode::StackOverflow => TrapKind::CallDepthExceeded {
            limit: max_call_depth,
        },
        other => TrapKind::Other {
            detail: format!("{other:?}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use antelope_host::{HostRuntime, InMemoryHostBackend};
    use antelope_primitives::Name;
    use antelope_snapshot::SnapshotSection;
    use antelope_snapshot::stream::{SnapshotFrameReader, SnapshotSource};
    use antelope_softfloat::{F64Bits, f64_add, f64_min, f64_mul};
    use antelope_wasm_frontend::{
        FEAT_ALL, SoftFloatPlacement, ValidationMode, WasmFrontend, whitelisted_intrinsics_for_mask,
    };
    use sha2::{Digest, Sha256};
    use wasm_encoder::{
        BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemArg, MemArgTarget, MemorySection, MemoryType,
        Module as EncModule, TypeSection, ValType as EncValType,
    };

    use super::*;

    fn mem_arg(offset: u64, align: u32) -> MemArg {
        MemArg {
            offset,
            align,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }
    }

    fn sha256_hash(bytes: &[u8]) -> Checksum256 {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Checksum256(digest)
    }

    fn test_invocation(receiver: &str, action: &str) -> ApplyInvocation {
        let r = Name::from_str(receiver).expect("valid name");
        let a = Name::from_str(action).expect("valid name");
        ApplyInvocation {
            receiver: r,
            code: r,
            action: a,
            max_pages: WasmConfig::SPRING_DEFAULT.max_pages,
            max_call_depth: WasmConfig::SPRING_DEFAULT.max_call_depth,
            deadline_us: 30_000_000,
        }
    }

    fn validate_and_rewrite_all(
        frontend: &WasmFrontend,
        wasm: &[u8],
        mode: ValidationMode,
    ) -> RewrittenModule {
        let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
        frontend
            .validate_and_rewrite(
                sha256_hash(wasm),
                wasm,
                mode,
                &WasmConfig::SPRING_DEFAULT,
                &wl,
            )
            .expect("validate and rewrite")
    }

    fn build_host_roundtrip_contract() -> Vec<u8> {
        // Imports:
        //   0: env.read_action_data(i32, i32) -> i32
        //   1: env.db_store_i64(i64, i64, i64, i64, i32, i32) -> i32
        //   2: env.db_get_i64(i32, i32, i32) -> i32
        //   3: env.set_action_return_value(i32, i32) -> ()
        //   4: env.eosio_exit(i32) -> ()
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([EncValType::I32, EncValType::I32], [EncValType::I32]); // 0
        types.ty().function(
            [
                EncValType::I64,
                EncValType::I64,
                EncValType::I64,
                EncValType::I64,
                EncValType::I32,
                EncValType::I32,
            ],
            [EncValType::I32],
        ); // 1
        types.ty().function(
            [EncValType::I32, EncValType::I32, EncValType::I32],
            [EncValType::I32],
        ); // 2
        types.ty().function([EncValType::I32, EncValType::I32], []); // 3
        types.ty().function([EncValType::I32], []); // 4
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 5 apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "read_action_data",
            wasm_encoder::EntityType::Function(0),
        );
        imports.import("env", "db_store_i64", wasm_encoder::EntityType::Function(1));
        imports.import("env", "db_get_i64", wasm_encoder::EntityType::Function(2));
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(3),
        );
        imports.import("env", "eosio_exit", wasm_encoder::EntityType::Function(4));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(5);
        m.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(4),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);

        // Intentionally omit `(export "memory")` to verify synthetic `__antelope_memory`!
        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 5);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut body = Function::new([(2, EncValType::I32)]); // local 3 = len, local 4 = itr
        // len = read_action_data(16, 64)
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::LocalSet(3));
        // itr = db_store_i64(receiver, action, receiver, 42, 16, len)
        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::I64Const(42));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::LocalSet(4));
        // len = db_get_i64(itr, 128, 64)
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::Call(2));
        body.instruction(&Instruction::LocalSet(3));
        // set_action_return_value(128, len)
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::Call(3));
        // if first byte == b'X', exit early with code 7
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::I32Load8U(mem_arg(0, 0)));
        body.instruction(&Instruction::I32Const(i32::from(b'X')));
        body.instruction(&Instruction::I32Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(7));
        body.instruction(&Instruction::Call(4));
        body.instruction(&Instruction::End);
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        m.finish()
    }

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

    #[test]
    fn end_to_end_host_db_action_return_and_eosio_exit() {
        let wasm = build_host_roundtrip_contract();
        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &wasm, ValidationMode::Setcode);

        let engine = WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default())
            .expect("create wasmi engine");
        let prepared = engine.prepare(&rewritten).expect("prepare module");

        // Normal completion round-trip through action data -> DB -> action return value
        let alice = Name::from_str("alice").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        backend.action_data = b"hello-antelope".to_vec();
        let mut runtime = HostRuntime::new(backend);
        let outcome = engine
            .execute(
                &prepared,
                &test_invocation("alice", "transfer"),
                &mut runtime,
            )
            .expect("execute");
        assert_eq!(outcome, ExecutionOutcome::Completed);
        assert_eq!(runtime.backend().return_value, b"hello-antelope");

        // Early clean exit via `env.eosio_exit(7)`
        let mut backend2 = InMemoryHostBackend::new(alice);
        backend2.action_data = b"X-early-exit".to_vec();
        let mut runtime2 = HostRuntime::new(backend2);
        let outcome2 = engine
            .execute(
                &prepared,
                &test_invocation("alice", "transfer"),
                &mut runtime2,
            )
            .expect("execute");
        assert_eq!(outcome2, ExecutionOutcome::Exited { code: 7 });
        assert_eq!(runtime2.backend().return_value, b"X-early-exit");
    }

    #[test]
    fn softfloat_approach_a_and_b_match_snan_and_trunc_traps() {
        // Contract stores two f64 results into memory via `set_action_return_value`:
        // - If action == "snan": computes f64.min(sNaN, 1.0) and f64.add(f64.mul(1.5, 2.5), 0.25)
        // - If action == "trap": executes f64.trunc_i32_s(-2147483648.5) which must trap!
        let snan_bits: u64 = 0x7FF0_0000_0000_002A;
        let one_bits: u64 = 1.0f64.to_bits();
        let expected_min = f64_min(F64Bits(snan_bits), F64Bits(one_bits)).0;
        let expected_arith = f64_add(
            f64_mul(F64Bits(1.5f64.to_bits()), F64Bits(2.5f64.to_bits())),
            F64Bits(0.25f64.to_bits()),
        )
        .0;

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0 set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1 apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(0),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let trap_action = Name::from_str("trap").unwrap().as_u64() as i64;
        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(trap_action));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::F64Const((-2147483649.0f64).into()));
        body.instruction(&Instruction::I32TruncF64S);
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        // mem[0..8] = f64.min(sNaN, 1.0)
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::F64Const(f64::from_bits(snan_bits).into()));
        body.instruction(&Instruction::F64Const(1.0f64.into()));
        body.instruction(&Instruction::F64Min);
        body.instruction(&Instruction::I64ReinterpretF64);
        body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        // mem[8..16] = f64.add(f64.mul(1.5, 2.5), 0.25)
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::F64Const(1.5f64.into()));
        body.instruction(&Instruction::F64Const(2.5f64.into()));
        body.instruction(&Instruction::F64Mul);
        body.instruction(&Instruction::F64Const(0.25f64.into()));
        body.instruction(&Instruction::F64Add);
        body.instruction(&Instruction::I64ReinterpretF64);
        body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);
        let wasm = m.finish();

        let engine = WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default())
            .expect("create engine");

        for placement in [
            SoftFloatPlacement::HostCalls,
            SoftFloatPlacement::InModulePureWasm,
        ] {
            let frontend = WasmFrontend::new(placement);
            let rewritten = validate_and_rewrite_all(&frontend, &wasm, ValidationMode::Setcode);
            let prepared = engine.prepare(&rewritten).expect("prepare");

            let alice = Name::from_str("alice").unwrap();
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let res = engine
                .execute(&prepared, &test_invocation("alice", "snan"), &mut rt)
                .expect("execute snan");
            assert_eq!(res, ExecutionOutcome::Completed, "placement={placement:?}");
            let out = &rt.backend().return_value;
            assert_eq!(out.len(), 16);
            let got_min = u64::from_le_bytes(out[0..8].try_into().unwrap());
            let got_arith = u64::from_le_bytes(out[8..16].try_into().unwrap());
            assert_eq!(
                got_min, expected_min,
                "unquieted sNaN min mismatch ({placement:?})"
            );
            assert_eq!(got_arith, expected_arith, "arith mismatch ({placement:?})");

            // Overflow float-to-int truncation traps deterministically in both modes
            let mut rt_trap = HostRuntime::new(InMemoryHostBackend::new(alice));
            let trap_res = engine
                .execute(&prepared, &test_invocation("alice", "trap"), &mut rt_trap)
                .expect("execute trap");
            match placement {
                SoftFloatPlacement::HostCalls => assert_eq!(
                    trap_res,
                    ExecutionOutcome::Trapped(TrapKind::InvalidFloatToIntConversion)
                ),
                // In-module pure-WASM `antelope-softfloat` traps via `unreachable` inside adapter
                SoftFloatPlacement::InModulePureWasm => assert!(matches!(
                    trap_res,
                    ExecutionOutcome::Trapped(
                        TrapKind::Unreachable | TrapKind::InvalidFloatToIntConversion
                    )
                )),
            }
        }
    }

    #[test]
    fn dynamic_max_call_depth_counts_wasm_and_host_but_not_softfloat() {
        // `apply` (frame 1) -> `recurse(n)` (n frames). At n == 0, executes `f64.add` (MUST NOT
        // count as a frame) AND calls `env.current_time()` (MUST count as +1 frame!).
        // Total frames at leaf = 1 (apply) + (n + 1) (recurse) + 1 (env.current_time) = n + 3.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [EncValType::I64]); // 0 env.current_time
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1 apply
        types.ty().function([EncValType::I32], [EncValType::F64]); // 2 recurse
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "current_time", wasm_encoder::EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1); // fn 1 = apply
        funcs.function(2); // fn 2 = recurse
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        m.section(&exports);

        let mut code = CodeSection::new();
        // apply(r, c, a): calls recurse(c as i32)
        let mut apply_fn = Function::new([]);
        apply_fn.instruction(&Instruction::LocalGet(1));
        apply_fn.instruction(&Instruction::I32WrapI64);
        apply_fn.instruction(&Instruction::Call(2));
        apply_fn.instruction(&Instruction::Drop);
        apply_fn.instruction(&Instruction::End);
        code.function(&apply_fn);

        // recurse(n): if n == 0 { call env.current_time(); return f64.add(1.0, 2.0) } else { recurse(n - 1) }
        let mut rec_fn = Function::new([]);
        rec_fn.instruction(&Instruction::LocalGet(0));
        rec_fn.instruction(&Instruction::I32Eqz);
        rec_fn.instruction(&Instruction::If(BlockType::Result(EncValType::F64)));
        rec_fn.instruction(&Instruction::Call(0));
        rec_fn.instruction(&Instruction::Drop);
        rec_fn.instruction(&Instruction::F64Const(1.0f64.into()));
        rec_fn.instruction(&Instruction::F64Const(2.0f64.into()));
        rec_fn.instruction(&Instruction::F64Add);
        rec_fn.instruction(&Instruction::Else);
        rec_fn.instruction(&Instruction::LocalGet(0));
        rec_fn.instruction(&Instruction::I32Const(1));
        rec_fn.instruction(&Instruction::I32Sub);
        rec_fn.instruction(&Instruction::Call(2));
        rec_fn.instruction(&Instruction::End);
        rec_fn.instruction(&Instruction::End);
        code.function(&rec_fn);
        m.section(&code);
        let wasm = m.finish();

        let engine = WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default())
            .expect("create engine");

        // Verify same prepared module obeys dynamic `max_call_depth` across BOTH Approach A & B!
        for placement in [
            SoftFloatPlacement::HostCalls,
            SoftFloatPlacement::InModulePureWasm,
        ] {
            let frontend = WasmFrontend::new(placement);
            let rewritten = validate_and_rewrite_all(&frontend, &wasm, ValidationMode::Setcode);
            let prepared = engine.prepare(&rewritten).expect("prepare");

            let alice = Name::from_str("alice").unwrap();
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));

            // n = 2 -> total depth = 2 + 3 = 5 (apply -> rec(2) -> rec(1) -> rec(0) -> current_time).
            let mut inv = test_invocation("alice", "depth");
            inv.code = Name::from_raw(2);

            // Dynamic limit 5: MUST SUCCEED (proving SoftFloat did NOT count as frame 6!)
            inv.max_call_depth = 5;
            assert_eq!(
                engine.execute(&prepared, &inv, &mut rt).unwrap(),
                ExecutionOutcome::Completed,
                "depth 5 must pass on {placement:?}"
            );

            // Dynamic limit 4 on the SAME prepared module: MUST TRAP with CallDepthExceeded { limit: 4 }
            inv.max_call_depth = 4;
            assert_eq!(
                engine.execute(&prepared, &inv, &mut rt).unwrap(),
                ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 4 }),
                "depth 4 must trap on {placement:?}"
            );
        }
    }

    #[test]
    fn fuel_slice_deadline_interrupts_infinite_loop() {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        body.instruction(&Instruction::Loop(BlockType::Empty));
        body.instruction(&Instruction::Br(0));
        body.instruction(&Instruction::End);
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        let cfg = WasmiEngineConfig {
            fuel_slice: FuelSliceContract {
                fuel_per_slice: 5_000,
                resumable_deadline_polling: true,
            },
            ..WasmiEngineConfig::default()
        };
        let engine = WasmiEngine::new(cfg, &WasmConfig::default()).expect("engine");
        let prepared = engine.prepare(&rewritten).expect("prepare");

        let alice = Name::from_str("alice").unwrap();
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
        let mut inv = test_invocation("alice", "spin");
        inv.deadline_us = 15_000; // 15 ms

        let start = Instant::now();
        let outcome = engine.execute(&prepared, &inv, &mut rt).expect("execute");
        let elapsed = start.elapsed();
        assert_eq!(
            outcome,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "infinite loop did not terminate promptly: {elapsed:?}"
        );
    }

    #[test]
    fn negative_memory_grow_shrinks_traps_shrunk_page_and_zeroes_on_regrow() {
        // Memory starts at 2 pages.
        // - Writes 0xDEAD_BEEF at offset 65536 (start of page 1).
        // - Shrinks via `memory.grow(-1)` (returns old size = 2; `memory.size` becomes 1).
        // - If action == "readshrunk": loads offset 65536 -> MUST trap `ShrunkPageAccess { page: 1 }`!
        // - If action == "regrow": calls `memory.grow(+1)` (returns 1), loads offset 65536 (MUST be 0!),
        //   and returns `[old_size, after_shrink_size, after_regrow_val]` via `set_action_return_value`.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0 set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1 apply
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(0),
        );
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 2,
            maximum: Some(4),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let read_shrunk_act = Name::from_str("readshrunk").unwrap().as_u64() as i64;
        let mut code = CodeSection::new();
        let mut body = Function::new([(2, EncValType::I32)]); // local 3 = old_sz, local 4 = shrunk_sz
        // Write 0xDEAD_BEEF to page 1 (offset 65536)
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0xDEAD_BEEFu32 as i32));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // Shrink by -1 page
        body.instruction(&Instruction::I32Const(-1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::LocalSet(3));
        body.instruction(&Instruction::MemorySize(0));
        body.instruction(&Instruction::LocalSet(4));

        // Branch on action == "readshrunk"
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(read_shrunk_act));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        // Regrow by +1 page and read offset 65536 (must be zeroed!)
        body.instruction(&Instruction::I32Const(1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);

        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(4));
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(12));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        assert!(rewritten.may_shrink_memory);

        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let prepared = engine.prepare(&rewritten).expect("prepare");
        assert!(prepared.may_shrink_memory());

        let alice = Name::from_str("alice").unwrap();
        let mut rt_trap = HostRuntime::new(InMemoryHostBackend::new(alice));
        let trap_out = engine
            .execute(
                &prepared,
                &test_invocation("alice", "readshrunk"),
                &mut rt_trap,
            )
            .expect("execute readshrunk");
        assert_eq!(
            trap_out,
            ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
        );

        let mut rt_ok = HostRuntime::new(InMemoryHostBackend::new(alice));
        let ok_out = engine
            .execute(&prepared, &test_invocation("alice", "regrow"), &mut rt_ok)
            .expect("execute regrow");
        assert_eq!(ok_out, ExecutionOutcome::Completed);
        let ret = &rt_ok.backend().return_value;
        assert_eq!(ret.len(), 12);
        let old_sz = i32::from_le_bytes(ret[0..4].try_into().unwrap());
        let shrunk_sz = i32::from_le_bytes(ret[4..8].try_into().unwrap());
        let regrown_word = u32::from_le_bytes(ret[8..12].try_into().unwrap());
        assert_eq!(old_sz, 2);
        assert_eq!(shrunk_sz, 1);
        assert_eq!(regrown_word, 0, "re-grown page must be zeroed");
    }

    fn extract_contracts_from_v8_snapshot(
        path: &Path,
        max_contracts: usize,
    ) -> Vec<(Checksum256, Vec<u8>)> {
        let mut reader =
            SnapshotFrameReader::open(SnapshotSource::Path(path), false).expect("open v8 snapshot");
        let mut out = BTreeMap::new();

        while let Some(frame) = reader.next_section().expect("next section") {
            let mut stream = reader.section_stream(&frame);
            if frame.kind == Some(SnapshotSection::Code) {
                for _ in 0..frame.rows {
                    let mut hash_bytes = [0u8; 32];
                    stream.read_exact(&mut hash_bytes, "code_hash").unwrap();

                    let mut code_len = 0u32;
                    let mut shift = 0u32;
                    loop {
                        let mut b = [0u8; 1];
                        stream.read_exact(&mut b, "code len").unwrap();
                        code_len |= u32::from(b[0] & 0x7F) << shift;
                        if (b[0] & 0x80) == 0 {
                            break;
                        }
                        shift += 7;
                    }
                    let mut wasm = vec![0u8; code_len as usize];
                    stream.read_exact(&mut wasm, "code bytes").unwrap();

                    let mut tail = [0u8; 14];
                    stream.read_exact(&mut tail, "code tail").unwrap();
                    if tail[12] == 0 && tail[13] == 0 && !wasm.is_empty() {
                        out.entry(Checksum256(hash_bytes)).or_insert(wasm);
                    }
                }
                break;
            }
            let mut scratch = [0u8; 8192];
            while stream.remaining() > 0 {
                let chunk =
                    usize::try_from(stream.remaining().min(scratch.len() as u64)).unwrap_or(0);
                stream.read_exact(&mut scratch[..chunk], "skip").unwrap();
            }
        }
        // Sort largest-first so the heaviest contracts (e.g., `eosio` system contract ~443 KiB)
        // are always exercised.
        let mut list: Vec<_> = out.into_iter().collect();
        list.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
        list.truncate(max_contracts);
        list
    }

    #[test]
    fn real_snapshot_contracts_prepare_and_instantiate_with_zero_missing_imports() {
        let snap_path = std::env::var_os("ANTELOPE_TEST_SNAPSHOT")
            .map(PathBuf::from)
            .or_else(|| {
                let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()?
                    .parent()?
                    .parent()?
                    .join("data/snapshots");
                std::fs::read_dir(dir).ok()?.find_map(|entry| {
                    let p = entry.ok()?.path();
                    let name = p.file_name()?.to_str()?;
                    if name.contains("telos-testnet")
                        && (name.ends_with(".bin.zst") || name.ends_with(".bin"))
                    {
                        Some(p)
                    } else {
                        None
                    }
                })
            });
        let Some(snap_path) = snap_path.filter(|p| p.exists()) else {
            return;
        };

        let contracts = extract_contracts_from_v8_snapshot(&snap_path, 24);
        assert!(!contracts.is_empty(), "snapshot contained zero contracts");

        let frontend = WasmFrontend::for_wasmi();
        let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
        let cfg = WasmConfig::SPRING_DEFAULT;
        let engine = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("engine");
        let alice = Name::from_str("alice").unwrap();

        for (code_hash, wasm) in &contracts {
            let rewritten = frontend
                .validate_and_rewrite(*code_hash, wasm, ValidationMode::Apply, &cfg, &wl)
                .unwrap_or_else(|e| {
                    panic!(
                        "real contract {} ({} B) failed frontend: {e}",
                        hex::encode(code_hash.as_bytes()),
                        wasm.len()
                    )
                });
            let prepared = engine.prepare(&rewritten).unwrap_or_else(|e| {
                panic!(
                    "real contract {} failed wasmi prepare: {e}",
                    hex::encode(code_hash.as_bytes())
                )
            });
            assert_eq!(prepared.engine_id(), WASMI_ENGINE_ID);

            // Instantiate and invoke `apply` with a benign no-op action name to prove
            // every `env.*` and `eosio_injection.*` import links cleanly with 0 missing symbols!
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let outcome = engine
                .execute(&prepared, &test_invocation("alice", "noopact"), &mut rt)
                .unwrap_or_else(|e| {
                    panic!(
                        "real contract {} failed instantiation/linking: {e}",
                        hex::encode(code_hash.as_bytes())
                    )
                });
            assert!(
                matches!(
                    outcome,
                    ExecutionOutcome::Completed
                        | ExecutionOutcome::Exited { .. }
                        | ExecutionOutcome::Trapped(_)
                ),
                "unexpected outcome: {outcome:?}"
            );
        }
    }
}
