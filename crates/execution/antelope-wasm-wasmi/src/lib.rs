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

use std::fmt;
use std::sync::{Arc, Mutex};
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
use wasmi::errors::{ErrorKind, InstantiationError};
use wasmi::{
    Caller, CompilationMode, Config, Engine, Error as WasmiError, Extern, ExternType, F32, F64,
    FuncType, Global, Instance, Linker, Memory, Module, Store, TrapCode, TypedFunc,
    TypedResumableCall, Val, ValType,
};

use crate::softfloat_host::{InjectedHostState, register_injected_import};

const WASM_PAGE_BYTES: usize = 65_536;
const SETUP_FUEL_BUDGET: u64 = 1_000_000;
const MAX_CACHED_INSTANCES_PER_MODULE: usize = 4;
const MAX_INLINE_HOST_ARGS: usize = 16;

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
    /// Reuse instantiated `wasmi::Store` + `Instance` + linear memory handles across repeated
    /// `apply()` calls to the same [`WasmiPreparedModule`] with full clean-slate reset
    /// (zeroed linear memory + re-applied active data segments + reset of all mutable globals +
    /// discard-on-memory-grow). Defaults to `true`.
    pub reuse_instances: bool,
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
            reuse_instances: true,
        }
    }
}

#[derive(Clone, Debug)]
enum PreparedImport {
    Env { name: String, func_ty: FuncType },
    Injected { name: String },
}

#[derive(Clone, Debug)]
struct EnvImportMeta {
    name: String,
    func_ty: FuncType,
    result_type: Option<ValType>,
}

#[derive(Clone, Debug)]
struct PreparedDataSegment {
    offset: usize,
    bytes: Box<[u8]>,
}

enum HostCallArgs {
    Inline {
        buf: [u64; MAX_INLINE_HOST_ARGS],
        len: u8,
    },
    Heap(Vec<u64>),
}

impl HostCallArgs {
    fn from_vals(params: &[Val]) -> Result<Self, WasmiError> {
        if params.len() <= MAX_INLINE_HOST_ARGS {
            let mut buf = [0u64; MAX_INLINE_HOST_ARGS];
            for (i, val) in params.iter().enumerate() {
                buf[i] = val_to_u64(val)?;
            }
            Ok(Self::Inline {
                buf,
                len: params.len() as u8,
            })
        } else {
            let mut v = Vec::with_capacity(params.len());
            for val in params {
                v.push(val_to_u64(val)?);
            }
            Ok(Self::Heap(v))
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline { buf, len } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

struct PendingHostCall {
    env_import_idx: usize,
    args: HostCallArgs,
}

struct CachedStoreState {
    max_pages: u32,
    declared_max_pages: Option<u32>,
    max_call_depth: u32,
    count_env_host_calls: bool,
    logical_pages: u32,
    internal_exports: Arc<InternalExportNames>,
    cached_memory: Option<Memory>,
    cached_depth_cur: Option<Global>,
    cached_mem_bytes: Option<Global>,
    recorded_trap: Option<TrapKind>,
    pending_host_call: Option<PendingHostCall>,
}

impl InjectedHostState for CachedStoreState {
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

    fn cached_mem_bytes_global(&self) -> Option<Global> {
        self.cached_mem_bytes
    }

    fn set_cached_mem_bytes_global(&mut self, glob: Global) {
        self.cached_mem_bytes = Some(glob);
    }

    fn memory_export_name(&self) -> Option<&str> {
        self.internal_exports.memory.as_deref()
    }

    fn mem_bytes_global_name(&self) -> Option<&str> {
        self.internal_exports.mem_bytes_global.as_deref()
    }
}

struct CachedInstance {
    store: Store<CachedStoreState>,
    memory: Option<Memory>,
    apply_fn: TypedFunc<(i64, i64, i64), ()>,
    set_max_depth_fn: Option<TypedFunc<i32, ()>>,
    get_depth_fn: Option<TypedFunc<(), i32>>,
    get_shrunk_page_fn: Option<TypedFunc<(), i32>>,
    get_bad_sig_fn: Option<TypedFunc<(), i32>>,
    reset_globals_fn: Option<TypedFunc<(), ()>>,
    dirty: bool,
}

impl CachedInstance {
    #[inline]
    fn is_reusable(&self, declared_initial_pages: Option<u32>) -> bool {
        if let Some(mem) = self.memory {
            let init_pages = declared_initial_pages.unwrap_or(0);
            if (mem.size(&self.store) as u32) != init_pages {
                return false;
            }
        }
        true
    }
}

struct PooledInstance(Box<CachedInstance>);

/// Prepared, eagerly compiled `wasmi` module handle held by [`WasmiEngine`].
///
/// Cheap to clone (`Arc`-backed) and reusable across repeated `apply()` invocations
/// with different dynamic `max_pages` and `max_call_depth` parameters. Clones share the
/// same thread-safe reusable `wasmi::Store` instance pool so cached modules automatically
/// benefit from clean-slate instance reuse without redundant re-instantiation.
#[derive(Clone)]
pub struct WasmiPreparedModule {
    code_hash: Checksum256,
    profile: ProfileId,
    may_shrink_memory: bool,
    has_start: bool,
    softfloat_placement: SoftFloatPlacement,
    call_depth_policy: CallDepthPolicy,
    internal_exports: Arc<InternalExportNames>,
    module: Arc<Module>,
    declared_initial_pages: Option<u32>,
    declared_max_pages: Option<u32>,
    initial_data: Arc<Vec<PreparedDataSegment>>,
    imports: Arc<Vec<PreparedImport>>,
    env_imports: Arc<Vec<EnvImportMeta>>,
    injected_imports: Arc<Vec<String>>,
    instance_pool: Arc<Mutex<Vec<PooledInstance>>>,
}

impl fmt::Debug for WasmiPreparedModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmiPreparedModule")
            .field("code_hash", &self.code_hash)
            .field("profile", &self.profile)
            .field("may_shrink_memory", &self.may_shrink_memory)
            .field("has_start", &self.has_start)
            .field("softfloat_placement", &self.softfloat_placement)
            .field("call_depth_policy", &self.call_depth_policy)
            .field("declared_initial_pages", &self.declared_initial_pages)
            .field("declared_max_pages", &self.declared_max_pages)
            .field("cached_instances", &self.cached_instance_count())
            .finish()
    }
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

    /// Returns `true` if this module declares a WebAssembly `start` function.
    #[must_use]
    pub const fn has_start(&self) -> bool {
        self.has_start
    }

    /// Returns the number of currently pooled reusable `wasmi::Store` instances for this module.
    #[must_use]
    pub fn cached_instance_count(&self) -> usize {
        self.instance_pool.lock().map_or(0, |pool| pool.len())
    }

    fn take_cached_instance(&self) -> Option<Box<CachedInstance>> {
        self.instance_pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop().map(|p| p.0))
    }

    fn return_cached_instance(&self, inst: Box<CachedInstance>) {
        if let Ok(mut pool) = self.instance_pool.lock()
            && pool.len() < MAX_CACHED_INSTANCES_PER_MODULE
        {
            pool.push(PooledInstance(inst));
        }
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
    start_time: Instant,
    deadline: Duration,
    max_pages: u32,
    declared_max_pages: Option<u32>,
    max_call_depth: u32,
    count_env_host_calls: bool,
    logical_pages: u32,
    internal_exports: Arc<InternalExportNames>,
    cached_memory: Option<Memory>,
    cached_mem_bytes: Option<Global>,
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

    fn cached_mem_bytes_global(&self) -> Option<Global> {
        self.cached_mem_bytes
    }

    fn set_cached_mem_bytes_global(&mut self, glob: Global) {
        self.cached_mem_bytes = Some(glob);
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

        let max_frames = config.max_stack_frames as usize + 64;
        // Worst-case legal Antelope frame has `max_func_local_bytes / 4` `i32` locals plus up to
        // `999` direct parameters, each occupying an 8-byte register/value slot in `wasmi 2.0.5`,
        // plus operand stack headroom. Sizing `max_stack_height` dynamically avoids spurious
        // `StackOverflow` traps before Antelope's consensus Q7 `max_call_depth` boundary (both
        // default 251 and Vaulta 1,024, including 999-param and 2,048-param recursion — PRR-011).
        let per_frame_bytes = (wasm_cfg.max_func_local_bytes as usize)
            .saturating_mul(2)
            .saturating_add(999 * 8)
            .saturating_add(4_096);
        let max_stack_bytes = max_frames.saturating_mul(per_frame_bytes).max(1_000_000);

        let mut cfg = Config::default();
        cfg.compilation_mode(CompilationMode::Eager);
        cfg.consume_fuel(true);
        cfg.set_max_recursion_depth(max_frames);
        cfg.set_max_stack_height(max_stack_bytes);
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
        let mut env_imports = Vec::new();
        let mut injected_imports = Vec::new();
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
                "env" => {
                    let name = import.name().to_owned();
                    let result_type = func_ty.results().first().copied();
                    env_imports.push(EnvImportMeta {
                        name: name.clone(),
                        func_ty: func_ty.clone(),
                        result_type,
                    });
                    imports.push(PreparedImport::Env {
                        name,
                        func_ty: func_ty.clone(),
                    });
                }
                INJECTED_MODULE_NAME => {
                    let name = import.name().to_owned();
                    injected_imports.push(name.clone());
                    imports.push(PreparedImport::Injected { name });
                }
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

        let initial_data: Vec<PreparedDataSegment> = module
            .initial_data_segments
            .iter()
            .filter(|seg| !seg.bytes.is_empty())
            .map(|seg| PreparedDataSegment {
                offset: seg.offset as usize,
                bytes: seg.bytes.clone().into_boxed_slice(),
            })
            .collect();

        Ok(WasmiPreparedModule {
            code_hash: module.code_hash,
            profile: module.profile,
            may_shrink_memory: module.may_shrink_memory,
            has_start: module.has_start,
            softfloat_placement: module.softfloat_placement,
            call_depth_policy: module.call_depth_policy,
            internal_exports: Arc::new(module.internal_exports.clone()),
            module: Arc::new(compiled),
            declared_initial_pages,
            declared_max_pages,
            initial_data: Arc::new(initial_data),
            imports: Arc::new(imports),
            env_imports: Arc::new(env_imports),
            injected_imports: Arc::new(injected_imports),
            instance_pool: Arc::new(Mutex::new(Vec::new())),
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

        if self.config.reuse_instances && !module.has_start {
            self.execute_reusable(module, invocation, host)
        } else {
            self.execute_fresh(module, invocation, host)
        }
    }
}

enum InstantiateCachedOutcome {
    Ready(Box<CachedInstance>),
    Trapped(ExecutionOutcome),
}

impl WasmiEngine {
    fn instantiate_cached(
        &self,
        module: &WasmiPreparedModule,
        invocation: &ApplyInvocation,
    ) -> Result<InstantiateCachedOutcome, EngineError> {
        let state = CachedStoreState {
            max_pages: invocation.max_pages,
            declared_max_pages: module.declared_max_pages,
            max_call_depth: invocation.max_call_depth,
            count_env_host_calls: module.call_depth_policy.count_env_host_calls,
            logical_pages: module.declared_initial_pages.unwrap_or(0),
            internal_exports: Arc::clone(&module.internal_exports),
            cached_memory: None,
            cached_depth_cur: None,
            cached_mem_bytes: None,
            recorded_trap: None,
            pending_host_call: None,
        };

        let mut store = Store::new(&self.engine, state);
        let mut linker: Linker<CachedStoreState> = Linker::new(&self.engine);

        for (env_idx, env_meta) in module.env_imports.iter().enumerate() {
            register_cached_env_import(&mut linker, env_idx, &env_meta.name, &env_meta.func_ty)?;
        }
        for name in module.injected_imports.iter() {
            register_injected_import(&mut linker, name)?;
        }

        store
            .set_fuel(self.config.fuel_slice.fuel_per_slice)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to set initial fuel: {err}"),
            })?;

        let instance = match linker.instantiate_and_start(&mut store, &module.module) {
            Ok(inst) => inst,
            Err(err) => {
                if let Some(trap) = store.data_mut().recorded_trap.take() {
                    return Ok(InstantiateCachedOutcome::Trapped(
                        ExecutionOutcome::Trapped(trap),
                    ));
                }
                if let Some(code) = err.as_trap_code() {
                    return Ok(InstantiateCachedOutcome::Trapped(
                        ExecutionOutcome::Trapped(map_trap_code(code, invocation.max_call_depth)),
                    ));
                }
                if let Some(trap) = map_instantiation_error(&err) {
                    return Ok(InstantiateCachedOutcome::Trapped(
                        ExecutionOutcome::Trapped(trap),
                    ));
                }
                return Err(EngineError::InstantiationFailed {
                    reason: format!("wasmi instantiation failed: {err}"),
                });
            }
        };

        let memory = module
            .internal_exports
            .memory
            .as_deref()
            .and_then(|name| instance.get_memory(&store, name));
        let depth_cur_global = module
            .internal_exports
            .depth_cur_global
            .as_deref()
            .and_then(|name| instance.get_global(&store, name));
        let mem_bytes_global = module
            .internal_exports
            .mem_bytes_global
            .as_deref()
            .and_then(|name| instance.get_global(&store, name));

        {
            let data = store.data_mut();
            data.cached_memory = memory;
            data.cached_depth_cur = depth_cur_global;
            data.cached_mem_bytes = mem_bytes_global;
        }

        let apply_fn = instance
            .get_typed_func::<(i64, i64, i64), ()>(&store, "apply")
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("missing or ill-typed `apply(i64, i64, i64) -> ()`: {err}"),
            })?;
        let set_max_depth_fn = module
            .internal_exports
            .set_max_depth
            .as_deref()
            .and_then(|name| instance.get_typed_func::<i32, ()>(&store, name).ok());
        let get_depth_fn = module
            .internal_exports
            .get_depth
            .as_deref()
            .and_then(|name| instance.get_typed_func::<(), i32>(&store, name).ok());
        let get_shrunk_page_fn = module
            .internal_exports
            .get_shrunk_page
            .as_deref()
            .and_then(|name| instance.get_typed_func::<(), i32>(&store, name).ok());
        let get_bad_sig_fn = module
            .internal_exports
            .get_bad_sig
            .as_deref()
            .and_then(|name| instance.get_typed_func::<(), i32>(&store, name).ok());
        let reset_globals_fn = module
            .internal_exports
            .reset_globals
            .as_deref()
            .and_then(|name| instance.get_typed_func::<(), ()>(&store, name).ok());

        Ok(InstantiateCachedOutcome::Ready(Box::new(CachedInstance {
            store,
            memory,
            apply_fn,
            set_max_depth_fn,
            get_depth_fn,
            get_shrunk_page_fn,
            get_bad_sig_fn,
            reset_globals_fn,
            dirty: false,
        })))
    }

    fn execute_reusable(
        &self,
        module: &WasmiPreparedModule,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let mut inst = match module.take_cached_instance() {
            Some(cached) => cached,
            None => match self.instantiate_cached(module, invocation)? {
                InstantiateCachedOutcome::Ready(fresh) => fresh,
                InstantiateCachedOutcome::Trapped(outcome) => return Ok(outcome),
            },
        };

        let result = self.execute_on_cached(&mut inst, module, invocation, host);

        if result.is_ok() && inst.is_reusable(module.declared_initial_pages) {
            module.return_cached_instance(inst);
        }

        result
    }

    fn execute_on_cached(
        &self,
        inst: &mut CachedInstance,
        module: &WasmiPreparedModule,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let start_time = Instant::now();
        let deadline = Duration::from_micros(invocation.deadline_us);
        let init_pages = module.declared_initial_pages.unwrap_or(0);

        {
            let state = inst.store.data_mut();
            state.max_pages = invocation.max_pages;
            state.max_call_depth = invocation.max_call_depth;
            state.logical_pages = init_pages;
            state.recorded_trap = None;
            state.pending_host_call = None;
        }

        if inst.dirty {
            // 1. Restore pristine linear memory: zero all initial pages and replay active
            //    data segments in original WebAssembly instantiation order.
            if let Some(mem) = inst.memory {
                let data = mem.data_mut(&mut inst.store);
                data.fill(0);
                for seg in module.initial_data.iter() {
                    if let Some(end) = seg.offset.checked_add(seg.bytes.len())
                        && end <= data.len()
                    {
                        data[seg.offset..end].copy_from_slice(&seg.bytes);
                    }
                }
            }

            // 2. Restore ALL mutable globals (contract mutable globals, Fork #10 spilled
            //    parameter globals, Q7 call-depth globals, and memory-shrink globals).
            if let Some(reset_fn) = inst.reset_globals_fn {
                inst.store.set_fuel(SETUP_FUEL_BUDGET).map_err(|err| {
                    EngineError::InstantiationFailed {
                        reason: format!("failed to set global-reset fuel: {err}"),
                    }
                })?;
                reset_fn.call(&mut inst.store, ()).map_err(|err| {
                    EngineError::InstantiationFailed {
                        reason: format!("failed to reset mutable globals: {err}"),
                    }
                })?;
            }
        }

        // Mark dirty BEFORE entering contract bytecode so even an early trap triggers full
        // clean-slate reset on the next action.
        inst.dirty = true;

        // 3. Apply dynamic `max_call_depth` per invocation (Q7) without leaking setup fuel.
        if let Some(set_depth_fn) = inst.set_max_depth_fn {
            inst.store.set_fuel(SETUP_FUEL_BUDGET).map_err(|err| {
                EngineError::InstantiationFailed {
                    reason: format!("failed to set setup fuel: {err}"),
                }
            })?;
            set_depth_fn
                .call(&mut inst.store, invocation.max_call_depth as i32)
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to initialize dynamic max_call_depth: {err}"),
                })?;
        }

        inst.store
            .set_fuel(self.config.fuel_slice.fuel_per_slice)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to grant execution fuel slice: {err}"),
            })?;

        let params = (
            invocation.receiver.as_u64() as i64,
            invocation.code.as_u64() as i64,
            invocation.action.as_u64() as i64,
        );

        let mut call_result = inst.apply_fn.call_resumable(&mut inst.store, params);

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
                    if let Err(trap) = host.check_deadline() {
                        return Ok(ExecutionOutcome::Trapped(trap));
                    }
                    inst.store
                        .set_fuel(self.config.fuel_slice.fuel_per_slice)
                        .map_err(|err| EngineError::InstantiationFailed {
                            reason: format!("failed to refill fuel slice: {err}"),
                        })?;
                    call_result = handle.resume(&mut inst.store);
                }
                Ok(TypedResumableCall::HostTrap(handle)) => {
                    let pending = inst.store.data_mut().pending_host_call.take();
                    if let Some(pending) = pending {
                        // PRR-013: Poll wall-clock deadline before AND after every host call so
                        // tight host-call loops (`blake2_f`, `sha256`, DB scans) cannot bypass the
                        // transaction deadline inside a single 100k-fuel WASM slice.
                        if start_time.elapsed() >= deadline {
                            drop(handle);
                            return Ok(ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
                        }
                        if let Err(trap) = host.check_deadline() {
                            drop(handle);
                            return Ok(ExecutionOutcome::Trapped(trap));
                        }

                        let env_meta = &module.env_imports[pending.env_import_idx];
                        let host_outcome = if let Some(mem) = inst.memory {
                            let logical_pages = inst.store.data().logical_pages;
                            let mem_bytes = mem.data_mut(&mut inst.store);
                            let logical_len = (logical_pages as usize)
                                .saturating_mul(WASM_PAGE_BYTES)
                                .min(mem_bytes.len());
                            host.call_host_with_memory(
                                &env_meta.name,
                                pending.args.as_slice(),
                                Some(&mut mem_bytes[..logical_len]),
                            )
                        } else {
                            host.call_host_with_memory(
                                &env_meta.name,
                                pending.args.as_slice(),
                                None,
                            )
                        };

                        match host_outcome {
                            Ok(ret) => {
                                if start_time.elapsed() >= deadline {
                                    drop(handle);
                                    return Ok(ExecutionOutcome::Trapped(
                                        TrapKind::DeadlineExceeded,
                                    ));
                                }
                                if let Err(trap) = host.check_deadline() {
                                    drop(handle);
                                    return Ok(ExecutionOutcome::Trapped(trap));
                                }
                                if let Some(res_ty) = env_meta.result_type {
                                    let val =
                                        u64_to_val(ret.unwrap_or(0), res_ty).map_err(|err| {
                                            EngineError::InstantiationFailed {
                                                reason: format!(
                                                    "invalid host return value for `env.{}`: {err}",
                                                    env_meta.name
                                                ),
                                            }
                                        })?;
                                    call_result = handle.resume(&mut inst.store, &[val]);
                                } else {
                                    call_result = handle.resume(&mut inst.store, &[]);
                                }
                            }
                            Err(trap) => {
                                drop(handle);
                                if let Some(code) = host.exit_code() {
                                    return Ok(ExecutionOutcome::Exited { code });
                                }
                                return Ok(ExecutionOutcome::Trapped(trap));
                            }
                        }
                    } else {
                        let host_err = handle.host_error().as_trap_code();
                        drop(handle);
                        return Ok(classify_cached_trap(
                            inst,
                            None,
                            host_err,
                            invocation,
                            module.may_shrink_memory,
                            host,
                        ));
                    }
                }
                Err(err) => {
                    return Ok(classify_cached_trap(
                        inst,
                        Some(&err),
                        None,
                        invocation,
                        module.may_shrink_memory,
                        host,
                    ));
                }
            }
        }
    }

    fn execute_fresh(
        &self,
        module: &WasmiPreparedModule,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let start_time = Instant::now();
        let deadline = Duration::from_micros(invocation.deadline_us);

        let state = StoreState {
            host,
            start_time,
            deadline,
            max_pages: invocation.max_pages,
            declared_max_pages: module.declared_max_pages,
            max_call_depth: invocation.max_call_depth,
            count_env_host_calls: module.call_depth_policy.count_env_host_calls,
            logical_pages: module.declared_initial_pages.unwrap_or(0),
            internal_exports: Arc::clone(&module.internal_exports),
            cached_memory: None,
            cached_mem_bytes: None,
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

        // Instantiate memory, tables, globals, active element segments, and active data segments.
        // Rewritten modules strip `section 8` and expose `internal_exports.start` so we set
        // dynamic `max_call_depth` first and execute `start` under the resumable fuel/deadline loop
        // below (PRR-033). Raw unrewritten modules with a native `start` section still get a slice.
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

        // Apply dynamic `max_call_depth` per invocation (Q7) BEFORE executing `start` (PRR-033).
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

        // PRR-033: Execute rewritten `start` export through the exact same deadline-polled
        // resumable fuel loop as `apply`, sharing the invocation's single `start_time`/`deadline`.
        if let Some(start_name) = module.internal_exports.start.as_deref() {
            let start_fn = instance
                .get_typed_func::<(), ()>(&store, start_name)
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("missing or ill-typed internal start `{start_name}`: {err}"),
                })?;
            let start_outcome = self.run_fresh_resumable_call(
                &mut store,
                &instance,
                memory,
                start_fn,
                (),
                start_time,
                deadline,
                invocation,
                module.may_shrink_memory,
            )?;
            if !matches!(start_outcome, ExecutionOutcome::Completed) {
                return Ok(start_outcome);
            }
        }

        let apply_fn = instance
            .get_typed_func::<(i64, i64, i64), ()>(&store, "apply")
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("missing or ill-typed `apply(i64, i64, i64) -> ()`: {err}"),
            })?;

        let params = (
            invocation.receiver.as_u64() as i64,
            invocation.code.as_u64() as i64,
            invocation.action.as_u64() as i64,
        );

        self.run_fresh_resumable_call(
            &mut store,
            &instance,
            memory,
            apply_fn,
            params,
            start_time,
            deadline,
            invocation,
            module.may_shrink_memory,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_fresh_resumable_call<P: wasmi::WasmParams>(
        &self,
        store: &mut Store<StoreState<'_>>,
        instance: &Instance,
        memory: Option<Memory>,
        func: TypedFunc<P, ()>,
        params: P,
        start_time: Instant,
        deadline: Duration,
        invocation: &ApplyInvocation,
        may_shrink_memory: bool,
    ) -> Result<ExecutionOutcome, EngineError> {
        if start_time.elapsed() >= deadline {
            return Ok(ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
        }
        if let Err(trap) = store.data().host.check_deadline() {
            return Ok(ExecutionOutcome::Trapped(trap));
        }

        store
            .set_fuel(self.config.fuel_slice.fuel_per_slice)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to grant execution fuel slice: {err}"),
            })?;

        let mut call_result = func.call_resumable(&mut *store, params);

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
                    call_result = handle.resume(&mut *store);
                }
                Ok(TypedResumableCall::HostTrap(_)) => {
                    return Ok(classify_execution_trap(
                        store,
                        instance,
                        memory,
                        None,
                        invocation,
                        may_shrink_memory,
                    ));
                }
                Err(err) => {
                    return Ok(classify_execution_trap(
                        store,
                        instance,
                        memory,
                        Some(&err),
                        invocation,
                        may_shrink_memory,
                    ));
                }
            }
        }
    }
}

fn register_cached_env_import(
    linker: &mut Linker<CachedStoreState>,
    env_import_idx: usize,
    name: &str,
    func_ty: &FuncType,
) -> Result<(), EngineError> {
    linker
        .func_new(
            "env",
            name,
            func_ty.clone(),
            move |mut caller: Caller<'_, CachedStoreState>,
                  params: &[Val],
                  _results: &mut [Val]|
                  -> Result<(), WasmiError> {
                // Q7 call-depth check for `env.*` host calls (catches both direct calls and
                // `call_indirect` targeting an `env.*` import without double-counting).
                if caller.data().count_env_host_calls {
                    let cur_depth = caller
                        .data()
                        .cached_depth_cur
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

                let args = HostCallArgs::from_vals(params)?;
                caller.data_mut().pending_host_call = Some(PendingHostCall {
                    env_import_idx,
                    args,
                });
                // Static zero-allocation TrapCode pauses `call_resumable` into
                // `TypedResumableCall::HostTrap` so `execute_on_cached` dispatches
                // directly against `&mut dyn HostContext` and resumes in place.
                Err(WasmiError::from(TrapCode::UnreachableCodeReached))
            },
        )
        .map_err(|err| EngineError::InstantiationFailed {
            reason: format!("failed to link `env.{name}`: {err}"),
        })?;
    Ok(())
}

fn classify_cached_trap(
    inst: &mut CachedInstance,
    err: Option<&WasmiError>,
    host_trap_code: Option<TrapCode>,
    invocation: &ApplyInvocation,
    may_shrink_memory: bool,
    host: &dyn HostContext,
) -> ExecutionOutcome {
    // 1. Clean early exit via `env.eosio_exit(code)` takes highest precedence.
    if let Some(code) = host.exit_code() {
        return ExecutionOutcome::Exited { code };
    }

    // 2. Structured trap captured by a host callback, Q7 depth guard, or SoftFloat trunc helper.
    if let Some(trap) = inst.store.data_mut().recorded_trap.take() {
        return ExecutionOutcome::Trapped(trap);
    }

    // 3. Q7 instrumented call-depth overflow (`$depth_cur > max_call_depth`).
    if let Some(get_depth) = inst.get_depth_fn {
        let _ = inst.store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(depth) = get_depth.call(&mut inst.store, ())
            && (depth as u32) > invocation.max_call_depth
        {
            return ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded {
                limit: invocation.max_call_depth,
            });
        }
    }

    // 4. Shrunk-page vs never-allocated logical bounds trap from `memory.grow` rewriting.
    if may_shrink_memory && let Some(get_page) = inst.get_shrunk_page_fn {
        let _ = inst.store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(page_i32) = get_page.call(&mut inst.store, ())
            && page_i32 >= 0
        {
            let page = page_i32 as u32;
            let logical_pages = inst.store.data().logical_pages;
            let backing_pages = inst
                .memory
                .map_or(logical_pages, |m| m.size(&inst.store) as u32);
            if page >= logical_pages && page < backing_pages {
                return ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page });
            }
            return ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(page) * (WASM_PAGE_BYTES as u64),
                len: 1,
            });
        }
    }

    // 4b. High-arity `call_indirect` pre-spilling signature mismatch (Audit #08 Fork #2).
    if let Some(get_bad_sig) = inst.get_bad_sig_fn {
        let _ = inst.store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(flag) = get_bad_sig.call(&mut inst.store, ())
            && flag != 0
        {
            return ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch);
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
    if let Some(code) = host_trap_code {
        return ExecutionOutcome::Trapped(map_trap_code(code, invocation.max_call_depth));
    }

    ExecutionOutcome::Trapped(TrapKind::Other {
        detail: "host trap without recorded reason".to_owned(),
    })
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

                // PRR-013: Poll wall-clock deadline before AND after every host call on the fresh
                // path as well (covers both `start` functions and `reuse_instances == false`).
                if caller.data().start_time.elapsed() >= caller.data().deadline {
                    caller.data_mut().record_trap(TrapKind::DeadlineExceeded);
                    return Err(WasmiError::from(TrapCode::UnreachableCodeReached));
                }
                if let Err(trap) = caller.data().host.check_deadline() {
                    caller.data_mut().record_trap(trap);
                    return Err(WasmiError::from(TrapCode::UnreachableCodeReached));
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
                        if caller.data().start_time.elapsed() >= caller.data().deadline {
                            caller.data_mut().record_trap(TrapKind::DeadlineExceeded);
                            return Err(WasmiError::from(TrapCode::UnreachableCodeReached));
                        }
                        if let Err(trap) = caller.data().host.check_deadline() {
                            caller.data_mut().record_trap(trap);
                            return Err(WasmiError::from(TrapCode::UnreachableCodeReached));
                        }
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

fn map_instantiation_error(err: &WasmiError) -> Option<TrapKind> {
    match err.kind() {
        ErrorKind::Instantiation(InstantiationError::ElementSegmentDoesNotFit { .. }) => {
            Some(TrapKind::UndefinedTableElement)
        }
        _ => None,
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
    if let Some(code) = err.as_trap_code() {
        return Some(ExecutionOutcome::Trapped(map_trap_code(
            code,
            invocation.max_call_depth,
        )));
    }
    map_instantiation_error(err).map(ExecutionOutcome::Trapped)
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

    // 4b. High-arity `call_indirect` pre-spilling signature mismatch (Audit #08 Fork #2).
    let get_bad_sig_name = store.data().internal_exports.get_bad_sig.clone();
    if let Some(ref name) = get_bad_sig_name
        && let Ok(get_bad_sig) = instance.get_typed_func::<(), i32>(&*store, name)
    {
        let _ = store.set_fuel(SETUP_FUEL_BUDGET);
        if let Ok(flag) = get_bad_sig.call(&mut *store, ())
            && flag != 0
        {
            return ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch);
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
        BlockType, CodeSection, ConstExpr, DataSection, ElementSection, Elements, ExportKind,
        ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection,
        Instruction, MemArg, MemArgTarget, MemorySection, MemoryType, Module as EncModule, RefType,
        StartSection, TableSection, TableType, TypeSection, ValType as EncValType,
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

            // Instantiate and invoke `apply` twice on the same prepared module (first run
            // instantiates, second run exercises clean-slate Store/Instance reuse) and verify
            // identical outcome against a non-reusing engine!
            let mut rt1 = HostRuntime::new(InMemoryHostBackend::new(alice));
            let outcome1 = engine
                .execute(&prepared, &test_invocation("alice", "noopact"), &mut rt1)
                .unwrap_or_else(|e| {
                    panic!(
                        "real contract {} failed instantiation/linking: {e}",
                        hex::encode(code_hash.as_bytes())
                    )
                });
            let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(alice));
            let outcome2 = engine
                .execute(&prepared, &test_invocation("alice", "noopact"), &mut rt2)
                .unwrap_or_else(|e| {
                    panic!(
                        "real contract {} failed reused invocation: {e}",
                        hex::encode(code_hash.as_bytes())
                    )
                });
            assert_eq!(
                outcome1,
                outcome2,
                "real contract {} diverged between fresh and reused Store",
                hex::encode(code_hash.as_bytes())
            );
            assert!(
                matches!(
                    outcome1,
                    ExecutionOutcome::Completed
                        | ExecutionOutcome::Exited { .. }
                        | ExecutionOutcome::Trapped(_)
                ),
                "unexpected outcome: {outcome1:?}"
            );
        }
    }

    #[test]
    fn reused_store_isolates_linear_memory_active_data_and_mutable_globals() {
        // 2-page memory with active data segment at offset 32 (`b"PRISTINE_DATA_42"`)
        // and 4 unexported mutable globals (i32=111, i64=222, f32=3.5, f64=7.25).
        // Actions:
        // - "check": copies [mem[32..48], mem[1024..1028], mem[65536..65540], g0, g1, g2, g3]
        //   into mem[2048..2096] and emits via `set_action_return_value(2048, 48)`.
        // - "mutate": overwrites active data, heap, page 1, and all 4 globals, then completes.
        // - "trap": overwrites active data, heap, page 1, and all 4 globals, then `unreachable`.
        // - "exit": overwrites active data, heap, page 1, and all 4 globals, then `eosio_exit(9)`.
        let init_tag = b"PRISTINE_DATA_42";
        let mutate_act = Name::from_str("mutate").unwrap().as_u64() as i64;
        let trap_act = Name::from_str("trap").unwrap().as_u64() as i64;
        let exit_act = Name::from_str("exit").unwrap().as_u64() as i64;

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0 set_action_return_value
        types.ty().function([EncValType::I32], []); // 1 eosio_exit
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2 apply
        types.ty().function([], []); // 3 helper_dirty
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(0),
        );
        imports.import("env", "eosio_exit", wasm_encoder::EntityType::Function(1));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(2); // fn 2 = apply
        funcs.function(3); // fn 3 = helper_dirty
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

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: EncValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(111),
        );
        globals.global(
            GlobalType {
                val_type: EncValType::I64,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i64_const(222),
        );
        globals.global(
            GlobalType {
                val_type: EncValType::F32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::f32_const(3.5f32.into()),
        );
        globals.global(
            GlobalType {
                val_type: EncValType::F64,
                mutable: true,
                shared: false,
            },
            &ConstExpr::f64_const(7.25f64.into()),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 2);
        m.section(&exports);

        let mut code = CodeSection::new();
        // fn 2: apply
        let mut apply_fn = Function::new([]);
        // if action == mutate -> helper_dirty(); return;
        apply_fn.instruction(&Instruction::LocalGet(2));
        apply_fn.instruction(&Instruction::I64Const(mutate_act));
        apply_fn.instruction(&Instruction::I64Eq);
        apply_fn.instruction(&Instruction::If(BlockType::Empty));
        apply_fn.instruction(&Instruction::Call(3));
        apply_fn.instruction(&Instruction::Return);
        apply_fn.instruction(&Instruction::End);
        // if action == trap -> helper_dirty(); unreachable;
        apply_fn.instruction(&Instruction::LocalGet(2));
        apply_fn.instruction(&Instruction::I64Const(trap_act));
        apply_fn.instruction(&Instruction::I64Eq);
        apply_fn.instruction(&Instruction::If(BlockType::Empty));
        apply_fn.instruction(&Instruction::Call(3));
        apply_fn.instruction(&Instruction::Unreachable);
        apply_fn.instruction(&Instruction::End);
        // if action == exit -> helper_dirty(); eosio_exit(9);
        apply_fn.instruction(&Instruction::LocalGet(2));
        apply_fn.instruction(&Instruction::I64Const(exit_act));
        apply_fn.instruction(&Instruction::I64Eq);
        apply_fn.instruction(&Instruction::If(BlockType::Empty));
        apply_fn.instruction(&Instruction::Call(3));
        apply_fn.instruction(&Instruction::I32Const(9));
        apply_fn.instruction(&Instruction::Call(1));
        apply_fn.instruction(&Instruction::End);

        // "check": serialize observed memory & globals into mem[2048..2096]
        // 0..16: active data bytes at 32..48
        apply_fn.instruction(&Instruction::I32Const(2048));
        apply_fn.instruction(&Instruction::I32Const(32));
        apply_fn.instruction(&Instruction::I64Load(mem_arg(0, 3)));
        apply_fn.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        apply_fn.instruction(&Instruction::I32Const(2056));
        apply_fn.instruction(&Instruction::I32Const(40));
        apply_fn.instruction(&Instruction::I64Load(mem_arg(0, 3)));
        apply_fn.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        // 16..20: heap word at 1024
        apply_fn.instruction(&Instruction::I32Const(2064));
        apply_fn.instruction(&Instruction::I32Const(1024));
        apply_fn.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // 20..24: page-1 word at 65536
        apply_fn.instruction(&Instruction::I32Const(2068));
        apply_fn.instruction(&Instruction::I32Const(65_536));
        apply_fn.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // 24..28: global 0 (i32)
        apply_fn.instruction(&Instruction::I32Const(2072));
        apply_fn.instruction(&Instruction::GlobalGet(0));
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // 28..36: global 1 (i64)
        apply_fn.instruction(&Instruction::I32Const(2076));
        apply_fn.instruction(&Instruction::GlobalGet(1));
        apply_fn.instruction(&Instruction::I64Store(mem_arg(0, 2)));
        // 36..40: global 2 (f32 bits)
        apply_fn.instruction(&Instruction::I32Const(2084));
        apply_fn.instruction(&Instruction::GlobalGet(2));
        apply_fn.instruction(&Instruction::I32ReinterpretF32);
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // 40..48: global 3 (f64 bits)
        apply_fn.instruction(&Instruction::I32Const(2088));
        apply_fn.instruction(&Instruction::GlobalGet(3));
        apply_fn.instruction(&Instruction::I64ReinterpretF64);
        apply_fn.instruction(&Instruction::I64Store(mem_arg(0, 2)));
        // set_action_return_value(2048, 48)
        apply_fn.instruction(&Instruction::I32Const(2048));
        apply_fn.instruction(&Instruction::I32Const(48));
        apply_fn.instruction(&Instruction::Call(0));
        apply_fn.instruction(&Instruction::End);
        code.function(&apply_fn);

        // fn 3: helper_dirty mutates active data, heap, page 1, and all 4 globals
        let mut dirty_fn = Function::new([]);
        dirty_fn.instruction(&Instruction::I32Const(32));
        dirty_fn.instruction(&Instruction::I64Const(0xAAAA_AAAA_AAAA_AAAAu64 as i64));
        dirty_fn.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        dirty_fn.instruction(&Instruction::I32Const(40));
        dirty_fn.instruction(&Instruction::I64Const(0xBBBB_BBBB_BBBB_BBBBu64 as i64));
        dirty_fn.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        dirty_fn.instruction(&Instruction::I32Const(1024));
        dirty_fn.instruction(&Instruction::I32Const(0xDEAD_BEEFu32 as i32));
        dirty_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        dirty_fn.instruction(&Instruction::I32Const(65_536));
        dirty_fn.instruction(&Instruction::I32Const(0xCAFE_BABEu32 as i32));
        dirty_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        dirty_fn.instruction(&Instruction::I32Const(9999));
        dirty_fn.instruction(&Instruction::GlobalSet(0));
        dirty_fn.instruction(&Instruction::I64Const(-777_777));
        dirty_fn.instruction(&Instruction::GlobalSet(1));
        dirty_fn.instruction(&Instruction::F32Const((-99.5f32).into()));
        dirty_fn.instruction(&Instruction::GlobalSet(2));
        dirty_fn.instruction(&Instruction::F64Const((-1234.5f64).into()));
        dirty_fn.instruction(&Instruction::GlobalSet(3));
        dirty_fn.instruction(&Instruction::End);
        code.function(&dirty_fn);
        m.section(&code);

        let mut data = DataSection::new();
        data.active(0, &ConstExpr::i32_const(32), init_tag.iter().copied());
        m.section(&data);

        let wasm = m.finish();
        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &wasm, ValidationMode::Setcode);
        assert!(rewritten.internal_exports.reset_globals.is_some());
        assert_eq!(rewritten.initial_data_segments.len(), 1);

        let mut expected_pristine = Vec::with_capacity(48);
        expected_pristine.extend_from_slice(init_tag);
        expected_pristine.extend_from_slice(&0u32.to_le_bytes());
        expected_pristine.extend_from_slice(&0u32.to_le_bytes());
        expected_pristine.extend_from_slice(&111i32.to_le_bytes());
        expected_pristine.extend_from_slice(&222i64.to_le_bytes());
        expected_pristine.extend_from_slice(&3.5f32.to_bits().to_le_bytes());
        expected_pristine.extend_from_slice(&7.25f64.to_bits().to_le_bytes());

        let alice = Name::from_str("alice").unwrap();
        for reuse in [true, false] {
            let cfg = WasmiEngineConfig {
                reuse_instances: reuse,
                ..WasmiEngineConfig::default()
            };
            let engine = WasmiEngine::new(cfg, &WasmConfig::default()).expect("engine");
            let prepared = engine.prepare(&rewritten).expect("prepare");

            // 1. Mutate cleanly
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "mutate"), &mut rt)
                    .unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(prepared.cached_instance_count(), usize::from(reuse));

            // 2. Check on a cloned `WasmiPreparedModule` (shares pool just like `PreparedCache`)
            let cloned = prepared.clone();
            let mut rt_chk1 = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&cloned, &test_invocation("alice", "check"), &mut rt_chk1)
                    .unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(
                rt_chk1.backend().return_value,
                expected_pristine,
                "leak after mutate (reuse={reuse})"
            );

            // 3. Mutate + trap (`unreachable`)
            let mut rt_trap = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "trap"), &mut rt_trap)
                    .unwrap(),
                ExecutionOutcome::Trapped(TrapKind::Unreachable)
            );
            assert_eq!(prepared.cached_instance_count(), usize::from(reuse));

            // 4. Check pristine after trap
            let mut rt_chk2 = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "check"), &mut rt_chk2)
                    .unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(
                rt_chk2.backend().return_value,
                expected_pristine,
                "leak after trap (reuse={reuse})"
            );

            // 5. Mutate + `eosio_exit(9)`
            let mut rt_exit = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "exit"), &mut rt_exit)
                    .unwrap(),
                ExecutionOutcome::Exited { code: 9 }
            );
            assert_eq!(prepared.cached_instance_count(), usize::from(reuse));

            // 6. Check pristine after `eosio_exit`
            let mut rt_chk3 = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "check"), &mut rt_chk3)
                    .unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(
                rt_chk3.backend().return_value,
                expected_pristine,
                "leak after eosio_exit (reuse={reuse})"
            );
        }
    }

    #[test]
    fn reused_store_discards_instance_after_memory_grow_and_resets_after_shrink() {
        // Memory starts at 2 pages (max=4), active data at offset 0 = b"INIT".
        // Actions:
        // - "shrinktrap": corrupts offset 0, writes page 1, shrinks -1, reads page 1 -> ShrunkPageAccess(1)
        // - "grow": grows +2 (backing=4), writes page 3 -> Completed (instance MUST be discarded!)
        // - "growshrink": grows +2 then shrinks -2 (logical=2, backing=4) -> Completed (MUST be discarded!)
        // - "readpage2": reads offset 2*65536 -> MUST trap MemoryOutOfBounds (NEVER ShrunkPageAccess!)
        // - "verify": returns [mem_size (4B), mem[0..4], mem[65536..65540]] (12B)
        let shrinktrap_act = Name::from_str("shrinktrap").unwrap().as_u64() as i64;
        let grow_act = Name::from_str("grow").unwrap().as_u64() as i64;
        let growshrink_act = Name::from_str("growshrink").unwrap().as_u64() as i64;
        let readpage2_act = Name::from_str("readpage2").unwrap().as_u64() as i64;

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
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // shrinktrap
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(shrinktrap_act));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0x1111_2222));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0x3333_4444));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(-1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);

        // grow
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(grow_act));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(2));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(3 * 65_536));
        body.instruction(&Instruction::I32Const(0x5555_6666));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);

        // growshrink
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(growshrink_act));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(2));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(-2));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);

        // readpage2
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(readpage2_act));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(2 * 65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);

        // verify -> write [size, mem[0..4], mem[65536..65540]] to mem[1024..1036]
        body.instruction(&Instruction::I32Const(1024));
        body.instruction(&Instruction::MemorySize(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(1028));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(1032));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(1024));
        body.instruction(&Instruction::I32Const(12));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let mut data = DataSection::new();
        data.active(0, &ConstExpr::i32_const(0), b"INIT".iter().copied());
        m.section(&data);

        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let prepared = engine.prepare(&rewritten).expect("prepare");
        let alice = Name::from_str("alice").unwrap();

        let mut expected_verify = Vec::with_capacity(12);
        expected_verify.extend_from_slice(&2i32.to_le_bytes());
        expected_verify.extend_from_slice(b"INIT");
        expected_verify.extend_from_slice(&0u32.to_le_bytes());

        // 1. Shrink + trap on page 1 -> backing pages still 2, so instance stays pooled
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "shrinktrap"), &mut rt)
                .unwrap(),
            ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
        );
        assert_eq!(prepared.cached_instance_count(), 1);

        // 2. Verify clean reset after shrink trap
        let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "verify"), &mut rt2)
                .unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(rt2.backend().return_value, expected_verify);
        assert_eq!(prepared.cached_instance_count(), 1);

        // 3. Grow +2 -> backing pages = 4 != 2, so instance MUST be discarded
        let mut rt3 = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "grow"), &mut rt3)
                .unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(prepared.cached_instance_count(), 0);

        // 4. Grow +2 then shrink -2 -> backing pages still 4 != 2, MUST still be discarded
        let mut rt4 = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "growshrink"), &mut rt4)
                .unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(prepared.cached_instance_count(), 0);

        // 5. Next action reading page 2 MUST see MemoryOutOfBounds (NOT stale ShrunkPageAccess!)
        let mut rt5 = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "readpage2"), &mut rt5)
                .unwrap(),
            ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: 2 * 65_536,
                len: 1,
            })
        );
        assert_eq!(prepared.cached_instance_count(), 1);

        // 6. Final verify observes pristine 2-page memory with active data
        let mut rt6 = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine
                .execute(&prepared, &test_invocation("alice", "verify"), &mut rt6)
                .unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(rt6.backend().return_value, expected_verify);
    }

    #[test]
    fn reused_store_call_indirect_to_env_host_and_q7_depth() {
        // Table slot 0 holds `env.current_time`; `apply` calls it via `call_indirect` and
        // stores the returned i64 via `set_action_return_value`.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [EncValType::I64]); // 0 current_time
        types.ty().function([EncValType::I32, EncValType::I32], []); // 1 set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2 apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "current_time", wasm_encoder::EntityType::Function(0));
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(1),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(2); // fn 2 = apply
        m.section(&funcs);

        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: RefType::FUNCREF,
            minimum: 1,
            maximum: Some(1),
            table64: false,
            shared: false,
        });
        m.section(&tables);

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
        exports.export("apply", ExportKind::Func, 2);
        m.section(&exports);

        let mut elems = ElementSection::new();
        elems.active(
            None,
            &ConstExpr::i32_const(0),
            Elements::Functions(std::borrow::Cow::Borrowed(&[0u32])),
        );
        m.section(&elems);

        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::CallIndirect {
            type_index: 0,
            table_index: 0,
        });
        body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let prepared = engine.prepare(&rewritten).expect("prepare");
        let alice = Name::from_str("alice").unwrap();

        // Depth limit 2: apply (1) + call_indirect env.current_time (2) -> succeeds!
        let mut backend1 = InMemoryHostBackend::new(alice);
        backend1.current_time_us = 1_700_000_123_000;
        let mut rt1 = HostRuntime::new(backend1);
        let mut inv = test_invocation("alice", "indirect");
        inv.max_call_depth = 2;
        assert_eq!(
            engine.execute(&prepared, &inv, &mut rt1).unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(
            rt1.backend().return_value,
            1_700_000_123_000u64.to_le_bytes()
        );
        assert_eq!(prepared.cached_instance_count(), 1);

        // Depth limit 1 on the SAME reused instance: apply (1) + call_indirect env.current_time -> traps!
        let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(alice));
        inv.max_call_depth = 1;
        assert_eq!(
            engine.execute(&prepared, &inv, &mut rt2).unwrap(),
            ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 1 })
        );
        assert_eq!(prepared.cached_instance_count(), 1);

        // Depth limit 2 again with a new host timestamp -> succeeds cleanly with fresh timestamp!
        let mut backend3 = InMemoryHostBackend::new(alice);
        backend3.current_time_us = 1_700_000_999_500;
        let mut rt3 = HostRuntime::new(backend3);
        inv.max_call_depth = 2;
        assert_eq!(
            engine.execute(&prepared, &inv, &mut rt3).unwrap(),
            ExecutionOutcome::Completed
        );
        assert_eq!(
            rt3.backend().return_value,
            1_700_000_999_500u64.to_le_bytes()
        );
    }

    #[test]
    fn start_section_contract_runs_start_on_every_apply_without_stale_cache() {
        // Module has a `start` function that writes `0x1234_5678` into global 0;
        // `apply` copies global 0 into mem[0..4] and emits it via `set_action_return_value`.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0 set_action_return_value
        types.ty().function([], []); // 1 start
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2 apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(0),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1); // fn 1 = start
        funcs.function(2); // fn 2 = apply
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

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: EncValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 2);
        m.section(&exports);

        m.section(&StartSection { function_index: 1 });

        let mut code = CodeSection::new();
        let mut start_fn = Function::new([]);
        start_fn.instruction(&Instruction::I32Const(0x1234_5678));
        start_fn.instruction(&Instruction::GlobalSet(0));
        start_fn.instruction(&Instruction::End);
        code.function(&start_fn);

        let mut apply_fn = Function::new([]);
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::GlobalGet(0));
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(4));
        apply_fn.instruction(&Instruction::Call(0));
        apply_fn.instruction(&Instruction::End);
        code.function(&apply_fn);
        m.section(&code);

        let frontend = WasmFrontend::for_wasmi();
        let rewritten = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        assert!(rewritten.has_start);

        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let prepared = engine.prepare(&rewritten).expect("prepare");
        assert!(prepared.has_start());

        let alice = Name::from_str("alice").unwrap();
        for _ in 0..2 {
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine
                    .execute(&prepared, &test_invocation("alice", "go"), &mut rt)
                    .unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(rt.backend().return_value, 0x1234_5678u32.to_le_bytes());
            assert_eq!(prepared.cached_instance_count(), 0);
        }
    }

    #[test]
    fn prr008_oob_data_elem_and_nonzero_mem_idx_segments() {
        let frontend = WasmFrontend::for_wasmi();
        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let alice = Name::from_str("alice").unwrap();

        // 1. Out-of-bounds active data segment (memory 0 + 4 bytes at offset 0):
        //    passes Setcode (PRR-008) and traps cleanly at instantiation with MemoryOutOfBounds.
        {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut mems = MemorySection::new();
            mems.memory(MemoryType {
                minimum: 0,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            m.section(&mems);
            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut body = Function::new([]);
            body.instruction(&Instruction::End);
            code.function(&body);
            m.section(&code);
            let mut data = DataSection::new();
            data.active(0, &ConstExpr::i32_const(0), b"OOB!".iter().copied());
            m.section(&data);

            let rw = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
            let prep = engine.prepare(&rw).expect("prepare OOB data");
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let out = engine
                .execute(&prep, &test_invocation("alice", "oob"), &mut rt)
                .expect("OOB data must trap, not EngineError");
            assert!(
                matches!(
                    out,
                    ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds { .. })
                ),
                "expected MemoryOutOfBounds trap for OOB data segment, got {out:?}"
            );
        }

        // 2. Out-of-bounds active elem segment (table initial=1, elem at offset 2):
        //    passes Setcode (PRR-008) and traps cleanly with UndefinedTableElement.
        {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut tables = wasm_encoder::TableSection::new();
            tables.table(wasm_encoder::TableType {
                element_type: wasm_encoder::RefType::FUNCREF,
                minimum: 1,
                maximum: Some(4),
                table64: false,
                shared: false,
            });
            m.section(&tables);
            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 0);
            m.section(&exports);
            let mut elems = wasm_encoder::ElementSection::new();
            elems.active(
                None,
                &ConstExpr::i32_const(2),
                wasm_encoder::Elements::Functions(std::borrow::Cow::Borrowed(&[0u32])),
            );
            m.section(&elems);
            let mut code = CodeSection::new();
            let mut body = Function::new([]);
            body.instruction(&Instruction::End);
            code.function(&body);
            m.section(&code);

            let rw = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
            let prep = engine.prepare(&rw).expect("prepare OOB elem");
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let out = engine
                .execute(&prep, &test_invocation("alice", "oobe"), &mut rt)
                .expect("OOB elem must trap, not EngineError");
            assert_eq!(
                out,
                ExecutionOutcome::Trapped(TrapKind::UndefinedTableElement)
            );
        }

        // 3. Active data segment with non-zero `mem_idx = 1`:
        //    passes Setcode (eos-vm ignores mem_idx), canonicalizes to memory 0, and runs cleanly!
        {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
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
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut body = Function::new([]);
            body.instruction(&Instruction::I32Const(16));
            body.instruction(&Instruction::I32Const(4));
            body.instruction(&Instruction::Call(0));
            body.instruction(&Instruction::End);
            code.function(&body);
            m.section(&code);
            // Raw active data segment with mem_idx = 1 (encoded as explicit flags/memidx=1 ->
            // MVP active data format: count=1, memidx=1, i32.const 16, end, len=4, "M1OK")
            let raw_data: &[u8] = &[
                1, // 1 data segment
                1, // mem_idx = 1 (ignored by eos-vm!)
                0x41, 16, 0x0B, // i32.const 16; end
                4, b'M', b'1', b'O', b'K',
            ];
            m.section(&wasm_encoder::RawSection {
                id: 11,
                data: raw_data,
            });

            let rw = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
            let prep = engine.prepare(&rw).expect("prepare nonzero mem_idx");
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let out = engine
                .execute(&prep, &test_invocation("alice", "m1ok"), &mut rt)
                .expect("execute nonzero mem_idx");
            assert_eq!(out, ExecutionOutcome::Completed);
            assert_eq!(rt.backend().return_value, b"M1OK");
        }
    }

    #[test]
    fn prr013_tight_host_call_loop_enforces_deadline_cached_and_fresh() {
        // Custom HostContext where each `current_time` call sleeps 2 ms: 500 calls take ~1,000 ms
        // of wall-clock time while consuming only ~3,000 WASM fuel (far below 100,000 fuel_per_slice!).
        // With `deadline_us = 25_000` (25 ms), PRR-013 MUST interrupt promptly on HostTrap / host call!
        struct SlowHost {
            receiver: Name,
            calls: u32,
        }
        impl HostContext for SlowHost {
            fn receiver(&self) -> Name {
                self.receiver
            }
            fn check_deadline(&self) -> Result<(), TrapKind> {
                Ok(())
            }
            fn call_host(
                &mut self,
                name: &str,
                _args: &[u64],
                _memory: &mut [u8],
            ) -> Result<Option<u64>, TrapKind> {
                assert_eq!(name, "current_time");
                self.calls += 1;
                std::thread::sleep(std::time::Duration::from_millis(2));
                Ok(Some(u64::from(self.calls)))
            }
        }

        let build_host_loop = |in_start: bool| {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [EncValType::I64]); // 0: current_time
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
            types.ty().function([], []); // 2: start
            m.section(&types);

            let mut imports = ImportSection::new();
            imports.import("env", "current_time", wasm_encoder::EntityType::Function(0));
            m.section(&imports);

            let mut funcs = FunctionSection::new();
            funcs.function(1); // fn 1 = apply
            if in_start {
                funcs.function(2); // fn 2 = start
            }
            m.section(&funcs);

            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 1);
            m.section(&exports);
            if in_start {
                m.section(&StartSection { function_index: 2 });
            }

            let make_loop_body = |counter_local: u32| {
                let mut f = Function::new([(1, EncValType::I32)]);
                f.instruction(&Instruction::I32Const(500));
                f.instruction(&Instruction::LocalSet(counter_local));
                f.instruction(&Instruction::Loop(BlockType::Empty));
                f.instruction(&Instruction::Call(0));
                f.instruction(&Instruction::Drop);
                f.instruction(&Instruction::LocalGet(counter_local));
                f.instruction(&Instruction::I32Const(1));
                f.instruction(&Instruction::I32Sub);
                f.instruction(&Instruction::LocalTee(counter_local));
                f.instruction(&Instruction::BrIf(0));
                f.instruction(&Instruction::End);
                f.instruction(&Instruction::End);
                f
            };

            let mut code = CodeSection::new();
            if in_start {
                let mut apply_empty = Function::new([]);
                apply_empty.instruction(&Instruction::End);
                code.function(&apply_empty);
                code.function(&make_loop_body(0));
            } else {
                code.function(&make_loop_body(3));
            }
            m.section(&code);
            m.finish()
        };

        let frontend = WasmFrontend::for_wasmi();
        let rw_apply =
            validate_and_rewrite_all(&frontend, &build_host_loop(false), ValidationMode::Setcode);
        let rw_start =
            validate_and_rewrite_all(&frontend, &build_host_loop(true), ValidationMode::Setcode);

        let alice = Name::from_str("alice").unwrap();
        let mut inv = test_invocation("alice", "slowhost");
        inv.deadline_us = 25_000; // 25 ms

        // Test 1: cached `execute_on_cached` (reuse_instances = true)
        // Test 2: fresh `execute_fresh` (reuse_instances = false)
        // Test 3: `start` function fresh path (`has_start = true`)
        for (label, reuse_instances, rw) in [
            ("cached-apply", true, &rw_apply),
            ("fresh-apply", false, &rw_apply),
            ("fresh-start", true, &rw_start),
        ] {
            let cfg = WasmiEngineConfig {
                reuse_instances,
                ..WasmiEngineConfig::default()
            };
            let engine = WasmiEngine::new(cfg, &WasmConfig::default()).expect("engine");
            let prep = engine.prepare(rw).expect("prepare");
            let mut host = SlowHost {
                receiver: alice,
                calls: 0,
            };
            let t0 = Instant::now();
            let out = engine.execute(&prep, &inv, &mut host).expect("execute");
            let elapsed = t0.elapsed();
            assert_eq!(
                out,
                ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
                "PRR-013 ({label}): tight host-call loop MUST trap DeadlineExceeded"
            );
            assert!(
                host.calls < 150,
                "PRR-013 ({label}): deadline must stop host loop well before 500 calls (ran {} calls in {elapsed:?})",
                host.calls
            );
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "PRR-013 ({label}): 25ms deadline took too long ({elapsed:?})"
            );
        }
    }

    #[test]
    fn prr033_start_function_honors_dynamic_max_call_depth_and_resumable_fuel() {
        let frontend = WasmFrontend::for_wasmi();
        let cfg_vaulta = WasmConfig {
            max_call_depth: 1_024,
            ..WasmConfig::default()
        };
        let wasmi_cfg = WasmiEngineConfig {
            max_stack_frames: cfg_vaulta.max_call_depth
                + WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM,
            fuel_slice: FuelSliceContract {
                fuel_per_slice: 10_000, // small slice so a 40,000-iter start loop needs >20 slices!
                resumable_deadline_polling: true,
            },
            ..WasmiEngineConfig::default()
        };
        let engine = WasmiEngine::new(wasmi_cfg, &cfg_vaulta).expect("engine");
        let alice = Name::from_str("alice").unwrap();

        // Part A: `start` executes a 40,000-iteration loop (> 200,000 fuel >> 10,000 fuel_per_slice
        // and >> 100,000 old hard-coded start cap) and writes result to global 0.
        {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
            types.ty().function([], []); // 1: start
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2: apply
            m.section(&types);
            let mut imports = ImportSection::new();
            imports.import(
                "env",
                "set_action_return_value",
                wasm_encoder::EntityType::Function(0),
            );
            m.section(&imports);
            let mut funcs = FunctionSection::new();
            funcs.function(1); // fn 1 = start
            funcs.function(2); // fn 2 = apply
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
            let mut globals = GlobalSection::new();
            globals.global(
                GlobalType {
                    val_type: EncValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(0),
            );
            m.section(&globals);
            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 2);
            m.section(&exports);
            m.section(&StartSection { function_index: 1 });

            let mut code = CodeSection::new();
            let mut start_fn = Function::new([(1, EncValType::I32)]);
            start_fn.instruction(&Instruction::I32Const(40_000));
            start_fn.instruction(&Instruction::LocalSet(0));
            start_fn.instruction(&Instruction::Loop(BlockType::Empty));
            start_fn.instruction(&Instruction::GlobalGet(0));
            start_fn.instruction(&Instruction::I32Const(1));
            start_fn.instruction(&Instruction::I32Add);
            start_fn.instruction(&Instruction::GlobalSet(0));
            start_fn.instruction(&Instruction::LocalGet(0));
            start_fn.instruction(&Instruction::I32Const(1));
            start_fn.instruction(&Instruction::I32Sub);
            start_fn.instruction(&Instruction::LocalTee(0));
            start_fn.instruction(&Instruction::BrIf(0));
            start_fn.instruction(&Instruction::End);
            start_fn.instruction(&Instruction::End);
            code.function(&start_fn);

            let mut apply_fn = Function::new([]);
            apply_fn.instruction(&Instruction::I32Const(0));
            apply_fn.instruction(&Instruction::GlobalGet(0));
            apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
            apply_fn.instruction(&Instruction::I32Const(0));
            apply_fn.instruction(&Instruction::I32Const(4));
            apply_fn.instruction(&Instruction::Call(0));
            apply_fn.instruction(&Instruction::End);
            code.function(&apply_fn);
            m.section(&code);

            let rw = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
            let prep = engine.prepare(&rw).expect("prepare start loop");
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let out = engine
                .execute(&prep, &test_invocation("alice", "go"), &mut rt)
                .expect("execute start loop");
            assert_eq!(out, ExecutionOutcome::Completed);
            assert_eq!(rt.backend().return_value, 40_000u32.to_le_bytes());
        }

        // Part B: `start` recurses 300 levels deep -> MUST SUCCEED when `max_call_depth = 1024`
        // and MUST TRAP `CallDepthExceeded { limit: 100 }` when `max_call_depth = 100`!
        {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], []); // 0: start
            types.ty().function([EncValType::I32], []); // 1: rec(n)
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2: apply
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0); // fn 0 = start
            funcs.function(1); // fn 1 = rec
            funcs.function(2); // fn 2 = apply
            m.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 2);
            m.section(&exports);
            m.section(&StartSection { function_index: 0 });

            let mut code = CodeSection::new();
            let mut start_fn = Function::new([]);
            start_fn.instruction(&Instruction::I32Const(300));
            start_fn.instruction(&Instruction::Call(1));
            start_fn.instruction(&Instruction::End);
            code.function(&start_fn);

            let mut rec_fn = Function::new([]);
            rec_fn.instruction(&Instruction::LocalGet(0));
            rec_fn.instruction(&Instruction::I32Const(0));
            rec_fn.instruction(&Instruction::I32GtS);
            rec_fn.instruction(&Instruction::If(BlockType::Empty));
            rec_fn.instruction(&Instruction::LocalGet(0));
            rec_fn.instruction(&Instruction::I32Const(1));
            rec_fn.instruction(&Instruction::I32Sub);
            rec_fn.instruction(&Instruction::Call(1));
            rec_fn.instruction(&Instruction::End);
            rec_fn.instruction(&Instruction::End);
            code.function(&rec_fn);

            let mut apply_fn = Function::new([]);
            apply_fn.instruction(&Instruction::End);
            code.function(&apply_fn);
            m.section(&code);

            let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
            let wasm = m.finish();
            let rw = frontend
                .validate_and_rewrite(
                    sha256_hash(&wasm),
                    &wasm,
                    ValidationMode::Setcode,
                    &cfg_vaulta,
                    &wl,
                )
                .expect("rewrite deep start");
            let prep = engine.prepare(&rw).expect("prepare deep start");

            let mut inv_high = test_invocation("alice", "deep");
            inv_high.max_call_depth = 1_024;
            let mut rt_high = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine.execute(&prep, &inv_high, &mut rt_high).unwrap(),
                ExecutionOutcome::Completed,
                "PRR-033: start recursing 300 deep MUST succeed under dynamic max_call_depth=1024"
            );

            let mut inv_low = test_invocation("alice", "deep");
            inv_low.max_call_depth = 100;
            let mut rt_low = HostRuntime::new(InMemoryHostBackend::new(alice));
            assert_eq!(
                engine.execute(&prep, &inv_low, &mut rt_low).unwrap(),
                ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 100 }),
                "PRR-033: start recursing 300 deep MUST trap CallDepthExceeded {{ limit: 100 }}"
            );
        }
    }

    #[test]
    fn prr029_call_indirect_cross_return_type_aliasing_matches_eos_vm() {
        // Table slots sharing `(i32)` param signature:
        //   0: f_i64(i32) -> i64 = 0x1122_3344_5566_7788
        //   1: f_i32(i32) -> i32 = 0x8000_0042 (high bit set -> verifies unsigned zero-extension!)
        //   2: f_f32(i32) -> f32 = f32::from_bits(0x3F80_0000) (1.0f32)
        //   3: f_void(i32) -> ()
        // action == 0 -> calls slots 0, 1, 2 with mismatched non-void return types and returns 16 bytes
        // action == 1 -> calls slot 3 (void) with `(i32)->i32` -> MUST STILL trap IndirectCallTypeMismatch!
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
        types.ty().function([EncValType::I32], [EncValType::I64]); // 2: (i32) -> i64
        types.ty().function([EncValType::I32], [EncValType::I32]); // 3: (i32) -> i32
        types.ty().function([EncValType::I32], [EncValType::F32]); // 4: (i32) -> f32
        types.ty().function([EncValType::I32], []); // 5: (i32) -> ()
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "set_action_return_value",
            wasm_encoder::EntityType::Function(0),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1); // fn 1 = apply
        funcs.function(2); // fn 2 = f_i64
        funcs.function(3); // fn 3 = f_i32
        funcs.function(4); // fn 4 = f_f32
        funcs.function(5); // fn 5 = f_void
        m.section(&funcs);

        let mut tables = wasm_encoder::TableSection::new();
        tables.table(wasm_encoder::TableType {
            element_type: wasm_encoder::RefType::FUNCREF,
            minimum: 4,
            maximum: Some(4),
            table64: false,
            shared: false,
        });
        m.section(&tables);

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
        m.section(&exports);

        let mut elems = wasm_encoder::ElementSection::new();
        elems.active(
            None,
            &ConstExpr::i32_const(0),
            wasm_encoder::Elements::Functions(std::borrow::Cow::Borrowed(&[2u32, 3, 4, 5])),
        );
        m.section(&elems);

        let mut code = CodeSection::new();
        let mut apply_fn = Function::new([]);
        apply_fn.instruction(&Instruction::LocalGet(2));
        apply_fn.instruction(&Instruction::I64Const(1));
        apply_fn.instruction(&Instruction::I64Eq);
        apply_fn.instruction(&Instruction::If(BlockType::Empty));
        // action == 1: call void fn (slot 3) using `(i32) -> i32` (type 3) -> MUST TRAP!
        apply_fn.instruction(&Instruction::I32Const(7));
        apply_fn.instruction(&Instruction::I32Const(3));
        apply_fn.instruction(&Instruction::CallIndirect {
            type_index: 3,
            table_index: 0,
        });
        apply_fn.instruction(&Instruction::Drop);
        apply_fn.instruction(&Instruction::Else);
        // [0..4] = call slot 0 (i64) as (i32)->i32 => low 32 bits 0x5566_7788
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::CallIndirect {
            type_index: 3,
            table_index: 0,
        });
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [4..12] = call slot 1 (i32 = 0x8000_0042) as (i32)->i64 => 0x0000_0000_8000_0042
        apply_fn.instruction(&Instruction::I32Const(4));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(1));
        apply_fn.instruction(&Instruction::CallIndirect {
            type_index: 2,
            table_index: 0,
        });
        apply_fn.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        // [12..16] = call slot 2 (f32 = 1.0) as (i32)->i32 => 0x3F80_0000
        apply_fn.instruction(&Instruction::I32Const(12));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(2));
        apply_fn.instruction(&Instruction::CallIndirect {
            type_index: 3,
            table_index: 0,
        });
        apply_fn.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        apply_fn.instruction(&Instruction::I32Const(0));
        apply_fn.instruction(&Instruction::I32Const(16));
        apply_fn.instruction(&Instruction::Call(0));
        apply_fn.instruction(&Instruction::End);
        apply_fn.instruction(&Instruction::End);
        code.function(&apply_fn);

        let mut f_i64 = Function::new([]);
        f_i64.instruction(&Instruction::I64Const(0x1122_3344_5566_7788u64 as i64));
        f_i64.instruction(&Instruction::End);
        code.function(&f_i64);

        let mut f_i32 = Function::new([]);
        f_i32.instruction(&Instruction::I32Const(0x8000_0042u32 as i32));
        f_i32.instruction(&Instruction::End);
        code.function(&f_i32);

        let mut f_f32 = Function::new([]);
        f_f32.instruction(&Instruction::F32Const(1.0f32.into()));
        f_f32.instruction(&Instruction::End);
        code.function(&f_f32);

        let mut f_void = Function::new([]);
        f_void.instruction(&Instruction::End);
        code.function(&f_void);
        m.section(&code);

        let frontend = WasmFrontend::for_wasmi();
        let rw = validate_and_rewrite_all(&frontend, &m.finish(), ValidationMode::Setcode);
        let engine =
            WasmiEngine::new(WasmiEngineConfig::default(), &WasmConfig::default()).expect("engine");
        let prep = engine.prepare(&rw).expect("prepare");
        let alice = Name::from_str("alice").unwrap();

        let mut inv_ok = test_invocation("alice", "alias");
        inv_ok.action = Name::from_raw(0);
        let mut rt_ok = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine.execute(&prep, &inv_ok, &mut rt_ok).unwrap(),
            ExecutionOutcome::Completed
        );
        let ret = &rt_ok.backend().return_value;
        assert_eq!(ret.len(), 16);
        assert_eq!(
            u32::from_le_bytes(ret[0..4].try_into().unwrap()),
            0x5566_7788
        );
        assert_eq!(
            u64::from_le_bytes(ret[4..12].try_into().unwrap()),
            0x0000_0000_8000_0042
        );
        assert_eq!(
            u32::from_le_bytes(ret[12..16].try_into().unwrap()),
            0x3F80_0000
        );

        let mut inv_void = test_invocation("alice", "void");
        inv_void.action = Name::from_raw(1);
        let mut rt_void = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert_eq!(
            engine.execute(&prep, &inv_void, &mut rt_void).unwrap(),
            ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch)
        );
    }
}
