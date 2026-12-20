//! Wasmtime compiled execution tiers and lockstep differential verifier for Antelope:
//! - **Winch** single-pass baseline compiler (`WasmtimeTier::WinchBaseline`),
//! - **Out-of-process Cranelift** optimizing compiler (`WasmtimeTier::CraneliftOptimizing`)
//!   isolated in the standalone `antelope-cranelift-compiler` worker binary with hard
//!   wall-clock timeouts and automatic fallback to Winch (mirroring `eos-vm-oc`),
//! - **Live Tiered** execution (`WasmtimeTier::Tiered`) providing instant Winch baseline
//!   readiness on cold deploys while promoting hot contracts asynchronously via out-of-process
//!   Cranelift and SHA-256-verified `.aclr` disk caching with zero consensus stall,
//! - **Lockstep** dual/triple verification engine ([`LockstepEngine`] / [`LockstepPair`])
//!   asserting bit-exact equivalence across `wasmi`, `Winch`, and `Cranelift`.
//!
//! Key Wasmtime invariants enforced by [`WasmtimeEngineConfig`]:
//! 1. `signals_based_traps = true` and `table_lazy_init = true` (hard-required by Winch).
//! 2. `epoch_interruption = true` with **dedicated per-`WasmtimeEngine` isolated epoch timers**
//!    so a transaction deadline timeout never interrupts unrelated threads.
//! 3. `max_wasm_stack_bytes` sized conservatively above `max_call_depth * max_func_local_bytes`
//!    plus Winch native frame overhead (with `async_stack_size >= max_wasm_stack` when `> 2 MiB`).
//! 4. Cranelift compilation always runs **out-of-process**, falls back to Winch on timeout or
//!    failure, and keys `.cwasm` artifacts by `(code_hash, rewritten_sha256, wasmtime_version,
//!    config_fingerprint, CodeCacheBinding)` verified via SHA-256 and a field-by-field envelope
//!    check before deserialization.

mod config_builder;
mod epoch;
mod host_bridge;
mod lockstep;
mod oop_compiler;
mod scoped_host;
mod softfloat_host;
mod stack_probe;
mod tiered;

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use antelope_softfloat::INJECTED_MODULE_NAME;
use antelope_wasm_engine::{
    ApplyInvocation, Checksum256, EngineError, EngineKind, ExecutionOutcome, HostContext,
    HostFunctionId, IntrinsicId, MemoryShrinkStrategy, PreparedModule, TrapKind,
    UNKNOWN_INTRINSIC_ID, WasmEngine, lookup_intrinsic_id,
};
use antelope_wasm_frontend::{
    ActiveDataSegment, CallDepthPolicy, InternalExportNames, ProfileId, RewrittenModule,
    SoftFloatPlacement, WasmConfig,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig, WasmiPreparedModule};
use thiserror::Error;
use wasmtime::{Engine, ExternType, InstancePre, Module};

use crate::config_builder::{
    PoolingRuntimeSettings, SharedCompilerSettings, build_cranelift_runtime_engine,
    build_winch_runtime_engine, compute_config_fingerprint,
};
use crate::epoch::EpochDriver;
use crate::host_bridge::{
    CachedInstance, CachedStoreState, EnvImportMeta, InstantiateOutcome, PreResolvedExports,
    PreparedDataSegment, WASM_PAGE_BYTES, build_module_linker, execute_on_instance,
    instantiate_fresh,
};
use crate::oop_compiler::{
    CwasmCacheKey, OopCompileError, OopCraneliftCache, compile_out_of_process,
    compile_out_of_process_until, lookup_cached_cwasm,
};
use crate::tiered::{PromotionOutcome, TieredCompileJob, TieredCompilerWorker};

pub use crate::config_builder::WASMTIME_VERSION;
pub use crate::lockstep::{
    LOCKSTEP_ENGINE_ID, LockstepEngine, LockstepPair, LockstepPairPreparedModule,
    LockstepPreparedModule, verify_lockstep_pair,
};
pub use crate::oop_compiler::{
    CRANELIFT_COMPILER_BIN_ENV, CodeCacheBinding, CodeCacheBindingError,
    DEFAULT_OOP_CACHE_MAX_BYTES, DEFAULT_OOP_CACHE_MAX_MODULES,
    DEFAULT_OOP_NEGATIVE_CACHE_MAX_ENTRIES, MAX_CODE_CACHE_BINDING_FIELD_BYTES, OopCacheStats,
};
pub use crate::stack_probe::current_thread_stack_remaining_bytes;
pub use crate::tiered::TieredCompileStats;

/// Internal IPC protocol & config-builder exports shared exclusively with the
/// `antelope-cranelift-compiler` binary in this crate.
#[doc(hidden)]
pub mod oop_protocol {
    pub use crate::config_builder::{
        SharedCompilerSettings, WASMTIME_VERSION, build_cranelift_engine,
        compute_config_fingerprint,
    };
    pub use crate::oop_compiler::{
        CompileRequest, IPC_PROTOCOL_VERSION, MAX_ENVELOPE_BYTES, VerifiedCwasmEnvelope,
        cache_file_name, check_compiler_echo, parse_compile_response, read_compile_request,
        write_compile_err_response, write_compile_ok_response, write_compile_request,
    };
}

/// Stable identifier for the Winch baseline tier.
pub const WINCH_ENGINE_ID: &str = "wasmtime-winch-51+";

/// Stable identifier for the out-of-process Cranelift optimizing tier.
pub const CRANELIFT_ENGINE_ID: &str = "wasmtime-cranelift-oop-51+";

/// Stable identifier for the live Winch -> background OOP Cranelift tiered engine.
pub const TIERED_ENGINE_ID: &str = "wasmtime-tiered-51+";

const MAX_CACHED_INSTANCES_PER_MODULE: usize = 4;

thread_local! {
    /// Active nesting depth of `WasmtimeEngine::execute` on the current thread (`0` = top-level
    /// action frame, `> 0` = nested frame invoked from inside a host call).
    static WASMTIME_EXEC_DEPTH: Cell<u32> = const { Cell::new(0) };
}

struct ExecDepthGuard {
    depth: u32,
}

impl ExecDepthGuard {
    #[inline]
    fn enter() -> Self {
        let depth = WASMTIME_EXEC_DEPTH.with(|d| {
            let cur = d.get();
            d.set(cur.saturating_add(1));
            cur
        });
        Self { depth }
    }
}

impl Drop for ExecDepthGuard {
    #[inline]
    fn drop(&mut self) {
        WASMTIME_EXEC_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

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
    /// Native stack ceiling exceeds the hard safety limit for synchronous OS thread stacks (PRR-075).
    #[error("max_wasm_stack_bytes ({configured}) exceeds maximum safe native stack ({maximum})")]
    StackTooLarge { configured: usize, maximum: usize },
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
    /// Synchronous out-of-process Cranelift optimizing compiler with Winch fallback.
    CraneliftOptimizing,
    /// Instant Winch baseline readiness on cold misses with non-blocking background
    /// out-of-process Cranelift promotion and verified `.aclr` disk caching.
    Tiered,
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
    /// Reuse instantiated `wasmtime::Store` + `Instance` + linear memory handles across
    /// repeated `apply()` calls with full clean-slate reset. Defaults to `true`.
    pub reuse_instances: bool,
}

impl WinchConfig {
    /// Conservative per-frame native overhead allowance in bytes for Winch prologues,
    /// saved registers, alignment, and rewriter scratch locals beyond `max_func_local_bytes`
    /// and the outgoing call-argument area.
    pub const PER_FRAME_OVERHEAD_BYTES: usize = 1024;

    /// Worst-case Winch outgoing stack-argument area (`arg_stack_space`) after
    /// `antelope-wasm-frontend` spills parameters `>= 999` to globals (`999 * 8 = 7,992 B`, PRR-011).
    pub const MAX_CALL_ARG_AREA_BYTES: usize = 999 * 8;

    /// Recommended OS thread-stack headroom (2 MiB) reserved above `max_wasm_stack_bytes`
    /// for Rust caller/host frames and OS guard pages when spawning execution threads (PRR-075).
    pub const HOST_STACK_HEADROOM_BYTES: usize = 2 * 1024 * 1024;

    /// Minimum remaining OS thread stack headroom (512 KiB) required above `max_wasm_stack_bytes`
    /// at `WasmtimeEngine::execute()` entry so Wasmtime's software stack check always triggers
    /// strictly before the OS thread guard page (PRR-075).
    pub const MIN_EXEC_HOST_HEADROOM_BYTES: usize = 512 * 1024;

    /// Hard upper bound (64 MiB) on synchronous native `max_wasm_stack_bytes` so unbounded
    /// governance `wasm_config` bumps cannot request arbitrary multi-gigabyte native stacks.
    pub const MAX_NATIVE_WASM_STACK_BYTES: usize = 64 * 1024 * 1024;

    /// Wasmtime's default `async_stack_size` threshold (`2 MiB`) above which
    /// `async_stack_size_bytes` must be explicitly raised to at least `max_wasm_stack_bytes`.
    pub const WASMTIME_ASYNC_STACK_THRESHOLD_BYTES: usize = 2 * 1024 * 1024;

    /// Computes the minimum safe `max_wasm_stack_bytes` for the given `wasm_cfg` (PRR-011),
    /// accounting for Winch's spilled operand stack + outgoing call-argument spill area
    /// (`arg_stack_space`) alongside `max_func_local_bytes` and frame prologue overhead.
    ///
    /// Example sizing:
    /// - `SPRING_DEFAULT` (`max_call_depth = 251`, `max_func_local_bytes = 8,192`):
    ///   `251 * 17,408 = 4,369,408 B` (~4.17 MiB; `for_wasm_config` -> `6 MiB`).
    /// - Vaulta mainnet (`max_call_depth = 1,024`, `max_func_local_bytes = 8,192`):
    ///   `1,024 * 17,408 = 17,825,792 B` (~17.0 MiB; `for_wasm_config` -> `22 MiB`).
    pub const fn min_safe_stack_bytes(wasm_cfg: &WasmConfig) -> usize {
        let local_bytes = wasm_cfg.max_func_local_bytes as usize;
        // Winch spills the entire operand stack before a call AND allocates a separate
        // outgoing stack-argument area (up to 999 direct params * 8 B = 7,992 B, or 2x
        // `local_bytes` when 4-byte i32/f32 args occupy 8-byte ABI slots). Functions with
        // >999 params materialize spilled params as locals (bounded by `local_bytes`).
        let call_arg_spill = if local_bytes >= Self::MAX_CALL_ARG_AREA_BYTES {
            local_bytes
        } else {
            let doubled = local_bytes.saturating_mul(2);
            if doubled < Self::MAX_CALL_ARG_AREA_BYTES {
                doubled
            } else {
                Self::MAX_CALL_ARG_AREA_BYTES
            }
        };
        let per_frame = local_bytes
            .saturating_add(call_arg_spill)
            .saturating_add(Self::PER_FRAME_OVERHEAD_BYTES);
        (wasm_cfg.max_call_depth as usize).saturating_mul(per_frame)
    }

    /// Constructs a [`WinchConfig`] with `max_wasm_stack_bytes` and `async_stack_size_bytes`
    /// dynamically sized with generous headroom for `wasm_cfg` (e.g., `251 -> 6 MiB`,
    /// `1,024 -> 22 MiB`).
    #[must_use]
    pub fn for_wasm_config(wasm_cfg: &WasmConfig) -> Self {
        let min_safe = Self::min_safe_stack_bytes(wasm_cfg);
        let with_headroom = min_safe.saturating_add(min_safe / 4);
        let mib = 1024 * 1024;
        let rounded = with_headroom.div_ceil(mib).saturating_mul(mib);
        let stack_bytes = rounded.max(4 * mib);
        Self {
            max_wasm_stack_bytes: stack_bytes,
            async_stack_size_bytes: stack_bytes,
            ..Self::default()
        }
    }

    /// Minimum OS thread stack size (in bytes) required on any thread executing this
    /// [`WinchConfig`] natively so Wasmtime's `max_wasm_stack_bytes` trap always fires
    /// strictly before the OS thread guard page (PRR-075).
    #[must_use]
    pub const fn required_thread_stack_bytes(&self) -> usize {
        self.max_wasm_stack_bytes
            .saturating_add(Self::HOST_STACK_HEADROOM_BYTES)
    }

    /// Minimum OS thread stack size (in bytes) required for `WinchConfig::for_wasm_config(wasm_cfg)`
    /// (e.g., `8 MiB` for `SPRING_DEFAULT`, `24 MiB` for Vaulta `max_call_depth = 1,024`).
    #[must_use]
    pub fn required_os_thread_stack_bytes(wasm_cfg: &WasmConfig) -> usize {
        Self::for_wasm_config(wasm_cfg).required_thread_stack_bytes()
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
        if self.max_wasm_stack_bytes > Self::MAX_NATIVE_WASM_STACK_BYTES {
            return Err(WasmtimeConfigError::StackTooLarge {
                configured: self.max_wasm_stack_bytes,
                maximum: Self::MAX_NATIVE_WASM_STACK_BYTES,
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
            // 6 MiB exceeds default 251 * (8192 + 8192 + 1024) = 4,369,408 B with headroom.
            max_wasm_stack_bytes: 6 * 1024 * 1024,
            async_stack_size_bytes: 6 * 1024 * 1024,
            memory_shrink_strategy: MemoryShrinkStrategy::SoftwareBoundsGuard,
            reuse_instances: true,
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

/// Default background OOP Cranelift compile timeout (15 seconds) for [`WasmtimeTier::Tiered`].
///
/// Because `Tiered` executes cold contracts immediately on Winch with zero consensus-thread stall,
/// a 15 s background budget allows large production system and DeFi contracts (`380 KiB–1 MiB`,
/// e.g. `eosio.system` with in-module SoftFloat + `Inlining::Yes`) to finish Cranelift optimization
/// and persist verified `.aclr` artifacts while still aborting adversarial CFG compile bombs cleanly.
pub const DEFAULT_TIERED_COMPILE_TIMEOUT_MS: u64 = 15_000;

impl WasmtimeEngineConfig {
    /// Default Winch baseline configuration (for `WasmConfig::SPRING_DEFAULT`).
    #[must_use]
    pub fn winch_default() -> Self {
        Self {
            tier: WasmtimeTier::WinchBaseline,
            winch: WinchConfig::default(),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Winch baseline configuration sized dynamically for `wasm_cfg`.
    #[must_use]
    pub fn winch_for(wasm_cfg: &WasmConfig) -> Self {
        Self {
            tier: WasmtimeTier::WinchBaseline,
            winch: WinchConfig::for_wasm_config(wasm_cfg),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Default out-of-process Cranelift optimizing configuration with Winch fallback.
    #[must_use]
    pub fn cranelift_default() -> Self {
        Self {
            tier: WasmtimeTier::CraneliftOptimizing,
            winch: WinchConfig::default(),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Out-of-process Cranelift optimizing configuration sized dynamically for `wasm_cfg`.
    #[must_use]
    pub fn cranelift_for(wasm_cfg: &WasmConfig) -> Self {
        Self {
            tier: WasmtimeTier::CraneliftOptimizing,
            winch: WinchConfig::for_wasm_config(wasm_cfg),
            cranelift: CraneliftFallbackConfig::default(),
        }
    }

    /// Default live tiered configuration (instant Winch + background OOP Cranelift promotion).
    #[must_use]
    pub fn tiered_default() -> Self {
        Self {
            tier: WasmtimeTier::Tiered,
            winch: WinchConfig::default(),
            cranelift: CraneliftFallbackConfig {
                compile_timeout_ms: DEFAULT_TIERED_COMPILE_TIMEOUT_MS,
                ..CraneliftFallbackConfig::default()
            },
        }
    }

    /// Live tiered configuration (instant Winch + background OOP Cranelift promotion) sized
    /// dynamically for `wasm_cfg`.
    #[must_use]
    pub fn tiered_for(wasm_cfg: &WasmConfig) -> Self {
        Self {
            tier: WasmtimeTier::Tiered,
            winch: WinchConfig::for_wasm_config(wasm_cfg),
            cranelift: CraneliftFallbackConfig {
                compile_timeout_ms: DEFAULT_TIERED_COMPILE_TIMEOUT_MS,
                ..CraneliftFallbackConfig::default()
            },
        }
    }

    /// Validates all Winch and (when enabled) Cranelift invariants against `wasm_cfg`.
    pub const fn validate(&self, wasm_cfg: &WasmConfig) -> Result<(), WasmtimeConfigError> {
        if let Err(err) = self.winch.validate(wasm_cfg) {
            return Err(err);
        }
        if matches!(
            self.tier,
            WasmtimeTier::CraneliftOptimizing | WasmtimeTier::Tiered
        ) && let Err(err) = self.cranelift.validate()
        {
            return Err(err);
        }
        Ok(())
    }

    const fn shared_settings(&self) -> SharedCompilerSettings {
        SharedCompilerSettings {
            max_wasm_stack_bytes: self.winch.max_wasm_stack_bytes,
            async_stack_size_bytes: self.winch.async_stack_size_bytes,
            allow_inlining_softfloat: self.cranelift.allow_inlining_softfloat,
        }
    }
}

impl Default for WasmtimeEngineConfig {
    fn default() -> Self {
        Self::winch_default()
    }
}

/// RAII lease accounting for one idle cached [`CachedInstance`] occupying a slot in an
/// [`Engine`]'s `PoolingInstanceAllocator`. Automatically decrements `live_cached` on pop,
/// eviction, Cranelift promotion drain, module drop, or panic unwind.
pub(crate) struct SlotLease(Arc<AtomicUsize>);

impl Drop for SlotLease {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct PooledInstance {
    pub(crate) inst: Box<CachedInstance>,
    _lease: SlotLease,
}

type ModuleInstancePool = Arc<Mutex<Vec<PooledInstance>>>;

/// Per-Wasmtime-[`Engine`] idle-instance coordinator preventing `PoolingInstanceAllocator`
/// slot exhaustion when a node caches more prepared contracts than pool slots.
///
/// Hot reused-instance calls never acquire `pools`: they only update `live_cached` via a
/// pair of relaxed atomics while keeping the total idle cached instances strictly `<= max_cached`.
pub(crate) struct EnginePoolRegistry {
    live_cached: Arc<AtomicUsize>,
    pools: Mutex<VecDeque<Weak<Mutex<Vec<PooledInstance>>>>>,
    max_cached: usize,
    total_slots: u32,
}

impl EnginePoolRegistry {
    pub(crate) fn new(total_slots: u32, max_cached: usize) -> Self {
        Self {
            live_cached: Arc::new(AtomicUsize::new(0)),
            pools: Mutex::new(VecDeque::new()),
            max_cached,
            total_slots,
        }
    }

    #[inline]
    pub(crate) fn max_cached(&self) -> usize {
        self.max_cached
    }

    #[inline]
    pub(crate) fn total_slots(&self) -> u32 {
        self.total_slots
    }

    #[cfg(test)]
    pub(crate) fn live_cached_count(&self) -> usize {
        self.live_cached.load(Ordering::Relaxed)
    }

    pub(crate) fn register_pool(&self, pool: &ModuleInstancePool) {
        if let Ok(mut pools) = self.pools.lock() {
            pools.retain(|w| w.strong_count() > 0);
            pools.push_back(Arc::downgrade(pool));
        }
    }

    #[inline]
    pub(crate) fn acquire_lease(&self) -> SlotLease {
        self.live_cached.fetch_add(1, Ordering::Relaxed);
        SlotLease(Arc::clone(&self.live_cached))
    }

    /// Evicts idle cached instances (never holding two locks simultaneously) until
    /// `live_cached < max_cached`, or no idle instances remain.
    pub(crate) fn evict_to_budget(&self, skip_pool: &ModuleInstancePool) {
        while self.live_cached.load(Ordering::Relaxed) >= self.max_cached {
            if !self.evict_one(Some(skip_pool)) {
                break;
            }
        }
    }

    /// Evicts up to `count` idle cached instances across any module sharing this engine
    /// (used to recover transparently if concurrent executions temporarily exhaust pool slots).
    pub(crate) fn evict_up_to(&self, count: usize) -> usize {
        let mut evicted = 0;
        for _ in 0..count {
            if self.evict_one(None) {
                evicted += 1;
            } else {
                break;
            }
        }
        evicted
    }

    fn evict_one(&self, skip_pool: Option<&ModuleInstancePool>) -> bool {
        let candidates_len = self.pools.lock().map_or(0, |p| p.len());
        for _ in 0..candidates_len {
            let candidate = {
                let Ok(mut pools) = self.pools.lock() else {
                    return false;
                };
                let Some(weak) = pools.pop_front() else {
                    return false;
                };
                let Some(strong) = weak.upgrade() else {
                    // Dead module pool; prune and continue.
                    continue;
                };
                pools.push_back(weak);
                strong
            };

            if skip_pool.is_some_and(|skip| Arc::ptr_eq(&candidate, skip)) {
                continue;
            }

            let popped = candidate.lock().ok().and_then(|mut v| v.pop());
            if let Some(evicted) = popped {
                // Dropping `evicted` outside both mutexes frees its Wasmtime pooling slot and
                // decrements `live_cached` via `SlotLease::drop`.
                drop(evicted);
                return true;
            }
        }
        false
    }
}

/// Maximum distinct memory-growing action names tracked per compiled module so actions that
/// grow backing linear memory beyond `declared_initial_pages` (e.g. `pbench::mem`) instantiate
/// directly from Wasmtime's `MemoryPool` instead of popping and destroying the warm 1-page
/// `CachedInstance` needed by all non-growing actions on the same contract.
const MAX_TRACKED_GROW_ACTIONS: usize = 4;

pub(crate) struct CompiledBackend {
    pub engine: Engine,
    pub pool_registry: Arc<EnginePoolRegistry>,
    pub instance_pre: Arc<InstancePre<CachedStoreState>>,
    pub exports: PreResolvedExports,
    pub declared_initial_pages: Option<u32>,
    pub declared_max_pages: Option<u32>,
    pub initial_data: Arc<Vec<PreparedDataSegment>>,
    pub instance_pool: ModuleInstancePool,
    pub non_reusable_grow_actions: [AtomicU64; MAX_TRACKED_GROW_ACTIONS],
}

impl CompiledBackend {
    #[inline]
    fn is_known_grow_action(&self, action: u64) -> bool {
        action != 0
            && self
                .non_reusable_grow_actions
                .iter()
                .any(|slot| slot.load(Ordering::Relaxed) == action)
    }

    #[inline]
    fn record_grow_action(&self, action: u64) {
        if action == 0 {
            return;
        }
        for slot in &self.non_reusable_grow_actions {
            let cur = slot.load(Ordering::Relaxed);
            if cur == action {
                return;
            }
            if cur == 0
                && slot
                    .compare_exchange(0, action, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
        }
    }
}

pub(crate) fn build_compiled_backend(
    engine: &Engine,
    pool_registry: &Arc<EnginePoolRegistry>,
    compiled_module: Arc<Module>,
    internal_exports: &InternalExportNames,
    initial_data: Arc<Vec<PreparedDataSegment>>,
    host_registry_fingerprint: Option<Checksum256>,
    resolved_env_imports: &[(String, HostFunctionId)],
) -> Result<CompiledBackend, EngineError> {
    let mut declared_initial_pages = None;
    let mut declared_max_pages = None;
    if let Some(ref mem_export) = internal_exports.memory {
        for export in compiled_module.exports() {
            if export.name() == mem_export
                && let ExternType::Memory(mem_ty) = export.ty()
            {
                declared_initial_pages = Some(mem_ty.minimum() as u32);
                declared_max_pages = mem_ty.maximum().map(|m| m as u32);
                break;
            }
        }
    }

    let mut env_imports = Vec::new();
    let mut injected_imports = Vec::new();
    for import in compiled_module.imports() {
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
                let name = import.name();
                let host_fn_id = if let Some((_, id)) =
                    resolved_env_imports.iter().find(|(n, _)| n == name)
                {
                    id.as_u16()
                } else if host_registry_fingerprint.is_some() {
                    return Err(EngineError::CompilationFailed {
                        reason: format!(
                            "env import `env.{name}` missing resolved numeric host function ID from validated registry"
                        ),
                    });
                } else {
                    // Unfingerprinted module: bind immutable core IDs (0..200) only;
                    // non-core imports stay `UNKNOWN_INTRINSIC_ID` so they dispatch by
                    // name through the active host's dispatch table even if module
                    // functions shift non-core numeric IDs.
                    lookup_intrinsic_id(name).map_or(UNKNOWN_INTRINSIC_ID, IntrinsicId::as_u16)
                };
                env_imports.push(EnvImportMeta {
                    name: name.to_owned(),
                    func_ty,
                    host_fn_id,
                });
            }
            INJECTED_MODULE_NAME => {
                injected_imports.push(import.name().to_owned());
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

    let linker = build_module_linker(engine, &env_imports, &injected_imports)?;
    let instance_pre = linker.instantiate_pre(&compiled_module).map_err(|err| {
        EngineError::InstantiationFailed {
            reason: format!("failed to pre-instantiate module imports: {err}"),
        }
    })?;
    let exports = PreResolvedExports::from_module(&compiled_module, internal_exports);
    let instance_pool = Arc::new(Mutex::new(Vec::new()));
    pool_registry.register_pool(&instance_pool);

    Ok(CompiledBackend {
        engine: engine.clone(),
        pool_registry: Arc::clone(pool_registry),
        instance_pre: Arc::new(instance_pre),
        exports,
        declared_initial_pages,
        declared_max_pages,
        initial_data,
        instance_pool,
        non_reusable_grow_actions: std::array::from_fn(|_| AtomicU64::new(0)),
    })
}

/// Holds the temporary Winch [`CompiledBackend`] for a cold [`WasmtimeTier::Tiered`] module
/// until background out-of-process Cranelift promotion completes, then drops the entire Winch
/// compiled module (`InstancePre`, compiled code, linker closures, and `instance_pool`) so both
/// tiers are never retained in RAM simultaneously.
struct TieredWinchHolder {
    dropped: AtomicBool,
    winch: Mutex<Option<Arc<CompiledBackend>>>,
}

impl TieredWinchHolder {
    fn new(winch: CompiledBackend) -> Self {
        Self {
            dropped: AtomicBool::new(false),
            winch: Mutex::new(Some(Arc::new(winch))),
        }
    }

    #[inline]
    fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }

    /// Releases the superseded Winch [`CompiledBackend`] outside the mutex. Idempotent and
    /// lock-free once already dropped.
    #[inline]
    fn release(&self) {
        if self.dropped.load(Ordering::Acquire) {
            return;
        }
        let taken = match self.winch.lock() {
            Ok(mut guard) => {
                self.dropped.store(true, Ordering::Release);
                guard.take()
            }
            Err(poisoned) => {
                self.dropped.store(true, Ordering::Release);
                poisoned.into_inner().take()
            }
        };
        if let Some(winch) = taken {
            // Proactively clear any remaining idle Winch instances so their pooling slots return
            // immediately even if another thread holds a temporary in-flight execution clone.
            if let Ok(mut pool) = winch.instance_pool.lock() {
                pool.clear();
            }
            drop(winch);
        }
    }

    #[inline]
    fn get(&self) -> Option<Arc<CompiledBackend>> {
        if self.dropped.load(Ordering::Acquire) {
            return None;
        }
        match self.winch.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    #[cfg(test)]
    fn downgrade_winch(&self) -> Option<Weak<CompiledBackend>> {
        self.winch
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::downgrade))
    }
}

enum ActiveBackendRef<'a> {
    Borrowed(&'a CompiledBackend),
    OwnedWinch(Arc<CompiledBackend>),
}

impl std::ops::Deref for ActiveBackendRef<'_> {
    type Target = CompiledBackend;

    #[inline]
    fn deref(&self) -> &CompiledBackend {
        match self {
            Self::Borrowed(b) => b,
            Self::OwnedWinch(arc) => arc,
        }
    }
}

enum PreparedBackend {
    Compiled(CompiledBackend),
    TieredCold(Arc<TieredWinchHolder>),
    InterpreterFallback { wasmi_module: WasmiPreparedModule },
}

/// Prepared, compiled Wasmtime module handle held by [`WasmtimeEngine`].
///
/// Cheap to clone (`Arc`-backed) and safe to share across threads. Clones share the same
/// reusable clean-slate `wasmtime::Store` instance pool and (under [`WasmtimeTier::Tiered`])
/// the same lock-free background Cranelift promotion slot.
#[derive(Clone)]
pub struct WasmtimePreparedModule {
    code_hash: Checksum256,
    profile: ProfileId,
    engine_id: &'static str,
    compiled_tier: WasmtimeTier,
    fell_back_to_winch: bool,
    fallback_reason: Option<Arc<str>>,
    may_shrink_memory: bool,
    has_start: bool,
    env_import_in_table: bool,
    softfloat_placement: SoftFloatPlacement,
    call_depth_policy: CallDepthPolicy,
    internal_exports: Arc<InternalExportNames>,
    initial_data_segments: Arc<Vec<ActiveDataSegment>>,
    host_registry_fingerprint: Option<Checksum256>,
    backend: Arc<PreparedBackend>,
    promotion_slot: Option<Arc<OnceLock<PromotionOutcome>>>,
    stack_fallback_source: Arc<Mutex<Option<Box<RewrittenModule>>>>,
    stack_fallback_wasmi: Arc<OnceLock<Result<WasmiPreparedModule, EngineError>>>,
}

impl fmt::Debug for WasmtimePreparedModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmtimePreparedModule")
            .field("code_hash", &self.code_hash)
            .field("profile", &self.profile)
            .field("engine_id", &self.engine_id)
            .field("compiled_tier", &self.compiled_tier())
            .field("is_cranelift_promoted", &self.is_cranelift_promoted())
            .field("fell_back_to_winch", &self.fell_back_to_winch())
            .field("fallback_reason", &self.fallback_reason())
            .field("may_shrink_memory", &self.may_shrink_memory)
            .field(
                "uses_interpreter_fallback",
                &self.uses_interpreter_fallback(),
            )
            .field("has_start", &self.has_start)
            .field("cached_instances", &self.cached_instance_count())
            .finish()
    }
}

impl WasmtimePreparedModule {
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

    /// Returns `true` if this module declares a WebAssembly `start` function (`section 8`).
    #[must_use]
    pub const fn has_start(&self) -> bool {
        self.has_start
    }

    /// Returns the active linear-memory data segments in original instantiation order.
    #[must_use]
    pub fn initial_data_segments(&self) -> &[ActiveDataSegment] {
        &self.initial_data_segments
    }

    /// Releases the superseded Winch [`CompiledBackend`] (`InstancePre`, compiled module, and
    /// Winch instance pool) as soon as background Cranelift promotion succeeds.
    #[inline]
    fn release_superseded_winch_if_promoted(&self) {
        if let PreparedBackend::TieredCold(holder) = &*self.backend
            && !holder.is_dropped()
            && self
                .promotion_slot
                .as_ref()
                .and_then(|slot| slot.get())
                .is_some_and(|outcome| matches!(outcome, PromotionOutcome::Promoted(_)))
        {
            holder.release();
        }
    }

    /// Returns `true` if this prepared module currently retains a live Winch compiled backend in
    /// RAM. Under [`WasmtimeTier::Tiered`], returns `false` once Cranelift promotion finishes and
    /// drops the superseded Winch artifact.
    #[must_use]
    pub fn has_live_winch_backend(&self) -> bool {
        self.release_superseded_winch_if_promoted();
        match &*self.backend {
            PreparedBackend::Compiled(_) => self.compiled_tier == WasmtimeTier::WinchBaseline,
            PreparedBackend::TieredCold(holder) => !holder.is_dropped(),
            PreparedBackend::InterpreterFallback { .. } => false,
        }
    }

    #[cfg(test)]
    fn winch_backend_weak(&self) -> Option<Weak<CompiledBackend>> {
        match &*self.backend {
            PreparedBackend::TieredCold(holder) => holder.downgrade_winch(),
            PreparedBackend::Compiled(_) | PreparedBackend::InterpreterFallback { .. } => None,
        }
    }

    /// Returns the actual compilation tier currently backing this prepared module (`WinchBaseline`
    /// while running on Winch or after OOP Cranelift fallback; `CraneliftOptimizing` once a
    /// verified `.cwasm` artifact is loaded or promoted in the background).
    #[must_use]
    pub fn compiled_tier(&self) -> WasmtimeTier {
        if self
            .promotion_slot
            .as_ref()
            .and_then(|slot| slot.get())
            .is_some_and(|outcome| matches!(outcome, PromotionOutcome::Promoted(_)))
        {
            self.release_superseded_winch_if_promoted();
            return WasmtimeTier::CraneliftOptimizing;
        }
        self.compiled_tier
    }

    /// Returns `true` if this prepared module is currently backed by a verified out-of-process
    /// Cranelift artifact (either immediately loaded from cache / synchronous OOP compilation,
    /// or promoted asynchronously in the background under [`WasmtimeTier::Tiered`]).
    #[must_use]
    pub fn is_cranelift_promoted(&self) -> bool {
        if self.uses_interpreter_fallback() {
            return false;
        }
        if self.compiled_tier == WasmtimeTier::CraneliftOptimizing {
            return true;
        }
        if self
            .promotion_slot
            .as_ref()
            .and_then(|slot| slot.get())
            .is_some_and(|outcome| matches!(outcome, PromotionOutcome::Promoted(_)))
        {
            self.release_superseded_winch_if_promoted();
            return true;
        }
        false
    }

    /// Returns `true` if OOP Cranelift compilation timed out, failed, or was skipped due to
    /// queue saturation, transparently falling back to Winch.
    #[must_use]
    pub fn fell_back_to_winch(&self) -> bool {
        if self.fell_back_to_winch {
            return true;
        }
        self.promotion_slot
            .as_ref()
            .and_then(|slot| slot.get())
            .is_some_and(|outcome| matches!(outcome, PromotionOutcome::Failed(_)))
    }

    /// Returns the human-readable diagnostic reason when [`Self::fell_back_to_winch`] is `true`.
    #[must_use]
    pub fn fallback_reason(&self) -> Option<&str> {
        if let Some(ref reason) = self.fallback_reason {
            return Some(reason.as_ref());
        }
        match self.promotion_slot.as_ref().and_then(|slot| slot.get()) {
            Some(PromotionOutcome::Failed(reason)) => Some(reason.as_ref()),
            _ => None,
        }
    }

    /// Returns `true` if this module is transparently routed through the `wasmi` reference
    /// interpreter for Antelope's signed-negative `memory.grow` shrinking semantics.
    #[must_use]
    pub fn uses_interpreter_fallback(&self) -> bool {
        matches!(&*self.backend, PreparedBackend::InterpreterFallback { .. })
    }

    fn get_or_prepare_stack_fallback(
        &self,
        wasmi_engine: &WasmiEngine,
    ) -> Result<(&WasmiPreparedModule, Option<Duration>), EngineError> {
        if let Some(res) = self.stack_fallback_wasmi.get() {
            return res.as_ref().map(|m| (m, None)).map_err(Clone::clone);
        }
        let t0 = Instant::now();
        let res = self.stack_fallback_wasmi.get_or_init(|| {
            let source = self
                .stack_fallback_source
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or_else(|| EngineError::InstantiationFailed {
                    reason: "stack-fallback WASM source unavailable".to_owned(),
                })?;
            wasmi_engine.prepare(&source)
        });
        let dur = t0.elapsed();
        res.as_ref().map(|m| (m, Some(dur))).map_err(Clone::clone)
    }

    /// Returns the number of currently pooled reusable `wasmtime::Store` instances for this
    /// module's active backend.
    #[must_use]
    pub fn cached_instance_count(&self) -> usize {
        match &*self.backend {
            PreparedBackend::Compiled(primary) => {
                primary.instance_pool.lock().map_or(0, |pool| pool.len())
            }
            PreparedBackend::TieredCold(holder) => {
                if let Some(PromotionOutcome::Promoted(promoted)) =
                    self.promotion_slot.as_ref().and_then(|slot| slot.get())
                {
                    holder.release();
                    return promoted.instance_pool.lock().map_or(0, |pool| pool.len());
                }
                holder.get().map_or(0, |winch| {
                    winch.instance_pool.lock().map_or(0, |pool| pool.len())
                })
            }
            PreparedBackend::InterpreterFallback { wasmi_module } => {
                wasmi_module.cached_instance_count()
            }
        }
    }
}

impl PreparedModule for WasmtimePreparedModule {
    fn code_hash(&self) -> Checksum256 {
        self.code_hash
    }

    fn profile_id(&self) -> ProfileId {
        self.profile
    }

    fn engine_id(&self) -> &'static str {
        self.engine_id
    }

    fn may_shrink_memory(&self) -> bool {
        self.may_shrink_memory
    }
}

struct PendingWinchPromotion {
    slot: Weak<OnceLock<PromotionOutcome>>,
    holder: Weak<TieredWinchHolder>,
}

/// Real Wasmtime `51.0.2` [`WasmEngine`] supporting Winch single-pass baseline compilation,
/// synchronous out-of-process Cranelift optimization, and live non-blocking Winch -> background
/// out-of-process Cranelift hot-contract tiering.
#[derive(Clone)]
pub struct WasmtimeEngine {
    config: WasmtimeEngineConfig,
    winch_engine: Engine,
    winch_pooling: PoolingRuntimeSettings,
    winch_pool_registry: Arc<EnginePoolRegistry>,
    cranelift_engine: Option<Engine>,
    cranelift_pooling: Option<PoolingRuntimeSettings>,
    cranelift_pool_registry: Option<Arc<EnginePoolRegistry>>,
    config_fingerprint: [u8; 32],
    epoch_driver: Arc<EpochDriver>,
    wasmi_fallback: WasmiEngine,
    oop_cache: Arc<OopCraneliftCache>,
    tiered_worker: Option<Arc<TieredCompilerWorker>>,
    pending_winch_promotions: Arc<Mutex<Vec<PendingWinchPromotion>>>,
    pending_winch_count: Arc<AtomicUsize>,
    last_reaped_tiered_completions: Arc<AtomicU64>,
    compiler_bin: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    code_cache_binding: Arc<CodeCacheBinding>,
    strict_thread_stack_check: bool,
    stack_fallback_count: Arc<AtomicU64>,
    pool_fallback_count: Arc<AtomicU64>,
    last_pool_fallback_reason: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for WasmtimeEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmtimeEngine")
            .field("config", &self.config)
            .field("winch_pooling", &self.winch_pooling)
            .field("cranelift_pooling", &self.cranelift_pooling)
            .field("config_fingerprint", &hex::encode(self.config_fingerprint))
            .field("epoch_driver", &self.epoch_driver)
            .field("tiered_stats", &self.tiered_stats())
            .field("compiler_bin", &self.compiler_bin)
            .field("cache_dir", &self.cache_dir)
            .field("code_cache_binding", &self.code_cache_binding)
            .finish()
    }
}

impl WasmtimeEngine {
    /// Creates a new [`WasmtimeEngine`] after validating all Winch/Cranelift invariants.
    pub fn new(config: WasmtimeEngineConfig, wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        config
            .validate(wasm_cfg)
            .map_err(|err| EngineError::InvalidConfig {
                reason: err.to_string(),
            })?;

        let settings = config.shared_settings();
        let primary_pooling = PoolingRuntimeSettings::for_wasm_config(wasm_cfg);
        let winch_pooling = match config.tier {
            WasmtimeTier::WinchBaseline => primary_pooling,
            WasmtimeTier::CraneliftOptimizing | WasmtimeTier::Tiered => {
                PoolingRuntimeSettings::lean_winch_for_wasm_config(wasm_cfg)
            }
        };
        let winch_engine = build_winch_runtime_engine(settings, winch_pooling)?;
        let winch_pool_registry = Arc::new(EnginePoolRegistry::new(
            winch_pooling.total_slots,
            winch_pooling.max_engine_cached_instances(),
        ));
        let (cranelift_engine, cranelift_pooling, cranelift_pool_registry, config_fingerprint) =
            match config.tier {
                WasmtimeTier::WinchBaseline => {
                    let fp = compute_config_fingerprint(settings, &winch_engine);
                    (None, None, None, fp)
                }
                WasmtimeTier::CraneliftOptimizing | WasmtimeTier::Tiered => {
                    let cl_engine = build_cranelift_runtime_engine(settings, primary_pooling)?;
                    let fp = compute_config_fingerprint(settings, &cl_engine);
                    let cl_reg = Arc::new(EnginePoolRegistry::new(
                        primary_pooling.total_slots,
                        primary_pooling.max_engine_cached_instances(),
                    ));
                    (Some(cl_engine), Some(primary_pooling), Some(cl_reg), fp)
                }
            };

        let mut engines_for_epoch = vec![winch_engine.clone()];
        if let Some(ref cl) = cranelift_engine {
            engines_for_epoch.push(cl.clone());
        }
        let epoch_driver = Arc::new(EpochDriver::new(engines_for_epoch));

        let wasmi_cfg = WasmiEngineConfig {
            max_stack_frames: wasm_cfg
                .max_call_depth
                .saturating_add(WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM),
            ..WasmiEngineConfig::default()
        };
        let wasmi_fallback = WasmiEngine::new(wasmi_cfg, wasm_cfg)?;
        let oop_cache = Arc::new(OopCraneliftCache::default());
        let tiered_worker = match config.tier {
            WasmtimeTier::Tiered => {
                let cl_engine =
                    cranelift_engine
                        .as_ref()
                        .ok_or_else(|| EngineError::InvalidConfig {
                            reason: "Cranelift engine missing in Tiered mode".to_owned(),
                        })?;
                let cl_reg =
                    cranelift_pool_registry
                        .as_ref()
                        .ok_or_else(|| EngineError::InvalidConfig {
                            reason: "Cranelift pool registry missing in Tiered mode".to_owned(),
                        })?;
                Some(Arc::new(TieredCompilerWorker::new(
                    cl_engine.clone(),
                    Arc::clone(cl_reg),
                    Arc::clone(&oop_cache),
                )?))
            }
            WasmtimeTier::WinchBaseline | WasmtimeTier::CraneliftOptimizing => None,
        };

        Ok(Self {
            config,
            winch_engine,
            winch_pooling,
            winch_pool_registry,
            cranelift_engine,
            cranelift_pooling,
            cranelift_pool_registry,
            config_fingerprint,
            epoch_driver,
            wasmi_fallback,
            oop_cache,
            tiered_worker,
            pending_winch_promotions: Arc::new(Mutex::new(Vec::new())),
            pending_winch_count: Arc::new(AtomicUsize::new(0)),
            last_reaped_tiered_completions: Arc::new(AtomicU64::new(0)),
            compiler_bin: None,
            cache_dir: None,
            code_cache_binding: Arc::new(CodeCacheBinding::spring_builtin()),
            strict_thread_stack_check: false,
            stack_fallback_count: Arc::new(AtomicU64::new(0)),
            pool_fallback_count: Arc::new(AtomicU64::new(0)),
            last_pool_fallback_reason: Arc::new(Mutex::new(None)),
        })
    }

    /// Convenience constructor for a Winch baseline engine sized for `wasm_cfg`.
    pub fn winch(wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        Self::new(WasmtimeEngineConfig::winch_for(wasm_cfg), wasm_cfg)
    }

    /// Convenience constructor for an out-of-process Cranelift optimizing engine sized for `wasm_cfg`.
    pub fn cranelift(wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        Self::new(WasmtimeEngineConfig::cranelift_for(wasm_cfg), wasm_cfg)
    }

    /// Convenience constructor for a live tiered engine (instant Winch baseline readiness +
    /// non-blocking background out-of-process Cranelift promotion) sized for `wasm_cfg`.
    pub fn tiered(wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        Self::new(WasmtimeEngineConfig::tiered_for(wasm_cfg), wasm_cfg)
    }

    /// Compiles a tiny module through the out-of-process Cranelift compiler.
    ///
    /// `Ok` means the compiler binary accepted the module and echoed this process's
    /// `WASMTIME_VERSION`. A missing binary or an envelope version mismatch is `Err` so the
    /// node can warn at startup instead of discovering the mismatch on the first contract.
    /// Winch-only engines have nothing to check and return `Ok`.
    pub fn check_oop_compiler(&self) -> Result<(), String> {
        let Some(engine) = self.cranelift_engine.as_ref() else {
            return Ok(());
        };
        use sha2::Digest;
        // Minimal valid module. The probe only needs the compiler to emit an envelope.
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let digest: [u8; 32] = sha2::Sha256::digest(wasm).into();
        compile_out_of_process(
            engine,
            &self.oop_cache,
            self.config.shared_settings(),
            self.config_fingerprint,
            Checksum256(digest),
            &wasm,
            &self.code_cache_binding,
            self.config.cranelift.compile_timeout_ms.max(5_000),
            self.compiler_bin.as_deref(),
            None,
        )
        .map(|_| ())
    }

    /// Overrides the path to the `antelope-cranelift-compiler` worker binary.
    #[must_use]
    pub fn with_compiler_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.compiler_bin = Some(path.into());
        self
    }

    /// Enables verified on-disk `.cwasm` caching under `dir`.
    #[must_use]
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// Binds every compiled `.cwasm` artifact this engine writes, loads, or asks the
    /// out-of-process compiler for to `binding` (profile_id, profile module name and version,
    /// host registry fingerprint). Defaults to [`CodeCacheBinding::spring_builtin`].
    ///
    /// A module whose validated host registry fingerprint differs from the binding's is bound
    /// to the module's own fingerprint, so an artifact is always keyed by the registry its
    /// code was validated against.
    #[must_use]
    pub fn with_code_cache_binding(mut self, binding: CodeCacheBinding) -> Self {
        self.code_cache_binding = Arc::new(binding);
        self
    }

    /// Returns the binding applied to this engine's compiled `.cwasm` artifacts.
    #[must_use]
    pub fn code_cache_binding(&self) -> &CodeCacheBinding {
        &self.code_cache_binding
    }

    /// The binding for one module's artifacts: this engine's, with the module's validated
    /// host registry fingerprint when it has one.
    fn module_code_cache_binding(&self, module: &RewrittenModule) -> Arc<CodeCacheBinding> {
        match module.host_registry_fingerprint {
            Some(fp) if fp != self.code_cache_binding.host_registry_fingerprint() => {
                Arc::new(self.code_cache_binding.with_host_registry_fingerprint(fp))
            }
            _ => Arc::clone(&self.code_cache_binding),
        }
    }

    /// Configures bounded LRU capacity limits for the in-memory OOP Cranelift module cache
    /// (`max_modules`, `max_bytes`) and the bounded negative cache (`max_negative_entries`)
    /// (PRR-038, PRR-076).
    #[must_use]
    pub fn with_oop_cache_limits(
        self,
        max_modules: usize,
        max_bytes: usize,
        max_negative_entries: usize,
    ) -> Self {
        self.oop_cache
            .reconfigure_limits(max_modules, max_bytes, max_negative_entries);
        self
    }

    /// When `true`, `execute()` returns `Err(EngineError::InstantiationFailed)` instead of
    /// transparently falling back to `wasmi` whenever the calling OS thread has less remaining
    /// stack than `max_wasm_stack_bytes + MIN_EXEC_HOST_HEADROOM_BYTES` (PRR-075).
    #[must_use]
    pub const fn with_strict_thread_stack_check(mut self, strict: bool) -> Self {
        self.strict_thread_stack_check = strict;
        self
    }

    /// Returns a snapshot of the bounded OOP Cranelift positive and negative cache telemetry.
    #[must_use]
    pub fn oop_cache_stats(&self) -> OopCacheStats {
        self.oop_cache.stats()
    }

    /// Returns the cumulative number of `execute()` invocations routed to the heap-stacked
    /// `wasmi` fallback because the calling OS thread's remaining stack was below
    /// `max_wasm_stack_bytes + MIN_EXEC_HOST_HEADROOM_BYTES` (PRR-075).
    #[must_use]
    pub fn stack_fallback_count(&self) -> u64 {
        self.stack_fallback_count.load(Ordering::Acquire)
    }

    /// Returns the cumulative number of nested `execute()` invocations (`depth > 0`) routed to
    /// a fresh heap-backed `wasmi` fallback instance because all Wasmtime pooling allocator slots
    /// were actively held by outer execution frames (sync_call invariant B6).
    #[must_use]
    pub fn pool_fallback_count(&self) -> u64 {
        self.pool_fallback_count.load(Ordering::Acquire)
    }

    /// Returns the diagnostic reason recorded for the most recent nested pool-exhaustion
    /// fallback, if any.
    #[must_use]
    pub fn last_pool_fallback_reason(&self) -> Option<String> {
        self.last_pool_fallback_reason
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
    }

    /// Verifies that the calling OS thread currently has enough remaining stack space for
    /// safe native Wasmtime execution (`max_wasm_stack_bytes + MIN_EXEC_HOST_HEADROOM_BYTES`),
    /// returning the remaining stack bytes on success or a descriptive `EngineError` (PRR-075).
    pub fn verify_current_thread_stack(&self) -> Result<usize, EngineError> {
        let min_remaining = self
            .config
            .winch
            .max_wasm_stack_bytes
            .saturating_add(WinchConfig::MIN_EXEC_HOST_HEADROOM_BYTES);
        match current_thread_stack_remaining_bytes() {
            Some(remaining) if remaining < min_remaining => Err(EngineError::InstantiationFailed {
                reason: format!(
                    "calling OS thread has only {remaining} B stack remaining, below safe minimum {min_remaining} B (max_wasm_stack_bytes={} + host_headroom={}); spawn execution thread with at least {} B stack (`WinchConfig::required_os_thread_stack_bytes`)",
                    self.config.winch.max_wasm_stack_bytes,
                    WinchConfig::MIN_EXEC_HOST_HEADROOM_BYTES,
                    self.config.winch.required_thread_stack_bytes(),
                ),
            }),
            Some(remaining) => Ok(remaining),
            None => Ok(min_remaining),
        }
    }

    /// Returns the validated configuration.
    #[must_use]
    pub const fn config(&self) -> &WasmtimeEngineConfig {
        &self.config
    }

    /// Returns the SHA-256 fingerprint binding cached `.cwasm` artifacts to this exact
    /// Wasmtime version, target triple, and compiler configuration.
    #[must_use]
    pub const fn config_fingerprint(&self) -> [u8; 32] {
        self.config_fingerprint
    }

    /// Tracks a newly enqueued cold `Tiered` module so its superseded Winch artifact is dropped
    /// promptly as soon as background Cranelift promotion completes (even if the module itself is
    /// not called again immediately).
    fn register_pending_winch_promotion(
        &self,
        slot: &Arc<OnceLock<PromotionOutcome>>,
        holder: &Arc<TieredWinchHolder>,
    ) {
        match slot.get() {
            Some(PromotionOutcome::Promoted(_)) => {
                holder.release();
                return;
            }
            Some(PromotionOutcome::Failed(_)) => return,
            None => {}
        }
        let mut to_release = Vec::new();
        if let Ok(mut pending) = self.pending_winch_promotions.lock() {
            pending.retain(|entry| {
                let Some(s) = entry.slot.upgrade() else {
                    return false;
                };
                let Some(h) = entry.holder.upgrade() else {
                    return false;
                };
                match s.get() {
                    Some(PromotionOutcome::Promoted(_)) => {
                        to_release.push(h);
                        false
                    }
                    Some(PromotionOutcome::Failed(_)) => false,
                    None => true,
                }
            });
            // Re-check `slot.get()` *under* the `pending_winch_promotions` mutex so a concurrent
            // background promotion + `reap_promoted_winch_backends` advancing
            // `last_reaped_tiered_completions` cannot race past insertion and orphan `holder`.
            match slot.get() {
                Some(PromotionOutcome::Promoted(_)) => {
                    to_release.push(Arc::clone(holder));
                }
                Some(PromotionOutcome::Failed(_)) => {}
                None => {
                    pending.push(PendingWinchPromotion {
                        slot: Arc::downgrade(slot),
                        holder: Arc::downgrade(holder),
                    });
                }
            }
            self.pending_winch_count
                .store(pending.len(), Ordering::Release);
        }
        for h in to_release {
            h.release();
        }
    }

    /// Lock-free fast-path sweep releasing superseded Winch compiled backends for any `Tiered`
    /// modules whose background OOP Cranelift promotion completed.
    #[inline]
    fn reap_promoted_winch_backends(&self) {
        if self.pending_winch_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let Some(ref worker) = self.tiered_worker else {
            return;
        };
        let stats = worker.stats();
        let completed = stats.promoted.saturating_add(stats.fallbacks);
        if completed == self.last_reaped_tiered_completions.load(Ordering::Acquire) {
            return;
        }
        self.reap_promoted_winch_backends_slow(completed);
    }

    #[cold]
    fn reap_promoted_winch_backends_slow(&self, completed: u64) {
        let mut to_release = Vec::new();
        if let Ok(mut pending) = self.pending_winch_promotions.lock() {
            pending.retain(|entry| {
                let Some(slot) = entry.slot.upgrade() else {
                    return false;
                };
                let Some(holder) = entry.holder.upgrade() else {
                    return false;
                };
                match slot.get() {
                    Some(PromotionOutcome::Promoted(_)) => {
                        to_release.push(holder);
                        false
                    }
                    Some(PromotionOutcome::Failed(_)) => false,
                    None => true,
                }
            });
            self.pending_winch_count
                .store(pending.len(), Ordering::Release);
            self.last_reaped_tiered_completions
                .fetch_max(completed, Ordering::Release);
        }
        for holder in to_release {
            holder.release();
        }
    }

    /// Returns cumulative background tiering telemetry (`queued`, `promoted`, `fallbacks`,
    /// `cache_hits`). Returns all zeroes on non-tiered engines.
    #[must_use]
    pub fn tiered_stats(&self) -> TieredCompileStats {
        self.reap_promoted_winch_backends();
        self.tiered_worker
            .as_ref()
            .map_or_else(TieredCompileStats::default, |worker| worker.stats())
    }

    fn execute_via_wasmi_fallback(
        &self,
        module: &WasmtimePreparedModule,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let (wasmi_mod, compile_pause) =
            module.get_or_prepare_stack_fallback(&self.wasmi_fallback)?;
        let mut effective_invocation = *invocation;
        if let Some(dur) = compile_pause
            && let Some(updated_deadline_us) = host.pause_billing_for(dur)
        {
            effective_invocation.deadline_us = updated_deadline_us;
        }
        self.wasmi_fallback
            .execute(wasmi_mod, &effective_invocation, host)
    }
}

impl WasmEngine for WasmtimeEngine {
    type Module = WasmtimePreparedModule;

    fn engine_id(&self) -> &'static str {
        match self.config.tier {
            WasmtimeTier::WinchBaseline => WINCH_ENGINE_ID,
            WasmtimeTier::CraneliftOptimizing => CRANELIFT_ENGINE_ID,
            WasmtimeTier::Tiered => TIERED_ENGINE_ID,
        }
    }

    fn kind(&self) -> EngineKind {
        match self.config.tier {
            WasmtimeTier::WinchBaseline => EngineKind::BaselineCompiler,
            WasmtimeTier::CraneliftOptimizing | WasmtimeTier::Tiered => {
                EngineKind::OptimizingCompiler
            }
        }
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        self.config.winch.memory_shrink_strategy
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        self.prepare_until(module, None)
    }

    /// Only the `CraneliftOptimizing` tier waits for a compile that runs elsewhere, in the
    /// compiler process. The other tiers compile on the calling thread and ignore the limit.
    fn prepare_until(
        &self,
        module: &RewrittenModule,
        wait_until: Option<std::time::Instant>,
    ) -> Result<Self::Module, EngineError> {
        if module.wasm_bytes.is_empty() {
            return Err(EngineError::CompilationFailed {
                reason: "rewritten module bytes cannot be empty".to_owned(),
            });
        }

        // Transparent interpreter fallback for contracts that may invoke signed-negative
        // `memory.grow` shrinking (`MemoryShrinkStrategy::InterpreterFallback`).
        if module.may_shrink_memory
            && self.config.winch.memory_shrink_strategy == MemoryShrinkStrategy::InterpreterFallback
        {
            let wasmi_module = self.wasmi_fallback.prepare(module)?;
            return Ok(WasmtimePreparedModule {
                code_hash: module.code_hash,
                profile: module.profile,
                engine_id: self.engine_id(),
                compiled_tier: self.config.tier,
                fell_back_to_winch: false,
                fallback_reason: None,
                may_shrink_memory: module.may_shrink_memory,
                has_start: module.has_start,
                env_import_in_table: module.env_import_in_table,
                softfloat_placement: module.softfloat_placement,
                call_depth_policy: module.call_depth_policy,
                internal_exports: Arc::new(module.internal_exports.clone()),
                initial_data_segments: Arc::new(module.initial_data_segments.clone()),
                host_registry_fingerprint: module.host_registry_fingerprint,
                backend: Arc::new(PreparedBackend::InterpreterFallback { wasmi_module }),
                promotion_slot: None,
                stack_fallback_source: Arc::new(Mutex::new(None)),
                stack_fallback_wasmi: Arc::new(OnceLock::new()),
            });
        }

        let stack_fallback_source = Arc::new(Mutex::new(Some(Box::new(module.clone()))));
        let stack_fallback_wasmi = Arc::new(OnceLock::new());
        let internal_exports = Arc::new(module.internal_exports.clone());
        let initial_data_segments = Arc::new(module.initial_data_segments.clone());
        let initial_data: Arc<Vec<PreparedDataSegment>> = Arc::new(
            module
                .initial_data_segments
                .iter()
                .filter(|seg| !seg.bytes.is_empty())
                .map(|seg| PreparedDataSegment {
                    offset: seg.offset as usize,
                    bytes: seg.bytes.clone().into_boxed_slice(),
                })
                .collect(),
        );

        match self.config.tier {
            WasmtimeTier::WinchBaseline => {
                let compiled =
                    Module::new(&self.winch_engine, &module.wasm_bytes).map_err(|err| {
                        EngineError::CompilationFailed {
                            reason: format!("wasmtime Winch compilation failed: {err}"),
                        }
                    })?;
                let backend = build_compiled_backend(
                    &self.winch_engine,
                    &self.winch_pool_registry,
                    Arc::new(compiled),
                    &internal_exports,
                    initial_data,
                    module.host_registry_fingerprint,
                    &module.resolved_env_imports,
                )?;
                Ok(WasmtimePreparedModule {
                    code_hash: module.code_hash,
                    profile: module.profile,
                    engine_id: self.engine_id(),
                    compiled_tier: WasmtimeTier::WinchBaseline,
                    fell_back_to_winch: false,
                    fallback_reason: None,
                    may_shrink_memory: module.may_shrink_memory,
                    has_start: module.has_start,
                    env_import_in_table: module.env_import_in_table,
                    softfloat_placement: module.softfloat_placement,
                    call_depth_policy: module.call_depth_policy,
                    internal_exports,
                    initial_data_segments,
                    host_registry_fingerprint: module.host_registry_fingerprint,
                    backend: Arc::new(PreparedBackend::Compiled(backend)),
                    promotion_slot: None,
                    stack_fallback_source,
                    stack_fallback_wasmi,
                })
            }
            WasmtimeTier::CraneliftOptimizing => {
                let cl_engine =
                    self.cranelift_engine
                        .as_ref()
                        .ok_or_else(|| EngineError::InvalidConfig {
                            reason: "Cranelift engine missing in CraneliftOptimizing tier"
                                .to_owned(),
                        })?;
                let cl_registry = self.cranelift_pool_registry.as_ref().ok_or_else(|| {
                    EngineError::InvalidConfig {
                        reason: "Cranelift pool registry missing in CraneliftOptimizing tier"
                            .to_owned(),
                    }
                })?;

                let (
                    active_engine,
                    active_registry,
                    compiled_module,
                    compiled_tier,
                    fell_back_to_winch,
                    fallback_reason,
                ) = match compile_out_of_process_until(
                    cl_engine,
                    &self.oop_cache,
                    self.config.shared_settings(),
                    self.config_fingerprint,
                    module.code_hash,
                    &module.wasm_bytes,
                    &self.module_code_cache_binding(module),
                    self.config.cranelift.compile_timeout_ms,
                    self.compiler_bin.as_deref(),
                    self.cache_dir.as_deref(),
                    wait_until,
                ) {
                    Ok(compiled) => (
                        cl_engine,
                        cl_registry,
                        compiled,
                        WasmtimeTier::CraneliftOptimizing,
                        false,
                        None,
                    ),
                    // Not a failure of the module: falling back to Winch here would cache
                    // the slower tier for it because of one caller's deadline.
                    Err(OopCompileError::WaitLimit) => {
                        return Err(EngineError::PrepareLimitExceeded);
                    }
                    Err(OopCompileError::Busy) => return Err(EngineError::PrepareBusy),
                    // The fallback compiles on this thread and cannot be interrupted, so a
                    // caller whose limit has passed does not start it.
                    Err(OopCompileError::Failed(_))
                        if wait_until.is_some_and(|limit| std::time::Instant::now() >= limit) =>
                    {
                        return Err(EngineError::PrepareLimitExceeded);
                    }
                    Err(OopCompileError::Failed(reason)) => {
                        let fallback_mod = Module::new(&self.winch_engine, &module.wasm_bytes)
                            .map_err(|err| EngineError::CompilationFailed {
                                reason: format!(
                                    "OOP Cranelift failed ({reason}) and Winch fallback failed: {err}"
                                ),
                            })?;
                        (
                            &self.winch_engine,
                            &self.winch_pool_registry,
                            Arc::new(fallback_mod),
                            WasmtimeTier::WinchBaseline,
                            true,
                            Some(Arc::from(reason)),
                        )
                    }
                };

                let backend = build_compiled_backend(
                    active_engine,
                    active_registry,
                    compiled_module,
                    &internal_exports,
                    initial_data,
                    module.host_registry_fingerprint,
                    &module.resolved_env_imports,
                )?;
                Ok(WasmtimePreparedModule {
                    code_hash: module.code_hash,
                    profile: module.profile,
                    engine_id: self.engine_id(),
                    compiled_tier,
                    fell_back_to_winch,
                    fallback_reason,
                    may_shrink_memory: module.may_shrink_memory,
                    has_start: module.has_start,
                    env_import_in_table: module.env_import_in_table,
                    softfloat_placement: module.softfloat_placement,
                    call_depth_policy: module.call_depth_policy,
                    internal_exports,
                    initial_data_segments,
                    host_registry_fingerprint: module.host_registry_fingerprint,
                    backend: Arc::new(PreparedBackend::Compiled(backend)),
                    promotion_slot: None,
                    stack_fallback_source,
                    stack_fallback_wasmi,
                })
            }
            WasmtimeTier::Tiered => {
                self.reap_promoted_winch_backends();
                let cl_engine =
                    self.cranelift_engine
                        .as_ref()
                        .ok_or_else(|| EngineError::InvalidConfig {
                            reason: "Cranelift engine missing in Tiered mode".to_owned(),
                        })?;
                let cl_registry = self.cranelift_pool_registry.as_ref().ok_or_else(|| {
                    EngineError::InvalidConfig {
                        reason: "Cranelift pool registry missing in Tiered mode".to_owned(),
                    }
                })?;
                let worker =
                    self.tiered_worker
                        .as_ref()
                        .ok_or_else(|| EngineError::InvalidConfig {
                            reason: "tiered background worker missing in Tiered mode".to_owned(),
                        })?;

                // Fast path: if a verified in-memory or on-disk `.aclr` OOP Cranelift
                // artifact already exists for `(code_hash, rewritten_sha256, wasmtime_version,
                // config_fingerprint, binding)`, deserialize and return it immediately as Cranelift!
                let binding = self.module_code_cache_binding(module);
                if let Some(cached_cl) = lookup_cached_cwasm(
                    cl_engine,
                    &self.oop_cache,
                    self.config_fingerprint,
                    module.code_hash,
                    &module.wasm_bytes,
                    &binding,
                    self.cache_dir.as_deref(),
                ) {
                    let backend = build_compiled_backend(
                        cl_engine,
                        cl_registry,
                        cached_cl,
                        &internal_exports,
                        initial_data,
                        module.host_registry_fingerprint,
                        &module.resolved_env_imports,
                    )?;
                    worker.record_cache_hit();
                    return Ok(WasmtimePreparedModule {
                        code_hash: module.code_hash,
                        profile: module.profile,
                        engine_id: self.engine_id(),
                        compiled_tier: WasmtimeTier::CraneliftOptimizing,
                        fell_back_to_winch: false,
                        fallback_reason: None,
                        may_shrink_memory: module.may_shrink_memory,
                        has_start: module.has_start,
                        env_import_in_table: module.env_import_in_table,
                        softfloat_placement: module.softfloat_placement,
                        call_depth_policy: module.call_depth_policy,
                        internal_exports,
                        initial_data_segments,
                        host_registry_fingerprint: module.host_registry_fingerprint,
                        backend: Arc::new(PreparedBackend::Compiled(backend)),
                        promotion_slot: None,
                        stack_fallback_source,
                        stack_fallback_wasmi,
                    });
                }

                // Cold miss: compile immediately via linear-time Winch so execution NEVER blocks!
                let winch_compiled =
                    Module::new(&self.winch_engine, &module.wasm_bytes).map_err(|err| {
                        EngineError::CompilationFailed {
                            reason: format!("wasmtime Winch compilation failed: {err}"),
                        }
                    })?;
                let winch_backend = build_compiled_backend(
                    &self.winch_engine,
                    &self.winch_pool_registry,
                    Arc::new(winch_compiled),
                    &internal_exports,
                    Arc::clone(&initial_data),
                    module.host_registry_fingerprint,
                    &module.resolved_env_imports,
                )?;

                // PRR-038: If this exact `(code_hash, rewritten_sha256, config_fingerprint,
                // binding)` already failed or timed out in OOP Cranelift, stay immediately on
                // Winch without re-enqueueing or burning worker queue capacity.
                let cache_key = CwasmCacheKey::new(
                    module.code_hash,
                    &module.wasm_bytes,
                    self.config_fingerprint,
                    &binding,
                );
                if let Some(neg_reason) = self.oop_cache.get_negative(&cache_key) {
                    worker.record_fallback();
                    return Ok(WasmtimePreparedModule {
                        code_hash: module.code_hash,
                        profile: module.profile,
                        engine_id: self.engine_id(),
                        compiled_tier: WasmtimeTier::WinchBaseline,
                        fell_back_to_winch: true,
                        fallback_reason: Some(neg_reason),
                        may_shrink_memory: module.may_shrink_memory,
                        has_start: module.has_start,
                        env_import_in_table: module.env_import_in_table,
                        softfloat_placement: module.softfloat_placement,
                        call_depth_policy: module.call_depth_policy,
                        internal_exports,
                        initial_data_segments,
                        host_registry_fingerprint: module.host_registry_fingerprint,
                        backend: Arc::new(PreparedBackend::Compiled(winch_backend)),
                        promotion_slot: None,
                        stack_fallback_source,
                        stack_fallback_wasmi,
                    });
                }

                let winch_pool = Arc::clone(&winch_backend.instance_pool);
                let winch_holder = Arc::new(TieredWinchHolder::new(winch_backend));
                let promotion_slot = {
                    let slot = Arc::new(OnceLock::new());
                    worker.enqueue(TieredCompileJob {
                        settings: self.config.shared_settings(),
                        expected_config_fingerprint: self.config_fingerprint,
                        code_hash: module.code_hash,
                        wasm_bytes: module.wasm_bytes.clone(),
                        binding,
                        compile_timeout_ms: self.config.cranelift.compile_timeout_ms,
                        compiler_bin: self.compiler_bin.clone(),
                        cache_dir: self.cache_dir.clone(),
                        internal_exports: Arc::clone(&internal_exports),
                        initial_data,
                        host_registry_fingerprint: module.host_registry_fingerprint,
                        resolved_env_imports: Arc::new(module.resolved_env_imports.clone()),
                        promotion_slot: Arc::clone(&slot),
                        winch_pool,
                    });
                    self.register_pending_winch_promotion(&slot, &winch_holder);
                    Some(slot)
                };

                Ok(WasmtimePreparedModule {
                    code_hash: module.code_hash,
                    profile: module.profile,
                    engine_id: self.engine_id(),
                    compiled_tier: WasmtimeTier::WinchBaseline,
                    fell_back_to_winch: false,
                    fallback_reason: None,
                    may_shrink_memory: module.may_shrink_memory,
                    has_start: module.has_start,
                    env_import_in_table: module.env_import_in_table,
                    softfloat_placement: module.softfloat_placement,
                    call_depth_policy: module.call_depth_policy,
                    internal_exports,
                    initial_data_segments,
                    host_registry_fingerprint: module.host_registry_fingerprint,
                    backend: Arc::new(PreparedBackend::TieredCold(winch_holder)),
                    promotion_slot,
                    stack_fallback_source,
                    stack_fallback_wasmi,
                })
            }
        }
    }

    fn execute(
        &self,
        module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let exec_depth = ExecDepthGuard::enter();
        if let (Some(expected_fp), Some(host_reg)) =
            (module.host_registry_fingerprint, host.host_registry())
            && expected_fp != host_reg.fingerprint()
        {
            return Err(EngineError::InstantiationFailed {
                reason: format!(
                    "host function registry fingerprint mismatch: module expects {expected_fp}, host provides {}",
                    host_reg.fingerprint()
                ),
            });
        }
        if let Err(trap) = host.check_deadline() {
            return Ok(ExecutionOutcome::Trapped(trap));
        }

        self.reap_promoted_winch_backends();

        // PRR-075: Never enter synchronous native Wasmtime code on an OS thread whose remaining
        // stack is smaller than `max_wasm_stack_bytes + MIN_EXEC_HOST_HEADROOM_BYTES` (which could
        // cross the OS stack guard page and SIGSEGV/abort on deep recursion). Either fail cleanly
        // when strict mode is requested, or transparently route to the heap-stacked `wasmi`
        // fallback so consensus execution remains 100% deterministic and crash-free on any thread!
        if !matches!(
            &*module.backend,
            PreparedBackend::InterpreterFallback { .. }
        ) && let Err(stack_err) = self.verify_current_thread_stack()
        {
            if self.strict_thread_stack_check {
                return Err(stack_err);
            }
            self.stack_fallback_count.fetch_add(1, Ordering::Relaxed);
            return self.execute_via_wasmi_fallback(module, invocation, host);
        }

        let (active, running_pre_promotion_winch) = match &*module.backend {
            PreparedBackend::InterpreterFallback { wasmi_module } => {
                return self.wasmi_fallback.execute(wasmi_module, invocation, host);
            }
            PreparedBackend::Compiled(primary_compiled) => {
                (ActiveBackendRef::Borrowed(primary_compiled), false)
            }
            PreparedBackend::TieredCold(holder) => {
                if let Some(PromotionOutcome::Promoted(promoted)) =
                    module.promotion_slot.as_ref().and_then(|slot| slot.get())
                {
                    holder.release();
                    (ActiveBackendRef::Borrowed(promoted.as_ref()), false)
                } else if let Some(winch) = holder.get() {
                    (ActiveBackendRef::OwnedWinch(winch), true)
                } else if let Some(PromotionOutcome::Promoted(promoted)) =
                    module.promotion_slot.as_ref().and_then(|slot| slot.get())
                {
                    (ActiveBackendRef::Borrowed(promoted.as_ref()), false)
                } else {
                    return Err(EngineError::InstantiationFailed {
                        reason: "tiered module missing both Winch and promoted Cranelift backends"
                            .to_owned(),
                    });
                }
            }
        };

        if let Some(init_pages) = active.declared_initial_pages
            && init_pages > invocation.max_pages
        {
            return Ok(ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(invocation.max_pages) * (WASM_PAGE_BYTES as u64),
                len: u64::from(init_pages - invocation.max_pages) * (WASM_PAGE_BYTES as u64),
            }));
        }

        let can_reuse = self.config.winch.reuse_instances && !module.has_start;
        let count_host_q7 =
            module.call_depth_policy.count_env_host_calls && module.env_import_in_table;
        let has_native_mem_bounds = module.internal_exports.mem_bytes_global.is_none();
        let action_raw = invocation.action.as_u64();
        let skip_pool_pop = has_native_mem_bounds && active.is_known_grow_action(action_raw);
        let cached = if can_reuse && !skip_pool_pop {
            active
                .instance_pool
                .lock()
                .ok()
                .and_then(|mut pool| pool.pop().map(|p| p.inst))
        } else {
            None
        };
        let mut inst = match cached {
            Some(inst) => inst,
            None => {
                let has_start = !can_reuse && module.has_start;
                let max_evict_attempts = active.pool_registry.total_slots().max(1);
                let mut attempt = 0u32;
                loop {
                    match instantiate_fresh(
                        &active.engine,
                        &self.epoch_driver,
                        &active.instance_pre,
                        &active.exports,
                        &module.internal_exports,
                        active.declared_initial_pages,
                        active.declared_max_pages,
                        count_host_q7,
                        has_start,
                        invocation,
                        host,
                    )? {
                        InstantiateOutcome::Ready(fresh) => break fresh,
                        InstantiateOutcome::Trapped(outcome) => return Ok(outcome),
                        InstantiateOutcome::PoolExhausted(reason) => {
                            // Evict idle cached instances from other modules sharing this
                            // engine's pooling allocator and retry first.
                            if attempt < max_evict_attempts
                                && active.pool_registry.evict_up_to(4) > 0
                            {
                                attempt += 1;
                                continue;
                            }
                            // Preserve exact `main` behavior on top-level (`depth == 0`) execution:
                            // pool exhaustion at frame 0 remains an `InstantiationFailed` error.
                            if exec_depth.depth == 0 {
                                return Err(EngineError::InstantiationFailed { reason });
                            }
                            // In Lockstep mode, never silently fall back to `wasmi` and count it
                            // as a verified compiled-vs-interpreter match.
                            if crate::lockstep::in_lockstep() {
                                return Err(EngineError::LockstepDivergence {
                                    primary: "wasmi".to_owned(),
                                    secondary: self.engine_id().to_owned(),
                                    detail: format!(
                                        "nested lockstep frame (depth={}) hit pooling allocator exhaustion ({reason}); refusing to count wasmi fallback as compiled verification",
                                        exec_depth.depth
                                    ),
                                });
                            }
                            // All pool slots are actively held by outer frames (e.g. deep nested
                            // frames on a lean Winch pool). Fall back deterministically to a fresh
                            // heap-backed `wasmi` instance rather than failing the transaction (B6).
                            self.pool_fallback_count.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut slot) = self.last_pool_fallback_reason.lock() {
                                *slot =
                                    Some(format!("nested depth {}: {reason}", exec_depth.depth));
                            }
                            return self.execute_via_wasmi_fallback(module, invocation, host);
                        }
                    }
                }
            }
        };

        let result = execute_on_instance(
            &mut inst,
            &self.epoch_driver,
            active.declared_initial_pages,
            &active.initial_data,
            module.may_shrink_memory,
            invocation,
            host,
        );

        let obsolete_winch = running_pre_promotion_winch && module.is_cranelift_promoted();
        if can_reuse && !obsolete_winch && result.is_ok() {
            if inst.is_reusable(active.declared_initial_pages, module.may_shrink_memory) {
                let per_module_cap =
                    MAX_CACHED_INSTANCES_PER_MODULE.min(active.pool_registry.max_cached());
                if per_module_cap > 0 {
                    active.pool_registry.evict_to_budget(&active.instance_pool);
                    let mut promoted_during_push = false;
                    if let Ok(mut pool) = active.instance_pool.lock()
                        && pool.len() < per_module_cap
                    {
                        // Lock-free re-check under `pool` lock (never calling `holder.release()`
                        // while holding `pool` to keep lock ordering strictly `holder -> pool`).
                        let promoted_now = running_pre_promotion_winch
                            && module
                                .promotion_slot
                                .as_ref()
                                .and_then(|slot| slot.get())
                                .is_some_and(|out| matches!(out, PromotionOutcome::Promoted(_)));
                        if promoted_now {
                            promoted_during_push = true;
                        } else {
                            let lease = active.pool_registry.acquire_lease();
                            pool.push(PooledInstance {
                                inst,
                                _lease: lease,
                            });
                        }
                    }
                    if promoted_during_push {
                        module.release_superseded_winch_if_promoted();
                    }
                }
            } else if has_native_mem_bounds
                && inst.memory.is_some_and(|mem| {
                    mem.size(&inst.store) as u32 > active.declared_initial_pages.unwrap_or(0)
                })
            {
                active.record_grow_action(action_raw);
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;
    use std::path::Path;
    use std::thread;
    use std::time::Instant;

    use antelope_host::{HostRuntime, InMemoryHostBackend};
    use antelope_primitives::Name;
    use antelope_snapshot::SnapshotSection;
    use antelope_snapshot::stream::{SnapshotFrameReader, SnapshotSource};
    use antelope_softfloat::{F64Bits, f64_add, f64_div, f64_min, f64_mul};
    use antelope_wasm_frontend::{
        FEAT_ALL, SoftFloatPlacement, ValidationMode, WasmFrontend, whitelisted_intrinsics_for_mask,
    };
    use sha2::{Digest, Sha256};
    use wasm_encoder::{
        BlockType, CodeSection, ConstExpr, DataSection, ElementSection, Elements, EntityType,
        ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType,
        ImportSection, Instruction, MemArg, MemArgTarget, MemorySection, MemoryType,
        Module as EncModule, RefType, StartSection, TableSection, TableType, TypeSection,
        ValType as EncValType,
    };

    use super::*;
    use crate::config_builder::{
        DEFAULT_POOL_SLOTS, LEAN_WINCH_LINEAR_MEMORY_KEEP_RESIDENT, LEAN_WINCH_POOL_SLOTS,
        POOL_LINEAR_MEMORY_KEEP_RESIDENT,
    };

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

    fn test_invocation(receiver: &str, action: &str, cfg: &WasmConfig) -> ApplyInvocation {
        ApplyInvocation {
            receiver: Name::from_str(receiver).expect("valid name"),
            code: Name::from_str(receiver).expect("valid name"),
            action: Name::from_str(action).expect("valid name"),
            max_pages: cfg.max_pages,
            max_call_depth: cfg.max_call_depth,
            deadline_us: 10_000_000,
        }
    }

    fn rewrite(wasm: &[u8], placement: SoftFloatPlacement, cfg: &WasmConfig) -> RewrittenModule {
        let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
        WasmFrontend::new(placement)
            .validate_and_rewrite(sha256_hash(wasm), wasm, ValidationMode::Setcode, cfg, &wl)
            .expect("validate and rewrite")
    }

    /// Runs a Wasmtime test body on an OS thread sized for `WinchConfig::required_os_thread_stack_bytes`
    /// so PRR-075's thread-stack guard executes natively instead of routing through `wasmi_fallback`.
    fn run_on_native_stack<F, R>(cfg: &WasmConfig, f: F) -> R
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let stack = WinchConfig::required_os_thread_stack_bytes(cfg).max(16 * 1024 * 1024);
        thread::Builder::new()
            .name("wasmtime-native-unit".into())
            .stack_size(stack)
            .spawn(f)
            .expect("spawn native-stack unit test thread")
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    }

    #[test]
    fn default_winch_and_cranelift_configs_validate() {
        let wasm_cfg = WasmConfig::default();

        let winch = WasmtimeEngine::new(WasmtimeEngineConfig::winch_default(), &wasm_cfg)
            .expect("default winch config is valid");
        assert_eq!(winch.kind(), EngineKind::BaselineCompiler);
        assert_eq!(winch.engine_id(), WINCH_ENGINE_ID);
        assert_eq!(
            winch.memory_shrink_strategy(),
            MemoryShrinkStrategy::SoftwareBoundsGuard
        );
        assert_eq!(winch.config().winch.async_stack_size_bytes, 6 * 1024 * 1024);

        let cranelift = WasmtimeEngine::new(WasmtimeEngineConfig::cranelift_default(), &wasm_cfg)
            .expect("default cranelift config is valid");
        assert_eq!(cranelift.kind(), EngineKind::OptimizingCompiler);
        assert_eq!(cranelift.engine_id(), CRANELIFT_ENGINE_ID);

        let tiered = WasmtimeEngine::tiered(&wasm_cfg).expect("default tiered config is valid");
        assert_eq!(tiered.kind(), EngineKind::OptimizingCompiler);
        assert_eq!(tiered.engine_id(), TIERED_ENGINE_ID);
        assert_eq!(tiered.tiered_stats(), TieredCompileStats::default());

        // Vaulta-style 1,024 call depth dynamically scales stack to 22 MiB (PRR-011).
        let vaulta_cfg = WasmConfig {
            max_call_depth: 1_024,
            ..WasmConfig::default()
        };
        let winch_vaulta = WasmtimeEngine::winch(&vaulta_cfg).expect("vaulta winch");
        assert!(
            winch_vaulta.config().winch.max_wasm_stack_bytes
                >= WinchConfig::min_safe_stack_bytes(&vaulta_cfg)
        );
        assert!(winch_vaulta.config().winch.max_wasm_stack_bytes >= 20 * 1024 * 1024);
        assert_eq!(
            winch_vaulta.config().winch.async_stack_size_bytes,
            winch_vaulta.config().winch.max_wasm_stack_bytes
        );
        assert_eq!(
            WinchConfig::required_os_thread_stack_bytes(&vaulta_cfg),
            winch_vaulta.config().winch.max_wasm_stack_bytes
                + WinchConfig::HOST_STACK_HEADROOM_BYTES
        );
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
                max_wasm_stack: 6 * 1024 * 1024,
            })
        );

        let mut huge_stack = WasmtimeEngineConfig::winch_default();
        huge_stack.winch.max_wasm_stack_bytes = WinchConfig::MAX_NATIVE_WASM_STACK_BYTES + 1;
        huge_stack.winch.async_stack_size_bytes = huge_stack.winch.max_wasm_stack_bytes;
        assert_eq!(
            huge_stack.validate(&wasm_cfg),
            Err(WasmtimeConfigError::StackTooLarge {
                configured: WinchConfig::MAX_NATIVE_WASM_STACK_BYTES + 1,
                maximum: WinchConfig::MAX_NATIVE_WASM_STACK_BYTES,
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
        #[rustfmt::skip]
        let wasm: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x07, 0x01, 0x60, 0x03, 0x7E, 0x7E, 0x7E, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x05, 0x04, 0x01, 0x01, 0x01, 0x02,
            0x06, 0x06, 0x01, 0x7F, 0x01, 0x41, 0x07, 0x0B,
            0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00,
            0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B,
            0x0B, 0x0A, 0x01, 0x00, 0x41, 0x10, 0x0B, 0x04, b'A', b'B', b'C', b'D',
        ];

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&wasm, SoftFloatPlacement::InModulePureWasm, &cfg);
        let winch = WasmtimeEngine::winch(&cfg).expect("winch engine");
        let prepared = winch.prepare(&rewritten).expect("prepare");

        assert_eq!(prepared.compiled_tier(), WasmtimeTier::WinchBaseline);
        assert!(!prepared.fell_back_to_winch());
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

    #[test]
    fn winch_softfloat_approach_b_and_host_return_value_match_lockstep() {
        // Compute SoftFloat f64 ops including canonical NaN and -0.0 min, then emit via
        // `env.set_action_return_value` so Lockstep compares every single output bit!
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // 0: set_action_return_value(ptr: i32, len: i32) -> ()
        types.ty().function([EncValType::I32, EncValType::I32], []);
        // 1: apply(i64, i64, i64) -> ()
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "set_action_return_value", EntityType::Function(0));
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

        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // [0..8] = (1.5 * 2.25) + 0.125 / 3.0
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::F64Const(1.5_f64.into()));
        body.instruction(&Instruction::F64Const(2.25_f64.into()));
        body.instruction(&Instruction::F64Mul);
        body.instruction(&Instruction::F64Const(0.125_f64.into()));
        body.instruction(&Instruction::F64Const(3.0_f64.into()));
        body.instruction(&Instruction::F64Div);
        body.instruction(&Instruction::F64Add);
        body.instruction(&Instruction::F64Store(mem_arg(0, 3)));
        // [8..16] = min(+0.0, -0.0) -> -0.0
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::F64Const(0.0_f64.into()));
        body.instruction(&Instruction::F64Const((-0.0_f64).into()));
        body.instruction(&Instruction::F64Min);
        body.instruction(&Instruction::F64Store(mem_arg(0, 3)));
        // [16..24] = add(payload NaN, 1.0) -> canonical SoftFloat 8086-SSE quiet NaN
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::F64Const(
            f64::from_bits(0x7FF8_0000_0000_1234).into(),
        ));
        body.instruction(&Instruction::F64Const(1.0_f64.into()));
        body.instruction(&Instruction::F64Add);
        body.instruction(&Instruction::F64Store(mem_arg(0, 3)));
        // return 24 bytes
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(24));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let wasm = m.finish();
        let cfg = WasmConfig::default();
        let rewritten = rewrite(&wasm, SoftFloatPlacement::InModulePureWasm, &cfg);

        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rewritten).expect("prepare");
        let inv = test_invocation("alice", "math", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));

        let out = lockstep
            .execute(&prep, &inv, &mut rt)
            .expect("lockstep execute");
        assert_eq!(out, ExecutionOutcome::Completed);

        let ret = &rt.backend().return_value;
        assert_eq!(ret.len(), 24);
        let v0 = u64::from_le_bytes(ret[0..8].try_into().unwrap());
        let v1 = u64::from_le_bytes(ret[8..16].try_into().unwrap());
        let v2 = u64::from_le_bytes(ret[16..24].try_into().unwrap());

        let expected_v0 = f64_add(
            f64_mul(F64Bits(1.5_f64.to_bits()), F64Bits(2.25_f64.to_bits())),
            f64_div(F64Bits(0.125_f64.to_bits()), F64Bits(3.0_f64.to_bits())),
        )
        .0;
        let expected_v1 = f64_min(F64Bits(0.0_f64.to_bits()), F64Bits((-0.0_f64).to_bits())).0;
        let expected_v2 = f64_add(F64Bits(0x7FF8_0000_0000_1234), F64Bits(1.0_f64.to_bits())).0;
        assert_eq!(v0, expected_v0);
        assert_eq!(v1, expected_v1);
        assert_eq!(v2, expected_v2);
    }

    #[test]
    fn winch_reusable_pool_clean_slate_across_mutations_and_traps() {
        // Mutates a global and active data segment, asserts initial values on every call,
        // and traps on `action == "trap"` while preserving clean state for the next call!
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []);
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "set_action_return_value", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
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
            &ConstExpr::i32_const(100),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let trap_action = Name::from_str("trap").unwrap().as_u64() as i64;
        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // Write [global0, mem[16]] to [64..72]
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::GlobalGet(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(68));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // Dirty both global0 and mem[16] and mem[1024]
        body.instruction(&Instruction::GlobalGet(0));
        body.instruction(&Instruction::I32Const(77));
        body.instruction(&Instruction::I32Add);
        body.instruction(&Instruction::GlobalSet(0));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(0xDEAD_BEEFu32 as i32));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(1024));
        body.instruction(&Instruction::I32Const(0xCAFE_BABEu32 as i32));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // If action == "trap", trap AFTER dirtying state!
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(trap_action));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::Unreachable);
        body.instruction(&Instruction::End);
        // Also check mem[1024] wasn't leaked from previous run before we dirtied it?
        // Return [64..72]
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let mut data = DataSection::new();
        data.active(0, &ConstExpr::i32_const(16), 0x1122_3344u32.to_le_bytes());
        m.section(&data);

        let cfg = WasmConfig::default();
        let wasm_bytes = m.finish();
        run_on_native_stack(&cfg, move || {
            let rewritten = rewrite(&wasm_bytes, SoftFloatPlacement::InModulePureWasm, &cfg);
            let winch = WasmtimeEngine::winch(&cfg).expect("winch");
            let prep = winch.prepare(&rewritten).expect("prepare");

            // Run 1: normal
            let inv_ok = test_invocation("alice", "ok", &cfg);
            let mut rt1 = HostRuntime::new(InMemoryHostBackend::new(inv_ok.receiver));
            assert_eq!(
                winch.execute(&prep, &inv_ok, &mut rt1).unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(winch.stack_fallback_count(), 0);
            assert_eq!(prep.cached_instance_count(), 1);
            let expected = [100u32.to_le_bytes(), 0x1122_3344u32.to_le_bytes()].concat();
            assert_eq!(rt1.backend().return_value.as_slice(), expected.as_slice());

            // Run 2: traps AFTER dirtying global + memory
            let inv_trap = test_invocation("alice", "trap", &cfg);
            let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(inv_trap.receiver));
            assert_eq!(
                winch.execute(&prep, &inv_trap, &mut rt2).unwrap(),
                ExecutionOutcome::Trapped(TrapKind::Unreachable)
            );
            assert_eq!(winch.stack_fallback_count(), 0);
            assert_eq!(prep.cached_instance_count(), 1);

            // Run 3: reuses pooled instance, MUST observe pristine initial global + data segment!
            let mut rt3 = HostRuntime::new(InMemoryHostBackend::new(inv_ok.receiver));
            assert_eq!(
                winch.execute(&prep, &inv_ok, &mut rt3).unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(winch.stack_fallback_count(), 0);
            assert_eq!(rt3.backend().return_value.as_slice(), expected.as_slice());
        });
    }

    #[test]
    fn winch_q7_depth_eosio_exit_and_start_section() {
        // Recursive function exceeding `max_call_depth` + `eosio_exit(42)`.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32], []); // 0: eosio_exit
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
        types.ty().function([EncValType::I32], []); // 2: rec(depth)
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "eosio_exit", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1); // fn 1 = apply
        funcs.function(2); // fn 2 = rec
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        m.section(&exports);

        let exit_act = Name::from_str("exit").unwrap().as_u64() as i64;
        let mut code = CodeSection::new();
        let mut apply_body = Function::new([]);
        apply_body.instruction(&Instruction::LocalGet(2));
        apply_body.instruction(&Instruction::I64Const(exit_act));
        apply_body.instruction(&Instruction::I64Eq);
        apply_body.instruction(&Instruction::If(BlockType::Empty));
        apply_body.instruction(&Instruction::I32Const(42));
        apply_body.instruction(&Instruction::Call(0));
        apply_body.instruction(&Instruction::Else);
        apply_body.instruction(&Instruction::I32Const(20));
        apply_body.instruction(&Instruction::Call(2));
        apply_body.instruction(&Instruction::End);
        apply_body.instruction(&Instruction::End);
        code.function(&apply_body);

        let mut rec_body = Function::new([]);
        rec_body.instruction(&Instruction::LocalGet(0));
        rec_body.instruction(&Instruction::I32Const(0));
        rec_body.instruction(&Instruction::I32GtS);
        rec_body.instruction(&Instruction::If(BlockType::Empty));
        rec_body.instruction(&Instruction::LocalGet(0));
        rec_body.instruction(&Instruction::I32Const(1));
        rec_body.instruction(&Instruction::I32Sub);
        rec_body.instruction(&Instruction::Call(2));
        rec_body.instruction(&Instruction::End);
        rec_body.instruction(&Instruction::End);
        code.function(&rec_body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rewritten).expect("prepare");

        // 1. Clean exit via `eosio_exit(42)`
        let inv_exit = test_invocation("alice", "exit", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv_exit.receiver));
        assert_eq!(
            lockstep.execute(&prep, &inv_exit, &mut rt).unwrap(),
            ExecutionOutcome::Exited { code: 42 }
        );

        // 2. Dynamic `max_call_depth = 10` traps identically on wasmi & Winch!
        let mut inv_deep = test_invocation("alice", "deep", &cfg);
        inv_deep.max_call_depth = 10;
        let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(inv_deep.receiver));
        assert_eq!(
            lockstep.execute(&prep, &inv_deep, &mut rt2).unwrap(),
            ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 10 })
        );

        // 3. Raising `max_call_depth = 30` completes cleanly on the SAME prepared module!
        inv_deep.max_call_depth = 30;
        let mut rt3 = HostRuntime::new(InMemoryHostBackend::new(inv_deep.receiver));
        assert_eq!(
            lockstep.execute(&prep, &inv_deep, &mut rt3).unwrap(),
            ExecutionOutcome::Completed
        );
    }

    #[test]
    fn winch_concurrent_epoch_isolation_timeout_never_kills_peer_thread() {
        // Infinite spin loop module + finite compute module running concurrently on
        // two separate WasmtimeEngines.
        let mut spin_m = EncModule::new();
        let mut t1 = TypeSection::new();
        t1.ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        spin_m.section(&t1);
        let mut f1 = FunctionSection::new();
        f1.function(0);
        spin_m.section(&f1);
        let mut e1 = ExportSection::new();
        e1.export("apply", ExportKind::Func, 0);
        spin_m.section(&e1);
        let mut c1 = CodeSection::new();
        let mut b1 = Function::new([]);
        b1.instruction(&Instruction::Loop(BlockType::Empty));
        b1.instruction(&Instruction::Br(0));
        b1.instruction(&Instruction::End);
        b1.instruction(&Instruction::End);
        c1.function(&b1);
        spin_m.section(&c1);

        let mut work_m = EncModule::new();
        let mut t2 = TypeSection::new();
        t2.ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        work_m.section(&t2);
        let mut f2 = FunctionSection::new();
        f2.function(0);
        work_m.section(&f2);
        let mut e2 = ExportSection::new();
        e2.export("apply", ExportKind::Func, 0);
        work_m.section(&e2);
        let mut c2 = CodeSection::new();
        let mut b2 = Function::new([(1, EncValType::I32)]);
        b2.instruction(&Instruction::I32Const(2_000_000));
        b2.instruction(&Instruction::LocalSet(3));
        b2.instruction(&Instruction::Loop(BlockType::Empty));
        b2.instruction(&Instruction::LocalGet(3));
        b2.instruction(&Instruction::I32Const(1));
        b2.instruction(&Instruction::I32Sub);
        b2.instruction(&Instruction::LocalTee(3));
        b2.instruction(&Instruction::BrIf(0));
        b2.instruction(&Instruction::End);
        b2.instruction(&Instruction::End);
        c2.function(&b2);
        work_m.section(&c2);

        let cfg = WasmConfig::default();
        let spin_rw = rewrite(&spin_m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let work_rw = rewrite(&work_m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);

        let engine_a = WasmtimeEngine::winch(&cfg).expect("engine A");
        let engine_b = WasmtimeEngine::winch(&cfg).expect("engine B");
        let prep_a = engine_a.prepare(&spin_rw).expect("prep A");
        let prep_b = engine_b.prepare(&work_rw).expect("prep B");

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let ba = Arc::clone(&barrier);
        let bb = Arc::clone(&barrier);

        let stack = WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024);
        let ta = thread::Builder::new()
            .name("epoch-spin-a".into())
            .stack_size(stack)
            .spawn(move || {
                let mut inv = test_invocation("alice", "spin", &cfg);
                inv.deadline_us = 10_000; // 10 ms hard timeout
                let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                ba.wait();
                let t0 = Instant::now();
                let out = engine_a.execute(&prep_a, &inv, &mut rt).expect("exec A");
                assert_eq!(engine_a.stack_fallback_count(), 0);
                (out, t0.elapsed())
            })
            .expect("spawn A");

        let tb = thread::Builder::new()
            .name("epoch-work-b".into())
            .stack_size(stack)
            .spawn(move || {
                let mut inv = test_invocation("bob", "work", &cfg);
                inv.deadline_us = 5_000_000; // 5 s budget
                let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                bb.wait();
                let out = engine_b.execute(&prep_b, &inv, &mut rt).expect("exec B");
                assert_eq!(engine_b.stack_fallback_count(), 0);
                out
            })
            .expect("spawn B");

        let (out_a, elapsed_a) = ta.join().expect("join A");
        let out_b = tb.join().expect("join B");

        assert_eq!(out_a, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
        assert!(
            elapsed_a.as_millis() < 500,
            "10ms timeout should interrupt promptly, took {elapsed_a:?}"
        );
        assert_eq!(out_b, ExecutionOutcome::Completed);
    }

    #[test]
    fn negative_memory_grow_routes_transparently_through_interpreter_fallback() {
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
            minimum: 2,
            maximum: Some(4),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 0);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // Shrink by 1 page (2 -> 1), then read from shrunk page 1 (offset 65536) -> ShrunkPageAccess { page: 1 }
        body.instruction(&Instruction::I32Const(-1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        assert!(rewritten.may_shrink_memory);

        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rewritten).expect("prepare");
        assert!(!prep.winch().uses_interpreter_fallback());

        let inv = test_invocation("alice", "shrink", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        let out = lockstep.execute(&prep, &inv, &mut rt).expect("execute");
        assert_eq!(
            out,
            ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
        );

        // Opt-in `MemoryShrinkStrategy::InterpreterFallback` continues to route via wasmi.
        let mut fallback_cfg = WasmtimeEngineConfig::winch_for(&cfg);
        fallback_cfg.winch.memory_shrink_strategy = MemoryShrinkStrategy::InterpreterFallback;
        let fallback_winch = WasmtimeEngine::new(fallback_cfg, &cfg).expect("fallback winch");
        let fallback_prep = fallback_winch
            .prepare(&rewritten)
            .expect("prepare fallback");
        assert!(fallback_prep.uses_interpreter_fallback());
        let mut rt_fb = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        assert_eq!(
            fallback_winch
                .execute(&fallback_prep, &inv, &mut rt_fb)
                .expect("execute fallback"),
            ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
        );
    }

    #[test]
    fn fork2_high_arity_call_indirect_traps_identically_across_lockstep() {
        // 1,000-param vs 999-param high-arity call_indirect signature mismatch (Audit #08 Fork #2).
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // type 0: apply
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        // type 1: (1000 x i32) -> ()
        types.ty().function(vec![EncValType::I32; 1000], []);
        // type 2: (999 x i32) -> ()
        types.ty().function(vec![EncValType::I32; 999], []);
        m.section(&types);

        let mut funcs = FunctionSection::new();
        funcs.function(0); // fn 0 = apply
        funcs.function(1); // fn 1 = target with 1000 params
        m.section(&funcs);

        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: RefType::FUNCREF,
            minimum: 2,
            maximum: Some(2),
            table64: false,
            shared: false,
        });
        m.section(&tables);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 0);
        m.section(&exports);

        let mut elems = ElementSection::new();
        elems.active(
            None,
            &ConstExpr::i32_const(0),
            Elements::Functions(std::borrow::Cow::Borrowed(&[1])),
        );
        m.section(&elems);

        let mut code = CodeSection::new();
        let mut apply_body = Function::new([]);
        for i in 0..999i32 {
            apply_body.instruction(&Instruction::I32Const(i));
        }
        apply_body.instruction(&Instruction::I32Const(0)); // table slot 0 (which holds fn 1 of type 1!)
        apply_body.instruction(&Instruction::CallIndirect {
            type_index: 2,
            table_index: 0,
        });
        apply_body.instruction(&Instruction::End);
        code.function(&apply_body);

        let mut target_body = Function::new([]);
        target_body.instruction(&Instruction::End);
        code.function(&target_body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rewritten).expect("prepare");
        let inv = test_invocation("alice", "badci", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));

        let out = lockstep.execute(&prep, &inv, &mut rt).expect("execute");
        assert_eq!(
            out,
            ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch)
        );
    }

    #[test]
    fn start_section_module_runs_fresh_per_invocation() {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], []); // 0: start
        types.ty().function([EncValType::I32, EncValType::I32], []); // 1: set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 2: apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "set_action_return_value", EntityType::Function(1));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0); // fn 1 = start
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

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 2);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        m.section(&StartSection { function_index: 1 });

        let mut code = CodeSection::new();
        let mut start_body = Function::new([]);
        start_body.instruction(&Instruction::I32Const(0));
        start_body.instruction(&Instruction::I32Const(0x55AA_1234));
        start_body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        start_body.instruction(&Instruction::End);
        code.function(&start_body);

        let mut apply_body = Function::new([]);
        apply_body.instruction(&Instruction::I32Const(0));
        apply_body.instruction(&Instruction::I32Const(4));
        apply_body.instruction(&Instruction::Call(0));
        apply_body.instruction(&Instruction::End);
        code.function(&apply_body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rewritten).expect("prepare");
        assert!(prep.winch().has_start());

        for _ in 0..2 {
            let inv = test_invocation("alice", "start", &cfg);
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                lockstep.execute(&prep, &inv, &mut rt).unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(
                rt.backend().return_value.as_slice(),
                &0x55AA_1234u32.to_le_bytes()
            );
            assert_eq!(prep.winch().cached_instance_count(), 0);
        }
    }

    #[test]
    fn lockstep_detects_outcome_and_memory_divergences() {
        // Two valid modules that return different bytes via `set_action_return_value`.
        let make_mod = |val: i32| {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([EncValType::I32, EncValType::I32], []);
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
            m.section(&types);
            let mut imports = ImportSection::new();
            imports.import("env", "set_action_return_value", EntityType::Function(0));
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
            let mut code = CodeSection::new();
            let mut body = Function::new([]);
            body.instruction(&Instruction::I32Const(0));
            body.instruction(&Instruction::I32Const(val));
            body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
            body.instruction(&Instruction::I32Const(0));
            body.instruction(&Instruction::I32Const(4));
            body.instruction(&Instruction::Call(0));
            body.instruction(&Instruction::End);
            code.function(&body);
            m.section(&code);
            m.finish()
        };

        let cfg = WasmConfig::default();
        let rw_a = rewrite(&make_mod(100), SoftFloatPlacement::InModulePureWasm, &cfg);
        let rw_b = rewrite(&make_mod(101), SoftFloatPlacement::InModulePureWasm, &cfg);

        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let p_a = lockstep.wasmi().prepare(&rw_a).expect("prep wasmi");
        let p_b = lockstep.winch().prepare(&rw_b).expect("prep winch");

        let inv = test_invocation("alice", "div", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        let err = lockstep
            .compare_executions(&p_a, &p_b, &inv, &mut rt)
            .expect_err("lockstep must reject linear memory divergence");
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "expected LockstepDivergence, got {err:?}"
        );
    }

    #[test]
    fn lockstep_high_frequency_udivti3_fast_path_stays_fast_and_bit_exact() {
        // Mirrors real Telos `cloakzoracle::push` calling `env.__udivti3` in a tight loop.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // 0: __udivti3(ret: i32, la: i64, ha: i64, lb: i64, hb: i64) -> ()
        types.ty().function(
            [
                EncValType::I32,
                EncValType::I64,
                EncValType::I64,
                EncValType::I64,
                EncValType::I64,
            ],
            [],
        );
        // 1: set_action_return_value(ptr: i32, len: i32) -> ()
        types.ty().function([EncValType::I32, EncValType::I32], []);
        // 2: apply
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "__udivti3", EntityType::Function(0));
        imports.import("env", "set_action_return_value", EntityType::Function(1));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(2);
        m.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 2,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 2);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        // local 3 = i (i32), local 4 = acc (i64)
        let mut body = Function::new([(1, EncValType::I32), (1, EncValType::I64)]);
        body.instruction(&Instruction::I32Const(10_000));
        body.instruction(&Instruction::LocalSet(3));
        body.instruction(&Instruction::Loop(BlockType::Empty));
        // __udivti3(ptr=64, la=i+1000, ha=1, lb=7, hb=0)
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::I64ExtendI32U);
        body.instruction(&Instruction::I64Const(1000));
        body.instruction(&Instruction::I64Add);
        body.instruction(&Instruction::I64Const(1));
        body.instruction(&Instruction::I64Const(7));
        body.instruction(&Instruction::I64Const(0));
        body.instruction(&Instruction::Call(0));
        // acc ^= mem[64..72]
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::I64Load(mem_arg(0, 3)));
        body.instruction(&Instruction::I64Xor);
        body.instruction(&Instruction::LocalSet(4));
        // i -= 1; br_if 0
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::I32Const(1));
        body.instruction(&Instruction::I32Sub);
        body.instruction(&Instruction::LocalTee(3));
        body.instruction(&Instruction::BrIf(0));
        body.instruction(&Instruction::End);
        // Store final acc at [128..136] and emit via full-hash `set_action_return_value`
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rw = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rw).expect("prepare");
        let inv = test_invocation("alice", "udiv", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));

        let t0 = Instant::now();
        let out = lockstep.execute(&prep, &inv, &mut rt).expect("execute");
        let elapsed = t0.elapsed();
        assert_eq!(out, ExecutionOutcome::Completed);
        assert_eq!(rt.backend().return_value.len(), 8);
        assert!(
            elapsed.as_secs() < 5,
            "10k __udivti3 lockstep calls must complete fast without timeout, took {elapsed:?}"
        );
    }

    /// Needs the compiler binary, like the test below, and does nothing without it.
    #[test]
    fn cranelift_prepare_until_stops_waiting_at_its_limit_and_keeps_the_compile() {
        let Ok(bin) = crate::oop_compiler::resolve_compiler_binary(None) else {
            return;
        };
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
        // Not the module of any other test, so that nothing has compiled it before.
        body.instruction(&Instruction::I64Const(0x5741_4954));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);
        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let cl = WasmtimeEngine::cranelift(&cfg)
            .expect("cranelift engine")
            .with_compiler_bin(bin);

        // A limit that has already passed: no compile is started for this caller, and the
        // module is not handed to Winch.
        let expired = cl.prepare_until(&rewritten, Some(Instant::now()));
        assert!(
            matches!(expired, Err(EngineError::PrepareLimitExceeded)),
            "expected the prepare limit, got {:?}",
            expired.map(|prepared| prepared.compiled_tier())
        );
        assert_eq!(cl.oop_cache.background_compiles(), 0);

        // Every background slot taken by other modules: the caller is told at once,
        // however long it could have waited, and the module is not handed to Winch.
        let slots = cl.oop_cache.occupy_background_slots();
        let t0 = Instant::now();
        let busy = cl.prepare_until(
            &rewritten,
            Some(Instant::now() + std::time::Duration::from_secs(30)),
        );
        assert!(
            matches!(busy, Err(EngineError::PrepareBusy)),
            "expected a busy compiler, got {:?}",
            busy.map(|prepared| prepared.compiled_tier())
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "a caller must not be kept waiting for room, took {:?}",
            t0.elapsed()
        );
        drop(slots);
        assert_eq!(cl.oop_cache.background_compiles(), 0);

        // A limit too short for any compile, which takes a process: the caller stops
        // waiting there, and the module is not handed to Winch.
        let t0 = Instant::now();
        let limited = cl.prepare_until(
            &rewritten,
            Some(Instant::now() + std::time::Duration::from_millis(1)),
        );
        assert!(
            matches!(limited, Err(EngineError::PrepareLimitExceeded)),
            "expected the prepare limit, got {:?}",
            limited.map(|prepared| prepared.compiled_tier())
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(500),
            "a short limit must return at once, took {:?}",
            t0.elapsed()
        );

        // With no limit the caller gets that compile's result, from Cranelift.
        let prepared = cl.prepare(&rewritten).expect("prepare with no limit");
        assert_eq!(prepared.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
        assert!(!prepared.fell_back_to_winch());

        // Once it is compiled, a passed limit is no obstacle.
        let cached = cl
            .prepare_until(&rewritten, Some(Instant::now()))
            .expect("a compiled module needs no waiting");
        assert_eq!(cached.compiled_tier(), WasmtimeTier::CraneliftOptimizing);

        let inv = test_invocation("alice", "noop", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        assert_eq!(
            cl.execute(&cached, &inv, &mut rt).unwrap(),
            ExecutionOutcome::Completed
        );
    }

    #[test]
    fn oop_cranelift_compiles_valid_module_and_falls_back_on_timeout() {
        // Minimal valid module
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
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rewritten = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);

        // 1. Verify fallback when compiler binary is pointed to a nonexistent path.
        let cl_missing = WasmtimeEngine::cranelift(&cfg)
            .expect("cranelift engine")
            .with_compiler_bin("/nonexistent/antelope-cranelift-compiler");
        let prep_fb = cl_missing.prepare(&rewritten).expect("prepare fallback");
        assert_eq!(prep_fb.compiled_tier(), WasmtimeTier::WinchBaseline);
        assert!(prep_fb.fell_back_to_winch());
        assert!(prep_fb.fallback_reason().is_some());
        let err = cl_missing
            .check_oop_compiler()
            .expect_err("missing compiler");
        assert!(
            err.contains("does not exist") || err.contains("missing"),
            "{err}"
        );

        let inv = test_invocation("alice", "noop", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        assert_eq!(
            cl_missing.execute(&prep_fb, &inv, &mut rt).unwrap(),
            ExecutionOutcome::Completed
        );

        // 2. If `antelope-cranelift-compiler` has been built in target/, verify real OOP
        //    Cranelift compilation, verified on-disk `.cwasm` caching, triple-lockstep
        //    (`wasmi == Winch == Cranelift`), AND hard timeout fallback on a compile bomb!
        if let Ok(bin) = crate::oop_compiler::resolve_compiler_binary(None) {
            let cache_dir = std::env::temp_dir().join(format!(
                "antelope-cwasm-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let cl_real = WasmtimeEngine::cranelift(&cfg)
                .expect("cranelift real")
                .with_compiler_bin(bin.clone())
                .with_cache_dir(&cache_dir);
            cl_real
                .check_oop_compiler()
                .expect("startup probe accepts a matching compiler");
            let prep_cl = cl_real.prepare(&rewritten).expect("prepare real cranelift");
            assert_eq!(prep_cl.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
            assert!(!prep_cl.fell_back_to_winch());

            // Second fresh engine loads from verified on-disk `.cwasm` cache even with
            // a bogus compiler binary path (proving cache hit + SHA-256 verification)!
            let cl_cached = WasmtimeEngine::cranelift(&cfg)
                .expect("cranelift cached")
                .with_compiler_bin("/nonexistent/never-invoked")
                .with_cache_dir(&cache_dir);
            let prep_cached = cl_cached
                .prepare(&rewritten)
                .expect("prepare from verified on-disk cache");
            assert_eq!(
                prep_cached.compiled_tier(),
                WasmtimeTier::CraneliftOptimizing
            );
            assert!(!prep_cached.fell_back_to_winch());

            // Triple-lockstep: wasmi == Winch == OOP Cranelift
            let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
            let winch = WasmtimeEngine::winch(&cfg).expect("winch");
            let triple = LockstepEngine::with_cranelift(wasmi, winch, cl_real);
            let prep_triple = triple.prepare(&rewritten).expect("triple prepare");
            let mut rt2 = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                triple.execute(&prep_triple, &inv, &mut rt2).unwrap(),
                ExecutionOutcome::Completed
            );

            // Hostile compile-time DoS bomb (~173 KiB nested blocks) with aggressive 5 ms
            // OOP timeout MUST kill child and transparently fall back to Winch!
            let mut bomb = EncModule::new();
            let mut bt = TypeSection::new();
            bt.ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
            bomb.section(&bt);
            let mut bf = FunctionSection::new();
            bf.function(0);
            bomb.section(&bf);
            let mut be = ExportSection::new();
            be.export("apply", ExportKind::Func, 0);
            bomb.section(&be);
            let mut bc = CodeSection::new();
            let mut bf_body = Function::new([(64, EncValType::I64)]);
            for rep in 0..20usize {
                for d in 0..512usize {
                    let l = 3 + ((d + rep) as u32 % 64);
                    bf_body.instruction(&Instruction::LocalGet(0));
                    bf_body.instruction(&Instruction::I64Const(d as i64));
                    bf_body.instruction(&Instruction::I64Xor);
                    bf_body.instruction(&Instruction::I64Eqz);
                    bf_body.instruction(&Instruction::If(BlockType::Empty));
                    bf_body.instruction(&Instruction::LocalGet(l));
                    bf_body.instruction(&Instruction::I64Const(1));
                    bf_body.instruction(&Instruction::I64Add);
                    bf_body.instruction(&Instruction::LocalSet(l));
                }
                for _ in 0..512usize {
                    bf_body.instruction(&Instruction::End);
                }
            }
            bf_body.instruction(&Instruction::End);
            bc.function(&bf_body);
            bomb.section(&bc);
            let bomb_wasm = bomb.finish();
            assert!(bomb_wasm.len() > 150_000);
            let bomb_rw = rewrite(&bomb_wasm, SoftFloatPlacement::InModulePureWasm, &cfg);

            let mut tight_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
            tight_cfg.cranelift.compile_timeout_ms = 5;
            let cl_tight = WasmtimeEngine::new(tight_cfg, &cfg)
                .expect("tight cranelift")
                .with_compiler_bin(bin);
            let t0 = Instant::now();
            let prep_bomb = cl_tight
                .prepare(&bomb_rw)
                .expect("compile bomb must fall back to Winch, never error");
            let elapsed = t0.elapsed();
            assert_eq!(prep_bomb.compiled_tier(), WasmtimeTier::WinchBaseline);
            assert!(prep_bomb.fell_back_to_winch());
            assert!(
                prep_bomb
                    .fallback_reason()
                    .is_some_and(|r| r.contains("timeout")),
                "expected timeout fallback reason, got {:?}",
                prep_bomb.fallback_reason()
            );
            assert!(
                elapsed.as_secs() < 5,
                "bomb fallback must complete quickly, took {elapsed:?}"
            );
            let mut rt_bomb = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                cl_tight.execute(&prep_bomb, &inv, &mut rt_bomb).unwrap(),
                ExecutionOutcome::Completed
            );

            let _ = std::fs::remove_dir_all(&cache_dir);
        }
    }

    #[test]
    fn winch_prepares_all_real_telos_testnet_snapshot_contracts_if_present() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../fixtures/telos-testnet/snapshot-458494129.bin");
        if !fixture.is_file() {
            return;
        }

        let mut reader = SnapshotFrameReader::open(SnapshotSource::Path(&fixture), false)
            .expect("open v8 snapshot");
        let mut contracts = std::collections::BTreeMap::new();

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
                        contracts.entry(Checksum256(hash_bytes)).or_insert(wasm);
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

        let cfg = WasmConfig::default();
        let winch = WasmtimeEngine::winch(&cfg).expect("winch");
        let frontend = WasmFrontend::for_in_module_softfloat();
        let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);

        let mut prepared_count = 0usize;
        for (code_hash, wasm) in &contracts {
            let rw = frontend
                .validate_and_rewrite(*code_hash, wasm, ValidationMode::Apply, &cfg, &wl)
                .expect("rewrite real telos contract");
            let prep = winch.prepare(&rw).expect("winch prepare real contract");
            assert_eq!(prep.code_hash(), *code_hash);
            prepared_count += 1;
        }
        assert!(
            prepared_count >= 20,
            "expected >=20 real snapshot contracts"
        );
    }

    #[test]
    fn pooling_runtime_engine_matches_oop_compiler_config_fingerprint() {
        let cfg = WasmConfig::default();
        let settings = WasmtimeEngineConfig::cranelift_for(&cfg).shared_settings();
        let pooling = PoolingRuntimeSettings::for_wasm_config(&cfg);

        let compiler_engine =
            crate::config_builder::build_cranelift_engine(settings).expect("compiler engine");
        let runtime_engine =
            build_cranelift_runtime_engine(settings, pooling).expect("runtime pooled engine");

        assert_eq!(
            compute_config_fingerprint(settings, &compiler_engine),
            compute_config_fingerprint(settings, &runtime_engine),
            "PoolingAllocationConfig must not alter precompile_compatibility_hash"
        );
    }

    #[test]
    fn pooling_engine_evicts_idle_instances_across_more_contracts_than_pool_slots() {
        let cfg = WasmConfig::default();
        run_on_native_stack(&cfg, move || {
            let winch = WasmtimeEngine::winch(&cfg).expect("winch");
            let total_contracts = (DEFAULT_POOL_SLOTS as usize) + 16;

            let mut prepared = Vec::with_capacity(total_contracts);
            for i in 0..total_contracts {
                let mut m = EncModule::new();
                let mut types = TypeSection::new();
                types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
                types
                    .ty()
                    .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
                m.section(&types);
                let mut imports = ImportSection::new();
                imports.import("env", "set_action_return_value", EntityType::Function(0));
                m.section(&imports);
                let mut funcs = FunctionSection::new();
                funcs.function(1);
                m.section(&funcs);
                let mut mems = MemorySection::new();
                mems.memory(MemoryType {
                    minimum: 1,
                    maximum: Some(2),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                });
                m.section(&mems);
                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 1);
                exports.export("memory", ExportKind::Memory, 0);
                m.section(&exports);
                let mut code = CodeSection::new();
                let mut body = Function::new([]);
                body.instruction(&Instruction::I32Const(0));
                body.instruction(&Instruction::I32Const(i as i32));
                body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
                body.instruction(&Instruction::I32Const(0));
                body.instruction(&Instruction::I32Const(4));
                body.instruction(&Instruction::Call(0));
                body.instruction(&Instruction::End);
                code.function(&body);
                m.section(&code);

                let rw = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
                prepared.push(winch.prepare(&rw).expect("prepare contract"));
            }

            // Execute every distinct contract twice (exceeding DEFAULT_POOL_SLOTS), proving idle
            // eviction prevents PoolConcurrencyLimitError and preserves exact per-contract results.
            for _round in 0..2 {
                for (i, prep) in prepared.iter().enumerate() {
                    let inv = test_invocation("alice", "ping", &cfg);
                    let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                    assert_eq!(
                        winch.execute(prep, &inv, &mut rt).expect("execute"),
                        ExecutionOutcome::Completed
                    );
                    assert_eq!(
                        rt.backend().return_value.as_slice(),
                        &(i as u32).to_le_bytes()
                    );
                }
            }
            assert_eq!(winch.stack_fallback_count(), 0);
        });
    }

    #[test]
    fn inline_memory_builtins_match_spring_guard_page_semantics_and_lockstep() {
        // Dispatches by action name:
        //  "ok"        -> memset + memcpy + overlapping memmove + memcmp (<0, ==0, >0) + memcmp(65536, 65536, 0)
        //  "cpyend"    -> memcpy(65536, 0, 0) traps OOB(65536, 1)
        //  "movend"    -> memmove(65536, 0, 0) traps OOB(65536, 1)
        //  "setend"    -> memset(65536, 0, 0) traps OOB(65536, 1)
        //  "alias"     -> memcpy(0, 3, 4) traps HostAbort aliasing
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // 0: (i32, i32, i32) -> i32  [memcpy, memmove, memset, memcmp]
        types.ty().function(
            [EncValType::I32, EncValType::I32, EncValType::I32],
            [EncValType::I32],
        );
        // 1: (i32, i32) -> ()        [set_action_return_value]
        types.ty().function([EncValType::I32, EncValType::I32], []);
        // 2: apply
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "memcpy", EntityType::Function(0)); // fn 0
        imports.import("env", "memmove", EntityType::Function(0)); // fn 1
        imports.import("env", "memset", EntityType::Function(0)); // fn 2
        imports.import("env", "memcmp", EntityType::Function(0)); // fn 3
        imports.import("env", "set_action_return_value", EntityType::Function(1)); // fn 4
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(2); // fn 5 = apply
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
        exports.export("apply", ExportKind::Func, 5);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let act_ok = Name::from_str("ok").unwrap().as_u64() as i64;
        let act_cpyend = Name::from_str("cpyend").unwrap().as_u64() as i64;
        let act_movend = Name::from_str("movend").unwrap().as_u64() as i64;
        let act_setend = Name::from_str("setend").unwrap().as_u64() as i64;
        let act_alias = Name::from_str("alias").unwrap().as_u64() as i64;

        let mut code = CodeSection::new();
        let mut body = Function::new([]);

        // if action == "ok"
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(act_ok));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        // memset(16, 0x41, 8) -> returns 16
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(0x41));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(2));
        body.instruction(&Instruction::Drop);
        // mem[20] = 0x42
        body.instruction(&Instruction::I32Const(20));
        body.instruction(&Instruction::I32Const(0x42));
        body.instruction(&Instruction::I32Store8(mem_arg(0, 0)));
        // memcpy(32, 16, 8)
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
        // overlapping memmove(34, 32, 6)
        body.instruction(&Instruction::I32Const(34));
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(6));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::Drop);
        // Store memcmp results at [64..80]:
        // [64] = memcmp(16, 32, 8) (== 0? no: 32..40 has moved bytes)
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(3));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [68] = memcmp(32, 16, 8)
        body.instruction(&Instruction::I32Const(68));
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(3));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [72] = memcmp(16, 16, 8) -> 0
        body.instruction(&Instruction::I32Const(72));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(3));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [76] = memcmp(65536, 65536, 0) -> 0 (MUST succeed without extra 1-byte check!)
        body.instruction(&Instruction::I32Const(76));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::Call(3));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // Return [32..40] + [64..80] via memcpy into [100..124]
        body.instruction(&Instruction::I32Const(100));
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(108));
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::I32Const(100));
        body.instruction(&Instruction::I32Const(24));
        body.instruction(&Instruction::Call(4));
        body.instruction(&Instruction::End);

        // if action == "cpyend": memcpy(65536, 0, 0) -> OOB(65536, 1)
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(act_cpyend));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        // if action == "movend": memmove(65536, 0, 0) -> OOB(65536, 1)
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(act_movend));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        // if action == "setend": memset(65536, 0, 0) -> OOB(65536, 1)
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(act_setend));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(65_536));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::Call(2));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        // if action == "alias": memcpy(0, 3, 4) -> aliasing trap
        body.instruction(&Instruction::LocalGet(2));
        body.instruction(&Instruction::I64Const(act_alias));
        body.instruction(&Instruction::I64Eq);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(3));
        body.instruction(&Instruction::I32Const(4));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
        body.instruction(&Instruction::End);

        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rw = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let winch = WasmtimeEngine::winch(&cfg).expect("winch");
        let prep_winch = winch.prepare(&rw).expect("prep winch");
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep_lockstep = lockstep.prepare(&rw).expect("prep lockstep");

        for action in ["ok", "cpyend", "movend", "setend", "alias"] {
            let inv = test_invocation("alice", action, &cfg);
            let mut rt_inline = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            let mut rt_lockstep = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));

            let out_inline = winch
                .execute(&prep_winch, &inv, &mut rt_inline)
                .expect("inline winch execute");
            let out_lockstep = lockstep
                .execute(&prep_lockstep, &inv, &mut rt_lockstep)
                .expect("lockstep execute");

            assert_eq!(
                out_inline, out_lockstep,
                "inline memory builtin diverged from wasmi/lockstep on `{action}`"
            );
            assert_eq!(
                rt_inline.backend().return_value,
                rt_lockstep.backend().return_value,
                "inline memory builtin return bytes diverged on `{action}`"
            );
        }

        // Also verify module with NO memory section traps OOB(0, 0) identically for memcpy(0, 0, 0).
        let mut nm = EncModule::new();
        let mut ntypes = TypeSection::new();
        ntypes.ty().function(
            [EncValType::I32, EncValType::I32, EncValType::I32],
            [EncValType::I32],
        );
        ntypes
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        nm.section(&ntypes);
        let mut nimps = ImportSection::new();
        nimps.import("env", "memcpy", EntityType::Function(0));
        nm.section(&nimps);
        let mut nfuncs = FunctionSection::new();
        nfuncs.function(1);
        nm.section(&nfuncs);
        let mut nexps = ExportSection::new();
        nexps.export("apply", ExportKind::Func, 1);
        nm.section(&nexps);
        let mut ncode = CodeSection::new();
        let mut nbody = Function::new([]);
        nbody.instruction(&Instruction::I32Const(0));
        nbody.instruction(&Instruction::I32Const(0));
        nbody.instruction(&Instruction::I32Const(0));
        nbody.instruction(&Instruction::Call(0));
        nbody.instruction(&Instruction::Drop);
        nbody.instruction(&Instruction::End);
        ncode.function(&nbody);
        nm.section(&ncode);

        let nrw = rewrite(&nm.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let nprep_winch = winch.prepare(&nrw).expect("prep no-mem winch");
        let nprep_lockstep = lockstep.prepare(&nrw).expect("prep no-mem lockstep");
        let inv = test_invocation("alice", "nomem", &cfg);
        let mut rt_a = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        let mut rt_b = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        let out_a = winch.execute(&nprep_winch, &inv, &mut rt_a).unwrap();
        let out_b = lockstep.execute(&nprep_lockstep, &inv, &mut rt_b).unwrap();
        assert_eq!(
            out_a,
            ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds { offset: 0, len: 0 })
        );
        assert_eq!(out_a, out_b);
    }

    #[test]
    fn func_wrap_typed_trampolines_handle_i128_shift_and_float_builtins_in_lockstep() {
        // Exercises the exact `swap.wasm` host signatures newly promoted from `func_new` to
        // typed `func_wrap`: `__ashlti3(i32, i64, i64, i32) -> ()`, `__floatuntidf(i64, i64) -> f64`,
        // `__fixunsdfti(i32, f64) -> ()`.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // 0: __ashlti3(ret: i32, lo: i64, hi: i64, shift: i32) -> ()
        types.ty().function(
            [
                EncValType::I32,
                EncValType::I64,
                EncValType::I64,
                EncValType::I32,
            ],
            [],
        );
        // 1: __floatuntidf(lo: i64, hi: i64) -> f64
        types
            .ty()
            .function([EncValType::I64, EncValType::I64], [EncValType::F64]);
        // 2: __fixunsdfti(ret: i32, val: f64) -> ()
        types.ty().function([EncValType::I32, EncValType::F64], []);
        // 3: set_action_return_value(ptr: i32, len: i32) -> ()
        types.ty().function([EncValType::I32, EncValType::I32], []);
        // 4: apply
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "__ashlti3", EntityType::Function(0)); // fn 0
        imports.import("env", "__floatuntidf", EntityType::Function(1)); // fn 1
        imports.import("env", "__fixunsdfti", EntityType::Function(2)); // fn 2
        imports.import("env", "set_action_return_value", EntityType::Function(3)); // fn 3
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(4); // fn 4 = apply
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
        exports.export("apply", ExportKind::Func, 4);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // [16..32] = __ashlti3(16, 0x1234_5678, 0, 5)
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I64Const(0x1234_5678));
        body.instruction(&Instruction::I64Const(0));
        body.instruction(&Instruction::I32Const(5));
        body.instruction(&Instruction::Call(0));
        // [32..40] = __floatuntidf(mem[16..24], mem[24..32])
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I64Load(mem_arg(0, 3)));
        body.instruction(&Instruction::I32Const(24));
        body.instruction(&Instruction::I64Load(mem_arg(0, 3)));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::F64Store(mem_arg(0, 3)));
        // [48..64] = __fixunsdfti(48, mem[32..40])
        body.instruction(&Instruction::I32Const(48));
        body.instruction(&Instruction::I32Const(32));
        body.instruction(&Instruction::F64Load(mem_arg(0, 3)));
        body.instruction(&Instruction::Call(2));
        // return [16..64] (48 bytes)
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::I32Const(48));
        body.instruction(&Instruction::Call(3));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let cfg = WasmConfig::default();
        let rw = rewrite(&m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
        let lockstep = LockstepEngine::new_wasmi_winch(&cfg).expect("lockstep");
        let prep = lockstep.prepare(&rw).expect("prepare");
        let inv = test_invocation("alice", "swapbi", &cfg);
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
        assert_eq!(
            lockstep.execute(&prep, &inv, &mut rt).expect("execute"),
            ExecutionOutcome::Completed
        );
        assert_eq!(rt.backend().return_value.len(), 48);
        let shifted = u128::from_le_bytes(rt.backend().return_value[0..16].try_into().unwrap());
        let roundtripped =
            u128::from_le_bytes(rt.backend().return_value[32..48].try_into().unwrap());
        assert_eq!(shifted, 0x1234_5678u128 << 5);
        assert_eq!(roundtripped, shifted);
    }

    #[test]
    fn pooling_honors_dynamic_max_pages_governance_bump_above_2048_and_enforces_exact_cap() {
        // Build engine with default WasmConfig (max_pages = 528), then invoke with governance-
        // elevated `max_pages = 4096`: growing from 1 -> 2500 (> 2048) and 2500 -> 4096 MUST
        // succeed, while growing 1 more page to 4097 (max_pages + 1) MUST return -1.
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "set_action_return_value", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        // [0..4] = memory.grow(2499) -> 1 (pages become 2500 > 2048)
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(2_499));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [4..8] = memory.grow(1596) -> 2500 (pages become 4096 == max_pages)
        body.instruction(&Instruction::I32Const(4));
        body.instruction(&Instruction::I32Const(1_596));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [8..12] = memory.grow(1) -> -1 (4097 > max_pages)
        body.instruction(&Instruction::I32Const(8));
        body.instruction(&Instruction::I32Const(1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // [12..16] = memory.size() -> 4096
        body.instruction(&Instruction::I32Const(12));
        body.instruction(&Instruction::MemorySize(0));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        // return 16 bytes
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(16));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);

        let default_cfg = WasmConfig::default();
        assert_eq!(default_cfg.max_pages, 528);
        let wasm_bytes = m.finish();
        run_on_native_stack(&default_cfg, move || {
            let rw = rewrite(
                &wasm_bytes,
                SoftFloatPlacement::InModulePureWasm,
                &default_cfg,
            );

            // Verify both direct Winch (native pooled) and Lockstep (`wasmi == Winch`) agree 100%!
            let lockstep = LockstepEngine::new_wasmi_winch(&default_cfg).expect("lockstep");
            let prep = lockstep.prepare(&rw).expect("prepare");
            let mut inv = test_invocation("alice", "grow4k", &default_cfg);
            inv.max_pages = 4_096;

            let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                lockstep.execute(&prep, &inv, &mut rt).expect("execute"),
                ExecutionOutcome::Completed
            );
            assert_eq!(lockstep.winch().stack_fallback_count(), 0);
            let ret = &rt.backend().return_value;
            assert_eq!(ret.len(), 16);
            assert_eq!(i32::from_le_bytes(ret[0..4].try_into().unwrap()), 1);
            assert_eq!(i32::from_le_bytes(ret[4..8].try_into().unwrap()), 2_500);
            assert_eq!(i32::from_le_bytes(ret[8..12].try_into().unwrap()), -1);
            assert_eq!(i32::from_le_bytes(ret[12..16].try_into().unwrap()), 4_096);
        });
    }

    fn build_tagged_return_contract(tag: u32) -> Vec<u8> {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import("env", "set_action_return_value", EntityType::Function(0));
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut body = Function::new([]);
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(tag as i32));
        body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(4));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::End);
        code.function(&body);
        m.section(&code);
        m.finish()
    }

    #[test]
    fn tiered_and_cranelift_use_lean_winch_pool_and_1mib_primary_keep_resident() {
        let cfg = WasmConfig::default();

        // WinchBaseline: single primary 32-slot x 1 MiB pool (no Cranelift engine).
        let winch = WasmtimeEngine::winch(&cfg).expect("winch engine");
        assert_eq!(winch.winch_pooling.total_slots, DEFAULT_POOL_SLOTS);
        assert_eq!(
            winch.winch_pooling.linear_memory_keep_resident,
            POOL_LINEAR_MEMORY_KEEP_RESIDENT
        );
        assert_eq!(POOL_LINEAR_MEMORY_KEEP_RESIDENT, 1024 * 1024);
        assert_eq!(winch.winch_pool_registry.total_slots(), DEFAULT_POOL_SLOTS);
        assert_eq!(winch.winch_pool_registry.max_cached(), 24);
        assert!(winch.cranelift_pooling.is_none());

        // Tiered & CraneliftOptimizing: lean 4-slot x 256 KiB Winch + primary 32-slot x 1 MiB Cranelift.
        for engine in [
            WasmtimeEngine::tiered(&cfg).expect("tiered engine"),
            WasmtimeEngine::cranelift(&cfg).expect("cranelift engine"),
        ] {
            assert_eq!(engine.winch_pooling.total_slots, LEAN_WINCH_POOL_SLOTS);
            assert_eq!(LEAN_WINCH_POOL_SLOTS, 4);
            assert_eq!(
                engine.winch_pooling.linear_memory_keep_resident,
                LEAN_WINCH_LINEAR_MEMORY_KEEP_RESIDENT
            );
            assert_eq!(LEAN_WINCH_LINEAR_MEMORY_KEEP_RESIDENT, 256 * 1024);
            assert_eq!(
                engine.winch_pool_registry.total_slots(),
                LEAN_WINCH_POOL_SLOTS
            );
            assert_eq!(engine.winch_pool_registry.max_cached(), 2);

            let cl_pool = engine.cranelift_pooling.expect("cranelift pooling present");
            assert_eq!(cl_pool.total_slots, DEFAULT_POOL_SLOTS);
            assert_eq!(
                cl_pool.linear_memory_keep_resident,
                POOL_LINEAR_MEMORY_KEEP_RESIDENT
            );
            let cl_reg = engine
                .cranelift_pool_registry
                .as_ref()
                .expect("cranelift pool registry");
            assert_eq!(cl_reg.total_slots(), DEFAULT_POOL_SLOTS);
            assert_eq!(cl_reg.max_cached(), 24);

            // Combined resident linear-memory slab cap = 32 MiB + 1 MiB = 33 MiB (vs 256 MiB before).
            let total_pinned_linear_bytes = (engine.winch_pooling.total_slots as usize)
                * engine.winch_pooling.linear_memory_keep_resident
                + (cl_pool.total_slots as usize) * cl_pool.linear_memory_keep_resident;
            assert_eq!(total_pinned_linear_bytes, 33 * 1024 * 1024);
        }
    }

    #[test]
    fn tiered_drops_superseded_winch_backend_and_pool_after_cranelift_promotion() {
        let Ok(bin) = crate::oop_compiler::resolve_compiler_binary(None) else {
            // Integration test `adversarial_tiered` enforces unconditional execution via CARGO_BIN_EXE.
            return;
        };

        let cfg = WasmConfig::default();
        run_on_native_stack(&cfg, move || {
            let rw_active = rewrite(
                &build_tagged_return_contract(0xA11C_0001),
                SoftFloatPlacement::InModulePureWasm,
                &cfg,
            );
            let rw_idle = rewrite(
                &build_tagged_return_contract(0xA11C_0002),
                SoftFloatPlacement::InModulePureWasm,
                &cfg,
            );

            let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
            tiered_cfg.cranelift.compile_timeout_ms = 30_000;
            let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
                .expect("tiered engine")
                .with_compiler_bin(bin);

            let prep_active = tiered.prepare(&rw_active).expect("prepare active");
            let prep_idle = tiered.prepare(&rw_idle).expect("prepare idle");
            assert!(prep_active.has_live_winch_backend());
            assert!(prep_idle.has_live_winch_backend());

            let weak_active_winch = prep_active
                .winch_backend_weak()
                .expect("tiered cold module holds Winch backend pre-promotion");
            let weak_idle_winch = prep_idle
                .winch_backend_weak()
                .expect("idle tiered cold module holds Winch backend pre-promotion");
            assert!(weak_active_winch.strong_count() >= 1);
            assert!(weak_idle_winch.strong_count() >= 1);

            // Execute `prep_active` pre-promotion on Winch so a Winch pooled instance is live.
            let inv = test_invocation("alice", "ping", &cfg);
            let mut rt_pre = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                tiered.execute(&prep_active, &inv, &mut rt_pre).unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(tiered.stack_fallback_count(), 0);
            assert_eq!(
                rt_pre.backend().return_value.as_slice(),
                &0xA11C_0001u32.to_le_bytes()
            );

            // Wait for background OOP Cranelift promotion of BOTH contracts.
            let deadline = Instant::now() + std::time::Duration::from_secs(20);
            while Instant::now() < deadline && tiered.tiered_stats().promoted < 2 {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(
                tiered.tiered_stats().promoted >= 2,
                "expected both contracts promoted, stats={:?}",
                tiered.tiered_stats()
            );

            // Even BEFORE executing `prep_idle` again, `tiered_stats()` reaped its superseded Winch
            // backend so BOTH Winch `CompiledBackend`s (`InstancePre` + Winch `Module` + pool) are gone!
            assert_eq!(
                weak_idle_winch.strong_count(),
                0,
                "idle promoted contract must drop superseded Winch CompiledBackend immediately"
            );
            assert_eq!(
                weak_active_winch.strong_count(),
                0,
                "active promoted contract must drop superseded Winch CompiledBackend immediately"
            );
            assert!(!prep_active.has_live_winch_backend());
            assert!(!prep_idle.has_live_winch_backend());
            assert!(prep_active.is_cranelift_promoted());
            assert!(prep_idle.is_cranelift_promoted());
            assert_eq!(
                tiered.winch_pool_registry.live_cached_count(),
                0,
                "all lean Winch pooling slots must be released after promotion"
            );

            // Subsequent execution runs on promoted Cranelift with identical output and zero Winch slots.
            let mut rt_post = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
            assert_eq!(
                tiered.execute(&prep_active, &inv, &mut rt_post).unwrap(),
                ExecutionOutcome::Completed
            );
            assert_eq!(tiered.stack_fallback_count(), 0);
            assert_eq!(
                rt_post.backend().return_value.as_slice(),
                &0xA11C_0001u32.to_le_bytes()
            );
            assert_eq!(tiered.winch_pool_registry.live_cached_count(), 0);
            assert_eq!(
                tiered
                    .cranelift_pool_registry
                    .as_ref()
                    .expect("cl reg")
                    .live_cached_count(),
                1
            );
        });
    }

    #[test]
    fn tiered_lean_winch_pool_evicts_over_32_contracts_and_grows_above_1mib_keep_resident() {
        let cfg = WasmConfig::default();
        run_on_native_stack(&cfg, move || {
            // Point compiler binary to a nonexistent path so all 48 contracts stay on Tiered's lean
            // 4-slot x 256 KiB Winch pool (12x oversubscription!), proving eviction never errors.
            let tiered = WasmtimeEngine::tiered(&cfg)
                .expect("tiered engine")
                .with_compiler_bin("/nonexistent/antelope-cranelift-compiler");
            let total_contracts = (DEFAULT_POOL_SLOTS as usize) + 16;

            let prepared: Vec<WasmtimePreparedModule> = (0..total_contracts)
                .map(|i| {
                    let rw = rewrite(
                        &build_tagged_return_contract(0xB000_0000 + i as u32),
                        SoftFloatPlacement::InModulePureWasm,
                        &cfg,
                    );
                    tiered.prepare(&rw).expect("prepare tiered contract")
                })
                .collect();

            for _round in 0..2 {
                for (i, prep) in prepared.iter().enumerate() {
                    let inv = test_invocation("alice", "ping", &cfg);
                    let mut rt = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                    assert_eq!(
                        tiered.execute(prep, &inv, &mut rt).expect("execute"),
                        ExecutionOutcome::Completed
                    );
                    assert_eq!(
                        rt.backend().return_value.as_slice(),
                        &(0xB000_0000 + i as u32).to_le_bytes()
                    );
                    assert!(
                        tiered.winch_pool_registry.live_cached_count()
                            <= tiered.winch_pool_registry.max_cached(),
                        "lean Winch live cached instances must stay within max_cached budget"
                    );
                }
            }
            assert_eq!(tiered.stack_fallback_count(), 0);

            // Verify repeated `pbench::mem`-style `memory.grow` past `POOL_LINEAR_MEMORY_KEEP_RESIDENT`
            // (growing 1 -> 32 pages = 2 MiB, writing high page, and asserting clean zero-fill on next call).
            let mut grow_m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([EncValType::I32, EncValType::I32], []); // 0: set_action_return_value
            types
                .ty()
                .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
            grow_m.section(&types);
            let mut imports = ImportSection::new();
            imports.import("env", "set_action_return_value", EntityType::Function(0));
            grow_m.section(&imports);
            let mut funcs = FunctionSection::new();
            funcs.function(1);
            grow_m.section(&funcs);
            let mut mems = MemorySection::new();
            mems.memory(MemoryType {
                minimum: 1,
                maximum: Some(64),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            grow_m.section(&mems);
            let mut exports = ExportSection::new();
            exports.export("apply", ExportKind::Func, 1);
            exports.export("memory", ExportKind::Memory, 0);
            grow_m.section(&exports);
            let mut code = CodeSection::new();
            let mut body = Function::new([]);
            // Grow by 31 pages (total 32 pages = 2 MiB > 1 MiB keep_resident), read word at 2 MiB - 4
            // (must be 0 on every fresh run!), then dirty it with 0xDEAD_BEEF and return the prior word + new size.
            let high_addr: i32 = 32 * 65_536 - 4;
            body.instruction(&Instruction::I32Const(31));
            body.instruction(&Instruction::MemoryGrow(0));
            body.instruction(&Instruction::Drop);
            body.instruction(&Instruction::I32Const(0));
            body.instruction(&Instruction::I32Const(high_addr));
            body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
            body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
            body.instruction(&Instruction::I32Const(high_addr));
            body.instruction(&Instruction::I32Const(0xDEAD_BEEFu32 as i32));
            body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
            body.instruction(&Instruction::I32Const(4));
            body.instruction(&Instruction::MemorySize(0));
            body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
            body.instruction(&Instruction::I32Const(0));
            body.instruction(&Instruction::I32Const(8));
            body.instruction(&Instruction::Call(0));
            body.instruction(&Instruction::End);
            code.function(&body);
            grow_m.section(&code);

            let grow_rw = rewrite(&grow_m.finish(), SoftFloatPlacement::InModulePureWasm, &cfg);
            let winch_primary = WasmtimeEngine::winch(&cfg).expect("winch");
            let prep_winch = winch_primary.prepare(&grow_rw).expect("prep grow winch");
            let prep_tiered = tiered.prepare(&grow_rw).expect("prep grow tiered");
            let inv = test_invocation("alice", "mem", &cfg);
            let expected = [0u32.to_le_bytes(), 32u32.to_le_bytes()].concat();
            for _ in 0..4 {
                let mut rt_w = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                assert_eq!(
                    winch_primary.execute(&prep_winch, &inv, &mut rt_w).unwrap(),
                    ExecutionOutcome::Completed
                );
                assert_eq!(rt_w.backend().return_value.as_slice(), expected.as_slice());

                let mut rt_t = HostRuntime::new(InMemoryHostBackend::new(inv.receiver));
                assert_eq!(
                    tiered.execute(&prep_tiered, &inv, &mut rt_t).unwrap(),
                    ExecutionOutcome::Completed
                );
                assert_eq!(rt_t.backend().return_value.as_slice(), expected.as_slice());
            }
            assert_eq!(winch_primary.stack_fallback_count(), 0);
            assert_eq!(tiered.stack_fallback_count(), 0);
        });
    }

    #[test]
    fn register_pending_winch_promotion_rechecks_slot_under_lock_without_orphaning() {
        // Deterministically reproduces the concurrent `register_pending_winch_promotion` vs
        // `reap_promoted_winch_backends` interleaving: a registration passes the fast pre-lock
        // `slot.get() == None` check, then blocks on `pending_winch_promotions.lock()` while
        // promotion finishes and `last_reaped_tiered_completions` advances. Under the lock it
        // MUST re-check `slot.get()`, release the superseded Winch backend, and never orphan it.
        let cfg = WasmConfig::default();
        let rw = rewrite(
            &build_tagged_return_contract(0xCAFE_1234),
            SoftFloatPlacement::InModulePureWasm,
            &cfg,
        );
        let tiered = WasmtimeEngine::tiered(&cfg).expect("tiered engine");
        let internal_exports = Arc::new(rw.internal_exports.clone());
        let initial_data = Arc::new(Vec::new());

        let build_winch_backend = || {
            let compiled = Module::new(&tiered.winch_engine, &rw.wasm_bytes).expect("winch mod");
            build_compiled_backend(
                &tiered.winch_engine,
                &tiered.winch_pool_registry,
                Arc::new(compiled),
                &internal_exports,
                Arc::clone(&initial_data),
                rw.host_registry_fingerprint,
                &rw.resolved_env_imports,
            )
            .expect("winch backend")
        };

        // Case 1: Promotion completes while Thread B is stalled waiting on `pending` mutex.
        let winch_backend = build_winch_backend();
        let promoted_backend = build_winch_backend();
        let holder = Arc::new(TieredWinchHolder::new(winch_backend));
        let weak_winch = holder.downgrade_winch().expect("live winch weak");
        let slot: Arc<OnceLock<PromotionOutcome>> = Arc::new(OnceLock::new());

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let guard = tiered
            .pending_winch_promotions
            .lock()
            .expect("lock pending");

        let t_engine = tiered.clone();
        let t_slot = Arc::clone(&slot);
        let t_holder = Arc::clone(&holder);
        let t_barrier = Arc::clone(&barrier);
        let handle = thread::spawn(move || {
            t_barrier.wait();
            t_engine.register_pending_winch_promotion(&t_slot, &t_holder);
        });

        barrier.wait();
        // Give Thread B time to pass the pre-lock `slot.get() == None` check and block on mutex.
        thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            slot.set(PromotionOutcome::Promoted(Box::new(promoted_backend)))
                .is_ok()
        );
        tiered
            .last_reaped_tiered_completions
            .fetch_max(1, Ordering::Release);
        drop(guard);

        handle.join().expect("register thread finished");
        assert!(
            holder.is_dropped(),
            "superseded Winch holder must be released when promoted before lock acquisition"
        );
        assert_eq!(
            weak_winch.strong_count(),
            0,
            "superseded Winch CompiledBackend must have zero strong references"
        );
        assert_eq!(
            tiered.pending_winch_count.load(Ordering::Acquire),
            0,
            "already-promoted entry must never be orphaned in pending_winch_promotions"
        );

        // Case 2: Promotion fails while Thread B is stalled waiting on `pending` mutex ->
        // keep Winch alive (`is_dropped == false`), do NOT orphan in `pending_winch_promotions`.
        let failed_holder = Arc::new(TieredWinchHolder::new(build_winch_backend()));
        let failed_slot: Arc<OnceLock<PromotionOutcome>> = Arc::new(OnceLock::new());
        let barrier2 = Arc::new(std::sync::Barrier::new(2));
        let guard2 = tiered
            .pending_winch_promotions
            .lock()
            .expect("lock pending 2");

        let t_engine2 = tiered.clone();
        let t_slot2 = Arc::clone(&failed_slot);
        let t_holder2 = Arc::clone(&failed_holder);
        let t_barrier2 = Arc::clone(&barrier2);
        let handle2 = thread::spawn(move || {
            t_barrier2.wait();
            t_engine2.register_pending_winch_promotion(&t_slot2, &t_holder2);
        });

        barrier2.wait();
        thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            failed_slot
                .set(PromotionOutcome::Failed(Arc::from("simulated timeout")))
                .is_ok()
        );
        drop(guard2);

        handle2.join().expect("register thread 2 finished");
        assert!(
            !failed_holder.is_dropped(),
            "failed promotion must keep Winch fallback backend live"
        );
        assert_eq!(
            tiered.pending_winch_count.load(Ordering::Acquire),
            0,
            "failed promotion must not be orphaned in pending_winch_promotions"
        );
    }

    #[test]
    fn nested_execution_pool_exhaustion_falls_back_cleanly_to_depth_16() {
        // Run on an adequately sized execution thread so frames 0..4 enter Winch natively
        // (occupying all 4 `LEAN_WINCH_POOL_SLOTS`) and frame 5+ hits `PoolExhausted`,
        // verifying deterministic fallback to `wasmi_fallback` (B6) + isolated memory (B2).
        let cfg = WasmConfig::SPRING_DEFAULT;
        let stack_bytes = WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024);
        let handle = std::thread::Builder::new()
            .name("nested-pool-exhaustion-test".to_owned())
            .stack_size(stack_bytes)
            .spawn(move || {
                let engine = WasmtimeEngine::tiered(&cfg)
                    .expect("tiered engine")
                    .with_compiler_bin(PathBuf::from("nonexistent-cranelift-compiler-bin-for-test"));
                assert_eq!(engine.winch_pooling.total_slots, LEAN_WINCH_POOL_SLOTS);

                let mut module = EncModule::new();
                let mut types = TypeSection::new();
                types.ty().function([EncValType::I64], []); // 0: env.printi
                types
                    .ty()
                    .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
                module.section(&types);

                let mut imports = ImportSection::new();
                imports.import("env", "printi", EntityType::Function(0));
                module.section(&imports);

                let mut funcs = FunctionSection::new();
                funcs.function(1);
                module.section(&funcs);

                let mut mems = MemorySection::new();
                mems.memory(MemoryType {
                    minimum: 1,
                    maximum: Some(4),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                });
                module.section(&mems);

                let mut exports = ExportSection::new();
                exports.export("memory", ExportKind::Memory, 0);
                exports.export("apply", ExportKind::Func, 1);
                module.section(&exports);

                let mut code = CodeSection::new();
                let mut func = Function::new([]);
                // mem[0] = $a (depth)
                func.instruction(&Instruction::I32Const(0));
                func.instruction(&Instruction::LocalGet(2));
                func.instruction(&Instruction::I64Store(mem_arg(0, 3)));
                // env.printi($a) -> host nests to depth 16
                func.instruction(&Instruction::LocalGet(2));
                func.instruction(&Instruction::Call(0));
                // if mem[0] != $a { unreachable }
                func.instruction(&Instruction::I32Const(0));
                func.instruction(&Instruction::I64Load(mem_arg(0, 3)));
                func.instruction(&Instruction::LocalGet(2));
                func.instruction(&Instruction::I64Ne);
                func.instruction(&Instruction::If(BlockType::Empty));
                func.instruction(&Instruction::Unreachable);
                func.instruction(&Instruction::End);
                func.instruction(&Instruction::End);
                code.function(&func);
                module.section(&code);
                let wasm = module.finish();
                let rewritten = antelope_wasm_frontend::WasmFrontend::for_in_module_softfloat()
                    .validate_and_rewrite(
                        antelope_crypto::sha256(&wasm),
                        &wasm,
                        antelope_wasm_frontend::ValidationMode::Apply,
                        &cfg,
                        &["printi"],
                    )
                    .expect("rewrite");
                let prepared = engine.prepare(&rewritten).expect("prepare");

                struct NestedDepthHost<'a> {
                    engine: &'a WasmtimeEngine,
                    module: &'a WasmtimePreparedModule,
                    max_depth: u64,
                    visited: Vec<u64>,
                    cfg: WasmConfig,
                }

                impl HostContext for NestedDepthHost<'_> {
                    fn receiver(&self) -> Name {
                        Name::EMPTY
                    }

                    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
                        None
                    }

                    fn check_deadline(&self) -> Result<(), TrapKind> {
                        Ok(())
                    }

                    fn call_host(
                        &mut self,
                        symbol: &str,
                        args: &[u64],
                        _linear_memory: &mut [u8],
                    ) -> Result<Option<u64>, TrapKind> {
                        assert_eq!(symbol, "printi");
                        let depth = args[0];
                        self.visited.push(depth);
                        if depth < self.max_depth {
                            let next_inv = ApplyInvocation {
                                receiver: Name::EMPTY,
                                code: Name::EMPTY,
                                action: Name::from_raw(depth + 1),
                                max_pages: self.cfg.max_pages,
                                max_call_depth: self.cfg.max_call_depth,
                                deadline_us: 5_000_000,
                            };
                            let outcome = self
                                .engine
                                .execute(self.module, &next_inv, self)
                                .expect("nested execute must not fail on pool exhaustion");
                            assert_eq!(outcome, ExecutionOutcome::Completed);
                        }
                        Ok(None)
                    }
                }

                let mut host = NestedDepthHost {
                    engine: &engine,
                    module: &prepared,
                    max_depth: 16,
                    visited: Vec::new(),
                    cfg,
                };
                let inv = ApplyInvocation {
                    receiver: Name::EMPTY,
                    code: Name::EMPTY,
                    action: Name::from_raw(0),
                    max_pages: cfg.max_pages,
                    max_call_depth: cfg.max_call_depth,
                    deadline_us: 5_000_000,
                };
                let outcome = engine
                    .execute(&prepared, &inv, &mut host)
                    .expect("root execute");
                assert_eq!(outcome, ExecutionOutcome::Completed);
                assert_eq!(host.visited, (0..=16).collect::<Vec<u64>>());
                assert_eq!(
                    engine.stack_fallback_count(),
                    0,
                    "32 MiB/16 MiB execution thread must not trigger stack fallback"
                );
                assert_eq!(
                    engine.pool_fallback_count(),
                    (17 - LEAN_WINCH_POOL_SLOTS) as u64,
                    "frames 0..4 occupy the 4 lean Winch pool slots; frames 4..=16 (13 frames) must hit nested pool fallback"
                );
                assert!(
                    engine
                        .last_pool_fallback_reason()
                        .is_some_and(|r| r.contains("nested depth")),
                    "pool fallback reason must be recorded"
                );
            })
            .expect("spawn test thread");
        handle.join().expect("nested pool exhaustion test thread");
    }

    #[test]
    fn issue_237_stack_fallback_pauses_billing_and_refreshes_deadline_only_on_first_use() {
        let cfg = WasmConfig::SPRING_DEFAULT;
        let engine = WasmtimeEngine::winch(&cfg).expect("winch engine");

        let mut module = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([EncValType::I64], []); // 0: env.printi
        types
            .ty()
            .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
        module.section(&types);

        let mut imports = ImportSection::new();
        imports.import("env", "printi", EntityType::Function(0));
        module.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        module.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("apply", ExportKind::Func, 1);
        module.section(&exports);

        let mut code = CodeSection::new();
        let mut func = Function::new([]);
        // Invoke a host call so `wasmi` checks `start_time.elapsed() >= deadline`
        // against `effective_invocation.deadline_us`.
        func.instruction(&Instruction::LocalGet(2));
        func.instruction(&Instruction::Call(0));
        func.instruction(&Instruction::End);
        code.function(&func);
        module.section(&code);
        let wasm = module.finish();

        let rewritten = antelope_wasm_frontend::WasmFrontend::for_in_module_softfloat()
            .validate_and_rewrite(
                antelope_crypto::sha256(&wasm),
                &wasm,
                antelope_wasm_frontend::ValidationMode::Apply,
                &cfg,
                &["printi"],
            )
            .expect("rewrite");
        let prepared = engine.prepare(&rewritten).expect("prepare");

        // Spawn a 2 MiB thread: comfortably large for debug-mode `wasmi` while strictly below
        // `max_wasm_stack_bytes + MIN_EXEC_HOST_HEADROOM_BYTES` (6.5 MiB) so
        // `verify_current_thread_stack()` triggers the lazy `wasmi_fallback` path deterministically.
        let handle = std::thread::Builder::new()
            .name("issue-237-stack-fallback-pause".to_owned())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {

                struct PauseSpyHost {
                    pause_calls: usize,
                    paused_total: Duration,
                    refreshed_deadline_us: u64,
                    host_calls: usize,
                }

                impl HostContext for PauseSpyHost {
                    fn receiver(&self) -> Name {
                        Name::EMPTY
                    }

                    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
                        None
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
                        assert_eq!(symbol, "printi");
                        self.host_calls += 1;
                        Ok(None)
                    }

                    fn pause_billing_for(&mut self, duration: Duration) -> Option<u64> {
                        self.pause_calls += 1;
                        self.paused_total = self.paused_total.saturating_add(duration);
                        Some(self.refreshed_deadline_us)
                    }
                }

                // Pass initial `deadline_us = 0`: without `pause_billing_for` refreshing
                // `invocation.deadline_us` before `wasmi_fallback.execute`, `wasmi` would
                // deterministically trap with `DeadlineExceeded` on the `printi` host call.
                let mut host = PauseSpyHost {
                    pause_calls: 0,
                    paused_total: Duration::ZERO,
                    refreshed_deadline_us: 5_000_000,
                    host_calls: 0,
                };
                let zero_inv = ApplyInvocation {
                    receiver: Name::EMPTY,
                    code: Name::EMPTY,
                    action: Name::from_raw(1),
                    max_pages: cfg.max_pages,
                    max_call_depth: cfg.max_call_depth,
                    deadline_us: 0,
                };
                let first_outcome = engine
                    .execute(&prepared, &zero_inv, &mut host)
                    .expect("first fallback execute");
                assert_eq!(
                    first_outcome,
                    ExecutionOutcome::Completed,
                    "refreshed deadline_us from pause_billing_for must allow wasmi execution to complete"
                );
                assert_eq!(engine.stack_fallback_count(), 1);
                assert_eq!(host.pause_calls, 1, "first cold wasmi fallback must pause billing once");
                assert_eq!(host.host_calls, 1);

                // Second execution hits the warm `stack_fallback_wasmi` cache and must NOT
                // invoke `pause_billing_for` again.
                let warm_inv = ApplyInvocation {
                    deadline_us: 5_000_000,
                    ..zero_inv
                };
                let second_outcome = engine
                    .execute(&prepared, &warm_inv, &mut host)
                    .expect("second warm fallback execute");
                assert_eq!(second_outcome, ExecutionOutcome::Completed);
                assert_eq!(engine.stack_fallback_count(), 2);
                assert_eq!(
                    host.pause_calls, 1,
                    "warm stack fallback must not pause billing again"
                );
                assert_eq!(host.host_calls, 2);
            })
            .expect("spawn small-stack test thread");
        handle
            .join()
            .expect("issue-237 stack fallback pause test thread");
    }

    #[test]
    fn issue_237_nested_pool_fallback_pauses_billing_only_on_first_use() {
        let cfg = WasmConfig::SPRING_DEFAULT;
        let stack_bytes = WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024);
        let handle = std::thread::Builder::new()
            .name("issue-237-pool-fallback-pause".to_owned())
            .stack_size(stack_bytes)
            .spawn(move || {
                let engine = WasmtimeEngine::tiered(&cfg)
                    .expect("tiered engine")
                    .with_compiler_bin(PathBuf::from(
                        "nonexistent-cranelift-compiler-bin-for-test",
                    ));
                assert_eq!(engine.winch_pooling.total_slots, LEAN_WINCH_POOL_SLOTS);

                let mut module = EncModule::new();
                let mut types = TypeSection::new();
                types.ty().function([EncValType::I64], []); // 0: env.printi
                types
                    .ty()
                    .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 1: apply
                module.section(&types);

                let mut imports = ImportSection::new();
                imports.import("env", "printi", EntityType::Function(0));
                module.section(&imports);

                let mut funcs = FunctionSection::new();
                funcs.function(1);
                module.section(&funcs);

                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 1);
                module.section(&exports);

                let mut code = CodeSection::new();
                let mut func = Function::new([]);
                func.instruction(&Instruction::LocalGet(2));
                func.instruction(&Instruction::Call(0));
                func.instruction(&Instruction::End);
                code.function(&func);
                module.section(&code);
                let wasm = module.finish();

                let rewritten = antelope_wasm_frontend::WasmFrontend::for_in_module_softfloat()
                    .validate_and_rewrite(
                        antelope_crypto::sha256(&wasm),
                        &wasm,
                        antelope_wasm_frontend::ValidationMode::Apply,
                        &cfg,
                        &["printi"],
                    )
                    .expect("rewrite");
                let prepared = engine.prepare(&rewritten).expect("prepare");

                struct PoolPauseHost<'a> {
                    engine: &'a WasmtimeEngine,
                    module: &'a WasmtimePreparedModule,
                    max_depth: u64,
                    cfg: WasmConfig,
                    pause_calls: usize,
                }

                impl HostContext for PoolPauseHost<'_> {
                    fn receiver(&self) -> Name {
                        Name::EMPTY
                    }

                    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
                        None
                    }

                    fn check_deadline(&self) -> Result<(), TrapKind> {
                        Ok(())
                    }

                    fn pause_billing_for(&mut self, _duration: Duration) -> Option<u64> {
                        self.pause_calls += 1;
                        Some(5_000_000)
                    }

                    fn call_host(
                        &mut self,
                        symbol: &str,
                        args: &[u64],
                        _linear_memory: &mut [u8],
                    ) -> Result<Option<u64>, TrapKind> {
                        assert_eq!(symbol, "printi");
                        let depth = args[0];
                        if depth < self.max_depth {
                            // First pool-fallback frame (`depth + 1 == LEAN_WINCH_POOL_SLOTS`)
                            // starts with `deadline_us = 0` to verify `pause_billing_for`
                            // refreshes `invocation.deadline_us` before entering `wasmi`.
                            let deadline_us = if depth + 1 == LEAN_WINCH_POOL_SLOTS as u64 {
                                0
                            } else {
                                5_000_000
                            };
                            let next_inv = ApplyInvocation {
                                receiver: Name::EMPTY,
                                code: Name::EMPTY,
                                action: Name::from_raw(depth + 1),
                                max_pages: self.cfg.max_pages,
                                max_call_depth: self.cfg.max_call_depth,
                                deadline_us,
                            };
                            let outcome = self
                                .engine
                                .execute(self.module, &next_inv, self)
                                .expect("nested execute");
                            assert_eq!(outcome, ExecutionOutcome::Completed);
                        }
                        Ok(None)
                    }
                }

                let mut host = PoolPauseHost {
                    engine: &engine,
                    module: &prepared,
                    max_depth: 8,
                    cfg,
                    pause_calls: 0,
                };
                let inv = ApplyInvocation {
                    receiver: Name::EMPTY,
                    code: Name::EMPTY,
                    action: Name::from_raw(0),
                    max_pages: cfg.max_pages,
                    max_call_depth: cfg.max_call_depth,
                    deadline_us: 5_000_000,
                };
                let outcome = engine.execute(&prepared, &inv, &mut host).expect("root");
                assert_eq!(outcome, ExecutionOutcome::Completed);
                assert_eq!(engine.stack_fallback_count(), 0);
                assert_eq!(
                    engine.pool_fallback_count(),
                    (9 - LEAN_WINCH_POOL_SLOTS) as u64
                );
                assert_eq!(
                    host.pause_calls, 1,
                    "only the first pool-exhaustion frame compiles wasmi and pauses billing"
                );
            })
            .expect("spawn pool fallback pause test thread");
        handle
            .join()
            .expect("issue-237 pool fallback pause test thread");
    }
}
