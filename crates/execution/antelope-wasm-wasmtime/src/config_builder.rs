//! Shared `wasmtime::Config` construction and deterministic config fingerprinting
//! used identically by `WasmtimeEngine` (in-process) and `antelope-cranelift-compiler`
//! (out-of-process worker) so `.cwasm` artifacts never drift in ABI or feature flags.

use std::hash::{Hash, Hasher};

use antelope_wasm_engine::EngineError;
use antelope_wasm_frontend::WasmConfig;
use sha2::{Digest, Sha256};
use wasmtime::{
    Config, Engine, Inlining, InstanceAllocationStrategy, OptLevel, PoolingAllocationConfig,
    Strategy, WasmFeatures,
};

/// Exact pinned Wasmtime version compiled into this workspace and written into `.cwasm` envelopes.
///
/// Must match the `wasmtime` package version in the workspace `Cargo.lock`. A unit test enforces that.
pub const WASMTIME_VERSION: &str = "51.0.2";

/// Default number of concurrent pooled instance/memory/table slots per primary runtime Wasmtime
/// [`Engine`] (`WinchBaseline`, and the `cranelift_engine` of `CraneliftOptimizing` / `Tiered`).
/// Modest virtual reservation (`32 * ~4 GiB` `MEM_RESERVE`, zero committed RAM) and modest
/// committed table pool (`~2.5 MiB`) so concurrent engines and parallel test suites never exhaust
/// virtual address space or RAM while engine-wide idle LRU eviction prevents pool concurrency
/// exhaustion across arbitrary numbers of cached contracts.
pub(crate) const DEFAULT_POOL_SLOTS: u32 = 32;

/// Lean number of pooled slots for the secondary cold-miss / fallback Winch [`Engine`] inside
/// `WasmtimeTier::Tiered` and `WasmtimeTier::CraneliftOptimizing`.
///
/// In those modes Winch only handles cold misses before background OOP Cranelift promotion
/// completes (or rare compile-bomb fallbacks), so 4 slots keep cold bursts allocation-free
/// without duplicating a second 32-slot slab alongside Cranelift.
pub(crate) const LEAN_WINCH_POOL_SLOTS: u32 = 4;

/// Full WebAssembly 32-bit linear memory ceiling (`4 GiB = 65,536` pages, equal to Wasmtime's
/// default `memory_reservation`) so on-chain `set_wasm_parameters_packed` governance bumps to
/// `ApplyInvocation.max_pages` are honored dynamically without upper-bound divergence from Spring
/// or OnDemand (`DynamicMemoryLimiter` enforces the exact per-invocation `max_pages` limit).
/// Costs zero extra virtual address space or committed RAM because `memory_reservation` is
/// already `4 GiB` per slot.
#[cfg(target_pointer_width = "64")]
const POOL_MAX_MEMORY_BYTES: usize = 1usize << 32;
#[cfg(target_pointer_width = "32")]
const POOL_MAX_MEMORY_BYTES: usize = 528 * 65_536;

/// Minimum indirect table capacity per pooled slot (`10,240` elements = `80 KiB` per slot,
/// 10x Spring's `1,024` default and matching `DynamicMemoryLimiter`'s `10,000` ceiling).
const MIN_POOL_TABLE_ELEMENTS: usize = 10_240;

/// Resident memory kept mapped across linear-memory slot resets on primary runtime engines
/// (`1 MiB` = 16 WASM pages), covering 99%+ of Antelope contracts with zero `madvise` churn while
/// capping 32 slots at `32 MiB` instead of `128 MiB`. Contracts that grow past `1 MiB` (e.g.,
/// `pbench::mem` / CDT `sbrk`) remain fully supported up to `POOL_MAX_MEMORY_BYTES` (`4 GiB`),
/// releasing pages above `1 MiB` back to the OS on slot reset.
pub(crate) const POOL_LINEAR_MEMORY_KEEP_RESIDENT: usize = 1024 * 1024;

/// Resident memory kept mapped across linear-memory slot resets on the secondary lean Winch
/// cold-miss / fallback engine in `Tiered` / `CraneliftOptimizing` modes (`256 KiB` = 4 WASM
/// pages), capping its 4-slot slab at `1 MiB` total resident linear memory.
pub(crate) const LEAN_WINCH_LINEAR_MEMORY_KEEP_RESIDENT: usize = 256 * 1024;

/// Maximum resident indirect-table bytes kept mapped per slot on primary runtime engines.
const POOL_TABLE_KEEP_RESIDENT_CAP: usize = 256 * 1024;

/// Maximum resident indirect-table bytes kept mapped per slot on the secondary lean Winch engine.
const LEAN_WINCH_TABLE_KEEP_RESIDENT_CAP: usize = 64 * 1024;

/// Runtime pooling allocator sizing for a single `WasmtimeEngine`.
///
/// `InstanceAllocationStrategy::Pooling` does **not** alter Wasmtime's
/// `precompile_compatibility_hash` or `.cwasm` ABI, so out-of-process `antelope-cranelift-compiler`
/// workers stay `OnDemand` (zero slab reservation) while runtime engines allocate from warm pools.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct PoolingRuntimeSettings {
    pub total_slots: u32,
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub linear_memory_keep_resident: usize,
    pub table_keep_resident_cap: usize,
}

impl PoolingRuntimeSettings {
    pub(crate) fn for_wasm_config(wasm_cfg: &WasmConfig) -> Self {
        let max_table_elements =
            (wasm_cfg.max_table_elements as usize).max(MIN_POOL_TABLE_ELEMENTS);
        Self {
            total_slots: DEFAULT_POOL_SLOTS,
            max_memory_bytes: POOL_MAX_MEMORY_BYTES,
            max_table_elements,
            linear_memory_keep_resident: POOL_LINEAR_MEMORY_KEEP_RESIDENT,
            table_keep_resident_cap: POOL_TABLE_KEEP_RESIDENT_CAP,
        }
    }

    pub(crate) fn lean_winch_for_wasm_config(wasm_cfg: &WasmConfig) -> Self {
        let max_table_elements =
            (wasm_cfg.max_table_elements as usize).max(MIN_POOL_TABLE_ELEMENTS);
        Self {
            total_slots: LEAN_WINCH_POOL_SLOTS,
            max_memory_bytes: POOL_MAX_MEMORY_BYTES,
            max_table_elements,
            linear_memory_keep_resident: LEAN_WINCH_LINEAR_MEMORY_KEEP_RESIDENT,
            table_keep_resident_cap: LEAN_WINCH_TABLE_KEEP_RESIDENT_CAP,
        }
    }

    /// Maximum idle cached `Store`s retained across all prepared modules sharing an [`Engine`]
    /// configured with these pooling settings, always leaving free headroom for active executions,
    /// `start`-section contracts, and memory-growing fresh instantiations (`pbench::mem`).
    pub(crate) const fn max_engine_cached_instances(&self) -> usize {
        let slots = self.total_slots as usize;
        if slots >= 16 {
            slots - 8
        } else if slots > 2 {
            slots - 2
        } else {
            1
        }
    }
}

fn configure_antelope_pooling(cfg: &mut Config, pooling: PoolingRuntimeSettings) {
    let mut pcfg = PoolingAllocationConfig::new();
    pcfg.total_component_instances(0);
    pcfg.total_core_instances(pooling.total_slots);
    pcfg.total_memories(pooling.total_slots);
    pcfg.total_tables(pooling.total_slots);
    pcfg.max_memories_per_module(1);
    pcfg.max_tables_per_module(1);
    pcfg.max_memory_size(pooling.max_memory_bytes);
    pcfg.table_elements(pooling.max_table_elements);
    pcfg.max_unused_warm_slots(pooling.total_slots);
    pcfg.linear_memory_keep_resident(pooling.linear_memory_keep_resident);
    pcfg.table_keep_resident(
        pooling
            .max_table_elements
            .saturating_mul(core::mem::size_of::<usize>())
            .min(pooling.table_keep_resident_cap),
    );
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pcfg));
}

/// Parameters shared across both in-process `WasmtimeEngine` and the out-of-process
/// `antelope-cranelift-compiler` worker binary.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct SharedCompilerSettings {
    /// Maximum native WebAssembly stack size in bytes.
    pub max_wasm_stack_bytes: usize,
    /// Wasmtime async stack size in bytes (must be `>= max_wasm_stack_bytes` when `> 2 MiB`).
    pub async_stack_size_bytes: usize,
    /// Whether Cranelift enables intra-module function inlining (`Inlining::Yes`) for
    /// Approach B pure-WASM SoftFloat helpers.
    pub allow_inlining_softfloat: bool,
}

/// Applies Antelope's strict legacy `(0, 0)` WebAssembly 1.0 MVP-only feature flags
/// plus Spike 2 safety invariants to a `wasmtime::Config`.
fn configure_antelope_mvp_base(cfg: &mut Config, settings: SharedCompilerSettings) {
    // Spike 2 hard invariants required by Winch and kept identical on Cranelift:
    cfg.signals_based_traps(true);
    cfg.table_lazy_init(true);
    cfg.epoch_interruption(true);
    cfg.max_wasm_stack(settings.max_wasm_stack_bytes);
    if settings.max_wasm_stack_bytes > 2 * 1024 * 1024
        || settings.async_stack_size_bytes > 2 * 1024 * 1024
    {
        cfg.async_stack_size(
            settings
                .async_stack_size_bytes
                .max(settings.max_wasm_stack_bytes),
        );
    }

    // Strict Antelope MVP-only feature profile (matches `WasmiFeatureProfile::ANTELOPE_MVP_ONLY`):
    // Keep only exported mutable globals enabled; disable all post-MVP proposals.
    cfg.wasm_features(WasmFeatures::MUTABLE_GLOBAL, true);
    cfg.wasm_features(
        WasmFeatures::SIGN_EXTENSION
            | WasmFeatures::SATURATING_FLOAT_TO_INT
            | WasmFeatures::REFERENCE_TYPES
            | WasmFeatures::FUNCTION_REFERENCES
            | WasmFeatures::THREADS
            | WasmFeatures::EXCEPTIONS
            | WasmFeatures::LEGACY_EXCEPTIONS
            | WasmFeatures::COMPONENT_MODEL,
        false,
    );
    cfg.wasm_simd(false);
    cfg.wasm_relaxed_simd(false);
    cfg.wasm_multi_value(false);
    cfg.wasm_multi_memory(false);
    cfg.wasm_bulk_memory(false);
    cfg.wasm_gc(false);
    cfg.wasm_tail_call(false);
    cfg.wasm_extended_const(false);
    cfg.wasm_shared_everything_threads(false);
    cfg.wasm_memory64(false);
    cfg.wasm_custom_page_sizes(false);
    cfg.wasm_wide_arithmetic(false);
    cfg.wasm_branch_hinting(false);
    cfg.wasm_compact_imports(false);
    cfg.wasm_stack_switching(false);
}

/// Builds a `wasmtime::Config` configured for the Winch single-pass baseline tier.
pub fn build_winch_config(settings: SharedCompilerSettings) -> Config {
    let mut cfg = Config::new();
    cfg.strategy(Strategy::Winch);
    configure_antelope_mvp_base(&mut cfg, settings);
    cfg
}

/// Builds a `wasmtime::Config` configured for the out-of-process Cranelift optimizing tier.
pub fn build_cranelift_config(settings: SharedCompilerSettings) -> Config {
    let mut cfg = Config::new();
    cfg.strategy(Strategy::Cranelift);
    configure_antelope_mvp_base(&mut cfg, settings);
    cfg.cranelift_opt_level(OptLevel::Speed);
    // All NaN-producing float ops in `antelope-wasm-frontend` guard hardware execution with an
    // explicit `r == r` check and fall back to exact Berkeley SoftFloat 3e `8086-SSE` on any NaN,
    // so redundant Cranelift NaN canonicalization is unnecessary on hot float loops.
    cfg.cranelift_nan_canonicalization(false);
    cfg.compiler_inlining(if settings.allow_inlining_softfloat {
        Inlining::Yes
    } else {
        Inlining::No
    });
    cfg
}

/// Constructs a Winch runtime `wasmtime::Engine` backed by Wasmtime's pooling allocator.
pub(crate) fn build_winch_runtime_engine(
    settings: SharedCompilerSettings,
    pooling: PoolingRuntimeSettings,
) -> Result<Engine, EngineError> {
    let mut cfg = build_winch_config(settings);
    configure_antelope_pooling(&mut cfg, pooling);
    Engine::new(&cfg).map_err(|err| EngineError::InvalidConfig {
        reason: format!("failed to construct Wasmtime Winch runtime engine: {err}"),
    })
}

/// Constructs an OnDemand Cranelift `wasmtime::Engine` for the out-of-process compiler worker
/// (`antelope-cranelift-compiler`) to precompile `.cwasm` without reserving runtime pool slabs.
pub fn build_cranelift_engine(settings: SharedCompilerSettings) -> Result<Engine, EngineError> {
    let cfg = build_cranelift_config(settings);
    Engine::new(&cfg).map_err(|err| EngineError::InvalidConfig {
        reason: format!("failed to construct Wasmtime Cranelift engine: {err}"),
    })
}

/// Constructs a Cranelift runtime `wasmtime::Engine` backed by Wasmtime's pooling allocator
/// to deserialize and execute verified `.cwasm` artifacts produced by `antelope-cranelift-compiler`.
pub(crate) fn build_cranelift_runtime_engine(
    settings: SharedCompilerSettings,
    pooling: PoolingRuntimeSettings,
) -> Result<Engine, EngineError> {
    let mut cfg = build_cranelift_config(settings);
    configure_antelope_pooling(&mut cfg, pooling);
    Engine::new(&cfg).map_err(|err| EngineError::InvalidConfig {
        reason: format!("failed to construct Wasmtime Cranelift runtime engine: {err}"),
    })
}

/// Deterministic SHA-256 fingerprint binding a `.cwasm` artifact to exact Wasmtime version,
/// Antelope MVP/stack/inlining settings, target triple, and Wasmtime's internal
/// `precompile_compatibility_hash`.
///
/// Uses a deterministic streaming `Sha256Hasher` adapter so the digest is stable across
/// separate OS processes (`antelope-cranelift-compiler` child vs. parent node process).
pub fn compute_config_fingerprint(
    settings: SharedCompilerSettings,
    cranelift_engine: &Engine,
) -> [u8; 32] {
    struct Sha256Hasher(Sha256);

    impl Hasher for Sha256Hasher {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }
    }

    let mut hasher = Sha256Hasher(Sha256::new());
    hasher.0.update(b"antelope-wasm-wasmtime-cwasm-v1\0");
    hasher.0.update(WASMTIME_VERSION.as_bytes());
    hasher.0.update([0u8]);
    hasher.0.update(std::env::consts::ARCH.as_bytes());
    hasher.0.update([0u8]);
    hasher.0.update(std::env::consts::OS.as_bytes());
    hasher.0.update([0u8]);
    hasher
        .0
        .update((settings.max_wasm_stack_bytes as u64).to_le_bytes());
    hasher
        .0
        .update((settings.async_stack_size_bytes as u64).to_le_bytes());
    hasher
        .0
        .update([u8::from(settings.allow_inlining_softfloat)]);
    cranelift_engine
        .precompile_compatibility_hash()
        .hash(&mut hasher);
    hasher.0.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::WASMTIME_VERSION;

    /// `name = "wasmtime"` package version from the workspace lockfile.
    ///
    /// Ignores `wasmtime-*` crates. Fails if the package is missing or locked at more than one version.
    fn locked_wasmtime_version(lockfile: &str) -> String {
        let mut versions = Vec::new();
        let mut in_package = false;
        let mut name = None;
        for line in lockfile.lines() {
            let line = line.trim();
            if line == "[[package]]" {
                in_package = true;
                name = None;
                continue;
            }
            if !in_package || line.starts_with('[') {
                continue;
            }
            if let Some(value) = line.strip_prefix("name = ") {
                name = Some(value.trim_matches('"'));
            } else if let Some(value) = line.strip_prefix("version = ")
                && name == Some("wasmtime")
            {
                versions.push(value.trim_matches('"').to_owned());
                in_package = false;
            }
        }
        assert!(
            !versions.is_empty(),
            "Cargo.lock has no package named wasmtime"
        );
        assert_eq!(
            versions.len(),
            1,
            "Cargo.lock pins wasmtime at more than one version: {versions:?}"
        );
        versions.remove(0)
    }

    #[test]
    fn wasmtime_envelope_version_matches_cargo_lock() {
        let locked = locked_wasmtime_version(include_str!("../../../../Cargo.lock"));
        assert_eq!(
            WASMTIME_VERSION, locked,
            "WASMTIME_VERSION is written into .cwasm envelopes and must match Cargo.lock"
        );
    }
}
