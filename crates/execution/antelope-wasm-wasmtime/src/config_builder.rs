//! Shared `wasmtime::Config` construction and deterministic config fingerprinting
//! used identically by `WasmtimeEngine` (in-process) and `antelope-cranelift-compiler`
//! (out-of-process worker) so `.cwasm` artifacts never drift in ABI or feature flags.

use std::hash::{Hash, Hasher};

use antelope_wasm_engine::EngineError;
use sha2::{Digest, Sha256};
use wasmtime::{Config, Engine, Inlining, OptLevel, Strategy, WasmFeatures};

/// Exact pinned Wasmtime version compiled into this workspace.
pub const WASMTIME_VERSION: &str = "51.0.0";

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
    cfg.cranelift_nan_canonicalization(true);
    cfg.compiler_inlining(if settings.allow_inlining_softfloat {
        Inlining::Yes
    } else {
        Inlining::No
    });
    cfg
}

/// Constructs a Winch `wasmtime::Engine`.
pub fn build_winch_engine(settings: SharedCompilerSettings) -> Result<Engine, EngineError> {
    let cfg = build_winch_config(settings);
    Engine::new(&cfg).map_err(|err| EngineError::InvalidConfig {
        reason: format!("failed to construct Wasmtime Winch engine: {err}"),
    })
}

/// Constructs a Cranelift `wasmtime::Engine` (used both by the OOP compiler worker to
/// precompile `.cwasm` and by `WasmtimeEngine` to deserialize/execute verified `.cwasm`).
pub fn build_cranelift_engine(settings: SharedCompilerSettings) -> Result<Engine, EngineError> {
    let cfg = build_cranelift_config(settings);
    Engine::new(&cfg).map_err(|err| EngineError::InvalidConfig {
        reason: format!("failed to construct Wasmtime Cranelift engine: {err}"),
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
