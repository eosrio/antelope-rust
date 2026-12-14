//! Antelope consensus WASM front end: execution profiles, `wasm_config` limits,
//! deployment-vs-execution parser relaxation rules, exact Spring host signatures,
//! clean-room dual-mode `(0, 0)` binary validator, and module rewriter.
//!
//! All Antelope-specific consensus execution rules live in this crate so that
//! downstream execution engines (`wasmi`, Wasmtime Winch/Cranelift, or future
//! backends) run plain MVP WebAssembly behind a uniform engine trait.

pub mod config;
pub mod profile;
pub mod rewriter;
pub mod signatures;
pub mod validator;

pub use config::{ParserRelaxations, ValidationMode, WasmConfig, WasmConfigError};
pub use profile::{
    ExecutionProfile, FrontendError, LegacyProfile, ModernProfile, PQ_ENV_HOST_SIGNATURES,
    ProfileId, ValidatedModule, WasmFrontend, is_pq_intrinsic, lookup_pq_host_signature,
};
pub use rewriter::{
    ActiveDataSegment, AntelopeModuleRewriter, CallDepthPolicy, InternalExportNames,
    MEMORY_GROW_IMPORT, MEMORY_SIZE_IMPORT, ModuleRewriter, RewrittenModule, SoftFloatPlacement,
};
pub use signatures::{
    ENV_HOST_SIGNATURES, FEAT_ACTION_RETURN_VALUE, FEAT_ALL, FEAT_BLOCKCHAIN_PARAMETERS,
    FEAT_BLS_PRIMITIVES, FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GENESIS,
    FEAT_GET_BLOCK_NUM, FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_MODERN_CRYPTO_V1,
    FEAT_MODERN_CRYPTO_V2, FEAT_PREACTIVATE, FEAT_SAVANNA, FEAT_WTMSIG_BLOCK_SIGNATURES,
    HostFnSignature, INJECTED_HOST_SIGNATURES, MODERN_CRYPTO_ENV_HOST_SIGNATURES,
    MODERN_CRYPTO_V2_HOST_SIGNATURES, RSA_SHA256_VERIFY_HOST_SIGNATURE, ULTRA_ENV_HOST_SIGNATURES,
    ULTRA_GENESIS_INTRINSIC_NAMES, WasmValType, is_modern_crypto_intrinsic, is_ultra_intrinsic,
    lookup_host_signature, lookup_modern_crypto_host_signature,
    lookup_modern_crypto_v2_host_signature, lookup_ultra_host_signature,
    whitelisted_intrinsics_for_mask, whitelisted_intrinsics_for_modern_mask,
};
pub use validator::{validate_legacy_module, validate_ultra_module};
