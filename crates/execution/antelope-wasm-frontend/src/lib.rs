//! Antelope consensus WASM front end: execution profiles, `wasm_config` limits,
//! deployment-vs-execution parser relaxation rules, and module rewriting traits.
//!
//! All Antelope-specific consensus execution rules live in this crate so that
//! downstream execution engines (`wasmi`, Wasmtime Winch/Cranelift, or future
//! backends) run plain MVP WebAssembly behind a uniform engine trait.

pub mod config;
pub mod profile;
pub mod rewriter;

pub use config::{ParserRelaxations, ValidationMode, WasmConfig, WasmConfigError};
pub use profile::{ExecutionProfile, FrontendError, LegacyProfile, ProfileId, ValidatedModule};
pub use rewriter::{CallDepthPolicy, ModuleRewriter, RewrittenModule, SoftFloatPlacement};
