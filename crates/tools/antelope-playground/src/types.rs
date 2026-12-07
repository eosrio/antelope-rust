//! Shared wire/domain types for `antelope-playground` (compiler frontends, diagnostics,
//! sandbox results, state diffs, invariant fuzzing, and human-approval proposals).

use serde::{Deserialize, Serialize};

/// Supported smart contract compilation frontends in `antelope-playground`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilerFrontend {
    /// Built-in zero-dependency `#![no_std]` Rust -> `wasm32-unknown-unknown` strict MVP compiler.
    Rust,
    /// Built-in WebAssembly Text (`.wat`) -> strict Antelope MVP compiler.
    Wat,
    /// External Antelope C++ CDT (`cdt-cpp` / `eosio-cpp` / Docker) bridge when installed.
    CppCdt,
    /// Precompiled raw `.wasm` (+ optional `.abi` JSON) validated against Spring `(0,0)` rules.
    RawWasm,
}

/// Severity level for a structured compiler or validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    Error,
    Warning,
    Info,
}

/// Structured diagnostic emitted by a contract compiler or Spring MVP validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileDiagnostic {
    pub level: DiagnosticLevel,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Input request to compile or validate a smart contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileRequest {
    /// Logical contract name (used for generated ABI & build cache keys).
    pub name: String,
    /// Source language / frontend selector.
    pub frontend: CompilerFrontend,
    /// UTF-8 source code (for `Rust`, `Wat`, `CppCdt`) or base64/hex WASM (for `RawWasm`).
    pub source: String,
    /// Optional explicit Antelope ABI JSON (`abi/1.2`). When omitted for `Rust`/`CppCdt`,
    /// the compiler synthesizes an ABI from source annotations if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi_json: Option<String>,
}

/// Verified compilation output ready for deployment into [`PlaygroundSandbox`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledContract {
    /// Contract name.
    pub name: String,
    /// Frontend that produced this artifact.
    pub frontend: CompilerFrontend,
    /// Strict Antelope WebAssembly 1.0 MVP bytecode (validated by `antelope-wasm-frontend`).
    pub wasm_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 hash of `wasm_bytes` (matching Antelope `code_hash`).
    pub code_hash_hex: String,
    /// Validated Antelope ABI JSON string (if provided or synthesized).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi_json: Option<String>,
    /// Serialized binary ABI bytes (ready for `eosio::setabi`), if `abi_json` was compiled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abi_binary: Vec<u8>,
    /// Wall-clock compile + validate duration in milliseconds.
    pub compile_ms: u64,
    /// `true` iff `antelope-wasm-frontend` Spring `(0, 0)` validation succeeded.
    pub mvp_valid: bool,
    /// Host `env.*` intrinsics imported by this contract.
    pub env_imports: Vec<String>,
    /// Whether the contract uses floating-point ops or `memory.grow`.
    pub uses_floats: bool,
    pub uses_memory_grow: bool,
    /// Structured compiler / validator diagnostics.
    pub diagnostics: Vec<CompileDiagnostic>,
}
