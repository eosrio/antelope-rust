//! AI-native Antelope smart contract playground (`antelope-playground`).
//!
//! Built directly on `antelope-rust` Layer 4 (`SavannaChainController`, `antelope-wasm-frontend`,
//! `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `rs_abieos`) with zero `unsafe` code.

pub mod abi_gen;
pub mod compiler;
pub mod fork_rpc;
pub mod fuzzer;
pub mod mcp;
pub mod rust_sdk;
pub mod sandbox;
pub mod server;
pub mod source_policy;
pub mod templates;
pub mod types;
