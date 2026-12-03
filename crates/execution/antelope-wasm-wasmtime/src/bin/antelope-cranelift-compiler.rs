//! Out-of-process Wasmtime Cranelift optimizing compiler worker (`antelope-cranelift-compiler`).
//!
//! Reads a single framed [`CompileRequest`] from stdin, compiles the rewritten MVP WebAssembly
//! module using `Strategy::Cranelift` + `OptLevel::Speed` + Antelope's exact MVP/epoch/stack
//! configuration on a 16 MiB worker stack, and writes a SHA-256-verified `.cwasm` response
//! envelope to stdout.
//!
//! Isolating Cranelift into a dedicated child process guarantees that quadratic compile-time
//! DoS modules (such as deeply nested CFG or SSA phi-diamond bombs) can be killed cleanly by
//! the parent node after `compile_timeout_ms` without stalling consensus or leaking memory.

use std::io::{self, BufReader, BufWriter};
use std::process::ExitCode;
use std::thread;

use antelope_wasm_wasmtime::oop_protocol::{
    VerifiedCwasmEnvelope, WASMTIME_VERSION, build_cranelift_engine, compute_config_fingerprint,
    read_compile_request, write_compile_err_response, write_compile_ok_response,
};
use sha2::{Digest, Sha256};

/// 16 MiB compiler stack (required on Windows MSVC where the default 1 MiB thread stack can
/// overflow during debug-mode Cranelift compilation of complex WASM modules).
const COMPILER_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

fn run_compiler() -> Result<VerifiedCwasmEnvelope, String> {
    let mut stdin = BufReader::new(io::stdin().lock());
    let req = read_compile_request(&mut stdin)
        .map_err(|e| format!("failed reading compile request: {e}"))?;

    let handle = thread::Builder::new()
        .name("antelope-cranelift-worker".to_owned())
        .stack_size(COMPILER_THREAD_STACK_BYTES)
        .spawn(move || -> Result<VerifiedCwasmEnvelope, String> {
            let engine = build_cranelift_engine(req.settings)
                .map_err(|e| format!("failed constructing Cranelift engine: {e}"))?;

            let actual_fp = compute_config_fingerprint(req.settings, &engine);
            if actual_fp != req.expected_config_fingerprint {
                return Err(format!(
                    "config fingerprint mismatch between parent and worker (parent={}, worker={})",
                    hex::encode(req.expected_config_fingerprint),
                    hex::encode(actual_fp)
                ));
            }

            let cwasm_bytes = engine
                .precompile_module(&req.wasm_bytes)
                .map_err(|e| format!("Cranelift precompile_module failed: {e}"))?;

            let cwasm_sha256: [u8; 32] = Sha256::digest(&cwasm_bytes).into();

            Ok(VerifiedCwasmEnvelope {
                wasmtime_version: WASMTIME_VERSION.to_owned(),
                config_fingerprint: actual_fp,
                code_hash: req.code_hash,
                cwasm_sha256,
                cwasm_bytes,
            })
        })
        .map_err(|e| format!("failed spawning compiler worker thread: {e}"))?;

    handle
        .join()
        .map_err(|_| "Cranelift compiler worker thread panicked".to_owned())?
}

fn main() -> ExitCode {
    let mut stdout = BufWriter::new(io::stdout().lock());
    match run_compiler() {
        Ok(envelope) => {
            if let Err(e) = write_compile_ok_response(&mut stdout, &envelope) {
                eprintln!("antelope-cranelift-compiler: failed writing response: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            let _ = write_compile_err_response(&mut stdout, &msg);
            eprintln!("antelope-cranelift-compiler: {msg}");
            ExitCode::FAILURE
        }
    }
}
