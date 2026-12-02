//! Compiles `crates/foundations/antelope-softfloat` directly to a standalone,
//! strict WebAssembly 1.0 MVP `.wasm` library (`wasm32-unknown-unknown`) for
//! Approach B in-module SoftFloat injection.
//!
//! Invokes `rustc` directly (never nested `cargo`) because `antelope-softfloat`
//! is `#![no_std]` with zero dependencies, taking ~0.3 s with zero lock contention.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_wasm = out_dir.join("antelope_softfloat.wasm");

    let softfloat_src = manifest_dir
        .join("..")
        .join("..")
        .join("crates")
        .join("foundations")
        .join("antelope-softfloat")
        .join("src");

    for file in [
        "lib.rs",
        "ops.rs",
        "f32_ops.rs",
        "f64_ops.rs",
        "f128_ops.rs",
        "wasm_exports.rs",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            softfloat_src.join(file).display()
        );
    }
    println!("cargo:rerun-if-env-changed=ANTELOPE_SOFTFLOAT_WASM");

    if let Ok(prebuilt) = env::var("ANTELOPE_SOFTFLOAT_WASM") {
        std::fs::copy(&prebuilt, &out_wasm).unwrap_or_else(|err| {
            panic!("failed to copy prebuilt ANTELOPE_SOFTFLOAT_WASM `{prebuilt}`: {err}")
        });
        return;
    }

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let status = Command::new(&rustc)
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "cdylib",
            "--target",
            "wasm32-unknown-unknown",
            "-C",
            "target-cpu=mvp",
            "-C",
            "opt-level=3",
            "-C",
            "strip=symbols",
            "-C",
            "panic=abort",
            "-C",
            "codegen-units=1",
            "--cfg",
            "feature=\"wasm-exports\"",
        ])
        .arg(softfloat_src.join("lib.rs"))
        .arg("-o")
        .arg(&out_wasm)
        .status()
        .unwrap_or_else(|err| panic!("failed to invoke `{rustc}` for wasm32 build: {err}"));

    assert!(
        status.success(),
        "compiling antelope-softfloat to wasm32-unknown-unknown failed (install target via `rustup target add wasm32-unknown-unknown` or set ANTELOPE_SOFTFLOAT_WASM)"
    );
}
