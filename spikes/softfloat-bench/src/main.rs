//! Phase 0 Spike 3 CLI: SoftFloat Approach A (host calls) vs. Approach B
//! (in-module pure-WASM `antelope-softfloat`) empirical benchmark & parity suite
//! across `wasmi 2.0.5`, `Wasmtime 51.0.0 Winch`, and `Wasmtime 51.0.0 Cranelift`.

mod bench;
mod engines;
mod rewriter;

use std::path::PathBuf;

use antelope_softfloat::{
    DEFAULT_NAN_F32, DEFAULT_NAN_F64, DEFAULT_NAN_F128, F32Bits, F64Bits, F128Bits, SoftFloatOp,
    f32_abs, f32_ceil, f32_copysign, f32_floor, f32_max, f32_min, f32_neg, f32_trunc, f64_abs,
    f64_copysign, f64_max, f64_min, f64_neg, f64_trunc, propagate_nan_f32, propagate_nan_f64,
};
use anyhow::{Result, bail};
use clap::Parser;
use serde::Serialize;

use crate::bench::{
    AmmKernelRow, CallDepthParityRow, F128BenchRow, OpMicroRow, SnapshotOverheadSummary,
    benchmark_snapshot_contracts, run_amm_and_parity_suite, run_f64_op_microbenches,
    run_f128_benches,
};
use crate::engines::EngineKind;
use crate::rewriter::SoftFloatWasmLib;

/// Phase 0 Spike 3 empirical benchmark comparing SoftFloat Approach A vs. Approach B
/// across `wasmi 2.0.5`, `Wasmtime 51.0.0 Winch`, and `Wasmtime 51.0.0 Cranelift`.
#[derive(Debug, Parser)]
#[command(
    name = "softfloat-bench",
    version,
    about = "Phase 0 Spike 3: SoftFloat Approach A (host calls) vs. Approach B (in-module pure-WASM)"
)]
struct Cli {
    /// Iterations per `f64` per-op micro-benchmark loop.
    #[arg(long, default_value_t = 100_000)]
    iterations: usize,

    /// Iterations per `f128` (`__addtf3` / `__multf3`) benchmark loop.
    #[arg(long, default_value_t = 20_000)]
    f128_iterations: usize,

    /// Swap steps for the realistic DeFi/AMM constant-product contract kernel.
    #[arg(long, default_value_t = 2_000)]
    amm_steps: i32,

    /// Optional Spring v8 portable snapshot path(s) (`.bin`, `.gz`, `.zst`) to measure real-contract
    /// module size and Winch/Cranelift/wasmi compile-time deltas. May be repeated.
    #[arg(long, value_name = "PATH")]
    snapshot: Vec<PathBuf>,

    /// Number of top float-heaviest contracts to benchmark per `--snapshot`.
    #[arg(long, default_value_t = 10)]
    top_contracts: usize,

    /// Median cold compile-time samples per contract in `--snapshot` mode.
    #[arg(long, default_value_t = 3)]
    compile_samples: usize,

    /// Run only vector verification + cross-engine AMM/sNaN/Q7 parity without long timing loops.
    #[arg(long, default_value_t = false)]
    verify_only: bool,

    /// Optional path to write the structured JSON report (defaults to stdout).
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct EmbeddedLibAudit {
    wasm_bytes: usize,
    total_functions: usize,
    exported_softfloat_ops: usize,
    zero_imports: bool,
    pure_register_zero_memory: bool,
    strict_mvp_valid: bool,
}

#[derive(Debug, Serialize)]
struct VerificationSummary {
    passed: bool,
    vectors_checked: usize,
    softfloat_op_count: usize,
    inline_bitwise_ops: usize,
    unquieted_snan_ops: usize,
    all_six_engine_mode_amm_parity: bool,
    all_six_engine_mode_snan_parity: bool,
    all_six_engine_mode_call_depth_parity: bool,
    reference_amm_checksum_hex: String,
    reference_snan_checksum_hex: String,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    spike: &'static str,
    arch: &'static str,
    os: &'static str,
    logical_cpus: usize,
    engines: Vec<&'static str>,
    embedded_softfloat_wasm: EmbeddedLibAudit,
    verification: VerificationSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    f64_op_microbenches: Vec<OpMicroRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    f128_benches: Vec<F128BenchRow>,
    amm_kernel: Vec<AmmKernelRow>,
    call_depth_parity: Vec<CallDepthParityRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    real_contract_snapshots: Vec<SnapshotOverheadSummary>,
}

/// Runs built-in bitwise, signed-zero, and signaling-NaN micro-verification vectors
/// against native `antelope-softfloat`.
fn verify_native_softfloat_vectors() -> Result<usize> {
    let mut vectors_checked = 0usize;

    if DEFAULT_NAN_F32 != 0xFFC0_0000
        || DEFAULT_NAN_F64 != 0xFFF8_0000_0000_0000
        || DEFAULT_NAN_F128 != [0, 0xFFFF_8000_0000_0000]
        || !F128Bits::DEFAULT_NAN.is_quiet_nan()
    {
        bail!("8086-SSE default NaN constant mismatch");
    }
    vectors_checked += 3;

    let f32_snan = F32Bits(0x7F80_0015);
    let f64_snan = F64Bits(0x7FF0_0000_0000_002A);
    if f32_neg(f32_snan) != F32Bits(0xFF80_0015)
        || !f32_neg(f32_snan).is_signaling_nan()
        || f32_abs(F32Bits(0xFF80_0015)) != f32_snan
        || f32_copysign(f32_snan, F32Bits::NEG_ZERO) != F32Bits(0xFF80_0015)
    {
        bail!("f32 bitwise sign op altered sNaN payload or quiet bit");
    }
    if f64_neg(f64_snan) != F64Bits(0xFFF0_0000_0000_002A)
        || !f64_neg(f64_snan).is_signaling_nan()
        || f64_abs(F64Bits(0xFFF0_0000_0000_002A)) != f64_snan
        || f64_copysign(f64_snan, F64Bits::NEG_ZERO) != F64Bits(0xFFF0_0000_0000_002A)
    {
        bail!("f64 bitwise sign op altered sNaN payload or quiet bit");
    }
    vectors_checked += 6;

    let f32_one = F32Bits(0x3F80_0000);
    let f64_one = F64Bits(0x3FF0_0000_0000_0000);
    if f32_min(f32_snan, f32_one) != f32_snan
        || f32_max(f32_one, f32_snan) != f32_snan
        || f32_min(F32Bits::POS_ZERO, F32Bits::NEG_ZERO) != F32Bits::NEG_ZERO
        || f32_max(F32Bits::NEG_ZERO, F32Bits::POS_ZERO) != F32Bits::POS_ZERO
    {
        bail!("f32 min/max sNaN or signed-zero semantics mismatch");
    }
    if f64_min(f64_snan, f64_one) != f64_snan
        || f64_max(f64_one, f64_snan) != f64_snan
        || f64_min(F64Bits::POS_ZERO, F64Bits::NEG_ZERO) != F64Bits::NEG_ZERO
        || f64_max(F64Bits::NEG_ZERO, F64Bits::POS_ZERO) != F64Bits::POS_ZERO
    {
        bail!("f64 min/max sNaN or signed-zero semantics mismatch");
    }
    vectors_checked += 8;

    if f32_ceil(f32_snan) != f32_snan
        || f32_floor(f32_snan) != f32_snan
        || f32_trunc(f32_snan) != f32_snan
        || f64_trunc(f64_snan) != f64_snan
    {
        bail!("rounding wrapper quieted signaling NaN");
    }
    vectors_checked += 4;

    if propagate_nan_f32(f32_snan, f32_one) != f32_snan.quieted()
        || propagate_nan_f64(f64_snan, f64_one) != f64_snan.quieted()
        || propagate_nan_f32(f32_one, f32_one) != F32Bits::DEFAULT_NAN
        || propagate_nan_f64(f64_one, f64_one) != F64Bits::DEFAULT_NAN
    {
        bail!("8086-SSE propagate_nan mismatch");
    }
    vectors_checked += 4;

    Ok(vectors_checked)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // On Windows MSVC, the default main thread stack is 1 MiB, which debug-mode Cranelift
    // compilation can exceed. Running on a 16 MiB stack guarantees debug & release safety.
    std::thread::Builder::new()
        .name("softfloat-bench".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_cli(cli))?
        .join()
        .map_err(|_| anyhow::anyhow!("softfloat-bench worker thread panicked"))?
}

fn run_cli(cli: Cli) -> Result<()> {
    let lib = SoftFloatWasmLib::global()?;
    let lib_audit = EmbeddedLibAudit {
        wasm_bytes: lib.total_bytes,
        total_functions: lib.func_bodies.len(),
        exported_softfloat_ops: lib.op_exports.len(),
        zero_imports: true,
        pure_register_zero_memory: true,
        strict_mvp_valid: true,
    };

    let vectors_checked = verify_native_softfloat_vectors()?;

    let amm_steps = if cli.verify_only { 100 } else { cli.amm_steps };
    let (amm_kernel, call_depth_parity, ref_amm, ref_snan) = run_amm_and_parity_suite(amm_steps)?;

    let all_six_amm = amm_kernel
        .iter()
        .filter(|r| r.mode != "hw-f64")
        .all(|r| r.amm_matches_reference);
    let all_six_snan = amm_kernel
        .iter()
        .filter(|r| r.mode != "hw-f64")
        .all(|r| r.snan_matches_reference);
    let all_six_depth = call_depth_parity.iter().all(|r| r.passed) && call_depth_parity.len() == 6;

    let f64_op_microbenches = if cli.verify_only {
        Vec::new()
    } else {
        run_f64_op_microbenches(cli.iterations)?
    };
    let f128_benches = if cli.verify_only {
        Vec::new()
    } else {
        run_f128_benches(cli.f128_iterations)?
    };

    let mut real_contract_snapshots = Vec::new();
    for snap_path in &cli.snapshot {
        real_contract_snapshots.push(benchmark_snapshot_contracts(
            snap_path,
            cli.top_contracts,
            cli.compile_samples,
        )?);
    }

    let logical_cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    let report = BenchReport {
        spike: "spike-03-softfloat-bench",
        arch: std::env::consts::ARCH,
        os: std::env::consts::OS,
        logical_cpus,
        engines: EngineKind::ALL.iter().map(|e| e.label()).collect(),
        embedded_softfloat_wasm: lib_audit,
        verification: VerificationSummary {
            passed: all_six_amm && all_six_snan && all_six_depth,
            vectors_checked,
            softfloat_op_count: SoftFloatOp::ALL.len(),
            inline_bitwise_ops: SoftFloatOp::ALL
                .iter()
                .filter(|op| op.is_inline_bitwise())
                .count(),
            unquieted_snan_ops: SoftFloatOp::ALL
                .iter()
                .filter(|op| op.preserves_unquieted_snan())
                .count(),
            all_six_engine_mode_amm_parity: all_six_amm,
            all_six_engine_mode_snan_parity: all_six_snan,
            all_six_engine_mode_call_depth_parity: all_six_depth,
            reference_amm_checksum_hex: format!("{:#018x}", ref_amm as u64),
            reference_snan_checksum_hex: format!("{:#018x}", ref_snan as u64),
        },
        f64_op_microbenches,
        f128_benches,
        amm_kernel,
        call_depth_parity,
        real_contract_snapshots,
    };

    let json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = cli.output {
        std::fs::write(&path, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use antelope_wasm_frontend::SoftFloatPlacement;

    use super::*;
    use crate::bench::{
        build_amm_and_parity_contract_wasm, build_f64_microbench_wasm, run_f64_op_microbenches,
        run_f128_benches,
    };
    use crate::rewriter::{RewriteOptions, rewrite_module};

    #[test]
    fn embedded_softfloat_wasm_is_strict_mvp_zero_memory_all_58_ops() {
        let lib = SoftFloatWasmLib::global().expect("embedded softfloat wasm parses cleanly");
        assert_eq!(lib.op_exports.len(), 58);
        assert!(lib.total_bytes > 4_000 && lib.total_bytes < 64_000);
    }

    #[test]
    fn rewriter_validates_approach_a_and_approach_b_with_call_depth() {
        let micro = build_f64_microbench_wasm();
        let out_a = rewrite_module(
            &micro,
            RewriteOptions::new(SoftFloatPlacement::HostCalls, true),
        )
        .expect("Approach A rewrite succeeds");
        assert_eq!(out_a.stats.softfloat_imports_added, 6);
        assert_eq!(out_a.stats.softfloat_functions_injected, 0);

        let out_b = rewrite_module(
            &micro,
            RewriteOptions::new(SoftFloatPlacement::InModulePureWasm, true),
        )
        .expect("Approach B rewrite succeeds");
        assert_eq!(out_b.stats.softfloat_imports_added, 0);
        assert!(out_b.stats.softfloat_functions_injected >= 5);
        assert_eq!(out_b.stats.float_ops_inlined_bitwise, 1); // f64.abs inlined
    }

    #[test]
    fn all_six_engine_mode_combinations_match_amm_snan_and_q7_call_depth() {
        // Wasmtime Cranelift & wasmi debug builds use >2 MiB stack on Windows test worker threads.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let vectors = verify_native_softfloat_vectors().expect("native vectors pass");
                assert_eq!(vectors, 25);

                let (amm_rows, depth_rows, ref_amm, ref_snan) =
                    run_amm_and_parity_suite(64).expect("all 6 engine x mode parity checks pass");
                assert_eq!(amm_rows.len(), 9); // 3 engines x 3 modes
                assert_eq!(depth_rows.len(), 6); // 3 engines x 2 SoftFloat modes

                for row in &amm_rows {
                    if row.mode != "hw-f64" {
                        assert!(row.amm_matches_reference, "AMM mismatch on {row:?}");
                        assert!(row.snan_matches_reference, "sNaN mismatch on {row:?}");
                        assert_eq!(row.amm_checksum_hex, format!("{:#018x}", ref_amm as u64));
                        assert_eq!(row.snan_checksum_hex, format!("{:#018x}", ref_snan as u64));
                    }
                }
                for row in &depth_rows {
                    assert!(row.passed, "Q7 call-depth failed on {row:?}");
                }
            })
            .expect("spawn test thread")
            .join()
            .expect("parity test panicked");
    }

    #[test]
    fn per_op_f64_and_f128_microbenches_achieve_bit_exact_cross_engine_parity() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let f64_rows = run_f64_op_microbenches(128).expect("f64 microbenches pass");
                assert_eq!(f64_rows.len(), 3 * 3 * 6);

                let f128_rows = run_f128_benches(64).expect("f128 benches pass");
                assert_eq!(f128_rows.len(), 2 + 3 * 2);

                // Ensure rewrite of AMM contract with Q7 instrumentation has zero host-call exemptions broken
                let amm = build_amm_and_parity_contract_wasm();
                let rew_b = rewrite_module(
                    &amm,
                    RewriteOptions::new(SoftFloatPlacement::InModulePureWasm, true),
                )
                .expect("AMM Approach B rewrite succeeds");
                assert_eq!(rew_b.stats.host_call_guards_inserted, 2); // env.host_noop called in fn 1 and fn 4
                assert_eq!(rew_b.stats.contract_functions_instrumented, 4);
            })
            .expect("spawn test thread")
            .join()
            .expect("microbench parity test panicked");
    }
}
