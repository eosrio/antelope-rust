//! Phase 0 Spike 2: real Wasmtime 51.0.0 Winch empirical reality check.
//!
//! Executes four live experiments against Wasmtime 51.0.0 (`Strategy::Winch` and
//! `Strategy::Cranelift`):
//! 1. `epochs`: tight loop + loop-free mutual recursion interruption across 100
//!    timed trials (5 ms and 10 ms deadlines) plus concurrent multi-thread isolation.
//! 2. `stack`: worst-case Antelope `wasm_config` native stack sizing (`depth = 251`
//!    and `depth = 1024`, `8,192 B` locals in both `1024 × i64` and `2046 × i32`).
//! 3. `compile-dos`: adversarial 180 KiB–1 MiB WASM compile time (Winch vs. Cranelift).
//! 4. `memory-shrink`: custom OS-protected `LinearMemory` (`mprotect`/`VirtualProtect`)
//!    reproducing Antelope's signed-negative `memory.grow` under Winch `signals_based_traps`.

mod compile_dos;
mod epochs;
mod memory_shrink;
mod stack;

use std::path::PathBuf;

use antelope_wasm_frontend::WasmConfig;
use antelope_wasm_wasmtime::{WINCH_ENGINE_ID, WasmtimeEngineConfig, WinchConfig};
use anyhow::Result;
use clap::{Parser, ValueEnum};
use serde::Serialize;

/// Selectable Spike 2 empirical probes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ProbeCase {
    /// Timer-driven epoch interruption on tight loops, mutual recursion, and concurrent threads.
    Epochs,
    /// Worst-case legal call depth x max_func_local_bytes native stack probe.
    Stack,
    /// Adversarial compile-time DoS comparison (Winch vs. Cranelift).
    CompileDos,
    /// Signed-negative `memory.grow` shrinking via custom OS-protected `LinearMemory`.
    MemoryShrink,
    /// Run all four Spike 2 empirical probes.
    All,
}

/// Phase 0 Spike 2 CLI executing live Wasmtime 51.0.0 Winch empirical probes.
#[derive(Debug, Parser)]
#[command(
    name = "winch-probe",
    version,
    about = "Phase 0 Spike 2: Wasmtime 51.0.0 Winch epoch, stack, compile-DoS, and memory-shrink empirical probe"
)]
struct Cli {
    /// Which Winch empirical probe to execute.
    #[arg(long, value_enum, default_value_t = ProbeCase::All)]
    test: ProbeCase,

    /// Emit host architecture and platform capabilities report.
    #[arg(long, default_value_t = false)]
    arch_report: bool,

    /// Number of timed interruption trials per scenario in the `epochs` probe.
    #[arg(long, default_value_t = 100)]
    epoch_trials: usize,

    /// Optional path to write the structured JSON report (defaults to stdout).
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct ArchReport {
    arch: &'static str,
    os: &'static str,
    family: &'static str,
    pointer_width_bits: usize,
    endianness: &'static str,
    logical_cpus: usize,
    winch_target_supported: bool,
    wasmtime_version: &'static str,
}

#[derive(Debug, Serialize)]
struct WinchContractSummary {
    engine_id: &'static str,
    signals_based_traps: bool,
    table_lazy_init: bool,
    epoch_interruption: bool,
    dedicated_engine_per_thread: bool,
    configured_max_wasm_stack_bytes: usize,
    min_safe_stack_bytes_for_defaults: usize,
    default_max_call_depth: u32,
    default_max_func_local_bytes: u32,
    config_valid: bool,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    spike: &'static str,
    selected_test: ProbeCase,
    #[serde(skip_serializing_if = "Option::is_none")]
    arch_report: Option<ArchReport>,
    winch_contract: WinchContractSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    epochs: Option<epochs::EpochProbeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stack: Option<stack::StackProbeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compile_dos: Option<compile_dos::CompileDosReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_shrink: Option<memory_shrink::MemoryShrinkProbeReport>,
    all_passed: bool,
}

fn collect_arch_report() -> ArchReport {
    let arch = std::env::consts::ARCH;
    let winch_target_supported = matches!(arch, "x86_64" | "aarch64");
    let logical_cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    ArchReport {
        arch,
        os: std::env::consts::OS,
        family: std::env::consts::FAMILY,
        pointer_width_bits: usize::BITS as usize,
        endianness: if cfg!(target_endian = "little") {
            "little"
        } else {
            "big"
        },
        logical_cpus,
        winch_target_supported,
        wasmtime_version: "51.0.0",
    }
}

fn run_probes(cli: &Cli, fast_compile_dos: bool) -> Result<ProbeReport> {
    let wasm_cfg = WasmConfig::default();
    let engine_cfg = WasmtimeEngineConfig::winch_default();
    let config_valid = engine_cfg.validate(&wasm_cfg).is_ok();
    let min_safe_stack = WinchConfig::min_safe_stack_bytes(&wasm_cfg);

    let run_epochs = matches!(cli.test, ProbeCase::Epochs | ProbeCase::All);
    let run_stack = matches!(cli.test, ProbeCase::Stack | ProbeCase::All);
    let run_compile_dos = matches!(cli.test, ProbeCase::CompileDos | ProbeCase::All);
    let run_memory_shrink = matches!(cli.test, ProbeCase::MemoryShrink | ProbeCase::All);

    let epochs_res = if run_epochs {
        Some(epochs::run_epochs_probe(cli.epoch_trials)?)
    } else {
        None
    };
    let stack_res = if run_stack {
        Some(stack::run_stack_probe()?)
    } else {
        None
    };
    let compile_dos_res = if run_compile_dos {
        Some(compile_dos::run_compile_dos_probe(fast_compile_dos)?)
    } else {
        None
    };
    let memory_shrink_res = if run_memory_shrink {
        Some(memory_shrink::run_memory_shrink_probe()?)
    } else {
        None
    };

    let all_passed = config_valid
        && epochs_res.as_ref().is_none_or(|r| r.passed)
        && stack_res.as_ref().is_none_or(|r| r.passed)
        && compile_dos_res.as_ref().is_none_or(|r| r.passed)
        && memory_shrink_res.as_ref().is_none_or(|r| r.passed);

    Ok(ProbeReport {
        spike: "spike-2-winch-probe",
        selected_test: cli.test,
        arch_report: if cli.arch_report || cli.test == ProbeCase::All {
            Some(collect_arch_report())
        } else {
            None
        },
        winch_contract: WinchContractSummary {
            engine_id: WINCH_ENGINE_ID,
            signals_based_traps: engine_cfg.winch.signals_based_traps,
            table_lazy_init: engine_cfg.winch.table_lazy_init,
            epoch_interruption: engine_cfg.winch.epoch_interruption,
            dedicated_engine_per_thread: engine_cfg.winch.dedicated_engine_per_thread,
            configured_max_wasm_stack_bytes: engine_cfg.winch.max_wasm_stack_bytes,
            min_safe_stack_bytes_for_defaults: min_safe_stack,
            default_max_call_depth: wasm_cfg.max_call_depth,
            default_max_func_local_bytes: wasm_cfg.max_func_local_bytes,
            config_valid,
        },
        epochs: epochs_res,
        stack: stack_res,
        compile_dos: compile_dos_res,
        memory_shrink: memory_shrink_res,
        all_passed,
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let report = run_probes(&cli, false)?;
    let json = serde_json::to_string_pretty(&report)?;

    if let Some(path) = cli.output {
        std::fs::write(&path, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }

    if !report.all_passed {
        anyhow::bail!("one or more Winch empirical probes failed (see JSON report)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_probe_variants_and_arch_report() {
        let cli = Cli::try_parse_from([
            "winch-probe",
            "--test",
            "epochs",
            "--arch-report",
            "--epoch-trials",
            "3",
        ])
        .expect("valid flags");
        assert_eq!(cli.test, ProbeCase::Epochs);
        assert!(cli.arch_report);
        assert_eq!(cli.epoch_trials, 3);
    }

    #[test]
    fn winch_epochs_live_smoke_passes() {
        let report = epochs::run_epochs_probe(4).expect("epochs probe runs");
        assert!(report.winch_epoch_config_accepted);
        assert!(report.passed, "epochs probe failed: {report:#?}");
    }

    #[test]
    fn winch_memory_shrink_live_passes() {
        let report = memory_shrink::run_memory_shrink_probe().expect("memory shrink probe runs");
        assert!(report.passed, "memory shrink probe failed: {report:#?}");
    }

    #[test]
    fn winch_compile_dos_fast_smoke_passes() {
        let report = compile_dos::run_compile_dos_probe(true).expect("compile-dos smoke runs");
        assert!(report.passed, "compile-dos smoke failed: {report:#?}");
    }

    #[test]
    fn winch_stack_probe_live_passes() {
        let report = stack::run_stack_probe().expect("stack probe runs");
        assert!(report.passed, "stack probe failed: {report:#?}");
    }
}
