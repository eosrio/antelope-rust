//! Probe 2 (`stack`): worst-case Antelope native stack usage under Winch vs. Cranelift.
//!
//! Mirrors Spring's `unittests/wasm_config_tests.cpp:491-545`:
//! - Default `max_call_depth = 251` with `max_func_local_bytes = 8,192`
//! - Governance stress `max_call_depth = 1,024` with `max_func_local_bytes = 8,192`
//! - Three local layouts:
//!   1. `1024_x_i64_8192B` (8,192 B declared, first/last touched)
//!   2. `2046_x_i32_8184B_spring_exact` (exact Spring `wasm_config_tests.cpp:504` shape)
//!   3. `1024_x_i64_all_live_8192B` (all 1,024 `i64` locals live across the recursive call,
//!      preventing Cranelift dead-local elimination so true worst-case spill size is measured)

use std::fmt::Write as _;
use std::thread;

use anyhow::Result;
use serde::Serialize;
use wasmtime::{Config, Engine, Instance, Module, Store, Strategy, Trap};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

#[derive(Copy, Clone, Debug)]
enum LocalShape {
    I64x1024,
    I32x2046,
    I64x1024AllLive,
}

impl LocalShape {
    const fn label(self) -> &'static str {
        match self {
            Self::I64x1024 => "1024_x_i64_8192B",
            Self::I32x2046 => "2046_x_i32_8184B_spring_exact",
            Self::I64x1024AllLive => "1024_x_i64_all_live_8192B",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StackSweepPoint {
    pub max_wasm_stack_kib: usize,
    pub succeeded: bool,
    pub trap: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackCaseResult {
    pub engine: &'static str,
    pub local_shape: &'static str,
    pub target_depth: u32,
    pub sweep: Vec<StackSweepPoint>,
    pub min_passing_stack_kib: Option<usize>,
    pub estimated_bytes_per_frame: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackProbeReport {
    pub host_thread_stack_mib: usize,
    /// Confirms Wasmtime 51.0.0 rejects `max_wasm_stack > 2 MiB` unless `async_stack_size`
    /// is raised alongside it (even when the `async` crate feature is disabled).
    pub requires_matching_async_stack_size: bool,
    pub cases: Vec<StackCaseResult>,
    pub winch_default_depth_251_min_kib: Option<usize>,
    pub winch_stress_depth_1024_min_kib: Option<usize>,
    pub recommended_max_wasm_stack_mib_for_default: usize,
    pub recommended_max_wasm_stack_mib_for_1024: usize,
    pub passed: bool,
}

/// Generates a WAT module whose `apply(depth)` recursively invokes `$rec(depth - 1)`
/// so total call depth equals `depth`, with each frame declaring 8 KiB of locals.
fn generate_stack_wat(shape: LocalShape) -> String {
    let mut wat = String::with_capacity(128 * 1024);
    match shape {
        LocalShape::I64x1024 => {
            wat.push_str("(module\n  (func (export \"apply\") (param $depth i32) (result i64)\n");
            for _ in 0..1024 {
                wat.push_str("    (local i64)\n");
            }
            wat.push_str(
                "    (local.set 1 (i64.extend_i32_u (local.get $depth)))\n\
                 (local.set 1024 (i64.xor (local.get 1) (i64.const 0x55aa)))\n\
                 (if (result i64) (i32.le_s (local.get $depth) (i32.const 1))\n\
                   (then (local.get 1024))\n\
                   (else (i64.add (local.get 1024) (call $rec (i32.sub (local.get $depth) (i32.const 1)))))\n\
                 )\n  )\n",
            );
            wat.push_str("  (func $rec (param $rem i32) (result i64)\n");
            for _ in 0..1024 {
                wat.push_str("    (local i64)\n");
            }
            wat.push_str(
                "    (local.set 1 (i64.extend_i32_u (local.get $rem)))\n\
                 (local.set 1024 (i64.add (local.get 1) (i64.const 7)))\n\
                 (if (result i64) (i32.le_s (local.get $rem) (i32.const 1))\n\
                   (then (local.get 1024))\n\
                   (else (i64.add (local.get 1024) (call $rec (i32.sub (local.get $rem) (i32.const 1)))))\n\
                 )\n  )\n)\n",
            );
        }
        LocalShape::I32x2046 => {
            wat.push_str("(module\n  (func (export \"apply\") (param $depth i32) (result i32)\n");
            for _ in 0..2046 {
                wat.push_str("    (local i32)\n");
            }
            let _ = writeln!(
                wat,
                "    (local.set 1 (local.get $depth))\n\
                 (local.set 2046 (i32.xor (local.get 1) (i32.const 0x55aa)))\n\
                 (if (result i32) (i32.le_s (local.get $depth) (i32.const 1))\n\
                   (then (local.get 2046))\n\
                   (else (i32.add (local.get 2046) (call $rec (i32.sub (local.get $depth) (i32.const 1)))))\n\
                 )\n  )"
            );
            wat.push_str("  (func $rec (param $rem i32) (result i32)\n");
            for _ in 0..2046 {
                wat.push_str("    (local i32)\n");
            }
            let _ = writeln!(
                wat,
                "    (local.set 1 (local.get $rem))\n\
                 (local.set 2046 (i32.add (local.get 1) (i32.const 7)))\n\
                 (if (result i32) (i32.le_s (local.get $rem) (i32.const 1))\n\
                   (then (local.get 2046))\n\
                   (else (i32.add (local.get 2046) (call $rec (i32.sub (local.get $rem) (i32.const 1)))))\n\
                 )\n  )\n)"
            );
        }
        LocalShape::I64x1024AllLive => {
            // Every one of 1,024 i64 locals is written from a runtime value before the
            // recursive call and folded into the return value AFTER the call, forcing
            // even optimizing compilers (Cranelift) to spill all 8 KiB across calls.
            wat.push_str(
                "(module\n  (func (export \"apply\") (param $depth i32) (result i64)\n\
                   (call $rec (local.get $depth) (i64.extend_i32_u (local.get $depth)))\n  )\n\
                 (func $rec (param $rem i32) (param $seed i64) (result i64)\n",
            );
            // Local 0 = $rem, Local 1 = $seed, Local 2 = $acc, Locals 3..=1026 = 1024 x i64
            wat.push_str("    (local $acc i64)\n");
            for _ in 0..1024 {
                wat.push_str("    (local i64)\n");
            }
            // Write each local before recursing using non-constant runtime seed mixing.
            for idx in 0..1024u32 {
                let l = 3 + idx;
                let _ = writeln!(
                    wat,
                    "    (local.set {l} (i64.xor (i64.mul (local.get $seed) (i64.const {})) (i64.const {})))",
                    idx.wrapping_mul(2).wrapping_add(1),
                    idx.wrapping_mul(0x9E37_79B9)
                );
            }
            wat.push_str(
                "    (if (i32.gt_s (local.get $rem) (i32.const 1))\n\
                   (then\n\
                     (local.set $acc (call $rec (i32.sub (local.get $rem) (i32.const 1)) (i64.add (local.get $seed) (i64.const 1))))\n\
                   )\n\
                 )\n",
            );
            // Fold every local AFTER the recursive call so all 1,024 locals stay live across the call.
            for idx in 0..1024u32 {
                let l = 3 + idx;
                let _ = writeln!(
                    wat,
                    "    (local.set $acc (i64.xor (local.get $acc) (local.get {l})))"
                );
            }
            wat.push_str("    (local.get $acc)\n  )\n)\n");
        }
    }
    wat
}

fn try_run_depth(
    strategy: Strategy,
    wasm_bytes: &[u8],
    shape: LocalShape,
    target_depth: u32,
    max_wasm_stack_bytes: usize,
) -> (bool, Option<String>) {
    let mut cfg = Config::new();
    cfg.strategy(strategy)
        .signals_based_traps(true)
        .table_lazy_init(true)
        .max_wasm_stack(max_wasm_stack_bytes)
        .async_stack_size(max_wasm_stack_bytes.max(2 * MIB));

    let engine = match Engine::new(&cfg) {
        Ok(e) => e,
        Err(err) => return (false, Some(format!("engine_init_err: {err}"))),
    };
    let module = match Module::new(&engine, wasm_bytes) {
        Ok(m) => m,
        Err(err) => return (false, Some(format!("compile_err: {err}"))),
    };
    let mut store = Store::new(&engine, ());
    let instance = match Instance::new(&mut store, &module, &[]) {
        Ok(i) => i,
        Err(err) => return (false, Some(format!("instantiate_err: {err}"))),
    };

    let res = match shape {
        LocalShape::I64x1024 | LocalShape::I64x1024AllLive => instance
            .get_typed_func::<i32, i64>(&mut store, "apply")
            .and_then(|f| f.call(&mut store, target_depth as i32).map(|_| ())),
        LocalShape::I32x2046 => instance
            .get_typed_func::<i32, i32>(&mut store, "apply")
            .and_then(|f| f.call(&mut store, target_depth as i32).map(|_| ())),
    };

    match res {
        Ok(()) => (true, None),
        Err(err) => {
            if let Some(trap) = err.downcast_ref::<Trap>() {
                (false, Some(format!("{trap:?}")))
            } else {
                (false, Some(err.to_string()))
            }
        }
    }
}

fn probe_stack_case(
    strategy: Strategy,
    engine_name: &'static str,
    wasm_bytes: &[u8],
    shape: LocalShape,
    target_depth: u32,
) -> StackCaseResult {
    let sweep_kib = [512, 2048, 4096, 8192, 16384, 32768];
    let mut sweep = Vec::with_capacity(sweep_kib.len());
    for &kib in &sweep_kib {
        let (ok, trap) = try_run_depth(strategy, wasm_bytes, shape, target_depth, kib * KIB);
        sweep.push(StackSweepPoint {
            max_wasm_stack_kib: kib,
            succeeded: ok,
            trap,
        });
    }

    // Binary search exact minimum max_wasm_stack (in 16 KiB steps) up to 32 MiB.
    let mut lo_kib = 64usize;
    let mut hi_kib = 32768usize;
    let (hi_ok, _) = try_run_depth(strategy, wasm_bytes, shape, target_depth, hi_kib * KIB);
    let min_passing_stack_kib = if !hi_ok {
        None
    } else {
        while hi_kib - lo_kib > 16 {
            let mid = ((lo_kib + hi_kib) / 2) & !15;
            let (ok, _) = try_run_depth(strategy, wasm_bytes, shape, target_depth, mid * KIB);
            if ok {
                hi_kib = mid;
            } else {
                lo_kib = mid;
            }
        }
        Some(hi_kib)
    };

    let estimated_bytes_per_frame =
        min_passing_stack_kib.map(|kib| (kib * KIB) / target_depth.max(1) as usize);

    StackCaseResult {
        engine: engine_name,
        local_shape: shape.label(),
        target_depth,
        sweep,
        min_passing_stack_kib,
        estimated_bytes_per_frame,
    }
}

/// Verifies whether Wasmtime 51.0.0 rejects `max_wasm_stack(4 MiB)` without also raising
/// `async_stack_size`, even when the `async` crate feature is disabled.
fn verify_async_stack_size_gotcha() -> bool {
    let mut cfg = Config::new();
    cfg.strategy(Strategy::Winch)
        .signals_based_traps(true)
        .table_lazy_init(true)
        .max_wasm_stack(4 * MIB);
    Engine::new(&cfg).is_err()
}

/// Runs the Spike 2 `stack` probe on a dedicated 48 MiB OS thread so Wasmtime's
/// `max_wasm_stack` check is measured without host OS stack exhaustion.
pub fn run_stack_probe() -> Result<StackProbeReport> {
    let host_thread_stack_mib = 48usize;
    let handle = thread::Builder::new()
        .name("winch-stack-probe".to_owned())
        .stack_size(host_thread_stack_mib * MIB)
        .spawn(move || -> Result<StackProbeReport> {
            let requires_matching_async_stack_size = verify_async_stack_size_gotcha();

            let wat_i64 = generate_stack_wat(LocalShape::I64x1024);
            let wat_i32 = generate_stack_wat(LocalShape::I32x2046);
            let wat_all_live = generate_stack_wat(LocalShape::I64x1024AllLive);

            let cases = vec![
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_i64.as_bytes(),
                    LocalShape::I64x1024,
                    251,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_i64.as_bytes(),
                    LocalShape::I64x1024,
                    251,
                ),
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_i32.as_bytes(),
                    LocalShape::I32x2046,
                    251,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_i32.as_bytes(),
                    LocalShape::I32x2046,
                    251,
                ),
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_all_live.as_bytes(),
                    LocalShape::I64x1024AllLive,
                    251,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_all_live.as_bytes(),
                    LocalShape::I64x1024AllLive,
                    251,
                ),
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_i64.as_bytes(),
                    LocalShape::I64x1024,
                    1024,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_i64.as_bytes(),
                    LocalShape::I64x1024,
                    1024,
                ),
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_i32.as_bytes(),
                    LocalShape::I32x2046,
                    1024,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_i32.as_bytes(),
                    LocalShape::I32x2046,
                    1024,
                ),
                probe_stack_case(
                    Strategy::Winch,
                    "winch",
                    wat_all_live.as_bytes(),
                    LocalShape::I64x1024AllLive,
                    1024,
                ),
                probe_stack_case(
                    Strategy::Cranelift,
                    "cranelift",
                    wat_all_live.as_bytes(),
                    LocalShape::I64x1024AllLive,
                    1024,
                ),
            ];

            let winch_default_depth_251_min_kib = cases
                .iter()
                .filter(|c| c.engine == "winch" && c.target_depth == 251)
                .filter_map(|c| c.min_passing_stack_kib)
                .max();
            let winch_stress_depth_1024_min_kib = cases
                .iter()
                .filter(|c| c.engine == "winch" && c.target_depth == 1024)
                .filter_map(|c| c.min_passing_stack_kib)
                .max();

            // Round up with 2x safety headroom to nearest whole MiB.
            let round_up_mib = |kib: usize| -> usize { ((kib * 2).div_ceil(1024)).max(4) };
            let recommended_max_wasm_stack_mib_for_default =
                winch_default_depth_251_min_kib.map_or(8, round_up_mib);
            let recommended_max_wasm_stack_mib_for_1024 =
                winch_stress_depth_1024_min_kib.map_or(32, round_up_mib);

            let passed = cases.iter().all(|c| c.min_passing_stack_kib.is_some());

            Ok(StackProbeReport {
                host_thread_stack_mib,
                requires_matching_async_stack_size,
                cases,
                winch_default_depth_251_min_kib,
                winch_stress_depth_1024_min_kib,
                recommended_max_wasm_stack_mib_for_default,
                recommended_max_wasm_stack_mib_for_1024,
                passed,
            })
        })?;

    handle
        .join()
        .map_err(|_| anyhow::anyhow!("stack probe worker thread panicked"))?
}
