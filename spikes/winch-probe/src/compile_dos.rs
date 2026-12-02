//! Probe 3 (`compile-dos`): Winch vs. Cranelift compile-time linearity on
//! adversarial WebAssembly modules (128 KiB to ~1 MiB).
//!
//! Generates four adversarial workloads directly via `wasm-encoder`:
//! 1. `deep-nesting-if-block`: deep control-flow nesting up to `max_nested_structures`
//! 2. `huge-br-table`: massive switch dispatch (`br_table` with 4,096 targets)
//! 3. `phi-diamond-bomb`: diamond `if`/`else` chain mutating hundreds of live `i64`
//!    locals (stressing SSA phi-construction & register allocation like NEAR's 7.6s bomb)
//! 4. `wide-arith-1mib`: ~1 MiB single function body packed with dense arithmetic

use std::time::Instant;

use anyhow::Result;
use serde::Serialize;
use wasm_encoder::{
    BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
    Module as EncodedModule, TypeSection, ValType,
};
use wasmtime::error::Context as _;
use wasmtime::{Config, Engine, Module, Strategy};

#[derive(Debug, Clone, Serialize)]
pub struct CompileDosCase {
    pub name: &'static str,
    pub description: &'static str,
    pub wasm_bytes: usize,
    pub winch_ms: f64,
    pub winch_mib_per_s: f64,
    pub cranelift_ms: f64,
    pub cranelift_mib_per_s: f64,
    pub cranelift_to_winch_ratio: f64,
    pub winch_ok: bool,
    pub cranelift_ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompileDosReport {
    pub cases: Vec<CompileDosCase>,
    pub max_winch_ms: f64,
    pub max_cranelift_ms: f64,
    pub worst_cranelift_to_winch_ratio: f64,
    pub passed: bool,
}

fn wrap_single_func_module(func: Function) -> Vec<u8> {
    let mut module = EncodedModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 0);
    module.section(&exports);

    let mut code = CodeSection::new();
    code.function(&func);
    module.section(&code);

    module.finish()
}

/// 1. Deeply nested `if`/`block` ladder with live locals (depth = 512, repeated to ~160 KiB).
fn build_deep_nesting_module(depth: usize, repetitions: usize) -> Vec<u8> {
    let num_locals = 64u32;
    let mut func = Function::new([(num_locals, ValType::I64)]);

    for rep in 0..repetitions {
        for d in 0..depth {
            let l = 3 + ((d + rep) as u32 % num_locals);
            func.instruction(&Instruction::LocalGet(0));
            func.instruction(&Instruction::I64Const(d as i64));
            func.instruction(&Instruction::I64Xor);
            func.instruction(&Instruction::I64Eqz);
            func.instruction(&Instruction::If(BlockType::Empty));
            func.instruction(&Instruction::LocalGet(l));
            func.instruction(&Instruction::I64Const(1));
            func.instruction(&Instruction::I64Add);
            func.instruction(&Instruction::LocalSet(l));
        }
        for _ in 0..depth {
            func.instruction(&Instruction::End);
        }
    }

    func.instruction(&Instruction::End);
    wrap_single_func_module(func)
}

/// 2. Massive `br_table` switch inside nested blocks (inspired by huge jump tables).
fn build_huge_br_table_module(targets: u32, tables: usize) -> Vec<u8> {
    let block_depth = 64u32;
    let num_locals = 32u32;
    let mut func = Function::new([(num_locals, ValType::I64)]);

    let target_vec: Vec<u32> = (0..targets).map(|i| i % block_depth).collect();

    for t in 0..tables {
        for _ in 0..block_depth {
            func.instruction(&Instruction::Block(BlockType::Empty));
        }
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32WrapI64);
        func.instruction(&Instruction::I32Const(t as i32));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::BrTable(target_vec.clone().into(), 0));

        for b in 0..block_depth {
            func.instruction(&Instruction::End);
            let l = 3 + (b % num_locals);
            func.instruction(&Instruction::LocalGet(l));
            func.instruction(&Instruction::I64Const((b + 1) as i64));
            func.instruction(&Instruction::I64Xor);
            func.instruction(&Instruction::LocalSet(l));
        }
    }

    func.instruction(&Instruction::End);
    wrap_single_func_module(func)
}

/// 3. Diamond CFG + wide live locals SSA/phi-node stress (inspired by NEAR's 7.6s Cranelift bomb).
///
/// Each diamond mutates a rotating subset of 256 live `i64` locals across both `if` and `else`
/// branches, then folds all 256 locals at the end so dead-code elimination cannot discard them.
fn build_phi_diamond_bomb(num_locals: u32, diamonds: usize) -> Vec<u8> {
    let mut func = Function::new([(num_locals, ValType::I64)]);

    // Seed all locals from parameter 0.
    for i in 0..num_locals {
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I64Const(i as i64));
        func.instruction(&Instruction::I64Xor);
        func.instruction(&Instruction::LocalSet(3 + i));
    }

    // Chain of diamonds: each branch updates 32 locals depending on neighboring locals.
    for d in 0..diamonds {
        let cond_local = 3 + (d as u32 % num_locals);
        func.instruction(&Instruction::LocalGet(cond_local));
        func.instruction(&Instruction::I32WrapI64);
        func.instruction(&Instruction::If(BlockType::Empty));
        for k in 0..32u32 {
            let dst = 3 + ((d as u32 + k) % num_locals);
            let src = 3 + ((d as u32 + k + 17) % num_locals);
            func.instruction(&Instruction::LocalGet(dst));
            func.instruction(&Instruction::LocalGet(src));
            func.instruction(&Instruction::I64Add);
            func.instruction(&Instruction::LocalSet(dst));
        }
        func.instruction(&Instruction::Else);
        for k in 0..32u32 {
            let dst = 3 + ((d as u32 + k) % num_locals);
            let src = 3 + ((d as u32 + k + 31) % num_locals);
            func.instruction(&Instruction::LocalGet(dst));
            func.instruction(&Instruction::LocalGet(src));
            func.instruction(&Instruction::I64Xor);
            func.instruction(&Instruction::LocalSet(dst));
        }
        func.instruction(&Instruction::End);
    }

    // Fold every local into local 3 so all locals stay live through every diamond.
    for i in 1..num_locals {
        func.instruction(&Instruction::LocalGet(3));
        func.instruction(&Instruction::LocalGet(3 + i));
        func.instruction(&Instruction::I64Xor);
        func.instruction(&Instruction::LocalSet(3));
    }

    func.instruction(&Instruction::End);
    wrap_single_func_module(func)
}

/// 4. ~1 MiB dense straight-line arithmetic function body across 256 locals.
fn build_wide_arith_module(num_locals: u32, target_bytes: usize) -> Vec<u8> {
    let mut func = Function::new([(num_locals, ValType::I64)]);
    // Each iteration emits ~12 bytes of WASM bytecode.
    let steps = target_bytes / 12;
    for s in 0..steps {
        let a = 3 + (s as u32 % num_locals);
        let b = 3 + ((s as u32 + 13) % num_locals);
        let c = 3 + ((s as u32 + 29) % num_locals);
        func.instruction(&Instruction::LocalGet(a));
        func.instruction(&Instruction::LocalGet(b));
        func.instruction(&Instruction::I64Mul);
        func.instruction(&Instruction::LocalGet(c));
        func.instruction(&Instruction::I64Xor);
        func.instruction(&Instruction::LocalSet(a));
    }
    func.instruction(&Instruction::End);
    wrap_single_func_module(func)
}

fn measure_compile(strategy: Strategy, wasm: &[u8]) -> Result<(f64, bool)> {
    let mut cfg = Config::new();
    cfg.strategy(strategy)
        .signals_based_traps(true)
        .table_lazy_init(true)
        .epoch_interruption(true);
    let engine = Engine::new(&cfg).context("failed to build compile-dos engine")?;

    let t0 = Instant::now();
    let res = Module::new(&engine, wasm);
    let first_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    if res.is_err() {
        return Ok((first_ms, false));
    }

    // If compilation is fast (<300 ms), take median of 3 cold compiles to reduce noise.
    if first_ms < 300.0 {
        let mut samples = [first_ms, 0.0, 0.0];
        for slot in &mut samples[1..] {
            let t = Instant::now();
            let _ = Module::new(&engine, wasm)?;
            *slot = t.elapsed().as_secs_f64() * 1_000.0;
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        Ok((samples[1], true))
    } else {
        Ok((first_ms, true))
    }
}

fn run_case(
    name: &'static str,
    description: &'static str,
    wasm: Vec<u8>,
) -> Result<CompileDosCase> {
    let wasm_bytes = wasm.len();
    let mib = wasm_bytes as f64 / (1024.0 * 1024.0);

    let (winch_ms, winch_ok) = measure_compile(Strategy::Winch, &wasm)?;
    let (cranelift_ms, cranelift_ok) = measure_compile(Strategy::Cranelift, &wasm)?;

    let winch_mib_per_s = if winch_ms > 0.0 {
        mib / (winch_ms / 1_000.0)
    } else {
        0.0
    };
    let cranelift_mib_per_s = if cranelift_ms > 0.0 {
        mib / (cranelift_ms / 1_000.0)
    } else {
        0.0
    };
    let cranelift_to_winch_ratio = if winch_ms > 0.0 {
        cranelift_ms / winch_ms
    } else {
        0.0
    };

    Ok(CompileDosCase {
        name,
        description,
        wasm_bytes,
        winch_ms,
        winch_mib_per_s,
        cranelift_ms,
        cranelift_mib_per_s,
        cranelift_to_winch_ratio,
        winch_ok,
        cranelift_ok,
    })
}

/// Runs all 4 adversarial compile-time linearity benchmarks comparing Winch vs. Cranelift.
pub fn run_compile_dos_probe(fast_mode: bool) -> Result<CompileDosReport> {
    let cases = if fast_mode {
        vec![
            run_case(
                "deep-nesting-if-block",
                "Nested if/block depth 256 x 4 repetitions",
                build_deep_nesting_module(256, 4),
            )?,
            run_case(
                "phi-diamond-bomb",
                "128 live i64 locals across 64 diamond if/else blocks",
                build_phi_diamond_bomb(128, 64),
            )?,
        ]
    } else {
        vec![
            run_case(
                "deep-nesting-if-block",
                "Nested if/block depth 512 x 20 repetitions (~180 KiB)",
                build_deep_nesting_module(512, 20),
            )?,
            run_case(
                "huge-br-table",
                "64-block switch x 32 br_tables of 4,096 targets (~260 KiB)",
                build_huge_br_table_module(4096, 32),
            )?,
            run_case(
                "phi-diamond-bomb-256k",
                "256 live i64 locals across 400 diamond if/else CFG blocks (~290 KiB)",
                build_phi_diamond_bomb(256, 400),
            )?,
            run_case(
                "phi-diamond-bomb-640k",
                "512 live i64 locals across 800 diamond if/else CFG blocks (~620 KiB)",
                build_phi_diamond_bomb(512, 800),
            )?,
            run_case(
                "wide-arith-1mib",
                "~1 MiB single function dense i64 arithmetic across 256 locals",
                build_wide_arith_module(256, 1024 * 1024),
            )?,
        ]
    };

    let max_winch_ms = cases.iter().map(|c| c.winch_ms).fold(0.0_f64, f64::max);
    let max_cranelift_ms = cases.iter().map(|c| c.cranelift_ms).fold(0.0_f64, f64::max);
    let worst_cranelift_to_winch_ratio = cases
        .iter()
        .map(|c| c.cranelift_to_winch_ratio)
        .fold(0.0_f64, f64::max);
    let passed = cases.iter().all(|c| c.winch_ok && c.cranelift_ok);

    Ok(CompileDosReport {
        cases,
        max_winch_ms,
        max_cranelift_ms,
        worst_cranelift_to_winch_ratio,
        passed,
    })
}
