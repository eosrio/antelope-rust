//! Phase 0 Spike 3 empirical benchmarks & cross-engine parity verification.
//!
//! Contains:
//! 1. Per-op `ns/op` microbenchmarks (`f64.add`, `f64.mul`, `f64.div`, `f64.sqrt`,
//!    `f64.min`, `f64.abs`, plus `f128_add`/`f128_mul` native vs. WASM host-call ABI)
//!    across `wasmi 2.0.5`, `Wasmtime 51.0.0 Winch`, and `Wasmtime 51.0.0 Cranelift`.
//! 2. Realistic DeFi/AMM constant-product swap + price-curve contract kernel,
//!    signaling-NaN / `8086-SSE` NaN-payload edge-case verifier, and Q7 call-depth
//!    parity probe across all 6 `{engine} x {Approach A, Approach B}` configurations.
//! 3. Real deployed contract rewriter overhead (`--snapshot <PATH>`) streaming top
//!    float-heaviest `code_object` modules from Spring v8 portable snapshots.

use std::collections::HashSet;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_add, f64_abs, f64_add, f64_ceil, f64_copysign, f64_div,
    f64_floor, f64_lt, f64_max, f64_min, f64_mul, f64_nearest, f64_neg, f64_sqrt, f64_sub,
    f64_to_i64_s, f64_trunc, f128_add, f128_mul, i64_to_f64,
};
use antelope_wasm_frontend::SoftFloatPlacement;
use anyhow::{Context, Result, anyhow, bail};
use hyperion_snapshot::reader::decode_section_payload;
use hyperion_snapshot::{SectionData, SnapshotSection, SnapshotStream};
use serde::Serialize;
use wasm_encoder::{
    BlockType, CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
    Ieee32, Ieee64, ImportSection, Instruction, MemArg, MemArgTarget, MemorySection, MemoryType,
    Module, TypeSection, ValType,
};
use wasmparser::{Parser, Payload};

use crate::engines::{EngineKind, LoadedInstance, measure_compile_ms};
use crate::rewriter::{RewriteOptions, operator_to_softfloat, rewrite_module};

// ============================================================================
// Report schemas
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct OpMicroRow {
    pub op: &'static str,
    pub engine: &'static str,
    pub mode: &'static str,
    pub iterations: usize,
    pub elapsed_ns: u128,
    pub ns_per_op: f64,
    pub checksum_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct F128BenchRow {
    pub op: &'static str,
    pub execution_path: &'static str,
    pub iterations: usize,
    pub elapsed_ns: u128,
    pub ns_per_op: f64,
    pub checksum_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmmKernelRow {
    pub engine: &'static str,
    pub mode: &'static str,
    pub steps: i32,
    pub module_bytes: usize,
    pub compile_ms: f64,
    pub elapsed_us: f64,
    pub ns_per_step: f64,
    pub amm_checksum_hex: String,
    pub amm_matches_reference: bool,
    pub snan_checksum_hex: String,
    pub snan_matches_reference: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallDepthParityRow {
    pub engine: &'static str,
    pub mode: &'static str,
    pub max_depth: i32,
    pub depth_at_limit_with_softfloat_ok: bool,
    pub depth_over_limit_trapped: bool,
    pub depth_at_limit_plus_env_host_trapped: bool,
    pub depth_below_limit_plus_env_host_ok: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RealContractOverheadRow {
    pub snapshot_label: String,
    pub code_hash_prefix: String,
    pub original_bytes: usize,
    pub float_ops_total: usize,
    pub unique_float_ops: usize,
    pub f128_imports: usize,
    pub approach_a_bytes: usize,
    pub approach_a_size_delta_pct: f64,
    pub approach_a_imports_added: usize,
    pub approach_b_bytes: usize,
    pub approach_b_size_delta_pct: f64,
    pub approach_b_funcs_injected: usize,
    pub approach_b_inline_bitwise_ops: usize,
    pub winch_orig_ms: f64,
    pub winch_a_ms: f64,
    pub winch_a_delta_pct: f64,
    pub winch_b_ms: f64,
    pub winch_b_delta_pct: f64,
    pub cranelift_orig_ms: f64,
    pub cranelift_a_ms: f64,
    pub cranelift_a_delta_pct: f64,
    pub cranelift_b_ms: f64,
    pub cranelift_b_delta_pct: f64,
    pub wasmi_orig_ms: f64,
    pub wasmi_a_ms: f64,
    pub wasmi_b_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotOverheadSummary {
    pub snapshot_label: String,
    pub total_code_objects_scanned: usize,
    pub float_using_contracts: usize,
    pub contracts_benchmarked: Vec<RealContractOverheadRow>,
}

// ============================================================================
// 1. Per-op WASM micro-benchmark modules & reference evaluators
// ============================================================================

/// Builds a compact MVP WebAssembly module exporting all 6 per-op `f64` microbenchmark
/// loops (`bench_f64_add`, `bench_f64_mul`, `bench_f64_div`, `bench_f64_sqrt`,
/// `bench_f64_min`, `bench_f64_abs`), each with signature `(a_bits: i64, b_bits: i64, iters: i32) -> i64`.
///
/// Every loop maintains non-trivial normal finite `f64` operands across all iterations
/// with strict loop-carried data dependencies so optimizing compilers cannot hoist
/// or constant-fold the float operator.
pub fn build_f64_microbench_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: (i64, i64, i32) -> (i64)
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I32], [ValType::I64]);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    for _ in 0..6 {
        funcs.function(0);
    }
    module.section(&funcs);

    let mut exports = ExportSection::new();
    let names = [
        "bench_f64_add",
        "bench_f64_mul",
        "bench_f64_div",
        "bench_f64_sqrt",
        "bench_f64_min",
        "bench_f64_abs",
    ];
    for (idx, name) in names.iter().enumerate() {
        exports.export(name, ExportKind::Func, idx as u32);
    }
    module.section(&exports);

    let mut code = CodeSection::new();

    // Helper: params are 0=a_bits(i64), 1=b_bits(i64), 2=iters(i32)
    // Locals: 3=acc(f64), 4=rhs(f64), 5=inv_rhs(f64), 6=i(i32)

    // 0: bench_f64_add: acc = acc + rhs (each iter performs 2 adds -> total `iters` ops when iters is even)
    {
        let mut f = Function::new([(2, ValType::F64), (1, ValType::I32)]);
        // acc = f64(a_bits), rhs = f64(b_bits)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(5)); // i = iters

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // 1: bench_f64_mul: alternating * b and * (1.0 / 1.0000003) so value stays ~1.5 with full 53-bit rounding
    {
        let mut f = Function::new([(3, ValType::F64), (1, ValType::I32)]);
        // 3=acc, 4=rhs, 5=inv_rhs, 6=i
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::F64Const(Ieee64::new(
            0x3FEF_FFFF_5F1B_9D64u64,
        )));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32ShrU); // i = iters / 2 (2 muls per iter)
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // 2: bench_f64_div: alternating / b and / inv_b so value stays ~1.5 with full 63-step division every op
    {
        let mut f = Function::new([(3, ValType::F64), (1, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::F64Const(Ieee64::new(
            0x3FEF_FFFF_5F1B_9D64u64,
        )));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // 3: bench_f64_sqrt: sqrt(acc), then mask mantissa back into [2.0, 4.0) to prevent convergence to 1.0
    {
        let mut f = Function::new([(1, ValType::F64), (1, ValType::I32)]);
        // 3=acc(f64), 4=i(i32)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Sqrt);
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::I64Const(0x000F_FFFF_FFFF_FFFF));
        f.instruction(&Instruction::I64And);
        f.instruction(&Instruction::I64Const(0x4000_0000_0000_0000));
        f.instruction(&Instruction::I64Or);
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // 4: bench_f64_min: varies rhs slightly with integer XOR each step so branch outcome alternates
    {
        let mut f = Function::new([(1, ValType::F64), (1, ValType::I64), (1, ValType::I32)]);
        // 3=acc(f64), 4=rhs_bits(i64), 5=i(i32)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::F64Min);
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::I64Const(0x0000_0000_0000_0015));
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::I64Const(0x000F_FFFF_FFFF_FFFF));
        f.instruction(&Instruction::I64And);
        f.instruction(&Instruction::I64Const(0x3FF0_0000_0000_0000));
        f.instruction(&Instruction::I64Or);
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // 5: bench_f64_abs: XORs runtime sign/payload mask `b_bits` before `f64.abs` to block hoisting
    {
        let mut f = Function::new([(1, ValType::F64), (1, ValType::I32)]);
        // 3=acc(f64), 4=i(i32)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::F64ReinterpretI64);
        f.instruction(&Instruction::F64Abs);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    module.section(&code);
    module.finish()
}

/// Builds a WASM module benchmarking Antelope's 128-bit `long double` host-call ABI
/// (`env.__addtf3` and `env.__multf3` writing 16-byte results into guest linear memory).
pub fn build_f128_host_bench_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: (i32, i64, i64, i64, i64) -> ()   [Antelope __addtf3 / __multf3 ABI]
    // Type 1: (i32) -> (i64)                    [bench entrypoint]
    let mut types = TypeSection::new();
    types.ty().function(
        [
            ValType::I32,
            ValType::I64,
            ValType::I64,
            ValType::I64,
            ValType::I64,
        ],
        [],
    );
    types.ty().function([ValType::I32], [ValType::I64]);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "__addtf3", EntityType::Function(0));
    imports.import("env", "__multf3", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // fn 2: bench_f128_add
    funcs.function(1); // fn 3: bench_f128_mul
    module.section(&funcs);

    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&memories);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("bench_f128_add", ExportKind::Func, 2);
    exports.export("bench_f128_mul", ExportKind::Func, 3);
    module.section(&exports);

    let mut code = CodeSection::new();
    let mem0 = MemArg {
        offset: 0,
        align: 3,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };
    let mem8 = MemArg {
        offset: 8,
        align: 3,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };

    // fn 2: bench_f128_add(iters: i32) -> i64
    {
        // Locals: 1=lo(i64), 2=hi(i64), 3=i(i32)
        let mut f = Function::new([(2, ValType::I64), (1, ValType::I32)]);
        // acc = 1.5f128 (hi = 0x3FFF_8000_0000_0000, lo = 0)
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I64Const(0x3FFF_8000_0000_0000u64 as i64));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));

        // call __addtf3(ptr=0, lo, hi, step_lo=0x5555..., step_hi=0x3FFD_5555_5555_5555) (~1/3)
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Const(0x5555_5555_5555_5555u64 as i64));
        f.instruction(&Instruction::I64Const(0x3FFD_5555_5555_5555u64 as i64));
        f.instruction(&Instruction::Call(0));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem8));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // fn 3: bench_f128_mul(iters: i32) -> i64 (alternating * factor and * inv_factor)
    {
        let mut f = Function::new([(2, ValType::I64), (1, ValType::I32)]);
        f.instruction(&Instruction::I64Const(0x1234_5678_9ABC_DEF0u64 as i64));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I64Const(0x3FFF_8000_0000_0000u64 as i64));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));

        // mul by ~1.0000002384185791
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Const(0x0000_0000_0000_0001));
        f.instruction(&Instruction::I64Const(0x3FFF_0000_0400_0000u64 as i64));
        f.instruction(&Instruction::Call(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem8));
        f.instruction(&Instruction::LocalSet(2));

        // mul by ~0.9999997615814777
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Const(0xFFFF_FFFF_FFFF_FF00u64 as i64));
        f.instruction(&Instruction::I64Const(0x3FFE_FFFF_F800_0000u64 as i64));
        f.instruction(&Instruction::Call(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Load(mem8));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    module.section(&code);
    module.finish()
}

// ============================================================================
// 2. DeFi/AMM Swap Kernel + sNaN Edge-Case Verifier + Q7 Call-Depth Module
// ============================================================================

/// Builds the realistic DeFi/AMM contract module exporting:
/// - `run_amm_swaps(steps: i32) -> i64`: constant-product swap & price-curve kernel
///   exercising memory loads/stores, internal helper calls, `env.host_noop`, and
///   12 distinct `f64` ops (`add`, `sub`, `mul`, `div`, `sqrt`, `min`, `max`, `abs`,
///   `floor`, `trunc`, `lt`, `i64_to_f64`, `f64_trunc_i64s`).
/// - `verify_snan_and_edge_cases() -> i64`: tests unquieted sNaN preservation across
///   `min`/`max`/`abs`/`neg`/`copysign`/`ceil`/`floor`/`trunc`/`nearest`, `8086-SSE`
///   `DEFAULT_NAN` sign bit on `+inf + -inf` and `sqrt(-1.0)`, first-NaN preference,
///   signed-zero `min(+0.0, -0.0) == -0.0`, and `f32` sNaN quieting.
/// - `recurse_with_float(remaining: i32, call_host_at_leaf: i32) -> i64`: tests Q7
///   call-depth parity (SoftFloat exempt vs. `env.host_noop` counted).
pub fn build_amm_and_parity_contract_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: (i32) -> (i32)                     [env.host_noop]
    // Type 1: (f64, f64, f64, f64) -> (f64)      [compute_swap_step]
    // Type 2: (i32) -> (i64)                     [run_amm_swaps]
    // Type 3: () -> (i64) -> wait: use (i32)->(i64) for verify_snan_and_edge_cases too for clean typed call
    // Type 4: (i32, i32) -> (i64)                [recurse_with_float]
    let mut types = TypeSection::new();
    types.ty().function([ValType::I32], [ValType::I32]); // 0
    types.ty().function(
        [ValType::F64, ValType::F64, ValType::F64, ValType::F64],
        [ValType::F64],
    ); // 1
    types.ty().function([ValType::I32], [ValType::I64]); // 2
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I64]); // 3
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "host_noop", EntityType::Function(0)); // fn 0
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // fn 1: compute_swap_step
    funcs.function(2); // fn 2: run_amm_swaps
    funcs.function(2); // fn 3: verify_snan_and_edge_cases
    funcs.function(3); // fn 4: recurse_with_float
    module.section(&funcs);

    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&memories);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("run_amm_swaps", ExportKind::Func, 2);
    exports.export("verify_snan_and_edge_cases", ExportKind::Func, 3);
    exports.export("recurse_with_float", ExportKind::Func, 4);
    module.section(&exports);

    let mut code = CodeSection::new();
    let mem0 = MemArg {
        offset: 0,
        align: 3,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };
    let mem8 = MemArg {
        offset: 8,
        align: 3,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };

    // fn 1: compute_swap_step(rx: f64, ry: f64, dx: f64, fee: f64) -> f64
    //   eff_dx = abs(dx) * (1.0 - fee)
    //   new_rx = rx + eff_dx
    //   raw_dy = (ry * eff_dx) / new_rx
    //   k_geom = sqrt(new_rx * (ry - raw_dy))
    //   adj    = floor(k_geom * 0.0001) * 0.000001
    //   dy     = min(max(trunc(raw_dy * 10000.0) / 10000.0, 0.0001), ry * 0.25) + adj
    //   stores updated (new_rx, ry - dy) to memory[0], memory[8] and calls env.host_noop(1)
    {
        // Locals: 4=eff_dx, 5=new_rx, 6=raw_dy, 7=dy
        let mut f = Function::new([(4, ValType::F64)]);
        // eff_dx = abs(dx) * (1.0 - fee)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::F64Abs);
        f.instruction(&Instruction::F64Const(Ieee64::new(1.0f64.to_bits())));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(4));

        // new_rx = rx + eff_dx
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(5));

        // raw_dy = (ry * eff_dx) / new_rx
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalSet(6));

        // adj = floor(sqrt(new_rx * (ry - raw_dy)) * 0.0001) * 0.000001
        // dy = min(max(trunc(raw_dy * 10000.0) / 10000.0, 0.0001), ry * 0.25) + adj
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64Const(Ieee64::new(10_000.0f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::F64Const(Ieee64::new(10_000.0f64.to_bits())));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::F64Const(Ieee64::new(0.0001f64.to_bits())));
        f.instruction(&Instruction::F64Max);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(Ieee64::new(0.25f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Min);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Sqrt);
        f.instruction(&Instruction::F64Const(Ieee64::new(0.0001f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Floor);
        f.instruction(&Instruction::F64Const(Ieee64::new(0.000001f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(7));

        // Store updated reserves: memory[0] = new_rx, memory[8] = ry - dy
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Store(mem0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::F64Store(mem8));

        // Lightweight host call (counted by Q7 call-depth)
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Call(0));
        f.instruction(&Instruction::Drop);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // fn 2: run_amm_swaps(steps: i32) -> i64
    {
        // Locals: 1=i(i32), 2=acc(i64), 3=dx(f64), 4=dy(f64)
        let mut f = Function::new([(1, ValType::I32), (1, ValType::I64), (2, ValType::F64)]);
        // Initial reserves: rx = 1_000_000.0, ry = 2_500_000.0
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Const(Ieee64::new(
            1_000_000.0f64.to_bits(),
        )));
        f.instruction(&Instruction::F64Store(mem0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Const(Ieee64::new(
            2_500_000.0f64.to_bits(),
        )));
        f.instruction(&Instruction::F64Store(mem8));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(1)); // i = 0
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::LocalSet(2)); // acc = 0

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::BrIf(1));

        // dx = f64( (i & 63) + 10 ) * 1.375
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(63));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Const(10));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I64ExtendI32S);
        f.instruction(&Instruction::F64ConvertI64S);
        f.instruction(&Instruction::F64Const(Ieee64::new(1.375f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(3));

        // Alternate pool direction every step so reserves stay balanced across long runs
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Reverse swap (swap memory[8] -> memory[0])
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem8));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Const(Ieee64::new(0.003f64.to_bits())));
        f.instruction(&Instruction::Call(1));
        f.instruction(&Instruction::LocalSet(4));
        // Swap memory slots back to canonical (rx, ry)
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem0)); // new_ry
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem8)); // new_rx
        f.instruction(&Instruction::LocalSet(3)); // reuse local 3 as new_rx
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Store(mem0));
        // stack still has new_ry; store to mem8 using local 3
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Store(mem8));
        f.instruction(&Instruction::Else);
        // Forward swap
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem8));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Const(Ieee64::new(0.003f64.to_bits())));
        f.instruction(&Instruction::Call(1));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);

        // Mix dy bits + integer truncation + comparison into running 64-bit checksum
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64Const(7));
        f.instruction(&Instruction::I64Rotl);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Const(Ieee64::new(100.0f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::I64TruncF64S);
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Const(Ieee64::new(50.0f64.to_bits())));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::I64ExtendI32U);
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Fold final reserves into checksum
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem0));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::F64Load(mem8));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // fn 3: verify_snan_and_edge_cases(_unused: i32) -> i64
    //   Computes a deterministic bit-exact checksum over 13 Antelope SoftFloat 3e (8086-SSE)
    //   corner cases (unquieted sNaNs, negative default NaN, first-NaN preference, -0.0 ordering).
    {
        let mut f = Function::new([(1, ValType::I64)]); // local 1 = acc
        let snan_a = 0x7FF0_0000_0000_0001u64;
        let neg_snan_b = 0xFFF0_0000_0000_0042u64;
        let neg_qnan_b = 0xFFF8_0000_0000_5678u64;
        let one = 1.0f64.to_bits();
        let neg_one = (-1.0f64).to_bits();
        let pos_zero = 0.0f64.to_bits();
        let neg_zero = (-0.0f64).to_bits();
        let pos_inf = f64::INFINITY.to_bits();
        let neg_inf = f64::NEG_INFINITY.to_bits();

        let mix = |f: &mut Function| {
            // stack has [val_i64]; mixes into local 1 via `acc = rotl(acc, 5) ^ val`
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I64Const(5));
            f.instruction(&Instruction::I64Rotl);
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::LocalSet(1));
        };

        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::LocalSet(1));

        // 1. f64.min(snan_a, 1.0) -> unquieted snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Const(Ieee64::new(one)));
        f.instruction(&Instruction::F64Min);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 2. f64.max(1.0, neg_snan_b) -> unquieted neg_snan_b
        f.instruction(&Instruction::F64Const(Ieee64::new(one)));
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_snan_b)));
        f.instruction(&Instruction::F64Max);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 3. f64.abs(neg_snan_b) -> unquieted +snan_b
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_snan_b)));
        f.instruction(&Instruction::F64Abs);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 4. f64.neg(snan_a) -> unquieted -snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 5. f64.copysign(snan_a, -0.0) -> unquieted -snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_zero)));
        f.instruction(&Instruction::F64Copysign);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 6. f64.ceil(snan_a) -> unquieted snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Ceil);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 7. f64.floor(neg_snan_b) -> unquieted neg_snan_b
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_snan_b)));
        f.instruction(&Instruction::F64Floor);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 8. f64.trunc(snan_a) -> unquieted snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 9. f64.nearest(snan_a) -> unquieted snan_a
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Nearest);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 10. f64.add(+inf, -inf) -> 8086-SSE DEFAULT_NAN_F64 (0xFFF8_0000_0000_0000)
        f.instruction(&Instruction::F64Const(Ieee64::new(pos_inf)));
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_inf)));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 11. f64.add(snan_a, neg_qnan_b) -> quieted snan_a (first NaN wins)
        f.instruction(&Instruction::F64Const(Ieee64::new(snan_a)));
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_qnan_b)));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 12. f64.min(+0.0, -0.0) -> -0.0
        f.instruction(&Instruction::F64Const(Ieee64::new(pos_zero)));
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_zero)));
        f.instruction(&Instruction::F64Min);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        // 13. f64.sqrt(-1.0) -> DEFAULT_NAN_F64 + f32.add(f32_snan, 1.0f32) -> quieted f32_snan
        f.instruction(&Instruction::F64Const(Ieee64::new(neg_one)));
        f.instruction(&Instruction::F64Sqrt);
        f.instruction(&Instruction::I64ReinterpretF64);
        mix(&mut f);

        f.instruction(&Instruction::F32Const(Ieee32::new(0x7F80_0015u32)));
        f.instruction(&Instruction::F32Const(Ieee32::new(1.0f32.to_bits())));
        f.instruction(&Instruction::F32Add);
        f.instruction(&Instruction::I32ReinterpretF32);
        f.instruction(&Instruction::I64ExtendI32U);
        mix(&mut f);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    // fn 4: recurse_with_float(remaining: i32, call_host_at_leaf: i32) -> i64
    //   Recurses `remaining` frames deep; at leaf executes f64 add/mul/div/sqrt
    //   and optionally calls `env.host_noop(1)`.
    {
        let mut f = Function::new([(1, ValType::F64)]); // local 2 = v
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Result(ValType::I64)));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(4)); // recursive call to self
        f.instruction(&Instruction::Else);
        // Leaf: execute multiple SoftFloat ops at exact leaf depth (MUST NOT trip depth guard!)
        f.instruction(&Instruction::F64Const(Ieee64::new(3.25f64.to_bits())));
        f.instruction(&Instruction::F64Const(Ieee64::new(1.75f64.to_bits())));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::F64Const(Ieee64::new(2.5f64.to_bits())));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Const(Ieee64::new(1.25f64.to_bits())));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::F64Sqrt);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(41));
        f.instruction(&Instruction::Call(0)); // env.host_noop (MUST trip depth guard at max_depth!)
        f.instruction(&Instruction::Drop);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        code.function(&f);
    }

    module.section(&code);
    module.finish()
}

/// Computes the exact native-Rust `antelope-softfloat` reference checksum for `run_amm_swaps(steps)`.
pub fn native_reference_amm_checksum(steps: i32) -> i64 {
    let mut rx = F64Bits(1_000_000.0f64.to_bits());
    let mut ry = F64Bits(2_500_000.0f64.to_bits());
    let fee = F64Bits(0.003f64.to_bits());
    let one = F64Bits(1.0f64.to_bits());
    let k10k = F64Bits(10_000.0f64.to_bits());
    let min_dy = F64Bits(0.0001f64.to_bits());
    let quarter = F64Bits(0.25f64.to_bits());
    let micro = F64Bits(0.000001f64.to_bits());
    let c1375 = F64Bits(1.375f64.to_bits());
    let c100 = F64Bits(100.0f64.to_bits());
    let c50 = F64Bits(50.0f64.to_bits());

    let step_fn = |a: F64Bits, b: F64Bits, dx: F64Bits| -> (F64Bits, F64Bits, F64Bits) {
        let eff_dx = f64_mul(f64_abs(dx), f64_sub(one, fee));
        let new_a = f64_add(a, eff_dx);
        let raw_dy = f64_div(f64_mul(b, eff_dx), new_a);
        let k_geom = f64_sqrt(f64_mul(new_a, f64_sub(b, raw_dy)));
        let adj = f64_mul(f64_floor(f64_mul(k_geom, min_dy)), micro);
        let base_dy = f64_min(
            f64_max(f64_div(f64_trunc(f64_mul(raw_dy, k10k)), k10k), min_dy),
            f64_mul(b, quarter),
        );
        let dy = f64_add(base_dy, adj);
        (new_a, f64_sub(b, dy), dy)
    };

    let mut acc = 0u64;
    for i in 0..steps {
        let dx = f64_mul(i64_to_f64(((i & 63) + 10) as i64), c1375);
        let dy = if (i & 1) != 0 {
            let (new_ry, new_rx, dy) = step_fn(ry, rx, dx);
            rx = new_rx;
            ry = new_ry;
            dy
        } else {
            let (new_rx, new_ry, dy) = step_fn(rx, ry, dx);
            rx = new_rx;
            ry = new_ry;
            dy
        };
        let trunc_i = f64_to_i64_s(f64_mul(dy, c100)).expect("in range") as u64;
        let lt_bit = f64_lt(dy, c50) as u64;
        acc = (acc.rotate_left(7) ^ dy.0).wrapping_add(trunc_i) ^ lt_bit;
    }
    ((acc ^ rx.0).wrapping_add(ry.0)) as i64
}

/// Computes the exact native-Rust `antelope-softfloat` reference checksum for `verify_snan_and_edge_cases()`.
pub fn native_reference_snan_checksum() -> i64 {
    let snan_a = F64Bits(0x7FF0_0000_0000_0001);
    let neg_snan_b = F64Bits(0xFFF0_0000_0000_0042);
    let neg_qnan_b = F64Bits(0xFFF8_0000_0000_5678);
    let one = F64Bits(1.0f64.to_bits());
    let neg_one = F64Bits((-1.0f64).to_bits());

    let values = [
        f64_min(snan_a, one).0,
        f64_max(one, neg_snan_b).0,
        f64_abs(neg_snan_b).0,
        f64_neg(snan_a).0,
        f64_copysign(snan_a, F64Bits::NEG_ZERO).0,
        f64_ceil(snan_a).0,
        f64_floor(neg_snan_b).0,
        f64_trunc(snan_a).0,
        f64_nearest(snan_a).0,
        f64_add(F64Bits::POS_INF, F64Bits::NEG_INF).0,
        f64_add(snan_a, neg_qnan_b).0,
        f64_min(F64Bits::POS_ZERO, F64Bits::NEG_ZERO).0,
        f64_sqrt(neg_one).0,
        f32_add(F32Bits(0x7F80_0015), F32Bits(1.0f32.to_bits())).0 as u64,
    ];

    let mut acc = 0u64;
    for v in values {
        acc = acc.rotate_left(5) ^ v;
    }
    acc as i64
}

// ============================================================================
// Benchmark runners
// ============================================================================

/// Runs per-op `f64` microbenchmarks across all 3 engines × {hw-f64, approach-a, approach-b}.
pub fn run_f64_op_microbenches(iterations: usize) -> Result<Vec<OpMicroRow>> {
    let iters_i32 = i32::try_from(iterations).context("iterations exceeds i32::MAX")?;
    let raw_wasm = build_f64_microbench_wasm();
    let rewritten_a = rewrite_module(
        &raw_wasm,
        RewriteOptions::new(SoftFloatPlacement::HostCalls, false),
    )?;
    let rewritten_b = rewrite_module(
        &raw_wasm,
        RewriteOptions::new(SoftFloatPlacement::InModulePureWasm, false),
    )?;

    let ops: [(&'static str, &'static str, u64, u64); 6] = [
        (
            "f64.add",
            "bench_f64_add",
            1.25f64.to_bits(),
            0.333_333_333_333_333_3f64.to_bits(),
        ),
        (
            "f64.mul",
            "bench_f64_mul",
            1.5f64.to_bits(),
            1.000_000_3f64.to_bits(),
        ),
        (
            "f64.div",
            "bench_f64_div",
            1.5f64.to_bits(),
            1.000_000_3f64.to_bits(),
        ),
        (
            "f64.sqrt",
            "bench_f64_sqrt",
            std::f64::consts::E.to_bits(),
            0,
        ),
        (
            "f64.min",
            "bench_f64_min",
            1.5f64.to_bits(),
            1.25f64.to_bits(),
        ),
        (
            "f64.abs",
            "bench_f64_abs",
            1.5f64.to_bits(),
            0x8000_0000_0000_0001u64,
        ),
    ];

    let variants: [(&'static str, &[u8]); 3] = [
        ("hw-f64", &raw_wasm),
        ("approach-a-host-calls", &rewritten_a.wasm),
        ("approach-b-in-module", &rewritten_b.wasm),
    ];

    let mut rows = Vec::new();
    let mut ref_checksums: [Option<i64>; 6] = [None; 6];

    for engine in EngineKind::ALL {
        for &(mode, wasm) in &variants {
            let (mut inst, _) = LoadedInstance::instantiate(engine, wasm)?;
            for (op_idx, &(op_name, export, a_bits, b_bits)) in ops.iter().enumerate() {
                // Short warm-up
                let _ = inst.call_i64_i64_i32_to_i64(export, a_bits as i64, b_bits as i64, 64)?;

                // Take median of 3 timed runs for low jitter
                let mut samples = [0u128; 3];
                let mut checksum = 0i64;
                for slot in &mut samples {
                    let t0 = Instant::now();
                    checksum = inst.call_i64_i64_i32_to_i64(
                        export,
                        a_bits as i64,
                        b_bits as i64,
                        iters_i32,
                    )?;
                    *slot = t0.elapsed().as_nanos();
                }
                samples.sort_unstable();
                let median_ns = samples[1];

                // Assert bit-exact parity across all SoftFloat configurations (and HW on finite inputs)
                if let Some(expected) = ref_checksums[op_idx] {
                    if checksum != expected {
                        bail!(
                            "per-op checksum mismatch for {op_name} on {engine:?} ({mode}): got {checksum:#018x}, expected {expected:#018x}"
                        );
                    }
                } else {
                    ref_checksums[op_idx] = Some(checksum);
                }

                rows.push(OpMicroRow {
                    op: op_name,
                    engine: engine.slug(),
                    mode,
                    iterations,
                    elapsed_ns: median_ns,
                    ns_per_op: (median_ns as f64) / (iterations as f64),
                    checksum_hex: format!("{:#018x}", checksum as u64),
                });
            }
        }
    }

    Ok(rows)
}

/// Benchmarks 128-bit SoftFloat (`f128_add`, `f128_mul`) natively in Rust vs. via Antelope's
/// `env.__addtf3` / `env.__multf3` linear-memory host-call ABI across all 3 engines.
pub fn run_f128_benches(iterations: usize) -> Result<Vec<F128BenchRow>> {
    let iters_i32 = i32::try_from(iterations).context("f128 iterations exceeds i32::MAX")?;
    let mut rows = Vec::new();

    // 1. Native Rust `f128_add`
    let step_add = F128Bits::from_lo_hi(0x5555_5555_5555_5555, 0x3FFD_5555_5555_5555);
    let mut samples = [0u128; 3];
    let mut native_add_chk = 0u64;
    for slot in &mut samples {
        let t0 = Instant::now();
        let mut acc = black_box(F128Bits::from_lo_hi(0, 0x3FFF_8000_0000_0000));
        for _ in 0..iterations {
            acc = f128_add(acc, black_box(step_add));
        }
        native_add_chk = black_box(acc.lo() ^ acc.hi());
        *slot = t0.elapsed().as_nanos();
    }
    samples.sort_unstable();
    rows.push(F128BenchRow {
        op: "f128.add (__addtf3)",
        execution_path: "native-rust",
        iterations,
        elapsed_ns: samples[1],
        ns_per_op: (samples[1] as f64) / (iterations as f64),
        checksum_hex: format!("{native_add_chk:#018x}"),
    });

    // 2. Native Rust `f128_mul`
    let fac_a = F128Bits::from_lo_hi(0x0000_0000_0000_0001, 0x3FFF_0000_0400_0000);
    let fac_b = F128Bits::from_lo_hi(0xFFFF_FFFF_FFFF_FF00, 0x3FFE_FFFF_F800_0000);
    let mut native_mul_chk = 0u64;
    for slot in &mut samples {
        let t0 = Instant::now();
        let mut acc = black_box(F128Bits::from_lo_hi(
            0x1234_5678_9ABC_DEF0,
            0x3FFF_8000_0000_0000,
        ));
        for _ in 0..(iterations / 2) {
            acc = f128_mul(acc, black_box(fac_a));
            acc = f128_mul(acc, black_box(fac_b));
        }
        native_mul_chk = black_box(acc.lo() ^ acc.hi());
        *slot = t0.elapsed().as_nanos();
    }
    samples.sort_unstable();
    rows.push(F128BenchRow {
        op: "f128.mul (__multf3)",
        execution_path: "native-rust",
        iterations,
        elapsed_ns: samples[1],
        ns_per_op: (samples[1] as f64) / (iterations as f64),
        checksum_hex: format!("{native_mul_chk:#018x}"),
    });

    // 3. WASM host-call round-trips across all 3 engines
    let wasm = build_f128_host_bench_wasm();
    for engine in EngineKind::ALL {
        let (mut inst, _) = LoadedInstance::instantiate(engine, &wasm)?;

        for (op_name, export, expected_chk) in [
            ("f128.add (__addtf3)", "bench_f128_add", native_add_chk),
            ("f128.mul (__multf3)", "bench_f128_mul", native_mul_chk),
        ] {
            let _ = inst.call_i32_to_i64(export, 32)?;
            let mut got_chk = 0u64;
            for slot in &mut samples {
                let t0 = Instant::now();
                got_chk = inst.call_i32_to_i64(export, iters_i32)? as u64;
                *slot = t0.elapsed().as_nanos();
            }
            if got_chk != expected_chk {
                bail!(
                    "{op_name} host-call parity mismatch on {engine:?}: got {got_chk:#018x}, expected {expected_chk:#018x}"
                );
            }
            samples.sort_unstable();
            let path_label = match engine {
                EngineKind::Wasmi => "wasmi-host-call",
                EngineKind::Winch => "winch-host-call",
                EngineKind::Cranelift => "cranelift-host-call",
            };
            rows.push(F128BenchRow {
                op: op_name,
                execution_path: path_label,
                iterations,
                elapsed_ns: samples[1],
                ns_per_op: (samples[1] as f64) / (iterations as f64),
                checksum_hex: format!("{got_chk:#018x}"),
            });
        }
    }

    Ok(rows)
}

/// Runs the DeFi/AMM swap kernel + sNaN edge-case verifier + Q7 call-depth parity probe
/// across all 3 engines × {hw-f64, Approach A, Approach B}.
pub fn run_amm_and_parity_suite(
    amm_steps: i32,
) -> Result<(Vec<AmmKernelRow>, Vec<CallDepthParityRow>, i64, i64)> {
    let raw_wasm = build_amm_and_parity_contract_wasm();
    let rew_a = rewrite_module(
        &raw_wasm,
        RewriteOptions::new(SoftFloatPlacement::HostCalls, true),
    )?;
    let rew_b = rewrite_module(
        &raw_wasm,
        RewriteOptions::new(SoftFloatPlacement::InModulePureWasm, true),
    )?;

    let ref_amm = native_reference_amm_checksum(amm_steps);
    let ref_snan = native_reference_snan_checksum();

    let mut amm_rows = Vec::new();
    let mut depth_rows = Vec::new();

    let variants: [(&'static str, &[u8], bool); 3] = [
        ("hw-f64", &raw_wasm, false),
        ("approach-a-host-calls", &rew_a.wasm, true),
        ("approach-b-in-module", &rew_b.wasm, true),
    ];

    for engine in EngineKind::ALL {
        for &(mode, wasm, is_softfloat) in &variants {
            let (mut inst, compile_ms) = LoadedInstance::instantiate(engine, wasm)?;

            // Warm-up + 3 timed runs of AMM kernel
            let _ = inst.call_i32_to_i64("run_amm_swaps", 32)?;
            let mut samples = [0u128; 3];
            let mut amm_chk = 0i64;
            for slot in &mut samples {
                let t0 = Instant::now();
                amm_chk = inst.call_i32_to_i64("run_amm_swaps", amm_steps)?;
                *slot = t0.elapsed().as_nanos();
            }
            samples.sort_unstable();
            let median_ns = samples[1];

            let snan_chk = inst.call_i32_to_i64("verify_snan_and_edge_cases", 0)?;

            let amm_matches = amm_chk == ref_amm;
            let snan_matches = snan_chk == ref_snan;
            if is_softfloat && (!amm_matches || !snan_matches) {
                bail!(
                    "SoftFloat bit-exact parity FAILURE on {engine:?} ({mode}): amm_ok={amm_matches} ({amm_chk:#018x} vs {ref_amm:#018x}), snan_ok={snan_matches} ({snan_chk:#018x} vs {ref_snan:#018x})"
                );
            }

            amm_rows.push(AmmKernelRow {
                engine: engine.slug(),
                mode,
                steps: amm_steps,
                module_bytes: wasm.len(),
                compile_ms,
                elapsed_us: (median_ns as f64) / 1_000.0,
                ns_per_step: (median_ns as f64) / (amm_steps as f64),
                amm_checksum_hex: format!("{:#018x}", amm_chk as u64),
                amm_matches_reference: amm_matches,
                snan_checksum_hex: format!("{:#018x}", snan_chk as u64),
                snan_matches_reference: snan_matches,
            });

            // Q7 Call-depth verification for both SoftFloat modes
            if is_softfloat {
                let test_max = 10i32;
                inst.set_max_call_depth(test_max)?;

                // 1. Exact depth == 10 with SoftFloat ops at leaf MUST SUCCEED
                let at_limit_ok = inst
                    .call_i32_i32_to_i64("recurse_with_float", test_max, 0)
                    .is_ok();

                // 2. Depth == 11 (> 10) MUST TRAP (fresh instance after trap so global state resets cleanly)
                let (mut inst_over, _) = LoadedInstance::instantiate(engine, wasm)?;
                inst_over.set_max_call_depth(test_max)?;
                let over_trapped = inst_over
                    .call_i32_i32_to_i64("recurse_with_float", test_max + 1, 0)
                    .is_err();

                // 3. Depth == 10 + env.host_noop (would enter depth 11) MUST TRAP
                let (mut inst_host_trap, _) = LoadedInstance::instantiate(engine, wasm)?;
                inst_host_trap.set_max_call_depth(test_max)?;
                let host_trapped = inst_host_trap
                    .call_i32_i32_to_i64("recurse_with_float", test_max, 1)
                    .is_err();

                // 4. Depth == 9 + env.host_noop (enters depth 10 <= 10) MUST SUCCEED
                let (mut inst_host_ok, _) = LoadedInstance::instantiate(engine, wasm)?;
                inst_host_ok.set_max_call_depth(test_max)?;
                let host_ok = inst_host_ok
                    .call_i32_i32_to_i64("recurse_with_float", test_max - 1, 1)
                    .is_ok();

                let passed = at_limit_ok && over_trapped && host_trapped && host_ok;
                if !passed {
                    bail!(
                        "Q7 call-depth parity FAILURE on {engine:?} ({mode}): at_limit_ok={at_limit_ok}, over_trapped={over_trapped}, host_trapped={host_trapped}, host_ok={host_ok}"
                    );
                }

                depth_rows.push(CallDepthParityRow {
                    engine: engine.slug(),
                    mode,
                    max_depth: test_max,
                    depth_at_limit_with_softfloat_ok: at_limit_ok,
                    depth_over_limit_trapped: over_trapped,
                    depth_at_limit_plus_env_host_trapped: host_trapped,
                    depth_below_limit_plus_env_host_ok: host_ok,
                    passed,
                });
            }
        }
    }

    Ok((amm_rows, depth_rows, ref_amm, ref_snan))
}

// ============================================================================
// 3. Real Deployed Contract Rewriter & Compile-Time Overhead (--snapshot)
// ============================================================================

fn count_float_ops_fast(wasm: &[u8]) -> usize {
    let mut total = 0usize;
    for payload in Parser::new(0).parse_all(wasm) {
        if let Ok(Payload::CodeSectionEntry(body)) = payload
            && let Ok(mut ops) = body.get_operators_reader()
        {
            while !ops.eof() {
                if let Ok(op) = ops.read()
                    && operator_to_softfloat(&op).is_some()
                {
                    total += 1;
                }
            }
        }
    }
    total
}

fn sanitize_snapshot_label(path: &Path) -> String {
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot");
    let lower = stem.to_ascii_lowercase();
    for network in [
        "telos-testnet",
        "proton-testnet",
        "ultra-testnet",
        "wax-testnet",
        "jungle4",
        "eos-mainnet",
        "vaulta-mainnet",
        "telos-mainnet",
    ] {
        if lower.contains(network) {
            return network.to_owned();
        }
    }
    stem.trim_end_matches(".zst")
        .trim_end_matches(".gz")
        .trim_end_matches(".bin")
        .to_owned()
}

/// Streams `eosio::chain::code_object` from a Spring v8 portable snapshot, selects the top
/// `top_n` float-heaviest unique contracts, rewrites each via Approach A & Approach B
/// (with Q7 call-depth enabled), and measures module byte delta + Winch/Cranelift/wasmi
/// compilation-time delta.
pub fn benchmark_snapshot_contracts(
    path: &Path,
    top_n: usize,
    compile_samples: usize,
) -> Result<SnapshotOverheadSummary> {
    let snapshot_label = sanitize_snapshot_label(path);
    let mut stream = SnapshotStream::open_path(path)
        .map_err(|e| anyhow!("opening Spring v8 snapshot `{snapshot_label}`: {e}"))?;

    let mut total_scanned = 0usize;
    let mut float_using = 0usize;
    let mut seen_hashes: HashSet<[u8; 32]> = HashSet::new();
    let mut candidates: Vec<(usize, String, Vec<u8>)> = Vec::new();

    while let Some(header) = stream
        .next_section_header()
        .map_err(|e| anyhow!("reading snapshot section header: {e}"))?
    {
        if header.kind == Some(SnapshotSection::Code) {
            let raw = stream
                .read_section_bytes(&header)
                .map_err(|e| anyhow!("reading code_object section: {e}"))?;
            if let SectionData::Code(rows) = decode_section_payload(&header, &raw)
                .map_err(|e| anyhow!("decoding code_object section: {e}"))?
            {
                for row in rows {
                    if row.code.is_empty() || !seen_hashes.insert(row.code_hash) {
                        continue;
                    }
                    total_scanned += 1;
                    let float_ops = count_float_ops_fast(&row.code);
                    if float_ops > 0 {
                        float_using += 1;
                        let hash_prefix = hex::encode(&row.code_hash[..6]);
                        candidates.push((float_ops, hash_prefix, row.code));
                    }
                }
            }
            break;
        }
        stream
            .skip_section(&header)
            .map_err(|e| anyhow!("skipping section `{}`: {e}", header.name))?;
    }

    // Sort descending by float op count, breaking ties by code_hash_prefix
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.truncate(top_n);

    let mut contracts_benchmarked = Vec::with_capacity(candidates.len());
    for (float_ops_total, code_hash_prefix, wasm) in candidates {
        let rew_a = rewrite_module(
            &wasm,
            RewriteOptions::new(SoftFloatPlacement::HostCalls, true),
        )
        .with_context(|| format!("Approach A rewrite failed on contract {code_hash_prefix}"))?;
        let rew_b = rewrite_module(
            &wasm,
            RewriteOptions::new(SoftFloatPlacement::InModulePureWasm, true),
        )
        .with_context(|| format!("Approach B rewrite failed on contract {code_hash_prefix}"))?;

        let orig_bytes = wasm.len();
        let a_bytes = rew_a.wasm.len();
        let b_bytes = rew_b.wasm.len();
        let pct = |new_v: f64, old_v: f64| -> f64 {
            if old_v > 0.0 {
                ((new_v - old_v) / old_v) * 100.0
            } else {
                0.0
            }
        };

        let winch_orig_ms = measure_compile_ms(EngineKind::Winch, &wasm, compile_samples)?;
        let winch_a_ms = measure_compile_ms(EngineKind::Winch, &rew_a.wasm, compile_samples)?;
        let winch_b_ms = measure_compile_ms(EngineKind::Winch, &rew_b.wasm, compile_samples)?;

        let cranelift_orig_ms = measure_compile_ms(EngineKind::Cranelift, &wasm, compile_samples)?;
        let cranelift_a_ms =
            measure_compile_ms(EngineKind::Cranelift, &rew_a.wasm, compile_samples)?;
        let cranelift_b_ms =
            measure_compile_ms(EngineKind::Cranelift, &rew_b.wasm, compile_samples)?;

        let wasmi_orig_ms = measure_compile_ms(EngineKind::Wasmi, &wasm, compile_samples)?;
        let wasmi_a_ms = measure_compile_ms(EngineKind::Wasmi, &rew_a.wasm, compile_samples)?;
        let wasmi_b_ms = measure_compile_ms(EngineKind::Wasmi, &rew_b.wasm, compile_samples)?;

        contracts_benchmarked.push(RealContractOverheadRow {
            snapshot_label: snapshot_label.clone(),
            code_hash_prefix,
            original_bytes: orig_bytes,
            float_ops_total,
            unique_float_ops: rew_a.stats.unique_softfloat_ops_used,
            f128_imports: rew_a.stats.f128_imports_observed,
            approach_a_bytes: a_bytes,
            approach_a_size_delta_pct: pct(a_bytes as f64, orig_bytes as f64),
            approach_a_imports_added: rew_a.stats.softfloat_imports_added,
            approach_b_bytes: b_bytes,
            approach_b_size_delta_pct: pct(b_bytes as f64, orig_bytes as f64),
            approach_b_funcs_injected: rew_b.stats.softfloat_functions_injected,
            approach_b_inline_bitwise_ops: rew_b.stats.float_ops_inlined_bitwise,
            winch_orig_ms,
            winch_a_ms,
            winch_a_delta_pct: pct(winch_a_ms, winch_orig_ms),
            winch_b_ms,
            winch_b_delta_pct: pct(winch_b_ms, winch_orig_ms),
            cranelift_orig_ms,
            cranelift_a_ms,
            cranelift_a_delta_pct: pct(cranelift_a_ms, cranelift_orig_ms),
            cranelift_b_ms,
            cranelift_b_delta_pct: pct(cranelift_b_ms, cranelift_orig_ms),
            wasmi_orig_ms,
            wasmi_a_ms,
            wasmi_b_ms,
        });
    }

    Ok(SnapshotOverheadSummary {
        snapshot_label,
        total_code_objects_scanned: total_scanned,
        float_using_contracts: float_using,
        contracts_benchmarked,
    })
}
